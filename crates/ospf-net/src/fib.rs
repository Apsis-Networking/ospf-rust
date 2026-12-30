//! Kernel FIB abstraction, `rtnetlink` IPv4/IPv6 route installer, and interface discovery.
use netlink_packet_route::link::LinkAttribute;

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;

use async_trait::async_trait;
use futures_util::TryStreamExt;
use ipnet::IpNet;
use netlink_packet_route::route::{
    RouteAddress, RouteAttribute, RouteMessage, RouteNextHop, RouteProtocol,
};
use ospf_core::{FibUpdate, RouteEntry};
use rtnetlink::{Handle, RouteMessageBuilder};

use crate::error::NetError;

/// Linux `RTPROT_OSPF` (188) protocol identifier for kernel routes owned by `ospfd`.
pub const RTPROT_OSPF: u8 = 188;

mod discovery;
mod reconcile;
pub use discovery::{KernelInterface, discover_interfaces};
#[cfg(test)]
mod tests;
/// Port for installing and withdrawing OSPF routes in a forwarding table.
#[async_trait]
pub trait FibBackend: Send + Sync {
    /// Compare installed routes with the desired table and repair discrepancies.
    ///
    /// # Errors
    /// Returns an error when the table cannot be read or an update fails.
    async fn reconcile(&self, desired: &[RouteEntry]) -> Result<(), NetError>;

    /// Apply a batch of incremental [`FibUpdate`] operations.
    ///
    /// # Errors
    ///
    /// Returns [`NetError`] if any route installation or removal fails.
    async fn apply(&self, updates: &[FibUpdate]) -> Result<(), NetError>;
}

/// In-memory [`FibBackend`] used for unit tests without root privileges.
#[derive(Debug, Default)]
pub struct FakeFibBackend {
    routes: Mutex<BTreeMap<IpNet, RouteEntry>>,
}

impl FakeFibBackend {
    /// Create an empty fake FIB.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Snapshot currently installed routes.
    #[must_use]
    pub fn snapshot(&self) -> Vec<RouteEntry> {
        self.routes
            .lock()
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default()
    }
}

#[async_trait]
impl FibBackend for FakeFibBackend {
    async fn reconcile(&self, desired: &[RouteEntry]) -> Result<(), NetError> {
        if let Ok(mut map) = self.routes.lock() {
            *map = desired.iter().map(|r| (r.prefix, r.clone())).collect();
        }
        Ok(())
    }

    async fn apply(&self, updates: &[FibUpdate]) -> Result<(), NetError> {
        if let Ok(mut map) = self.routes.lock() {
            for upd in updates {
                match upd {
                    FibUpdate::Install(entry) => {
                        map.insert(entry.prefix, entry.clone());
                    }
                    FibUpdate::Remove(prefix) => {
                        map.remove(prefix);
                    }
                }
            }
        }
        Ok(())
    }
}

// Include priority so a failed withdrawal remains tracked after a metric change.
type Installed = BTreeMap<(IpNet, u32), RouteEntry>;

#[derive(Default)]
struct FibState {
    installed: Installed,
    retry: bool,
}

/// Linux `rtnetlink` implementation of [`FibBackend`].
#[derive(Clone)]
pub struct RtnetlinkFibBackend {
    handle: Handle,
    state: std::sync::Arc<tokio::sync::Mutex<FibState>>,
}

impl RtnetlinkFibBackend {
    /// Return the last confirmed kernel routes, excluding rejected installations.
    pub async fn snapshot(&self) -> Vec<RouteEntry> {
        self.state
            .lock()
            .await
            .installed
            .values()
            .cloned()
            .collect()
    }

    /// Retry incomplete updates against the latest desired routes.
    ///
    /// # Errors
    /// Returns an error if any outstanding route cannot be updated.
    pub async fn retry(&self, desired: &[RouteEntry]) -> Result<(), NetError> {
        let mut state = self.state.lock().await;
        if state.retry {
            self.sync_routes(&mut state.installed, desired).await?;
            state.retry = false;
        }
        Ok(())
    }

    /// Check the exact kernel keys recorded by this instance before saving a restart.
    pub async fn owns_routes(&self, routes: &[RouteEntry]) -> bool {
        let known = &self.state.lock().await.installed;
        let Ok(present) = self.kernel_keys().await else {
            return false;
        };
        known.keys().all(|key| present.contains(key))
            && known.len() == routes.len()
            && routes
                .iter()
                .all(|r| known.get(&(r.prefix, r.metric)) == Some(r))
    }

    /// Resume ownership of protocol-188 priorities from a trusted same-namespace checkpoint.
    pub async fn resume_routes(&self, routes: &[RouteEntry]) {
        self.state.lock().await.installed = routes
            .iter()
            .map(|r| ((r.prefix, r.metric), r.clone()))
            .collect();
    }
    /// Wrap an existing `rtnetlink::Handle`.
    #[must_use]
    pub fn new(handle: Handle) -> Self {
        Self {
            handle,
            state: std::sync::Arc::default(),
        }
    }

    fn withdrawal(prefix: IpNet, metric: u32) -> RouteMessage {
        let proto = RouteProtocol::Other(RTPROT_OSPF);
        match prefix {
            IpNet::V4(v4) => RouteMessageBuilder::<Ipv4Addr>::new()
                .destination_prefix(v4.network(), v4.prefix_len())
                .protocol(proto)
                .priority(metric)
                .build(),
            IpNet::V6(v6) => RouteMessageBuilder::<Ipv6Addr>::new()
                .destination_prefix(v6.network(), v6.prefix_len())
                .protocol(proto)
                .priority(metric)
                .build(),
        }
    }

    async fn remove_route(&self, prefix: IpNet, metric: u32) -> Result<(), NetError> {
        let msg = Self::withdrawal(prefix, metric);
        match self.handle.route().del(msg).execute().await {
            Ok(()) => Ok(()),
            // The kernel also withdraws routes when a link goes down.
            Err(rtnetlink::Error::NetlinkError(err))
                if err.raw_code() == -nix::libc::ESRCH || err.raw_code() == -nix::libc::ENOENT =>
            {
                Ok(())
            }
            Err(source) => Err(NetError::Rtnetlink {
                context: format!("remove route {prefix} metric {metric}"),
                source,
            }),
        }
    }

    async fn resolve_if_indices(&self) -> Result<BTreeMap<String, u32>, NetError> {
        let mut links = self.handle.link().get().execute();
        let mut map = BTreeMap::new();
        while let Some(link) = links
            .try_next()
            .await
            .map_err(|source| NetError::Rtnetlink {
                context: "list links".to_string(),
                source,
            })?
        {
            let idx = link.header.index;
            for attr in link.attributes {
                if let LinkAttribute::IfName(name) = attr {
                    map.insert(name, idx);
                }
            }
        }
        Ok(map)
    }

    fn multipath(
        entry: &RouteEntry,
        if_map: &BTreeMap<String, u32>,
    ) -> Result<Vec<RouteNextHop>, NetError> {
        let mut hops = Vec::with_capacity(entry.nexthops.len());
        for nh in &entry.nexthops {
            let if_idx = *if_map
                .get(&nh.interface)
                .ok_or_else(|| NetError::InterfaceNotFound(nh.interface.clone()))?;
            let mut rnh = RouteNextHop::default();
            rnh.interface_index = if_idx;
            if let Some(gw) = nh.gateway {
                rnh.attributes.push(RouteAttribute::Gateway(match gw {
                    IpAddr::V4(ip) => RouteAddress::Inet(ip),
                    IpAddr::V6(ip) => RouteAddress::Inet6(ip),
                }));
            }
            hops.push(rnh);
        }
        Ok(hops)
    }

    fn build_route_message(
        entry: &RouteEntry,
        if_map: &BTreeMap<String, u32>,
    ) -> Result<RouteMessage, NetError> {
        let proto = RouteProtocol::Other(RTPROT_OSPF);
        match entry.prefix {
            IpNet::V4(v4) => {
                let mut builder = RouteMessageBuilder::<Ipv4Addr>::new()
                    .destination_prefix(v4.network(), v4.prefix_len())
                    .protocol(proto)
                    .priority(entry.metric);
                if entry.nexthops.len() == 1 {
                    let nh = &entry.nexthops[0];
                    let if_idx = *if_map
                        .get(&nh.interface)
                        .ok_or_else(|| NetError::InterfaceNotFound(nh.interface.clone()))?;
                    builder = builder.output_interface(if_idx);
                    if let Some(IpAddr::V4(gw)) = nh.gateway {
                        builder = builder.gateway(gw);
                    }
                } else if entry.nexthops.len() > 1 {
                    builder = builder.multipath(Self::multipath(entry, if_map)?);
                }
                Ok(builder.build())
            }
            IpNet::V6(v6) => {
                let mut builder = RouteMessageBuilder::<Ipv6Addr>::new()
                    .destination_prefix(v6.network(), v6.prefix_len())
                    .protocol(proto)
                    .priority(entry.metric);
                if entry.nexthops.len() > 1 {
                    builder = builder.multipath(Self::multipath(entry, if_map)?);
                } else if let Some(nh) = entry.nexthops.first() {
                    let if_idx = *if_map
                        .get(&nh.interface)
                        .ok_or_else(|| NetError::InterfaceNotFound(nh.interface.clone()))?;
                    builder = builder.output_interface(if_idx);
                    if let Some(IpAddr::V6(gw)) = nh.gateway {
                        builder = builder.gateway(gw);
                    }
                }
                Ok(builder.build())
            }
        }
    }
}

#[async_trait]
impl FibBackend for RtnetlinkFibBackend {
    async fn reconcile(&self, desired: &[RouteEntry]) -> Result<(), NetError> {
        let mut state = self.state.lock().await;
        if !state.installed.is_empty() {
            let present = self.kernel_keys().await?;
            state.installed.retain(|key, _| present.contains(key));
        }
        let result = self.sync_routes(&mut state.installed, desired).await;
        state.retry = result.is_err();
        result
    }

    async fn apply(&self, updates: &[FibUpdate]) -> Result<(), NetError> {
        if updates.is_empty() {
            return Ok(());
        }
        let mut state = self.state.lock().await;
        let result = self.apply_batch(&mut state.installed, updates).await;
        state.retry |= result.is_err();
        result
    }
}

impl RtnetlinkFibBackend {
    async fn apply_batch(
        &self,
        installed: &mut Installed,
        updates: &[FibUpdate],
    ) -> Result<(), NetError> {
        if updates.is_empty() {
            return Ok(());
        }
        let if_map = self.resolve_if_indices().await?;
        let mut result = Ok(());
        for update in updates {
            // An error on one destination must not skip unrelated updates.
            let applied = self.apply_one(installed, update, &if_map).await;
            result = result.and(applied);
        }
        result
    }
}

impl RtnetlinkFibBackend {
    async fn apply_one(
        &self,
        installed: &mut Installed,
        update: &FibUpdate,
        if_map: &BTreeMap<String, u32>,
    ) -> Result<(), NetError> {
        let (prefix, keep) = match update {
            FibUpdate::Install(entry) => {
                let key = (entry.prefix, entry.metric);
                if installed.get(&key) != Some(entry) {
                    let msg = Self::build_route_message(entry, if_map)?;
                    // Linux replacement ignores protocol when matching an existing route.
                    // Delete only our own same-priority path, then add exclusively.
                    if installed.contains_key(&key) {
                        self.remove_route(key.0, key.1).await?;
                        installed.remove(&key);
                    }
                    self.handle
                        .route()
                        .add(msg)
                        .execute()
                        .await
                        .map_err(|source| NetError::Rtnetlink {
                            context: format!("install route {}", entry.prefix),
                            source,
                        })?;
                    installed.insert(key, entry.clone());
                }
                (entry.prefix, Some(entry.metric))
            }
            FibUpdate::Remove(prefix) => (*prefix, None),
        };
        let stale: Vec<_> = installed
            .range((prefix, 0)..=(prefix, u32::MAX))
            .filter_map(|(&(_, metric), _)| (Some(metric) != keep).then_some(metric))
            .collect();
        for metric in stale {
            self.remove_route(prefix, metric).await?;
            installed.remove(&(prefix, metric));
        }
        Ok(())
    }
}
