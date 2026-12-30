//! Interface state and address discovery over rtnetlink.
use crate::NetError;
use futures_util::TryStreamExt;
use ipnet::{Ipv4Net, Ipv6Net};
use netlink_packet_route::address::{AddressAttribute, AddressHeaderFlags};
use netlink_packet_route::link::{LinkAttribute, LinkFlags};
use rtnetlink::Handle;
use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv6Addr},
};
/// Kernel interface state discovered via `rtnetlink`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelInterface {
    /// Interface name.
    pub name: String,
    /// Kernel interface index.
    pub if_index: u32,
    /// MTU in bytes.
    pub mtu: u16,
    /// True if interface is administratively up and carrier running.
    pub up: bool,
    /// Primary IPv4 address + mask, if assigned.
    pub ipv4: Option<Ipv4Net>,
    /// Link-local IPv6 address (`fe80::/10`), if assigned.
    pub ipv6_link_local: Option<Ipv6Addr>,
    /// Global/ULA IPv6 prefixes assigned on this interface.
    pub ipv6_prefixes: Vec<Ipv6Net>,
}

/// Discover all network interfaces and their IPv4/IPv6 addresses via `rtnetlink`.
///
/// # Errors
///
/// Returns [`NetError::Rtnetlink`] if querying links or addresses fails.
pub async fn discover_interfaces(handle: &Handle) -> Result<Vec<KernelInterface>, NetError> {
    let mut by_idx: BTreeMap<u32, KernelInterface> = BTreeMap::new();
    let mut links = handle.link().get().execute();
    while let Some(link) = links
        .try_next()
        .await
        .map_err(|source| NetError::Rtnetlink {
            context: "discover links".to_string(),
            source,
        })?
    {
        let idx = link.header.index;
        let up = link
            .header
            .flags
            .contains(LinkFlags::Up | LinkFlags::Running);
        let mut name = String::new();
        let mut mtu: u16 = 1500;
        for attr in link.attributes {
            match attr {
                LinkAttribute::IfName(n) => name = n,
                LinkAttribute::Mtu(m) => mtu = u16::try_from(m).unwrap_or(1500),
                _ => {}
            }
        }
        if !name.is_empty() {
            by_idx.insert(
                idx,
                KernelInterface {
                    name,
                    if_index: idx,
                    mtu,
                    up,
                    ipv4: None,
                    ipv6_link_local: None,
                    ipv6_prefixes: Vec::new(),
                },
            );
        }
    }

    let mut addrs = handle.address().get().execute();
    while let Some(addr) = addrs
        .try_next()
        .await
        .map_err(|source| NetError::Rtnetlink {
            context: "discover addresses".to_string(),
            source,
        })?
    {
        if addr
            .header
            .flags
            .intersects(AddressHeaderFlags::Tentative | AddressHeaderFlags::Dadfailed)
        {
            continue;
        }
        let idx = addr.header.index;
        let prefix_len = addr.header.prefix_len;
        let Some(entry) = by_idx.get_mut(&idx) else {
            continue;
        };
        for attr in addr.attributes {
            if let AddressAttribute::Address(ip) = attr {
                match ip {
                    IpAddr::V4(v4) => {
                        if !v4.is_loopback()
                            && entry.ipv4.is_none()
                            && let Ok(net) = Ipv4Net::new(v4, prefix_len)
                        {
                            entry.ipv4 = Some(net);
                        }
                    }
                    IpAddr::V6(v6) => {
                        if v6.is_unicast_link_local() {
                            if entry.ipv6_link_local.is_none() {
                                entry.ipv6_link_local = Some(v6);
                            }
                        } else if !v6.is_loopback()
                            && let Ok(net) = Ipv6Net::new(v6, prefix_len)
                        {
                            entry.ipv6_prefixes.push(net);
                        }
                    }
                }
            }
        }
    }

    Ok(by_idx.into_values().collect())
}
