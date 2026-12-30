//! RFC 2328 §15 Virtual Link runtime state and backbone connectivity management.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use ospf_wire::v2::{HelloV2, OspfV2Body, OspfV2Header, OspfV2Packet};
use ospf_wire::{OPT_E, encode_authenticated};

use crate::events::OspfAction;
use crate::types::{
    EngineConfig, InterfaceConfig, InterfaceState, NeighborState, NetworkType, VirtualLinkConfig,
};
use crate::v2::neighbor::NeighborV2;
use crate::v2::originate::ActiveVirtualLink;
use crate::v2::spf::VlinkEndpointInfo;

/// Synthetic interface name prefix for virtual links.
pub const VLINK_IFACE_PREFIX: &str = "vlink-";

/// Runtime state of a configured RFC 2328 §15 virtual link.
#[derive(Debug, Clone)]
pub struct VirtualLinkRuntime {
    /// Static virtual link configuration.
    pub config: VirtualLinkConfig,
    /// Synthetic interface name (`vlink-<transit_area>-<neighbor_router_id>`).
    pub iface_name: String,
    /// Current virtual interface state (`Down` or `PointToPoint`).
    pub state: InterfaceState,
    /// Physical outgoing interface toward the remote ABR.
    pub local_iface: Option<String>,
    /// Local IPv4 address on `local_iface`.
    pub local_ip: Option<Ipv4Addr>,
    /// Remote ABR's IPv4 address in the transit area.
    pub peer_ip: Option<Ipv4Addr>,
    /// Transit-area next hop to the remote endpoint.
    pub gateway: Option<Ipv4Addr>,
    /// Computed OSPF cost across the transit area.
    pub cost: u16,
    /// Next Hello transmission deadline (ms).
    pub next_hello_ms: u64,
    /// Monotonic cryptographic auth sequence number.
    pub crypto_seq: u32,
}

impl VirtualLinkRuntime {
    /// Construct a new virtual link runtime in `Down` state.
    #[must_use]
    pub fn new(config: VirtualLinkConfig) -> Self {
        let iface_name = format!(
            "{VLINK_IFACE_PREFIX}{}-{}",
            config.transit_area, config.neighbor_router_id
        );
        Self {
            config,
            iface_name,
            state: InterfaceState::Down,
            local_iface: None,
            local_ip: None,
            peer_ip: None,
            gateway: None,
            cost: 1,
            next_hello_ms: 0,
            crypto_seq: 1,
        }
    }

    /// Build a synthetic [`InterfaceConfig`] representing this virtual link in Area `0.0.0.0`.
    #[must_use]
    pub fn as_interface_config(&self) -> InterfaceConfig {
        InterfaceConfig {
            name: self.iface_name.clone(),
            if_index: 0,
            instance_id: 0,
            ipv4: self
                .local_ip
                .and_then(|ip| ipnet::Ipv4Net::new(ip, 32).ok()),
            ipv6_link_local: None,
            ipv6_prefixes: Vec::new(),
            area: Ipv4Addr::UNSPECIFIED,
            cost: self.cost,
            hello_interval: self.config.hello_interval,
            dead_interval: self.config.dead_interval,
            retransmit_interval: self.config.retransmit_interval,
            transmit_delay: self.config.transmit_delay,
            poll_interval: 120,
            priority: 0,
            mtu: 1500,
            network_type: NetworkType::PointToPoint,
            passive: false,
            up: self.state == InterfaceState::PointToPoint,
            auth: self.config.auth.clone(),
            static_neighbors: Vec::new(),
        }
    }

    /// Update virtual link endpoint reachability from transit-area SPF output.
    ///
    /// Returns `true` if the virtual link transitioned up or down, or changed cost/IPs.
    pub fn update_from_spf(
        &mut self,
        endpoints: &BTreeMap<(Ipv4Addr, Ipv4Addr), VlinkEndpointInfo>,
        now_ms: u64,
    ) -> bool {
        let key = (self.config.transit_area, self.config.neighbor_router_id);
        if let Some(info) = endpoints.get(&key) {
            let changed = self.state != InterfaceState::PointToPoint
                || self.peer_ip != Some(info.peer_ip)
                || self.local_ip != Some(info.local_ip)
                || self.local_iface.as_ref() != Some(&info.local_iface)
                || self.gateway != info.gateway
                || self.cost != info.cost;
            if self.state != InterfaceState::PointToPoint {
                self.next_hello_ms = now_ms;
            }
            self.state = InterfaceState::PointToPoint;
            self.local_iface = Some(info.local_iface.clone());
            self.local_ip = Some(info.local_ip);
            self.peer_ip = Some(info.peer_ip);
            self.gateway = info.gateway;
            self.cost = info.cost.max(1);
            changed
        } else {
            let changed = self.state != InterfaceState::Down;
            self.state = InterfaceState::Down;
            self.local_iface = None;
            self.local_ip = None;
            self.peer_ip = None;
            self.gateway = None;
            changed
        }
    }

    /// Emit a unicast Hello over this virtual link (Area `0.0.0.0`, mask `0.0.0.0`).
    pub fn emit_hello(
        &mut self,
        router_id: Ipv4Addr,
        neighbors: &BTreeMap<(String, Ipv4Addr), NeighborV2>,
        actions: &mut Vec<OspfAction>,
    ) {
        if self.state != InterfaceState::PointToPoint {
            return;
        }
        let (Some(out_iface), Some(dst)) = (&self.local_iface, self.peer_ip) else {
            return;
        };
        let seen: Vec<Ipv4Addr> = neighbors
            .iter()
            .filter(|((name, _), n)| name == &self.iface_name && n.state >= NeighborState::Init)
            .map(|((_, rid), _)| *rid)
            .collect();
        let pkt = OspfV2Packet {
            header: OspfV2Header {
                router_id,
                area_id: Ipv4Addr::UNSPECIFIED,
                au_type: 0,
                authentication: [0; 8],
            },
            body: OspfV2Body::Hello(HelloV2 {
                network_mask: Ipv4Addr::UNSPECIFIED,
                hello_interval: self.config.hello_interval,
                options: OPT_E,
                router_priority: 0,
                dead_interval: self.config.dead_interval,
                designated_router: Ipv4Addr::UNSPECIFIED,
                backup_designated_router: Ipv4Addr::UNSPECIFIED,
                neighbors: seen,
            }),
        };
        let seq = self.crypto_seq;
        self.crypto_seq = self.crypto_seq.wrapping_add(1);
        actions.push(OspfAction::SendV2 {
            ttl: u8::MAX,
            iface: out_iface.clone(),
            dst,
            bytes: encode_authenticated(&pkt, &self.config.auth.to_wire(), seq),
        });
    }
}

/// Collect active Full virtual links for Router-LSA origination and transit-area SPF.
#[must_use]
pub fn collect_active_vlinks(
    vlinks: &[VirtualLinkRuntime],
    neighbors: &BTreeMap<(String, Ipv4Addr), NeighborV2>,
) -> (Vec<ActiveVirtualLink>, BTreeSet<Ipv4Addr>) {
    let mut active = Vec::new();
    let mut transit_areas = BTreeSet::new();
    for vl in vlinks {
        if vl.state != InterfaceState::PointToPoint {
            continue;
        }
        let Some(local_ip) = vl.local_ip else {
            continue;
        };
        let is_full = neighbors
            .get(&(vl.iface_name.clone(), vl.config.neighbor_router_id))
            .is_some_and(|n| n.state == NeighborState::Full);
        if is_full {
            transit_areas.insert(vl.config.transit_area);
            active.push(ActiveVirtualLink {
                neighbor_router_id: vl.config.neighbor_router_id,
                local_ip,
                transit_area: vl.config.transit_area,
                cost: vl.cost,
            });
        }
    }
    (active, transit_areas)
}

/// Sync `vlinks` list with `config.virtual_links` on startup or reload.
pub fn sync_virtual_links(
    config: &EngineConfig,
    vlinks: &mut Vec<VirtualLinkRuntime>,
    neighbors: &mut BTreeMap<(String, Ipv4Addr), NeighborV2>,
) {
    let mut desired = BTreeMap::new();
    for cfg in &config.virtual_links {
        desired.insert((cfg.transit_area, cfg.neighbor_router_id), cfg.clone());
    }
    vlinks.retain(|vl| {
        let key = (vl.config.transit_area, vl.config.neighbor_router_id);
        let keep = desired.contains_key(&key);
        if !keep {
            neighbors.retain(|(name, _), _| name != &vl.iface_name);
        }
        keep
    });
    for (key, cfg) in desired {
        if let Some(existing) = vlinks
            .iter_mut()
            .find(|vl| (vl.config.transit_area, vl.config.neighbor_router_id) == key)
        {
            existing.config = cfg;
        } else {
            vlinks.push(VirtualLinkRuntime::new(cfg));
        }
    }
}
