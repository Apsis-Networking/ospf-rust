//! OSPFv3 (RFC 5340) protocol state machine and SPF module.

mod exchange;
mod flooding;
mod hello;
mod lsdb;
mod originate;
pub mod spf;
mod transmit;

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ospf_wire::v2::{DbdFlags, LsaV2, RouterLinkType};
use ospf_wire::v3::{
    DbdV3, HelloV3, IntraAreaPrefixLsaV3, LSA_V3_ROUTER, LinkLsaV3, LsaBodyV3, LsaHeaderV3,
    LsaKeyV3, LsaV3, LsrEntryV3, OspfV3Body, OspfV3Header, OspfV3Packet, OspfV3Prefix,
    RouterLinkV3, RouterLsaV3,
};
use ospf_wire::{ALL_SPF_ROUTERS_V6, INITIAL_SEQUENCE_NUMBER};

use crate::events::OspfAction;
use crate::types::{
    EngineConfig, InterfaceConfig, LsdbEntrySnapshot, NeighborSnapshot, NeighborState, RouteEntry,
};

#[derive(Debug, Clone)]
struct NeighborV3 {
    router_id: Ipv4Addr,
    src_ip: Ipv6Addr,
    peer_if_id: u32,
    state: NeighborState,
    dead_at_ms: u64,
    is_master: bool,
    dd_seq: u32,
    dbd_sent: bool,
    requested: BTreeSet<LsaKeyV3>,
}

/// Self-contained OSPFv3 protocol state machine.
#[derive(Debug)]
pub(crate) struct V3Engine {
    neighbors: BTreeMap<(String, Ipv4Addr), NeighborV3>,
    lsdb: BTreeMap<(lsdb::Scope, LsaKeyV3), LsaV3>,
    self_seq: i32,
}

impl V3Engine {
    pub(crate) fn new(config: &EngineConfig) -> Self {
        let mut eng = Self {
            neighbors: BTreeMap::new(),
            lsdb: BTreeMap::new(),
            self_seq: INITIAL_SEQUENCE_NUMBER,
        };
        if config.ipv6_enabled {
            let _ = eng.originate_self_lsas(config);
        }
        eng
    }

    pub(crate) fn collect_snapshots(
        &self,
        now_ms: u64,
        neighbors: &mut Vec<NeighborSnapshot>,
        lsdb: &mut Vec<LsdbEntrySnapshot>,
    ) {
        for ((iface, _), n) in &self.neighbors {
            neighbors.push(NeighborSnapshot {
                family: "ipv6".to_string(),
                interface: iface.clone(),
                router_id: n.router_id,
                address: IpAddr::V6(n.src_ip),
                state: n.state,
                dead_remaining_ms: n.dead_at_ms.saturating_sub(now_ms),
            });
        }
        for lsa in self.lsdb.values() {
            lsdb.push(LsdbEntrySnapshot {
                family: "ipv6".to_string(),
                ls_type: lsa.header.ls_type,
                link_state_id: format!("0x{:08x}", lsa.header.link_state_id),
                advertising_router: lsa.header.advertising_router,
                sequence_number: lsa.header.ls_sequence_number,
                age: lsa.header.ls_age,
                checksum: lsa.header.ls_checksum,
            });
        }
    }

    pub(crate) fn emit_hello(
        &self,
        config: &EngineConfig,
        iface: &InterfaceConfig,
        actions: &mut Vec<OspfAction>,
    ) {
        let Some(src) = iface.ipv6_link_local else {
            return;
        };
        let neighbors: Vec<Ipv4Addr> = self
            .neighbors
            .iter()
            .filter(|((name, _), _)| name == &iface.name)
            .map(|((_, rid), _)| *rid)
            .collect();
        let pkt = OspfV3Packet {
            header: v3_header(config.router_id, iface),
            body: OspfV3Body::Hello(HelloV3 {
                interface_id: iface.if_index,
                router_priority: iface.priority,
                options: 0x0000_0013,
                hello_interval: iface.hello_interval,
                dead_interval: u16::try_from(iface.dead_interval).unwrap_or(u16::MAX),
                designated_router: Ipv4Addr::UNSPECIFIED,
                backup_designated_router: Ipv4Addr::UNSPECIFIED,
                neighbors,
            }),
        };
        actions.push(OspfAction::SendV3 {
            iface: iface.name.clone(),
            src,
            dst: ALL_SPF_ROUTERS_V6,
            bytes: pkt.encode(src, ALL_SPF_ROUTERS_V6),
        });
    }

    pub(crate) fn expire_neighbors(
        &mut self,
        config: &EngineConfig,
        now_ms: u64,
        actions: &mut Vec<OspfAction>,
    ) -> bool {
        let expired: Vec<(String, Ipv4Addr)> = self
            .neighbors
            .iter()
            .filter(|(_, n)| now_ms >= n.dead_at_ms)
            .map(|(k, _)| k.clone())
            .collect();
        let mut changed = false;
        for key in expired {
            if let Some(n) = self.neighbors.remove(&key)
                && n.state == NeighborState::Full
            {
                changed = true;
            }
        }
        if changed && config.ipv6_enabled {
            let lsas = self.originate_self_lsas(config);
            self.flood(config, &lsas, None, actions);
        }
        changed
    }

    pub(crate) fn on_link_down(&mut self, iface_name: &str) {
        self.neighbors.retain(|(i, _), _| i != iface_name);
    }

    pub(crate) fn retain_interfaces(&mut self, valid_ifaces: &BTreeSet<String>) {
        self.neighbors
            .retain(|(iface, _), _| valid_ifaces.contains(iface));
    }

    pub(crate) fn refresh_and_flood(
        &mut self,
        config: &EngineConfig,
        actions: &mut Vec<OspfAction>,
    ) {
        if config.ipv6_enabled {
            let lsas = self.originate_self_lsas(config);
            self.flood(config, &lsas, None, actions);
        }
    }

    pub(crate) fn on_packet(
        &mut self,
        config: &EngineConfig,
        iface: &InterfaceConfig,
        addrs: (Ipv6Addr, Ipv6Addr),
        bytes: &[u8],
        now_ms: u64,
        actions: &mut Vec<OspfAction>,
    ) -> bool {
        let (src, dst) = addrs;
        if !src.is_unicast_link_local()
            || Some(src) == iface.ipv6_link_local
            || (Some(dst) != iface.ipv6_link_local
                && dst != ALL_SPF_ROUTERS_V6
                && dst != ospf_wire::ALL_DR_ROUTERS_V6)
        {
            return false;
        }
        if !config.ipv6_enabled || !iface.up || iface.passive {
            return false;
        }
        let Ok(pkt) = OspfV3Packet::decode(bytes, src, dst) else {
            return false;
        };
        let peer_rid = pkt.header.router_id;
        if pkt.header.instance_id != iface.instance_id
            || peer_rid == config.router_id
            || pkt.header.area_id != iface.area
        {
            return false;
        }
        if !matches!(pkt.body, OspfV3Body::Hello(_))
            && !self
                .neighbors
                .get(&(iface.name.clone(), peer_rid))
                .is_some_and(|n| n.src_ip == src && n.state >= NeighborState::ExStart)
        {
            return false;
        }
        match pkt.body {
            OspfV3Body::Hello(h) => {
                self.handle_hello(config, iface, peer_rid, src, &h, now_ms, actions);
                false
            }
            OspfV3Body::Dbd(d) => self.handle_dbd(config, iface, peer_rid, src, &d, actions),
            OspfV3Body::Lsr(e) => {
                self.handle_lsr(config, iface, src, &e, actions);
                false
            }
            OspfV3Body::Lsu(lsas) => self.handle_lsu(config, iface, peer_rid, src, lsas, actions),
            OspfV3Body::LsAck(_) => false,
        }
    }

    pub(crate) fn compute_spf(&self, config: &EngineConfig) -> Vec<RouteEntry> {
        let peer_ll: BTreeMap<(String, Ipv4Addr), Ipv6Addr> = self
            .neighbors
            .iter()
            .filter(|(_, n)| n.state == NeighborState::Full)
            .map(|(k, n)| (k.clone(), n.src_ip))
            .collect();
        let mut routes = BTreeMap::new();
        for area in crate::v2::originate::active_areas(config, false) {
            let db = self
                .lsdb
                .iter()
                .filter(|((scope, _), _)| *scope == lsdb::Scope::Area(area))
                .map(|((_, k), v)| (*k, v.clone()))
                .collect();
            for route in spf::compute_spf_v3(config.router_id, &db, &config.interfaces, &peer_ll) {
                crate::rib::insert_route(
                    &mut routes,
                    route.prefix,
                    route.metric,
                    &route.nexthops.into_iter().collect(),
                );
            }
        }
        crate::rib::finalize_routes(routes)
    }

    fn promote_neighbor_full(
        &mut self,
        config: &EngineConfig,
        key: &(String, Ipv4Addr),
        actions: &mut Vec<OspfAction>,
    ) -> bool {
        let became_full = if let Some(n) = self.neighbors.get_mut(key)
            && n.state != NeighborState::Full
        {
            n.state = NeighborState::Full;
            true
        } else {
            false
        };
        if became_full {
            let lsas = self.originate_self_lsas(config);
            self.flood(config, &lsas, None, actions);
        }
        became_full
    }
}

const fn v3_header(router_id: Ipv4Addr, iface: &InterfaceConfig) -> OspfV3Header {
    OspfV3Header {
        router_id,
        area_id: iface.area,
        instance_id: iface.instance_id,
    }
}
