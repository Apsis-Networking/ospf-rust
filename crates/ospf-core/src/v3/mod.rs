//! OSPFv3 (RFC 5340) protocol state machine and SPF module.

pub mod spf;

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ospf_wire::v2::{DbdFlags, LsaV2, RouterLinkType};
use ospf_wire::v3::{
    DbdV3, HelloV3, IntraAreaPrefixLsaV3, LSA_V3_ROUTER, LinkLsaV3, LsaBodyV3, LsaHeaderV3,
    LsaKeyV3, LsaV3, LsrEntryV3, OspfV3Body, OspfV3Header, OspfV3Packet, OspfV3Prefix,
    RouterLinkV3, RouterLsaV3,
};
use ospf_wire::{ALL_SPF_ROUTERS_V6, INITIAL_SEQUENCE_NUMBER, MAX_AGE};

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
    lsdb: BTreeMap<LsaKeyV3, LsaV3>,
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

    pub(crate) fn age_lsdb(&mut self, router_id: Ipv4Addr, elapsed_secs: u16) -> bool {
        let mut aged_out = false;
        self.lsdb.retain(|_, lsa| {
            lsa.header.ls_age = lsa.header.ls_age.saturating_add(elapsed_secs).min(MAX_AGE);
            if lsa.header.is_max_age() && lsa.header.advertising_router != router_id {
                aged_out = true;
                return false;
            }
            true
        });
        aged_out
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
        spf::compute_spf_v3(config.router_id, &self.lsdb, &config.interfaces, &peer_ll)
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_hello(
        &mut self,
        config: &EngineConfig,
        iface: &InterfaceConfig,
        peer_rid: Ipv4Addr,
        src: Ipv6Addr,
        hello: &HelloV3,
        now_ms: u64,
        actions: &mut Vec<OspfAction>,
    ) {
        if hello.hello_interval != iface.hello_interval
            || u32::from(hello.dead_interval) != iface.dead_interval
        {
            return;
        }
        let Some(local_ll) = iface.ipv6_link_local else {
            return;
        };
        let dead_at = now_ms.saturating_add(u64::from(iface.dead_interval) * 1000);
        let key = (iface.name.clone(), peer_rid);
        let two_way = hello.neighbors.contains(&config.router_id);
        let entry = self.neighbors.entry(key).or_insert_with(|| NeighborV3 {
            router_id: peer_rid,
            src_ip: src,
            peer_if_id: hello.interface_id,
            state: NeighborState::Init,
            dead_at_ms: dead_at,
            is_master: config.router_id > peer_rid,
            dd_seq: 1,
            dbd_sent: false,
            requested: BTreeSet::new(),
        });
        entry.src_ip = src;
        entry.peer_if_id = hello.interface_id;
        entry.dead_at_ms = dead_at;

        if two_way && entry.state < NeighborState::ExStart {
            entry.state = NeighborState::ExStart;
            entry.is_master = config.router_id > peer_rid;
            let dd_seq = entry.dd_seq;
            let dbd = OspfV3Packet {
                header: v3_header(config.router_id, iface),
                body: OspfV3Body::Dbd(DbdV3 {
                    options: 0x13,
                    interface_mtu: iface.mtu,
                    flags: DbdFlags {
                        init: true,
                        more: true,
                        master: true,
                    },
                    dd_seq_number: dd_seq,
                    lsa_headers: Vec::new(),
                }),
            };
            actions.push(OspfAction::SendV3 {
                iface: iface.name.clone(),
                src: local_ll,
                dst: src,
                bytes: dbd.encode(local_ll, src),
            });
        } else if !two_way {
            self.emit_hello(config, iface, actions);
        }
    }

    fn handle_dbd(
        &mut self,
        config: &EngineConfig,
        iface: &InterfaceConfig,
        peer_rid: Ipv4Addr,
        src: Ipv6Addr,
        dbd: &DbdV3,
        actions: &mut Vec<OspfAction>,
    ) -> bool {
        let Some(local_ll) = iface.ipv6_link_local else {
            return false;
        };
        let key = (iface.name.clone(), peer_rid);
        let Some(nbr) = self.neighbors.get_mut(&key) else {
            return false;
        };
        for hdr in &dbd.lsa_headers {
            let lsa_key = hdr.key();
            let need = match self.lsdb.get(&lsa_key) {
                None => true,
                Some(existing) => hdr.cmp_freshness(&existing.header) == Ordering::Greater,
            };
            if need {
                nbr.requested.insert(lsa_key);
            }
        }
        if nbr.state == NeighborState::ExStart {
            nbr.state = NeighborState::Exchange;
            nbr.is_master = config.router_id > peer_rid;
            if !nbr.is_master {
                nbr.dd_seq = dbd.dd_seq_number;
            }
        }
        if nbr.state == NeighborState::Exchange && !nbr.dbd_sent {
            nbr.dbd_sent = true;
            let dd_seq = if nbr.is_master {
                nbr.dd_seq = nbr.dd_seq.wrapping_add(1);
                nbr.dd_seq
            } else {
                dbd.dd_seq_number
            };
            let is_master = nbr.is_master;
            let headers: Vec<LsaHeaderV3> = self.lsdb.values().map(|l| l.header).collect();
            let reply = OspfV3Packet {
                header: v3_header(config.router_id, iface),
                body: OspfV3Body::Dbd(DbdV3 {
                    options: 0x13,
                    interface_mtu: iface.mtu,
                    flags: DbdFlags {
                        init: false,
                        more: false,
                        master: is_master,
                    },
                    dd_seq_number: dd_seq,
                    lsa_headers: headers,
                }),
            };
            actions.push(OspfAction::SendV3 {
                iface: iface.name.clone(),
                src: local_ll,
                dst: src,
                bytes: reply.encode(local_ll, src),
            });
        }
        if !dbd.flags.init && !dbd.flags.more {
            let reqs: Vec<LsrEntryV3> = self
                .neighbors
                .get(&key)
                .map(|n| {
                    n.requested
                        .iter()
                        .map(|k| LsrEntryV3 {
                            ls_type: k.ls_type,
                            link_state_id: k.link_state_id,
                            advertising_router: k.advertising_router,
                        })
                        .collect()
                })
                .unwrap_or_default();
            if reqs.is_empty() {
                return self.promote_neighbor_full(config, &key, actions);
            }
            if let Some(n) = self.neighbors.get_mut(&key) {
                n.state = NeighborState::Loading;
            }
            let lsr = OspfV3Packet {
                header: v3_header(config.router_id, iface),
                body: OspfV3Body::Lsr(reqs),
            };
            actions.push(OspfAction::SendV3 {
                iface: iface.name.clone(),
                src: local_ll,
                dst: src,
                bytes: lsr.encode(local_ll, src),
            });
        }
        false
    }

    fn handle_lsr(
        &self,
        config: &EngineConfig,
        iface: &InterfaceConfig,
        src: Ipv6Addr,
        entries: &[LsrEntryV3],
        actions: &mut Vec<OspfAction>,
    ) {
        let Some(local_ll) = iface.ipv6_link_local else {
            return;
        };
        let mut lsas = Vec::new();
        for e in entries {
            let key = LsaKeyV3 {
                ls_type: e.ls_type,
                link_state_id: e.link_state_id,
                advertising_router: e.advertising_router,
            };
            if let Some(lsa) = self.lsdb.get(&key) {
                lsas.push(lsa.clone());
            }
        }
        if !lsas.is_empty() {
            let lsu = OspfV3Packet {
                header: v3_header(config.router_id, iface),
                body: OspfV3Body::Lsu(lsas),
            };
            actions.push(OspfAction::SendV3 {
                iface: iface.name.clone(),
                src: local_ll,
                dst: src,
                bytes: lsu.encode(local_ll, src),
            });
        }
    }

    fn handle_lsu(
        &mut self,
        config: &EngineConfig,
        iface: &InterfaceConfig,
        peer_rid: Ipv4Addr,
        src: Ipv6Addr,
        lsas: Vec<LsaV3>,
        actions: &mut Vec<OspfAction>,
    ) -> bool {
        let Some(local_ll) = iface.ipv6_link_local else {
            return false;
        };
        let mut acks = Vec::new();
        let mut to_flood = Vec::new();
        let mut changed = false;

        for lsa in lsas {
            acks.push(lsa.header);
            let key = lsa.header.key();
            let is_newer = match self.lsdb.get(&key) {
                None => true,
                Some(existing) => lsa.header.cmp_freshness(&existing.header) == Ordering::Greater,
            };
            if is_newer {
                self.lsdb.insert(key, lsa.clone());
                to_flood.push(lsa);
                changed = true;
            }
            if let Some(nbr) = self.neighbors.get_mut(&(iface.name.clone(), peer_rid)) {
                nbr.requested.remove(&key);
            }
        }
        if !acks.is_empty() {
            let ack = OspfV3Packet {
                header: v3_header(config.router_id, iface),
                body: OspfV3Body::LsAck(acks),
            };
            actions.push(OspfAction::SendV3 {
                iface: iface.name.clone(),
                src: local_ll,
                dst: src,
                bytes: ack.encode(local_ll, src),
            });
        }
        if !to_flood.is_empty() {
            self.flood(config, &to_flood, Some((&iface.name, peer_rid)), actions);
        }
        let nbr_key = (iface.name.clone(), peer_rid);
        let loading_done = self
            .neighbors
            .get(&nbr_key)
            .is_some_and(|n| n.state == NeighborState::Loading && n.requested.is_empty());
        if loading_done {
            return self.promote_neighbor_full(config, &nbr_key, actions) || changed;
        }
        changed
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

    fn originate_self_lsas(&mut self, config: &EngineConfig) -> Vec<LsaV3> {
        self.self_seq = LsaV2::next_seq(self.self_seq);
        let seq = self.self_seq;
        let mut links = Vec::new();
        let mut prefixes = Vec::new();
        let mut generated = Vec::new();

        for iface in &config.interfaces {
            if !iface.up {
                continue;
            }
            for ((name, rid), nbr) in &self.neighbors {
                if name == &iface.name && nbr.state == NeighborState::Full {
                    links.push(RouterLinkV3 {
                        link_type: RouterLinkType::PointToPoint,
                        metric: iface.cost,
                        interface_id: iface.if_index,
                        neighbor_interface_id: nbr.peer_if_id,
                        neighbor_router_id: *rid,
                    });
                }
            }
            let mut link_prefixes = Vec::new();
            for p in &iface.ipv6_prefixes {
                let entry = OspfV3Prefix {
                    prefix_len: p.prefix_len(),
                    prefix_options: if p.prefix_len() == 128 { 0x02 } else { 0 },
                    metric: if iface.passive { 0 } else { iface.cost },
                    address: p.network(),
                };
                prefixes.push(entry);
                link_prefixes.push(OspfV3Prefix { metric: 0, ..entry });
            }
            if let Some(ll) = iface.ipv6_link_local
                && !iface.passive
            {
                let link_lsa = LsaV3::new(
                    0,
                    iface.if_index,
                    config.router_id,
                    seq,
                    LsaBodyV3::Link(LinkLsaV3 {
                        router_priority: iface.priority,
                        options: 0x13,
                        link_local_address: ll,
                        prefixes: link_prefixes,
                    }),
                );
                self.lsdb.insert(link_lsa.header.key(), link_lsa.clone());
                generated.push(link_lsa);
            }
        }
        for p in &config.connected_v6 {
            prefixes.push(OspfV3Prefix {
                prefix_len: p.prefix_len(),
                prefix_options: 0,
                metric: 0,
                address: p.network(),
            });
        }

        let r_lsa = LsaV3::new(
            0,
            0,
            config.router_id,
            seq,
            LsaBodyV3::Router(RouterLsaV3 {
                flags: 0,
                options: 0x13,
                links,
            }),
        );
        self.lsdb.insert(r_lsa.header.key(), r_lsa.clone());
        generated.push(r_lsa);

        let iap_lsa = LsaV3::new(
            0,
            0,
            config.router_id,
            seq,
            LsaBodyV3::IntraAreaPrefix(IntraAreaPrefixLsaV3 {
                ref_ls_type: LSA_V3_ROUTER,
                ref_link_state_id: 0,
                ref_advertising_router: config.router_id,
                prefixes,
            }),
        );
        self.lsdb.insert(iap_lsa.header.key(), iap_lsa.clone());
        generated.push(iap_lsa);
        generated
    }

    fn flood(
        &self,
        config: &EngineConfig,
        lsas: &[LsaV3],
        exclude: Option<(&str, Ipv4Addr)>,
        actions: &mut Vec<OspfAction>,
    ) {
        if lsas.is_empty() {
            return;
        }
        for ((iface_name, rid), nbr) in &self.neighbors {
            if nbr.state < NeighborState::Exchange {
                continue;
            }
            if exclude.is_some_and(|(ex_if, ex_rid)| ex_if == iface_name && ex_rid == *rid) {
                continue;
            }
            let Some(iface) = config.interfaces.iter().find(|i| i.name == *iface_name) else {
                continue;
            };
            let Some(local_ll) = iface.ipv6_link_local else {
                continue;
            };
            let pkt = OspfV3Packet {
                header: v3_header(config.router_id, iface),
                body: OspfV3Body::Lsu(lsas.to_vec()),
            };
            actions.push(OspfAction::SendV3 {
                iface: iface_name.clone(),
                src: local_ll,
                dst: nbr.src_ip,
                bytes: pkt.encode(local_ll, nbr.src_ip),
            });
        }
    }
}

const fn v3_header(router_id: Ipv4Addr, iface: &InterfaceConfig) -> OspfV3Header {
    OspfV3Header {
        router_id,
        area_id: iface.area,
        instance_id: iface.instance_id,
    }
}
