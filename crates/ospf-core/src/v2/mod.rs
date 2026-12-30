//! OSPFv2 (RFC 2328) protocol engine module.

pub mod spf;

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

use ospf_wire::v2::{
    AsExternalLsaV2, DbdFlags, DbdV2, HelloV2, LsaBodyV2, LsaHeaderV2, LsaKeyV2, LsaV2, LsrEntry,
    OspfV2Body, OspfV2Header, OspfV2Packet, RouterLinkType, RouterLinkV2, RouterLsaV2,
};
use ospf_wire::{ALL_SPF_ROUTERS_V4, INITIAL_SEQUENCE_NUMBER, MAX_AGE};

use crate::events::OspfAction;
use crate::types::{
    EngineConfig, InterfaceConfig, LsdbEntrySnapshot, NeighborSnapshot, NeighborState, RouteEntry,
};

#[derive(Debug, Clone)]
struct NeighborV2 {
    router_id: Ipv4Addr,
    src_ip: Ipv4Addr,
    state: NeighborState,
    dead_at_ms: u64,
    is_master: bool,
    dd_seq: u32,
    dbd_sent: bool,
    requested: BTreeSet<LsaKeyV2>,
}

/// Self-contained OSPFv2 protocol engine.
#[derive(Debug)]
pub(crate) struct V2Engine {
    neighbors: BTreeMap<(String, Ipv4Addr), NeighborV2>,
    lsdb: BTreeMap<LsaKeyV2, LsaV2>,
    self_seq: i32,
}

impl V2Engine {
    pub(crate) fn new(config: &EngineConfig) -> Self {
        let mut eng = Self {
            neighbors: BTreeMap::new(),
            lsdb: BTreeMap::new(),
            self_seq: INITIAL_SEQUENCE_NUMBER,
        };
        let _ = eng.originate_self_lsas(config);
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
                family: "ipv4".to_string(),
                interface: iface.clone(),
                router_id: n.router_id,
                address: IpAddr::V4(n.src_ip),
                state: n.state,
                dead_remaining_ms: n.dead_at_ms.saturating_sub(now_ms),
            });
        }
        for lsa in self.lsdb.values() {
            lsdb.push(LsdbEntrySnapshot {
                family: "ipv4".to_string(),
                ls_type: u16::from(lsa.header.ls_type),
                link_state_id: lsa.header.link_state_id.to_string(),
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
        let Some(ipv4) = iface.ipv4 else {
            return;
        };
        let neighbors: Vec<Ipv4Addr> = self
            .neighbors
            .iter()
            .filter(|((name, _), _)| name == &iface.name)
            .map(|((_, rid), _)| *rid)
            .collect();
        let pkt = OspfV2Packet {
            header: v2_header(config.router_id, iface.area),
            body: OspfV2Body::Hello(HelloV2 {
                network_mask: ipv4.netmask(),
                hello_interval: iface.hello_interval,
                options: 0x02,
                router_priority: iface.priority,
                dead_interval: iface.dead_interval,
                designated_router: Ipv4Addr::UNSPECIFIED,
                backup_designated_router: Ipv4Addr::UNSPECIFIED,
                neighbors,
            }),
        };
        actions.push(OspfAction::SendV2 {
            iface: iface.name.clone(),
            dst: ALL_SPF_ROUTERS_V4,
            bytes: pkt.encode(),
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
        if changed {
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
        let lsas = self.originate_self_lsas(config);
        self.flood(config, &lsas, None, actions);
    }

    pub(crate) fn on_packet(
        &mut self,
        config: &EngineConfig,
        iface: &InterfaceConfig,
        src: Ipv4Addr,
        bytes: &[u8],
        now_ms: u64,
        actions: &mut Vec<OspfAction>,
    ) -> bool {
        if !iface.up || iface.passive {
            return false;
        }
        let Ok(pkt) = OspfV2Packet::decode(bytes) else {
            return false;
        };
        let peer_rid = pkt.header.router_id;
        if peer_rid == config.router_id || pkt.header.area_id != iface.area {
            return false;
        }
        match pkt.body {
            OspfV2Body::Hello(hello) => {
                self.handle_hello(config, iface, peer_rid, src, &hello, now_ms, actions);
                false
            }
            OspfV2Body::Dbd(dbd) => self.handle_dbd(config, iface, peer_rid, src, &dbd, actions),
            OspfV2Body::Lsr(entries) => {
                self.handle_lsr(config, iface, src, &entries, actions);
                false
            }
            OspfV2Body::Lsu(lsas) => self.handle_lsu(config, iface, peer_rid, src, lsas, actions),
            OspfV2Body::LsAck(_) => false,
        }
    }

    pub(crate) fn compute_spf(&self, config: &EngineConfig) -> Vec<RouteEntry> {
        let peer_ips: BTreeMap<(String, Ipv4Addr), Ipv4Addr> = self
            .neighbors
            .iter()
            .filter(|(_, n)| n.state == NeighborState::Full)
            .map(|(k, n)| (k.clone(), n.src_ip))
            .collect();
        spf::compute_spf_v2(config.router_id, &self.lsdb, &config.interfaces, &peer_ips)
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_hello(
        &mut self,
        config: &EngineConfig,
        iface: &InterfaceConfig,
        peer_rid: Ipv4Addr,
        src: Ipv4Addr,
        hello: &HelloV2,
        now_ms: u64,
        actions: &mut Vec<OspfAction>,
    ) {
        if hello.hello_interval != iface.hello_interval
            || hello.dead_interval != iface.dead_interval
        {
            return;
        }
        let dead_at = now_ms.saturating_add(u64::from(iface.dead_interval) * 1000);
        let key = (iface.name.clone(), peer_rid);
        let two_way = hello.neighbors.contains(&config.router_id);
        let entry = self.neighbors.entry(key).or_insert_with(|| NeighborV2 {
            router_id: peer_rid,
            src_ip: src,
            state: NeighborState::Init,
            dead_at_ms: dead_at,
            is_master: config.router_id > peer_rid,
            dd_seq: 1,
            dbd_sent: false,
            requested: BTreeSet::new(),
        });
        entry.src_ip = src;
        entry.dead_at_ms = dead_at;

        if two_way && entry.state < NeighborState::ExStart {
            entry.state = NeighborState::ExStart;
            entry.is_master = config.router_id > peer_rid;
            let dd_seq = entry.dd_seq;
            let dbd = OspfV2Packet {
                header: v2_header(config.router_id, iface.area),
                body: OspfV2Body::Dbd(DbdV2 {
                    interface_mtu: iface.mtu,
                    options: 0x02,
                    flags: DbdFlags {
                        init: true,
                        more: true,
                        master: true,
                    },
                    dd_seq_number: dd_seq,
                    lsa_headers: Vec::new(),
                }),
            };
            actions.push(OspfAction::SendV2 {
                iface: iface.name.clone(),
                dst: src,
                bytes: dbd.encode(),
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
        src: Ipv4Addr,
        dbd: &DbdV2,
        actions: &mut Vec<OspfAction>,
    ) -> bool {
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
            let headers: Vec<LsaHeaderV2> = self.lsdb.values().map(|l| l.header).collect();
            let reply = OspfV2Packet {
                header: v2_header(config.router_id, iface.area),
                body: OspfV2Body::Dbd(DbdV2 {
                    interface_mtu: iface.mtu,
                    options: 0x02,
                    flags: DbdFlags {
                        init: false,
                        more: false,
                        master: is_master,
                    },
                    dd_seq_number: dd_seq,
                    lsa_headers: headers,
                }),
            };
            actions.push(OspfAction::SendV2 {
                iface: iface.name.clone(),
                dst: src,
                bytes: reply.encode(),
            });
        }

        if !dbd.flags.init && !dbd.flags.more {
            let reqs: Vec<LsrEntry> = self
                .neighbors
                .get(&key)
                .map(|n| {
                    n.requested
                        .iter()
                        .map(|k| LsrEntry {
                            ls_type: u32::from(k.ls_type),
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
            let lsr = OspfV2Packet {
                header: v2_header(config.router_id, iface.area),
                body: OspfV2Body::Lsr(reqs),
            };
            actions.push(OspfAction::SendV2 {
                iface: iface.name.clone(),
                dst: src,
                bytes: lsr.encode(),
            });
        }
        false
    }

    fn handle_lsr(
        &self,
        config: &EngineConfig,
        iface: &InterfaceConfig,
        src: Ipv4Addr,
        entries: &[LsrEntry],
        actions: &mut Vec<OspfAction>,
    ) {
        let mut lsas = Vec::new();
        for e in entries {
            let Ok(ls_type) = u8::try_from(e.ls_type) else {
                continue;
            };
            let key = LsaKeyV2 {
                ls_type,
                link_state_id: e.link_state_id,
                advertising_router: e.advertising_router,
            };
            if let Some(lsa) = self.lsdb.get(&key) {
                lsas.push(lsa.clone());
            }
        }
        if !lsas.is_empty() {
            let lsu = OspfV2Packet {
                header: v2_header(config.router_id, iface.area),
                body: OspfV2Body::Lsu(lsas),
            };
            actions.push(OspfAction::SendV2 {
                iface: iface.name.clone(),
                dst: src,
                bytes: lsu.encode(),
            });
        }
    }

    fn handle_lsu(
        &mut self,
        config: &EngineConfig,
        iface: &InterfaceConfig,
        peer_rid: Ipv4Addr,
        src: Ipv4Addr,
        lsas: Vec<LsaV2>,
        actions: &mut Vec<OspfAction>,
    ) -> bool {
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
            let ack_pkt = OspfV2Packet {
                header: v2_header(config.router_id, iface.area),
                body: OspfV2Body::LsAck(acks),
            };
            actions.push(OspfAction::SendV2 {
                iface: iface.name.clone(),
                dst: src,
                bytes: ack_pkt.encode(),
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

    fn originate_self_lsas(&mut self, config: &EngineConfig) -> Vec<LsaV2> {
        self.self_seq = LsaV2::next_seq(self.self_seq);
        let seq = self.self_seq;
        let mut links = Vec::new();
        for iface in &config.interfaces {
            if !iface.up {
                continue;
            }
            let Some(ipv4) = iface.ipv4 else {
                continue;
            };
            for ((name, rid), nbr) in &self.neighbors {
                if name == &iface.name && nbr.state == NeighborState::Full {
                    links.push(RouterLinkV2 {
                        link_id: *rid,
                        link_data: ipv4.addr(),
                        link_type: RouterLinkType::PointToPoint,
                        metric: iface.cost,
                    });
                }
            }
            links.push(RouterLinkV2 {
                link_id: ipv4.network(),
                link_data: ipv4.netmask(),
                link_type: RouterLinkType::Stub,
                metric: if iface.passive { 0 } else { iface.cost },
            });
        }
        let router_lsa = LsaV2::new(
            0,
            0x02,
            config.router_id,
            config.router_id,
            seq,
            LsaBodyV2::Router(RouterLsaV2 {
                flags: if config.redistribute_connected {
                    0x02
                } else {
                    0
                },
                links,
            }),
        );
        self.lsdb
            .insert(router_lsa.header.key(), router_lsa.clone());
        let mut generated = vec![router_lsa];

        if config.redistribute_connected {
            for net in &config.connected_v4 {
                let ext = LsaV2::new(
                    0,
                    0x02,
                    net.network(),
                    config.router_id,
                    seq,
                    LsaBodyV2::AsExternal(AsExternalLsaV2 {
                        network_mask: net.netmask(),
                        external_type2: true,
                        metric: 20,
                        forwarding_address: Ipv4Addr::UNSPECIFIED,
                        external_route_tag: 0,
                    }),
                );
                self.lsdb.insert(ext.header.key(), ext.clone());
                generated.push(ext);
            }
        }
        generated
    }

    fn flood(
        &self,
        config: &EngineConfig,
        lsas: &[LsaV2],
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
            let pkt = OspfV2Packet {
                header: v2_header(config.router_id, iface.area),
                body: OspfV2Body::Lsu(lsas.to_vec()),
            };
            actions.push(OspfAction::SendV2 {
                iface: iface_name.clone(),
                dst: nbr.src_ip,
                bytes: pkt.encode(),
            });
        }
    }
}

const fn v2_header(router_id: Ipv4Addr, area: Ipv4Addr) -> OspfV2Header {
    OspfV2Header {
        router_id,
        area_id: area,
        au_type: 0,
        authentication: [0; 8],
    }
}
