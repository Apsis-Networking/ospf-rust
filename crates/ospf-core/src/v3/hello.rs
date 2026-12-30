//! Neighbor discovery.
use super::{
    DbdFlags, DbdV3, EngineConfig, HelloV3, InterfaceConfig, Ipv4Addr, Ipv6Addr, NeighborState,
    NeighborV3, OspfAction, OspfV3Body, OspfV3Packet, V3Engine, v3_header,
};
impl V3Engine {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn handle_hello(
        &mut self,
        config: &EngineConfig,
        iface: &InterfaceConfig,
        peer_rid: Ipv4Addr,
        src: Ipv6Addr,
        hello: &HelloV3,
        now_ms: u64,
        actions: &mut Vec<OspfAction>,
    ) -> bool {
        if hello.options & 0xa != super::options(config, iface.area) & 0xa
            || hello.hello_interval != iface.hello_interval
            || hello.dead_interval != u16::try_from(iface.dead_interval).unwrap_or(u16::MAX)
        {
            return false;
        }
        if iface.ipv6_link_local.is_none() {
            return false;
        };
        let dead_at = now_ms.saturating_add(u64::from(hello.dead_interval) * 1000);
        let key = (iface.name.clone(), peer_rid);
        if !crate::limits::admit(
            self.neighbors.len(),
            self.neighbors.contains_key(&key),
            crate::limits::NEIGHBORS,
        ) {
            return false;
        }
        let two_way = hello.neighbors.contains(&config.router_id);
        let candidate = crate::v2::interface::ElectionCandidate {
            router_id: peer_rid,
            ip: peer_rid,
            priority: hello.router_priority,
            declared_dr: hello.designated_router,
            declared_bdr: hello.backup_designated_router,
        };
        let eligible = self.lans.get(&iface.name).map_or(
            iface.network_type != crate::NetworkType::Broadcast,
            |rt| {
                crate::v2::interface::should_form_adjacency(
                    iface.network_type,
                    rt.state,
                    rt.dr,
                    rt.bdr,
                    peer_rid,
                )
            },
        );
        let entry = self.neighbors.entry(key).or_insert_with(|| NeighborV3 {
            candidate,
            helper: crate::grace::Helper::default(),
            router_id: peer_rid,
            src_ip: src,
            peer_if_id: hello.interface_id,
            state: NeighborState::Init,
            dead_at_ms: dead_at,
            is_master: config.router_id > peer_rid,
            dd_seq: 1,
            exchange: super::exchange::Exchange::default(),
            pending: std::collections::BTreeMap::new(),
            requested: std::collections::BTreeMap::new(),
        });
        if config.restart_helper_secs != 0
            && entry.helper.active(now_ms)
            && !two_way
            && entry.src_ip == src
        {
            entry.restart_exchange();
            entry.dead_at_ms = dead_at;
            self.emit_hello(config, iface, actions);
            return false;
        }
        entry.candidate = candidate;
        entry.src_ip = src;
        entry.peer_if_id = hello.interface_id;
        entry.dead_at_ms = dead_at;

        if !two_way || !eligible {
            let changed = entry.state == NeighborState::Full;
            entry.state = if two_way {
                NeighborState::TwoWay
            } else {
                NeighborState::Init
            };
            entry.requested.clear();
            entry.exchange = super::exchange::Exchange::default();
            entry.pending.clear();
            if !two_way {
                self.emit_hello(config, iface, actions);
            }
            if changed {
                self.refresh_and_flood(config, actions);
            }
            return changed;
        }
        if entry.state < NeighborState::ExStart {
            entry.begin_exchange(config, iface, now_ms, actions);
        }
        false
    }
}

fn initial_dbd(config: &EngineConfig, iface: &InterfaceConfig, dd_seq: u32) -> OspfV3Packet {
    OspfV3Packet {
        header: v3_header(config.router_id, iface),
        body: OspfV3Body::Dbd(DbdV3 {
            options: super::options(config, iface.area),
            interface_mtu: iface.mtu,
            flags: DbdFlags {
                init: true,
                more: true,
                master: true,
            },
            dd_seq_number: dd_seq,
            lsa_headers: Vec::new(),
        }),
    }
}

impl NeighborV3 {
    pub(super) fn begin_exchange(
        &mut self,
        config: &EngineConfig,
        iface: &InterfaceConfig,
        now_ms: u64,
        actions: &mut Vec<OspfAction>,
    ) {
        self.requested.clear();
        self.pending.clear();
        self.state = NeighborState::ExStart;
        self.is_master = config.router_id > self.router_id;
        self.dd_seq = self.dd_seq.wrapping_add(1);
        let packet = initial_dbd(config, iface, self.dd_seq);
        super::transmit::send(iface, self.src_ip, &packet, actions);
        self.exchange = super::exchange::Exchange::default();
        self.exchange.last = Some(packet);
        self.exchange.retry_at = now_ms.saturating_add(u64::from(iface.retransmit_interval) * 1000);
    }
}
