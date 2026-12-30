//! Neighbor discovery.
use super::{
    BTreeSet, DbdFlags, DbdV3, EngineConfig, HelloV3, InterfaceConfig, Ipv4Addr, Ipv6Addr,
    NeighborState, NeighborV3, OspfAction, OspfV3Body, OspfV3Packet, V3Engine, v3_header,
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
    ) {
        if hello.options & 0xa != super::options(config, iface.area) & 0xa
            || hello.hello_interval != iface.hello_interval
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
}
