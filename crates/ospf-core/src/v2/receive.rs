//! Packet validation and dispatch.
use super::{
    ALL_DR_ROUTERS_V4, EngineConfig, InterfaceConfig, InterfaceRuntime, InterfaceState, Ipv4Addr,
    NetworkType, OspfAction, OspfV2Body, OspfV2Packet, V2Engine, decode_authenticated,
};
impl V2Engine {
    pub(crate) fn on_packet(
        &mut self,
        config: &EngineConfig,
        iface: &InterfaceConfig,
        meta: (Ipv4Addr, Ipv4Addr, Option<u8>),
        bytes: &[u8],
        now_ms: u64,
        actions: &mut Vec<OspfAction>,
    ) -> bool {
        let (src, dst, ttl) = meta;
        if !iface.up || iface.passive || iface.network_type == NetworkType::Loopback {
            return false;
        }
        // Check if this packet belongs to a configured virtual link (Area 0.0.0.0 arriving on transit area).
        if let Some(vl_idx) = self.match_virtual_link(iface.area, bytes) {
            let vl_iface = self.vlinks[vl_idx].as_interface_config();
            let vl_auth = self.vlinks[vl_idx].config.auth.to_wire();
            let Ok((pkt, crypto_seq)) = decode_authenticated(bytes, &vl_auth) else {
                return false;
            };
            let peer_rid = pkt.header.router_id;
            if peer_rid == config.router_id || !pkt.header.area_id.is_unspecified() {
                return false;
            }
            return self.dispatch_packet(
                config, &vl_iface, peer_rid, src, pkt, crypto_seq, now_ms, actions,
            );
        }

        // RFC 2328 §8.2: Non-virtual-link packets must have TTL == 1 (when provided),
        // on-link source on multi-access/P2MP subnets, and AllDRouters only when DR/Backup.
        if ttl.is_some_and(|t| t != 1) {
            return false;
        }
        if matches!(
            iface.network_type,
            NetworkType::Broadcast | NetworkType::Nbma | NetworkType::PointToMultipoint
        ) && let Some(v4) = iface.ipv4
            && v4.prefix_len() < 32
            && !v4.contains(&src)
        {
            return false;
        }
        if dst == ALL_DR_ROUTERS_V4
            && !self
                .ifaces
                .get(&iface.name)
                .is_some_and(InterfaceRuntime::is_dr_or_bdr)
        {
            return false;
        }

        let wire_auth = iface.auth.to_wire();
        let Ok((pkt, crypto_seq)) = decode_authenticated(bytes, &wire_auth) else {
            return false;
        };
        let peer_rid = pkt.header.router_id;
        if peer_rid == config.router_id || pkt.header.area_id != iface.area {
            return false;
        }
        self.dispatch_packet(
            config, iface, peer_rid, src, pkt, crypto_seq, now_ms, actions,
        )
    }

    pub(super) fn match_virtual_link(&self, rx_area: Ipv4Addr, bytes: &[u8]) -> Option<usize> {
        if bytes.len() < 12 || rx_area.is_unspecified() {
            return None;
        }
        let pkt_rid = Ipv4Addr::new(bytes[4], bytes[5], bytes[6], bytes[7]);
        let pkt_area = Ipv4Addr::new(bytes[8], bytes[9], bytes[10], bytes[11]);
        if !pkt_area.is_unspecified() {
            return None;
        }
        self.vlinks.iter().position(|vl| {
            vl.state == InterfaceState::PointToPoint
                && vl.config.transit_area == rx_area
                && vl.config.neighbor_router_id == pkt_rid
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn dispatch_packet(
        &mut self,
        config: &EngineConfig,
        iface: &InterfaceConfig,
        peer_rid: Ipv4Addr,
        src: Ipv4Addr,
        pkt: OspfV2Packet,
        crypto_seq: Option<u32>,
        now_ms: u64,
        actions: &mut Vec<OspfAction>,
    ) -> bool {
        let nbr_key = (iface.name.clone(), peer_rid);
        if !matches!(pkt.body, OspfV2Body::Hello(_))
            && !self
                .neighbors
                .get(&nbr_key)
                .is_some_and(|n| n.src_ip == src && n.state >= crate::NeighborState::ExStart)
        {
            return false;
        }
        if let Some(seq) = crypto_seq
            && let Some(nbr) = self.neighbors.get(&nbr_key)
            && let Some(last) = nbr.last_crypto_seq
            && seq < last
        {
            return false;
        }
        if let Some(seq) = crypto_seq
            && let Some(nbr) = self.neighbors.get_mut(&nbr_key)
        {
            nbr.last_crypto_seq = Some(seq);
        }

        match pkt.body {
            OspfV2Body::Hello(hello) => self.handle_hello(
                config, iface, peer_rid, src, &hello, crypto_seq, now_ms, actions,
            ),
            OspfV2Body::Dbd(dbd) => {
                self.handle_dbd(config, iface, peer_rid, src, &dbd, now_ms, actions)
            }
            OspfV2Body::Lsr(entries) => {
                self.handle_lsr(config, iface, peer_rid, src, &entries, now_ms, actions);
                false
            }
            OspfV2Body::Lsu(lsas) => {
                self.handle_lsu(config, iface, peer_rid, src, lsas, now_ms, actions)
            }
            OspfV2Body::LsAck(headers) => {
                self.handle_lsack(iface, peer_rid, &headers);
                false
            }
        }
    }
}
