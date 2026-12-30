//! Link state updates and acknowledgments.
use super::{
    EngineConfig, InterfaceConfig, Ipv4Addr, Ipv6Addr, LsaV3, NeighborState, Ordering, OspfAction,
    OspfV3Body, OspfV3Packet, V3Engine, v3_header,
};
impl V3Engine {
    pub(super) fn handle_lsu(
        &mut self,
        config: &EngineConfig,
        iface: &InterfaceConfig,
        peer: (Ipv4Addr, Ipv6Addr),
        lsas: Vec<LsaV3>,
        now_ms: u64,
        actions: &mut Vec<OspfAction>,
    ) -> bool {
        let (peer_rid, src) = peer;
        let Some(local_ll) = iface.ipv6_link_local else {
            return false;
        };
        let mut acks = Vec::new();
        let mut to_flood = Vec::new();
        let mut corrections = Vec::new();
        let mut changed = false;

        for lsa in lsas {
            let key = lsa.header.key();
            if key.ls_type == 11 {
                acks.push(lsa.header);
                if config.restart_helper_secs != 0
                    && key.advertising_router == peer_rid
                    && let super::LsaBodyV3::Unknown(data) = &lsa.body
                    && let Some(n) = self.neighbors.get_mut(&(iface.name.clone(), peer_rid))
                    && n.state == NeighborState::Full
                    && n.peer_if_id == key.link_state_id
                    && n.src_ip == src
                    && let Some(rem) = ospf_wire::grace::remaining(data, lsa.header.ls_age, None)
                {
                    n.helper.update(
                        lsa.header.ls_sequence_number,
                        rem.min(u32::from(config.restart_helper_secs)),
                        now_ms,
                    );
                }
                continue;
            }
            let Some(scope) = super::lsdb::scope(config, iface, key) else {
                continue;
            };
            if !crate::limits::admit(
                self.lsdb.len(),
                self.lsdb.contains_key(&(scope, key)),
                crate::limits::LSAS,
            ) {
                continue;
            }
            acks.push(lsa.header);
            let is_newer = match self.lsdb.get(&(scope, key)) {
                None => true,
                Some(existing) => lsa.header.cmp_freshness(&existing.header) == Ordering::Greater,
            };
            if let Some(n) = self.neighbors.get_mut(&(iface.name.clone(), peer_rid)) {
                if n.requested
                    .get(&key)
                    .is_some_and(|h| lsa.header.cmp_freshness(h) != Ordering::Less)
                {
                    n.requested.remove(&key);
                }
                if n.pending
                    .get(&key)
                    .is_some_and(|h| lsa.header.cmp_freshness(h) != Ordering::Less)
                {
                    n.pending.remove(&key);
                }
            }
            if is_newer && key.advertising_router == config.router_id {
                let correction = self.correct_self_lsa(scope, lsa);
                corrections.push((scope, correction));
            } else if is_newer {
                self.lsdb.insert((scope, key), lsa.clone());
                to_flood.push((scope, lsa));
                changed = true;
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
        self.flood(config, &corrections, None, actions);
        if !to_flood.is_empty() {
            for n in self.neighbors.values_mut() {
                n.helper.cancel();
            }
            if self.is_designated(&iface.name)
                && to_flood.iter().any(|(_, l)| l.header.ls_type == 8)
            {
                self.refresh_and_flood(config, actions);
            }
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
}
