//! Database summaries and requests.
use super::{
    DbdFlags, DbdV3, EngineConfig, InterfaceConfig, Ipv4Addr, Ipv6Addr, LsaHeaderV3, LsaKeyV3,
    LsrEntryV3, NeighborState, Ordering, OspfAction, OspfV3Body, OspfV3Packet, V3Engine, v3_header,
};
impl V3Engine {
    pub(super) fn handle_dbd(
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
            let Some(scope) = super::lsdb::scope(config, iface, lsa_key) else {
                continue;
            };
            let need = match self.lsdb.get(&(scope, lsa_key)) {
                None => true,
                Some(existing) => hdr.cmp_freshness(&existing.header) == Ordering::Greater,
            };
            if need && nbr.requested.len() < crate::limits::LSAS {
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
            let headers: Vec<LsaHeaderV3> = self
                .lsdb
                .iter()
                .filter(|((scope, k), _)| super::lsdb::scope(config, iface, *k) == Some(*scope))
                .map(|(_, l)| l.header)
                .collect();
            let reply = OspfV3Packet {
                header: v3_header(config.router_id, iface),
                body: OspfV3Body::Dbd(DbdV3 {
                    options: super::options(config, iface.area),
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

    pub(super) fn handle_lsr(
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
            if let Some(scope) = super::lsdb::scope(config, iface, key)
                && let Some(lsa) = self.lsdb.get(&(scope, key))
            {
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
}
