//! Database description, request, update and acknowledgement processing.
use super::{
    BTreeMap, EngineConfig, InterfaceConfig, Ipv4Addr, LsaHeaderV2, LsaKeyV2, LsaV2, LsrEntry,
    NeighborEvent, NeighborState, Ordering, OspfAction, OspfV2Body, OspfV2Packet, V2Engine,
    area_options, flood_scoped, is_stub_area, process_received_lsas, should_form_adjacency,
    v2_header,
};
impl V2Engine {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn handle_dbd(
        &mut self,
        config: &EngineConfig,
        iface: &InterfaceConfig,
        peer_rid: Ipv4Addr,
        src: Ipv4Addr,
        dbd: &ospf_wire::v2::DbdV2,
        now_ms: u64,
        actions: &mut Vec<OspfAction>,
    ) -> bool {
        let key = (iface.name.clone(), peer_rid);
        if !self.neighbors.contains_key(&key) {
            return false;
        }
        let rt = self.ifaces.entry(iface.name.clone()).or_default();
        let adj_ok = should_form_adjacency(iface.network_type, rt.state, rt.dr, rt.bdr, src);
        let rxmt_ms = u64::from(iface.retransmit_interval).max(1) * 1000;
        let iface_opts = area_options(config, iface.area);
        let stub = is_stub_area(config, iface.area);
        let summary_headers = self.lsdb.headers_for_area(iface.area, stub);
        let lsdb_ref = &self.lsdb;
        let area_id = iface.area;

        let Some(nbr) = self.neighbors.get_mut(&key) else {
            return false;
        };
        let eff = nbr.process_dbd(
            config.router_id,
            dbd,
            adj_ok,
            iface.mtu,
            iface_opts,
            rxmt_ms,
            now_ms,
            &summary_headers,
            |k| lsdb_ref.get(area_id, k).map(|e| e.lsa.header),
        );

        if let Some(reply_dbd) = eff.send_dbd {
            let pkt = OspfV2Packet {
                header: v2_header(config.router_id, iface.area),
                body: OspfV2Body::Dbd(reply_dbd),
            };
            self.send_packet(iface, src, &pkt, actions);
        }
        if let Some(reqs) = eff.send_lsr {
            let pkt = OspfV2Packet {
                header: v2_header(config.router_id, iface.area),
                body: OspfV2Body::Lsr(reqs),
            };
            self.send_packet(iface, src, &pkt, actions);
        }
        if eff.full_changed {
            self.originate_and_flood(config, now_ms, actions);
        }
        eff.full_changed
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn handle_lsr(
        &mut self,
        config: &EngineConfig,
        iface: &InterfaceConfig,
        peer_rid: Ipv4Addr,
        src: Ipv4Addr,
        entries: &[LsrEntry],
        now_ms: u64,
        actions: &mut Vec<OspfAction>,
    ) -> bool {
        let key = (iface.name.clone(), peer_rid);
        let mut lsas = Vec::new();
        for e in entries {
            let Ok(ls_type) = u8::try_from(e.ls_type) else {
                continue;
            };
            let lsa_key = LsaKeyV2 {
                ls_type,
                link_state_id: e.link_state_id,
                advertising_router: e.advertising_router,
            };
            if ls_type == 5 && is_stub_area(config, iface.area) {
                continue;
            }
            if let Some(entry) = self.lsdb.get(iface.area, &lsa_key) {
                lsas.push(entry.lsa.clone());
            } else {
                let rxmt_ms = u64::from(iface.retransmit_interval).max(1) * 1000;
                let iface_opts = area_options(config, iface.area);
                if let Some(nbr) = self.neighbors.get_mut(&key) {
                    let eff = nbr.apply_event(
                        NeighborEvent::BadLsReq,
                        true,
                        iface.mtu,
                        iface_opts,
                        rxmt_ms,
                        now_ms,
                        &[],
                    );
                    let changed = eff.full_changed;
                    if let Some(dbd) = eff.send_dbd {
                        let pkt = OspfV2Packet {
                            header: v2_header(config.router_id, iface.area),
                            body: OspfV2Body::Dbd(dbd),
                        };
                        self.send_packet(iface, src, &pkt, actions);
                    }
                    if changed {
                        self.originate_and_flood(config, now_ms, actions);
                    }
                    return changed;
                }
                return false;
            }
        }
        if !lsas.is_empty() {
            let lsu = OspfV2Packet {
                header: v2_header(config.router_id, iface.area),
                body: OspfV2Body::Lsu(lsas),
            };
            self.send_packet(iface, src, &lsu, actions);
        }
        false
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn handle_lsu(
        &mut self,
        config: &EngineConfig,
        iface: &InterfaceConfig,
        peer_rid: Ipv4Addr,
        src: Ipv4Addr,
        lsas: Vec<LsaV2>,
        now_ms: u64,
        actions: &mut Vec<OspfAction>,
    ) -> bool {
        let stub = is_stub_area(config, iface.area);
        let mut lsas = lsas;
        let grace_acks = self.grace_requests(config, iface, (peer_rid, src), now_ms, &mut lsas);
        let mut outcome = process_received_lsas(
            config.router_id,
            iface.area,
            stub,
            &iface.name,
            peer_rid,
            lsas.into_iter()
                .filter(|l| {
                    l.header.ls_type != 7 || config.area_type(iface.area) == crate::AreaType::Nssa
                })
                .collect(),
            now_ms,
            &mut self.lsdb,
            &mut self.neighbors,
        );

        if !outcome.newer_copies.is_empty() {
            let body = OspfV2Body::Lsu(super::flooding::age_for_transmit(
                &outcome.newer_copies,
                iface.transmit_delay,
            ));
            self.send_packet(
                iface,
                src,
                &OspfV2Packet {
                    header: v2_header(config.router_id, iface.area),
                    body,
                },
                actions,
            );
        }
        outcome.direct_acks.extend(grace_acks);
        if outcome.lsdb_changed {
            for n in self.neighbors.values_mut() {
                n.helper.cancel();
            }
        }
        if !outcome.direct_acks.is_empty() {
            let ack_pkt = OspfV2Packet {
                header: v2_header(config.router_id, iface.area),
                body: OspfV2Body::LsAck(outcome.direct_acks),
            };
            self.send_packet(iface, src, &ack_pkt, actions);
        }

        // Flood newly installed LSAs within their proper area/AS scope.
        let mut by_scope: BTreeMap<Option<Ipv4Addr>, Vec<LsaV2>> = BTreeMap::new();
        for (scope, lsa) in outcome.to_flood {
            by_scope.entry(scope).or_default().push(lsa);
        }
        for (scope, batch) in by_scope {
            flood_scoped(
                config,
                scope,
                &batch,
                Some((&iface.name, peer_rid)),
                now_ms,
                &mut self.ifaces,
                &mut self.vlinks,
                &mut self.neighbors,
                actions,
            );
        }

        // RFC 2328 §13.4: Re-originate with higher seq or prematurely age self-originated conflicts.
        let conflicted = !outcome.self_conflicts.is_empty();
        if conflicted {
            for (scope, conflict_lsa) in outcome.self_conflicts {
                let area = scope.unwrap_or(Ipv4Addr::UNSPECIFIED);
                self.lsdb.install(area, conflict_lsa, now_ms);
            }
            self.originate_and_flood(config, now_ms, actions);
        }

        let nbr_key = (iface.name.clone(), peer_rid);
        let rxmt_ms = u64::from(iface.retransmit_interval).max(1) * 1000;
        let iface_opts = area_options(config, iface.area);
        let became_full = if let Some(nbr) = self.neighbors.get_mut(&nbr_key)
            && nbr.state == NeighborState::Loading
            && nbr.ls_request_list.is_empty()
        {
            let eff = nbr.apply_event(
                NeighborEvent::LoadingDone,
                true,
                iface.mtu,
                iface_opts,
                rxmt_ms,
                now_ms,
                &[],
            );
            eff.full_changed
        } else {
            false
        };

        if became_full {
            self.originate_and_flood(config, now_ms, actions);
            return true;
        }
        outcome.lsdb_changed || conflicted
    }

    pub(super) fn handle_lsack(
        &mut self,
        iface: &InterfaceConfig,
        peer_rid: Ipv4Addr,
        headers: &[LsaHeaderV2],
    ) {
        let key = (iface.name.clone(), peer_rid);
        let Some(nbr) = self.neighbors.get_mut(&key) else {
            return;
        };
        for hdr in headers {
            let lsa_key = hdr.key();
            if self.grace_acks.get(&key).is_some_and(|sent| {
                sent.key() == lsa_key && sent.cmp_freshness(hdr) == Ordering::Equal
            }) {
                self.grace_acks.remove(&key);
            }
            if let Some((pending, _)) = nbr.ls_rxmt_list.get(&lsa_key)
                && pending.header.cmp_freshness(hdr) == Ordering::Equal
            {
                nbr.ls_rxmt_list.remove(&lsa_key);
            }
        }
    }
}

impl V2Engine {
    fn grace_requests(
        &mut self,
        config: &EngineConfig,
        iface: &InterfaceConfig,
        (peer_rid, src): (Ipv4Addr, Ipv4Addr),
        now_ms: u64,
        lsas: &mut Vec<LsaV2>,
    ) -> Vec<LsaHeaderV2> {
        let mut grace_acks = Vec::new();

        lsas.retain(|l| {
            let h = l.header;
            if h.ls_type != 9 {
                return true;
            }
            if config.restart_helper_secs != 0
                && h.advertising_router == peer_rid
                && h.link_state_id == Ipv4Addr::new(3, 0, 0, 0)
                && let ospf_wire::v2::LsaBodyV2::Unknown(data) = &l.body
                && let Some(n) = self.neighbors.get_mut(&(iface.name.clone(), peer_rid))
                && n.state == NeighborState::Full
                && n.src_ip == src
                && let Some(rem) = ospf_wire::grace::remaining(
                    data,
                    h.ls_age,
                    (iface.network_type != crate::NetworkType::PointToPoint).then(|| src.octets()),
                )
            {
                n.helper.update(
                    h.ls_sequence_number,
                    rem.min(u32::from(config.restart_helper_secs)),
                    now_ms,
                );
                grace_acks.push(h);
            }
            false
        });
        grace_acks
    }
}
