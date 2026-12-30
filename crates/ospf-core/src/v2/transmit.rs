//! Packet transmission and retransmission timers.
use super::{
    BTreeMap, EngineConfig, InterfaceConfig, Ipv4Addr, LS_TYPE_AS_EXTERNAL, LsaV2, NeighborState,
    OspfAction, OspfV2Body, OspfV2Packet, V2Engine, collect_active_vlinks, encode_authenticated,
    flood_scoped, originate_base_lsas, v2_header,
};
impl V2Engine {
    pub(super) fn process_retransmissions(
        &mut self,
        config: &EngineConfig,
        now_ms: u64,
        actions: &mut Vec<OspfAction>,
    ) {
        let mut to_send: Vec<(InterfaceConfig, Ipv4Addr, OspfV2Packet)> = Vec::new();
        for ((iface_name, _), nbr) in &mut self.neighbors {
            let iface = if let Some(phys) = config.interfaces.iter().find(|i| &i.name == iface_name)
            {
                phys.clone()
            } else if let Some(vl) = self.vlinks.iter().find(|v| &v.iface_name == iface_name) {
                vl.as_interface_config()
            } else {
                continue;
            };
            let rxmt_ms = u64::from(iface.retransmit_interval).max(1) * 1000;

            if let Some(due) = nbr.dbd_rxmt_at_ms
                && now_ms >= due
                && (nbr.state == NeighborState::ExStart
                    || (nbr.state == NeighborState::Exchange && nbr.is_master))
                && let Some(dbd) = &nbr.last_tx_dbd
            {
                nbr.dbd_rxmt_at_ms = Some(now_ms.saturating_add(rxmt_ms));
                to_send.push((
                    iface.clone(),
                    nbr.src_ip,
                    OspfV2Packet {
                        header: v2_header(config.router_id, iface.area),
                        body: OspfV2Body::Dbd(dbd.clone()),
                    },
                ));
            }

            if let Some(due) = nbr.lsr_rxmt_at_ms
                && now_ms >= due
                && nbr.state == NeighborState::Loading
                && !nbr.ls_request_list.is_empty()
            {
                nbr.lsr_rxmt_at_ms = Some(now_ms.saturating_add(rxmt_ms));
                to_send.push((
                    iface.clone(),
                    nbr.src_ip,
                    OspfV2Packet {
                        header: v2_header(config.router_id, iface.area),
                        body: OspfV2Body::Lsr(nbr.build_lsr_batch()),
                    },
                ));
            }

            let mut rxmt_lsas = Vec::new();
            for (lsa, due) in nbr.ls_rxmt_list.values_mut() {
                if now_ms >= *due {
                    *due = now_ms.saturating_add(rxmt_ms);
                    rxmt_lsas.push(lsa.clone());
                }
            }
            if !rxmt_lsas.is_empty() {
                to_send.push((
                    iface.clone(),
                    nbr.src_ip,
                    OspfV2Packet {
                        header: v2_header(config.router_id, iface.area),
                        body: OspfV2Body::Lsu(rxmt_lsas),
                    },
                ));
            }
        }

        for (iface, dst, pkt) in to_send {
            self.send_packet(&iface, dst, &pkt, actions);
        }
    }

    pub(crate) fn originate_and_flood(
        &mut self,
        config: &EngineConfig,
        now_ms: u64,
        actions: &mut Vec<OspfAction>,
    ) {
        if self.recovering {
            return;
        }
        let (active_vlinks, _) = collect_active_vlinks(&self.vlinks, &self.neighbors);
        let generated = originate_base_lsas(
            config,
            &self.ifaces,
            &self.neighbors,
            &active_vlinks,
            now_ms,
            &mut self.lsdb,
        );
        self.flood_pairs(config, generated, now_ms, actions);
    }

    pub(super) fn flood_pairs(
        &mut self,
        config: &EngineConfig,
        pairs: Vec<(Option<Ipv4Addr>, LsaV2)>,
        now_ms: u64,
        actions: &mut Vec<OspfAction>,
    ) {
        let mut by_scope: BTreeMap<Option<Ipv4Addr>, Vec<LsaV2>> = BTreeMap::new();
        for (scope, lsa) in pairs {
            let key_scope = if lsa.header.ls_type == LS_TYPE_AS_EXTERNAL {
                None
            } else {
                scope
            };
            by_scope.entry(key_scope).or_default().push(lsa);
        }
        for (scope, batch) in by_scope {
            flood_scoped(
                config,
                scope,
                &batch,
                None,
                now_ms,
                &mut self.ifaces,
                &mut self.vlinks,
                &mut self.neighbors,
                actions,
            );
        }
    }

    pub(super) fn send_packet(
        &mut self,
        iface: &InterfaceConfig,
        dst: Ipv4Addr,
        pkt: &OspfV2Packet,
        actions: &mut Vec<OspfAction>,
    ) {
        if let OspfV2Body::Lsu(lsas) = &pkt.body {
            for batch in batches(iface, lsas) {
                let update = OspfV2Packet {
                    header: pkt.header.clone(),
                    body: OspfV2Body::Lsu(batch.to_vec()),
                };
                self.send_one(iface, dst, &update, actions);
            }
        } else {
            self.send_one(iface, dst, pkt, actions);
        }
    }
    fn send_one(
        &mut self,
        iface: &InterfaceConfig,
        dst: Ipv4Addr,
        pkt: &OspfV2Packet,
        actions: &mut Vec<OspfAction>,
    ) {
        if self.vlinks.iter().any(|vl| vl.iface_name == iface.name) {
            if let Some(vl) = self.vlinks.iter_mut().find(|v| v.iface_name == iface.name)
                && let Some(phys) = vl.local_iface.clone()
            {
                let seq = vl.crypto_seq;
                vl.crypto_seq = vl.crypto_seq.wrapping_add(1);
                let bytes = encode_authenticated(pkt, &vl.config.auth.to_wire(), seq);
                actions.push(OspfAction::SendV2 {
                    ttl: u8::MAX,
                    iface: phys,
                    dst,
                    bytes,
                });
            }
            return;
        }
        let rt = self.ifaces.entry(iface.name.clone()).or_default();
        let seq = rt.next_crypto_seq();
        let bytes = encode_authenticated(pkt, &iface.auth.to_wire(), seq);
        actions.push(OspfAction::SendV2 {
            ttl: 1,
            iface: iface.name.clone(),
            dst,
            bytes,
        });
    }
}

// Account for IPv4, common OSPF header, LSU count and an optional MD5 digest.
// A single indivisible advertisement may still require IP fragmentation.
pub(super) fn batches<'a>(
    iface: &InterfaceConfig,
    mut lsas: &'a [LsaV2],
) -> impl Iterator<Item = &'a [LsaV2]> {
    let digest = if matches!(iface.auth, crate::AuthConfig::Md5 { .. }) {
        16
    } else {
        0
    };
    let limit = usize::from(iface.mtu).saturating_sub(20 + 24 + 4 + digest);
    std::iter::from_fn(move || {
        if lsas.is_empty() {
            return None;
        }
        let mut size = 0;
        let count = lsas
            .iter()
            .take_while(|lsa| {
                size += usize::from(lsa.header.length);
                size <= limit
            })
            .count()
            .max(1);
        let (batch, rest) = lsas.split_at(count);
        lsas = rest;
        Some(batch)
    })
}
