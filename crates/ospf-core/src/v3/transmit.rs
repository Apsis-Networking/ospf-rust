//! MTU-bounded OSPFv3 transmission, request lists and reliable flooding.
use super::{
    EngineConfig, InterfaceConfig, Ipv4Addr, Ipv6Addr, LsaV3, LsrEntryV3, NeighborState,
    NeighborV3, OspfAction, OspfV3Body, OspfV3Packet, V3Engine, lsdb::scope, v3_header,
};

pub(super) fn capacity(iface: &InterfaceConfig, header: usize) -> usize {
    // Allow room for the IPv6 header and a SHA-256 authentication trailer.
    usize::from(iface.mtu)
        .saturating_sub(40 + 48 + header)
        .max(20)
}

pub(super) fn send(
    iface: &InterfaceConfig,
    dst: Ipv6Addr,
    pkt: &OspfV3Packet,
    out: &mut Vec<OspfAction>,
) {
    if let Some(src) = iface.ipv6_link_local {
        out.push(OspfAction::SendV3 {
            iface: iface.name.clone(),
            src,
            dst,
            bytes: pkt.encode(src, dst),
        });
    }
}

fn updates(
    config: &EngineConfig,
    iface: &InterfaceConfig,
    dst: Ipv6Addr,
    lsas: impl Iterator<Item = LsaV3>,
    out: &mut Vec<OspfAction>,
) {
    let mut batch = Vec::new();
    let mut used = 0;
    let limit = capacity(iface, 20);
    let mut emit = |lsas| {
        send(
            iface,
            dst,
            &OspfV3Packet {
                header: v3_header(config.router_id, iface),
                body: OspfV3Body::Lsu(lsas),
            },
            out,
        );
    };
    for mut lsa in lsas {
        lsa.header.ls_age = transmit_age(lsa.header.ls_age, iface.transmit_delay);
        let len = usize::from(lsa.header.length);
        if !batch.is_empty() && used + len > limit {
            emit(std::mem::take(&mut batch));
            used = 0;
        }
        batch.push(lsa);
        used += len;
    }
    if !batch.is_empty() {
        emit(batch);
    }
}

impl NeighborV3 {
    pub(super) fn send_requests(
        &self,
        config: &EngineConfig,
        iface: &InterfaceConfig,
        actions: &mut Vec<OspfAction>,
    ) {
        let entries: Vec<_> = self
            .requested
            .keys()
            .map(|lsa_key| LsrEntryV3 {
                ls_type: lsa_key.ls_type,
                link_state_id: lsa_key.link_state_id,
                advertising_router: lsa_key.advertising_router,
            })
            .collect();
        for group in entries.chunks(capacity(iface, 16) / 12) {
            send(
                iface,
                self.src_ip,
                &OspfV3Packet {
                    header: v3_header(config.router_id, iface),
                    body: OspfV3Body::Lsr(group.to_vec()),
                },
                actions,
            );
        }
    }
}

impl V3Engine {
    pub(super) fn handle_lsr(
        &mut self,
        config: &EngineConfig,
        iface: &InterfaceConfig,
        peer: (Ipv4Addr, Ipv6Addr),
        entries: &[LsrEntryV3],
        now_ms: u64,
        actions: &mut Vec<OspfAction>,
    ) -> bool {
        let mut lsas = Vec::new();
        for e in entries {
            let key = super::LsaKeyV3 {
                ls_type: e.ls_type,
                link_state_id: e.link_state_id,
                advertising_router: e.advertising_router,
            };
            let Some(lsa) =
                scope(config, iface, key).and_then(|origin| self.lsdb.get(&(origin, key)))
            else {
                return self.reset_exchange(config, iface, peer.0, now_ms, actions);
            };
            lsas.push(lsa.clone());
        }
        updates(config, iface, peer.1, lsas.into_iter(), actions);
        false
    }

    pub(super) fn flood(
        &mut self,
        config: &EngineConfig,
        lsas: &[super::lsdb::Update],
        exclude: Option<(&str, Ipv4Addr)>,
        actions: &mut Vec<OspfAction>,
    ) {
        if lsas.is_empty() {
            return;
        }
        for ((name, rid), neighbor) in &mut self.neighbors {
            if neighbor.state < NeighborState::Exchange || exclude == Some((name.as_str(), *rid)) {
                continue;
            }
            let Some(iface) = config.interfaces.iter().find(|iface| iface.name == *name) else {
                continue;
            };
            let visible = lsas
                .iter()
                .filter(|(origin, lsa)| scope(config, iface, lsa.header.key()) == Some(*origin))
                .map(|(_, lsa)| {
                    let mut sent = lsa.header;
                    sent.ls_age = transmit_age(sent.ls_age, iface.transmit_delay);
                    neighbor.pending.insert(sent.key(), sent);
                    lsa.clone()
                });
            updates(config, iface, neighbor.src_ip, visible, actions);
        }
    }

    pub(super) fn retry(&mut self, config: &EngineConfig, now: u64, actions: &mut Vec<OspfAction>) {
        for ((name, _), neighbor) in &mut self.neighbors {
            if neighbor.state < NeighborState::ExStart || neighbor.exchange.retry_at > now {
                continue;
            }
            let Some(iface) = config.interfaces.iter().find(|iface| iface.name == *name) else {
                continue;
            };
            neighbor.exchange.retry_at =
                now.saturating_add(u64::from(iface.retransmit_interval) * 1000);
            if (neighbor.state == NeighborState::ExStart
                || neighbor.state == NeighborState::Exchange && neighbor.is_master)
                && let Some(pkt) = &neighbor.exchange.last
            {
                send(iface, neighbor.src_ip, pkt, actions);
            }
            if neighbor.state == NeighborState::Loading {
                neighbor.send_requests(config, iface, actions);
            }
            let pending = neighbor.pending.keys().filter_map(|lsa_key| {
                self.lsdb
                    .get(&(scope(config, iface, *lsa_key)?, *lsa_key))
                    .cloned()
            });
            updates(config, iface, neighbor.src_ip, pending, actions);
        }
    }
}

fn transmit_age(age: u16, delay: u16) -> u16 {
    age.saturating_add(delay).min(ospf_wire::MAX_AGE)
}
