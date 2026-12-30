//! Master and slave database description negotiation and MTU-sized summary pages.
use super::{
    DbdFlags, DbdV3, EngineConfig, InterfaceConfig, Ipv4Addr, Ipv6Addr, LsaHeaderV3, NeighborState,
    NeighborV3, Ordering, OspfAction, OspfV3Body, OspfV3Packet, V3Engine,
    lsdb::scope,
    transmit::{capacity, send},
};
use std::collections::VecDeque;

#[derive(Debug, Clone, Default)]
pub(super) struct Exchange {
    pub last: Option<OspfV3Packet>,
    summary: VecDeque<LsaHeaderV3>,
    previous: Option<DbdV3>,
    pub retry_at: u64,
}

impl NeighborV3 {
    fn page(&mut self, config: &EngineConfig, iface: &InterfaceConfig) -> DbdV3 {
        let headers = &mut self.exchange.summary;
        let lsa_headers = headers
            .drain(..headers.len().min(capacity(iface, 28) / 20))
            .collect();
        DbdV3 {
            options: super::options(config, iface.area),
            interface_mtu: iface.mtu,
            dd_seq_number: self.dd_seq,
            flags: DbdFlags {
                master: self.is_master,
                more: !headers.is_empty(),
                init: false,
            },
            lsa_headers,
        }
    }
    fn valid_sequence(&self, dbd: &DbdV3) -> bool {
        match self.state {
            NeighborState::ExStart if self.is_master => {
                !dbd.flags.init && !dbd.flags.master && dbd.dd_seq_number == self.dd_seq
            }
            NeighborState::ExStart => {
                dbd.flags.init && dbd.flags.master && dbd.flags.more && dbd.lsa_headers.is_empty()
            }
            NeighborState::Exchange => {
                !dbd.flags.init
                    && self.is_master != dbd.flags.master
                    && dbd.dd_seq_number == self.dd_seq.wrapping_add(u32::from(!self.is_master))
            }
            _ => false,
        }
    }
}

impl V3Engine {
    pub(super) fn handle_dbd(
        &mut self,
        config: &EngineConfig,
        iface: &InterfaceConfig,
        peer: (Ipv4Addr, Ipv6Addr),
        now_ms: u64,
        dbd: &DbdV3,
        actions: &mut Vec<OspfAction>,
    ) -> bool {
        let (rid, src) = peer;
        let key = (iface.name.clone(), rid);
        let Some(neighbor) = self.neighbors.get_mut(&key) else {
            return false;
        };
        if dbd.interface_mtu > iface.mtu
            || dbd.options & 10 != super::options(config, iface.area) & 10
        {
            return false;
        }
        if neighbor.exchange.previous.as_ref() == Some(dbd) {
            if !neighbor.is_master
                && let Some(last) = &neighbor.exchange.last
            {
                send(iface, src, last, actions);
            }
            return false;
        }
        if !neighbor.valid_sequence(dbd) {
            if neighbor.state == NeighborState::ExStart {
                return false;
            }
            return self.reset_exchange(config, iface, rid, now_ms, actions);
        }
        if neighbor.state == NeighborState::ExStart {
            neighbor.exchange.summary = self
                .lsdb
                .iter()
                .filter(|((origin, lsa_key), lsa)| {
                    scope(config, iface, *lsa_key) == Some(*origin) && !lsa.header.is_max_age()
                })
                .map(|(_, lsa)| lsa.header)
                .collect();
            neighbor.state = NeighborState::Exchange;
        }
        neighbor.exchange.previous = Some(dbd.clone());
        for header in &dbd.lsa_headers {
            let lsa_key = header.key();
            let Some(origin) = scope(config, iface, lsa_key) else {
                continue;
            };
            if neighbor.requested.len() < crate::limits::LSAS
                && self
                    .lsdb
                    .get(&(origin, lsa_key))
                    .is_none_or(|old| header.cmp_freshness(&old.header) == Ordering::Greater)
            {
                neighbor.requested.insert(lsa_key, *header);
            }
        }
        // The master waits for the slave to acknowledge its last page.
        let acknowledged = neighbor.is_master
            && !dbd.flags.more
            && neighbor.exchange.last.as_ref().is_some_and(
                |p| matches!(&p.body,OspfV3Body::Dbd(prev) if !prev.flags.init && !prev.flags.more),
            );
        if !acknowledged {
            neighbor.dd_seq = dbd
                .dd_seq_number
                .wrapping_add(u32::from(neighbor.is_master));
            let page = neighbor.page(config, iface);
            let more = page.flags.more || dbd.flags.more;
            let pkt = OspfV3Packet {
                header: super::v3_header(config.router_id, iface),
                body: OspfV3Body::Dbd(page),
            };
            send(iface, src, &pkt, actions);
            neighbor.exchange.last = Some(pkt);
            if neighbor.is_master || more {
                return false;
            }
        }
        if neighbor.requested.is_empty() {
            return self.promote_neighbor_full(config, &key, actions);
        }
        neighbor.state = NeighborState::Loading;
        neighbor.send_requests(config, iface, actions);
        false
    }
}

impl V3Engine {
    pub(super) fn reset_exchange(
        &mut self,
        config: &EngineConfig,
        iface: &InterfaceConfig,
        rid: Ipv4Addr,
        now_ms: u64,
        actions: &mut Vec<OspfAction>,
    ) -> bool {
        let Some(n) = self.neighbors.get_mut(&(iface.name.clone(), rid)) else {
            return false;
        };
        let changed = n.state == NeighborState::Full;
        n.begin_exchange(config, iface, now_ms, actions);
        if changed {
            self.refresh_and_flood(config, actions);
        }
        changed
    }
}
