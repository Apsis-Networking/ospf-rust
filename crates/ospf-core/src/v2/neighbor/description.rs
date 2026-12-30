//! Database description negotiation, pagination and request batches.
use super::{
    DbdFlags, DbdV2, Ipv4Addr, LastRxDbd, LsaHeaderV2, LsaKeyV2, LsrEntry, NeighborEffects,
    NeighborEvent, NeighborState, NeighborV2, Ordering,
};
/// Maximum LSA headers per DBD packet to stay well within a standard 1500-byte MTU.
const MAX_DBD_HEADERS_PER_PKT: usize = 50;

impl NeighborV2 {
    /// Process a received DBD packet according to RFC 2328 §10.6.
    #[allow(clippy::too_many_arguments)]
    pub fn process_dbd(
        &mut self,
        self_router_id: Ipv4Addr,
        dbd: &DbdV2,
        adj_ok: bool,
        iface_mtu: u16,
        iface_options: u8,
        rxmt_interval_ms: u64,
        now_ms: u64,
        lsdb_headers: &[LsaHeaderV2],
        lookup_existing: impl Fn(&LsaKeyV2) -> Option<LsaHeaderV2>,
    ) -> NeighborEffects {
        // RFC 2328 §10.6: Drop if neighbor's MTU exceeds our interface MTU.
        if dbd.interface_mtu > iface_mtu {
            return NeighborEffects::default();
        }

        let rx_meta = LastRxDbd {
            options: dbd.options,
            flags: dbd.flags,
            dd_seq_number: dbd.dd_seq_number,
        };

        match self.state {
            NeighborState::Down | NeighborState::Attempt | NeighborState::TwoWay => {
                NeighborEffects::default()
            }
            NeighborState::Init => {
                // RFC 2328 §10.6: Trigger 2-WayReceived first; if we moved to ExStart, reprocess.
                let mut eff = self.apply_event(
                    NeighborEvent::TwoWayReceived,
                    adj_ok,
                    iface_mtu,
                    iface_options,
                    rxmt_interval_ms,
                    now_ms,
                    lsdb_headers,
                );
                if self.state == NeighborState::ExStart {
                    let next = self.process_dbd(
                        self_router_id,
                        dbd,
                        adj_ok,
                        iface_mtu,
                        iface_options,
                        rxmt_interval_ms,
                        now_ms,
                        lsdb_headers,
                        lookup_existing,
                    );
                    if next.send_dbd.is_some() {
                        eff.send_dbd = next.send_dbd;
                    }
                    if next.send_lsr.is_some() {
                        eff.send_lsr = next.send_lsr;
                    }
                    eff.full_changed |= next.full_changed;
                }
                eff
            }
            NeighborState::ExStart => self.handle_dbd_exstart(
                self_router_id,
                dbd,
                rx_meta,
                iface_mtu,
                iface_options,
                rxmt_interval_ms,
                now_ms,
                lsdb_headers,
                lookup_existing,
            ),
            NeighborState::Exchange => self.handle_dbd_exchange(
                dbd,
                rx_meta,
                iface_mtu,
                iface_options,
                rxmt_interval_ms,
                now_ms,
                lookup_existing,
            ),
            NeighborState::Loading | NeighborState::Full => {
                // Duplicate DBD: slave re-sends last DBD, master ignores.
                if self.last_rx_dbd == Some(rx_meta) {
                    let mut eff = NeighborEffects::default();
                    if !self.is_master {
                        eff.send_dbd.clone_from(&self.last_tx_dbd);
                    }
                    eff
                } else {
                    self.apply_event(
                        NeighborEvent::SeqNumberMismatch,
                        adj_ok,
                        iface_mtu,
                        iface_options,
                        rxmt_interval_ms,
                        now_ms,
                        lsdb_headers,
                    )
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_dbd_exstart(
        &mut self,
        self_router_id: Ipv4Addr,
        dbd: &DbdV2,
        rx_meta: LastRxDbd,
        iface_mtu: u16,
        iface_options: u8,
        rxmt_interval_ms: u64,
        now_ms: u64,
        lsdb_headers: &[LsaHeaderV2],
        lookup_existing: impl Fn(&LsaKeyV2) -> Option<LsaHeaderV2>,
    ) -> NeighborEffects {
        // Case 1: Peer has higher Router ID and sent I|M|MS with empty headers -> we are Slave.
        if dbd.flags.init
            && dbd.flags.more
            && dbd.flags.master
            && dbd.lsa_headers.is_empty()
            && self.router_id > self_router_id
        {
            self.is_master = false;
            self.dd_seq = dbd.dd_seq_number;
            self.options = dbd.options;
            self.last_rx_dbd = Some(rx_meta);
            let mut eff = self.apply_event(
                NeighborEvent::NegotiationDone,
                true,
                iface_mtu,
                iface_options,
                rxmt_interval_ms,
                now_ms,
                lsdb_headers,
            );
            let reply = self.next_dbd_packet(iface_mtu, iface_options);
            eff.send_dbd = Some(reply);
            return eff;
        }

        // Case 2: Peer has lower Router ID and acknowledged our seq with !I and !MS -> we are Master.
        if !dbd.flags.init
            && !dbd.flags.master
            && dbd.dd_seq_number == self.dd_seq
            && self.router_id < self_router_id
        {
            self.is_master = true;
            self.options = dbd.options;
            self.last_rx_dbd = Some(rx_meta);
            let mut eff = self.apply_event(
                NeighborEvent::NegotiationDone,
                true,
                iface_mtu,
                iface_options,
                rxmt_interval_ms,
                now_ms,
                lsdb_headers,
            );
            self.collect_requested_headers(&dbd.lsa_headers, &lookup_existing);
            self.dd_seq = self.dd_seq.wrapping_add(1);
            // RFC 2328 §10.6: Master must always send at least one Exchange DBD (with I=0)
            // so the Slave learns Master's M-bit and can complete Exchange.
            let pkt = self.next_dbd_packet(iface_mtu, iface_options);
            self.dbd_rxmt_at_ms = Some(now_ms.saturating_add(rxmt_interval_ms));
            eff.send_dbd = Some(pkt);
            return eff;
        }

        NeighborEffects::default()
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_dbd_exchange(
        &mut self,
        dbd: &DbdV2,
        rx_meta: LastRxDbd,
        iface_mtu: u16,
        iface_options: u8,
        rxmt_interval_ms: u64,
        now_ms: u64,
        lookup_existing: impl Fn(&LsaKeyV2) -> Option<LsaHeaderV2>,
    ) -> NeighborEffects {
        // Duplicate DBD check
        if self.last_rx_dbd == Some(rx_meta) {
            let mut eff = NeighborEffects::default();
            if !self.is_master {
                eff.send_dbd.clone_from(&self.last_tx_dbd);
            }
            return eff;
        }

        // Validate MS bit, I bit, and options
        let invalid_ms = dbd.flags.master == self.is_master;
        let invalid_seq = if self.is_master {
            dbd.dd_seq_number != self.dd_seq
        } else {
            dbd.dd_seq_number != self.dd_seq.wrapping_add(1)
        };
        if invalid_ms || dbd.flags.init || dbd.options != self.options || invalid_seq {
            return self.apply_event(
                NeighborEvent::SeqNumberMismatch,
                true,
                iface_mtu,
                iface_options,
                rxmt_interval_ms,
                now_ms,
                &[],
            );
        }

        self.last_rx_dbd = Some(rx_meta);
        self.collect_requested_headers(&dbd.lsa_headers, &lookup_existing);

        let mut eff = NeighborEffects::default();
        if self.is_master {
            self.dd_seq = self.dd_seq.wrapping_add(1);
            let last_had_more = self.last_tx_dbd.as_ref().is_some_and(|d| d.flags.more);
            if !last_had_more && !dbd.flags.more {
                return self.apply_event(
                    NeighborEvent::ExchangeDone,
                    true,
                    iface_mtu,
                    iface_options,
                    rxmt_interval_ms,
                    now_ms,
                    &[],
                );
            }
            let pkt = self.next_dbd_packet(iface_mtu, iface_options);
            self.dbd_rxmt_at_ms = Some(now_ms.saturating_add(rxmt_interval_ms));
            eff.send_dbd = Some(pkt);
        } else {
            self.dd_seq = dbd.dd_seq_number;
            let pkt = self.next_dbd_packet(iface_mtu, iface_options);
            let local_more = pkt.flags.more;
            eff.send_dbd = Some(pkt);
            if !local_more && !dbd.flags.more {
                let done = self.apply_event(
                    NeighborEvent::ExchangeDone,
                    true,
                    iface_mtu,
                    iface_options,
                    rxmt_interval_ms,
                    now_ms,
                    &[],
                );
                eff.send_lsr = done.send_lsr;
                eff.full_changed |= done.full_changed;
            }
        }
        eff
    }

    fn collect_requested_headers(
        &mut self,
        headers: &[LsaHeaderV2],
        lookup_existing: &impl Fn(&LsaKeyV2) -> Option<LsaHeaderV2>,
    ) {
        for hdr in headers {
            let key = hdr.key();
            let need = match lookup_existing(&key) {
                None => true,
                Some(existing) => hdr.cmp_freshness(&existing) == Ordering::Greater,
            };
            if need && self.ls_request_list.len() < crate::limits::LSAS {
                self.ls_request_list.insert(key, *hdr);
            }
        }
    }

    fn next_dbd_packet(&mut self, iface_mtu: u16, iface_options: u8) -> DbdV2 {
        let mut batch = Vec::new();
        while batch.len() < MAX_DBD_HEADERS_PER_PKT {
            let Some(hdr) = self.db_summary_list.pop_front() else {
                break;
            };
            batch.push(hdr);
        }
        let more = !self.db_summary_list.is_empty();
        let pkt = DbdV2 {
            interface_mtu: iface_mtu,
            options: iface_options,
            flags: DbdFlags {
                init: false,
                more,
                master: self.is_master,
            },
            dd_seq_number: self.dd_seq,
            lsa_headers: batch,
        };
        self.last_tx_dbd = Some(pkt.clone());
        pkt
    }

    /// Build a batch of LSR entries from `ls_request_list`.
    #[must_use]
    pub fn build_lsr_batch(&self) -> Vec<LsrEntry> {
        self.ls_request_list
            .keys()
            .take(50)
            .map(|k| LsrEntry {
                ls_type: u32::from(k.ls_type),
                link_state_id: k.link_state_id,
                advertising_router: k.advertising_router,
            })
            .collect()
    }
}
