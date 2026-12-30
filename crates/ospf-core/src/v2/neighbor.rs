//! RFC 2328 §10 Complete OSPFv2 Neighbor State Machine and DBD/LSR/Rxmt management.

use std::cmp::Ordering;
use std::collections::{BTreeMap, VecDeque};
use std::net::Ipv4Addr;

use ospf_wire::v2::{DbdFlags, DbdV2, LsaHeaderV2, LsaKeyV2, LsaV2, LsrEntry};

use crate::types::NeighborState;

/// Maximum LSA headers per DBD packet to stay well within a standard 1500-byte MTU.
const MAX_DBD_HEADERS_PER_PKT: usize = 50;

/// Events driving the RFC 2328 §10.2 Neighbor State Machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NeighborEvent {
    /// Valid Hello packet received from this neighbor.
    HelloReceived,
    /// NBMA interface start polling this neighbor (`Start`).
    Start,
    /// Our Router ID appeared in neighbor's Hello (`2-WayReceived`).
    TwoWayReceived,
    /// Master/Slave DBD negotiation succeeded (`NegotiationDone`).
    NegotiationDone,
    /// Both sides finished sending DBD packets (`ExchangeDone`).
    ExchangeDone,
    /// Invalid/unknown LSA requested in LSR (`BadLSReq`).
    BadLsReq,
    /// All requested LSAs have been received (`LoadingDone`).
    LoadingDone,
    /// Re-evaluate adjacency eligibility (`AdjOK?`).
    AdjOk,
    /// Unexpected DD sequence number or flags (`SeqNumberMismatch`).
    SeqNumberMismatch,
    /// Our Router ID disappeared from neighbor's Hello (`1-Way`).
    OneWay,
    /// Administrative/interface teardown (`KillNbr`).
    KillNbr,
    /// `RouterDeadInterval` expired (`InactivityTimer`).
    InactivityTimer,
    /// Lower-layer link failure (`LLDown`).
    LlDown,
}

/// Summary of the last received DBD packet for duplicate detection (RFC 2328 §10.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LastRxDbd {
    /// Options byte from last received DBD.
    pub options: u8,
    /// Flags byte from last received DBD.
    pub flags: DbdFlags,
    /// DD sequence number from last received DBD.
    pub dd_seq_number: u32,
}

/// Output actions emitted by a Neighbor FSM transition or DBD processing step.
#[derive(Debug, Clone, Default)]
pub struct NeighborEffects {
    /// Optional DBD packet to unicast to this neighbor.
    pub send_dbd: Option<DbdV2>,
    /// Optional LSR packet to unicast to this neighbor.
    pub send_lsr: Option<Vec<LsrEntry>>,
    /// True if the neighbor transitioned into or out of `Full`.
    pub full_changed: bool,
    /// True if the neighbor should be removed (reached `Down`).
    pub remove_neighbor: bool,
}

/// Complete RFC 2328 §10 OSPFv2 neighbor state.
#[derive(Debug, Clone)]
pub struct NeighborV2 {
    /// 32-bit Neighbor Router ID.
    pub router_id: Ipv4Addr,
    /// Neighbor IPv4 source address.
    pub src_ip: Ipv4Addr,
    /// Neighbor's advertised router priority.
    pub priority: u8,
    /// Neighbor's declared DR IPv4 address.
    pub dr: Ipv4Addr,
    /// Neighbor's declared BDR IPv4 address.
    pub bdr: Ipv4Addr,
    /// Neighbor's advertised options byte.
    pub options: u8,
    /// Current FSM state.
    pub state: NeighborState,
    /// Inactivity timer deadline (ms).
    pub dead_at_ms: u64,
    /// True if local router is Master in DBD exchange.
    pub is_master: bool,
    /// Current DD sequence number.
    pub dd_seq: u32,
    /// Last received DBD metadata for duplicate detection.
    pub last_rx_dbd: Option<LastRxDbd>,
    /// Remaining LSA headers to transmit in DBD packets (`Database summary list`).
    pub db_summary_list: VecDeque<LsaHeaderV2>,
    /// Last transmitted DBD packet (for retransmission / slave duplicate reply).
    pub last_tx_dbd: Option<DbdV2>,
    /// Next DBD retransmission deadline (ms).
    pub dbd_rxmt_at_ms: Option<u64>,
    /// Pending LSAs to request via LSR (`Link state request list`).
    pub ls_request_list: BTreeMap<LsaKeyV2, LsaHeaderV2>,
    /// Next LSR retransmission deadline (ms).
    pub lsr_rxmt_at_ms: Option<u64>,
    /// Unacknowledged flooded LSAs awaiting `LSAck` (`Link state retransmission list`).
    /// Maps `LsaKeyV2 -> (LsaV2, next_rxmt_at_ms)`.
    pub ls_rxmt_list: BTreeMap<LsaKeyV2, (LsaV2, u64)>,
    /// Last accepted cryptographic sequence number (RFC 2328 §D.4.3).
    pub last_crypto_seq: Option<u32>,
}

impl NeighborV2 {
    /// Construct a new neighbor in `Down` state.
    #[must_use]
    pub fn new(router_id: Ipv4Addr, src_ip: Ipv4Addr, now_ms: u64, dead_interval_s: u32) -> Self {
        Self {
            router_id,
            src_ip,
            priority: 1,
            dr: Ipv4Addr::UNSPECIFIED,
            bdr: Ipv4Addr::UNSPECIFIED,
            options: 0x02,
            state: NeighborState::Down,
            dead_at_ms: now_ms.saturating_add(u64::from(dead_interval_s) * 1000),
            is_master: false,
            dd_seq: 1,
            last_rx_dbd: None,
            db_summary_list: VecDeque::new(),
            last_tx_dbd: None,
            dbd_rxmt_at_ms: None,
            ls_request_list: BTreeMap::new(),
            lsr_rxmt_at_ms: None,
            ls_rxmt_list: BTreeMap::new(),
            last_crypto_seq: None,
        }
    }

    /// Clear all database exchange and retransmission lists (RFC 2328 §10.3).
    pub fn clear_lists(&mut self) {
        self.db_summary_list.clear();
        self.last_tx_dbd = None;
        self.dbd_rxmt_at_ms = None;
        self.ls_request_list.clear();
        self.lsr_rxmt_at_ms = None;
        self.ls_rxmt_list.clear();
        self.last_rx_dbd = None;
    }

    /// Apply an RFC 2328 §10.3 Neighbor FSM event.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_event(
        &mut self,
        event: NeighborEvent,
        adj_ok: bool,
        iface_mtu: u16,
        iface_options: u8,
        rxmt_interval_ms: u64,
        now_ms: u64,
        summary_headers: &[LsaHeaderV2],
    ) -> NeighborEffects {
        let mut eff = NeighborEffects::default();
        let was_full = self.state == NeighborState::Full;

        match event {
            NeighborEvent::Start => {
                if self.state == NeighborState::Down {
                    self.state = NeighborState::Attempt;
                }
            }
            NeighborEvent::HelloReceived => {
                if self.state <= NeighborState::Attempt {
                    self.state = NeighborState::Init;
                }
            }
            NeighborEvent::TwoWayReceived => {
                if self.state == NeighborState::Init {
                    if adj_ok {
                        self.enter_exstart(
                            iface_mtu,
                            iface_options,
                            rxmt_interval_ms,
                            now_ms,
                            &mut eff,
                        );
                    } else {
                        self.state = NeighborState::TwoWay;
                    }
                }
            }
            NeighborEvent::AdjOk => {
                if self.state == NeighborState::TwoWay && adj_ok {
                    self.enter_exstart(
                        iface_mtu,
                        iface_options,
                        rxmt_interval_ms,
                        now_ms,
                        &mut eff,
                    );
                } else if self.state >= NeighborState::ExStart && !adj_ok {
                    self.clear_lists();
                    self.state = NeighborState::TwoWay;
                }
            }
            NeighborEvent::OneWay => {
                if self.state >= NeighborState::TwoWay {
                    self.clear_lists();
                    self.state = NeighborState::Init;
                }
            }
            NeighborEvent::NegotiationDone => {
                if self.state == NeighborState::ExStart {
                    self.state = NeighborState::Exchange;
                    self.db_summary_list = summary_headers.iter().copied().collect();
                    self.dbd_rxmt_at_ms = None;
                }
            }
            NeighborEvent::ExchangeDone => {
                if self.state == NeighborState::Exchange {
                    self.dbd_rxmt_at_ms = None;
                    if self.ls_request_list.is_empty() {
                        self.state = NeighborState::Full;
                    } else {
                        self.state = NeighborState::Loading;
                        self.lsr_rxmt_at_ms = Some(now_ms.saturating_add(rxmt_interval_ms));
                        eff.send_lsr = Some(self.build_lsr_batch());
                    }
                }
            }
            NeighborEvent::LoadingDone => {
                if self.state == NeighborState::Loading && self.ls_request_list.is_empty() {
                    self.lsr_rxmt_at_ms = None;
                    self.state = NeighborState::Full;
                }
            }
            NeighborEvent::SeqNumberMismatch | NeighborEvent::BadLsReq => {
                if self.state >= NeighborState::Exchange {
                    self.enter_exstart(
                        iface_mtu,
                        iface_options,
                        rxmt_interval_ms,
                        now_ms,
                        &mut eff,
                    );
                }
            }
            NeighborEvent::KillNbr | NeighborEvent::InactivityTimer | NeighborEvent::LlDown => {
                self.clear_lists();
                self.state = NeighborState::Down;
                eff.remove_neighbor = true;
            }
        }

        eff.full_changed = was_full != (self.state == NeighborState::Full);
        eff
    }

    fn enter_exstart(
        &mut self,
        iface_mtu: u16,
        iface_options: u8,
        rxmt_interval_ms: u64,
        now_ms: u64,
        eff: &mut NeighborEffects,
    ) {
        self.clear_lists();
        self.state = NeighborState::ExStart;
        self.is_master = true;
        self.dd_seq = self.dd_seq.wrapping_add(1).max(1);
        let dbd = DbdV2 {
            interface_mtu: iface_mtu,
            options: iface_options,
            flags: DbdFlags {
                init: true,
                more: true,
                master: true,
            },
            dd_seq_number: self.dd_seq,
            lsa_headers: Vec::new(),
        };
        self.last_tx_dbd = Some(dbd.clone());
        self.dbd_rxmt_at_ms = Some(now_ms.saturating_add(rxmt_interval_ms));
        eff.send_dbd = Some(dbd);
    }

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
            let more_local = !self.db_summary_list.is_empty();
            if !more_local && !dbd.flags.more {
                let done = self.apply_event(
                    NeighborEvent::ExchangeDone,
                    true,
                    iface_mtu,
                    iface_options,
                    rxmt_interval_ms,
                    now_ms,
                    lsdb_headers,
                );
                eff.send_lsr = done.send_lsr;
                eff.full_changed |= done.full_changed;
            } else {
                let pkt = self.next_dbd_packet(iface_mtu, iface_options);
                self.dbd_rxmt_at_ms = Some(now_ms.saturating_add(rxmt_interval_ms));
                eff.send_dbd = Some(pkt);
            }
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
            if need {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn neighbor_fsm_handles_adj_ok_one_way_and_seq_mismatch() {
        let r1 = Ipv4Addr::new(1, 1, 1, 1);
        let r2 = Ipv4Addr::new(2, 2, 2, 2);
        let mut nbr = NeighborV2::new(r2, Ipv4Addr::new(10, 0, 0, 2), 0, 40);

        nbr.apply_event(
            NeighborEvent::HelloReceived,
            false,
            1500,
            0x02,
            5000,
            0,
            &[],
        );
        assert_eq!(nbr.state, NeighborState::Init);

        // TwoWay when AdjOK is false -> stays in TwoWay
        nbr.apply_event(
            NeighborEvent::TwoWayReceived,
            false,
            1500,
            0x02,
            5000,
            0,
            &[],
        );
        assert_eq!(nbr.state, NeighborState::TwoWay);

        // AdjOK becomes true -> enters ExStart and emits initial DBD
        let eff = nbr.apply_event(NeighborEvent::AdjOk, true, 1500, 0x02, 5000, 0, &[]);
        assert_eq!(nbr.state, NeighborState::ExStart);
        assert!(eff.send_dbd.is_some());

        // Peer (r2 > r1) sends I|M|MS -> we become Slave and enter Exchange
        let peer_init = DbdV2 {
            interface_mtu: 1500,
            options: 0x02,
            flags: DbdFlags {
                init: true,
                more: true,
                master: true,
            },
            dd_seq_number: 77,
            lsa_headers: vec![],
        };
        let eff = nbr.process_dbd(r1, &peer_init, true, 1500, 0x02, 5000, 100, &[], |_| None);
        assert_eq!(nbr.state, NeighborState::Exchange);
        assert!(!nbr.is_master);
        assert_eq!(nbr.dd_seq, 77);
        assert!(eff.send_dbd.is_some());

        // Sequence number mismatch resets to ExStart
        let bad_dbd = DbdV2 {
            interface_mtu: 1500,
            options: 0x02,
            flags: DbdFlags {
                init: false,
                more: false,
                master: true,
            },
            dd_seq_number: 999,
            lsa_headers: vec![],
        };
        let eff = nbr.process_dbd(r1, &bad_dbd, true, 1500, 0x02, 5000, 200, &[], |_| None);
        assert_eq!(nbr.state, NeighborState::ExStart);
        assert!(eff.send_dbd.is_some());

        // AdjOK becomes false -> demotes to TwoWay
        nbr.apply_event(NeighborEvent::AdjOk, false, 1500, 0x02, 5000, 300, &[]);
        assert_eq!(nbr.state, NeighborState::TwoWay);

        // OneWay demotes to Init
        nbr.apply_event(NeighborEvent::OneWay, false, 1500, 0x02, 5000, 400, &[]);
        assert_eq!(nbr.state, NeighborState::Init);

        // InactivityTimer -> Down
        let eff = nbr.apply_event(
            NeighborEvent::InactivityTimer,
            false,
            1500,
            0x02,
            5000,
            500,
            &[],
        );
        assert_eq!(nbr.state, NeighborState::Down);
        assert!(eff.remove_neighbor);
    }
}
