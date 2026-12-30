//! RFC 2328 §10 Complete OSPFv2 Neighbor State Machine and DBD/LSR/Rxmt management.

use std::cmp::Ordering;
use std::collections::{BTreeMap, VecDeque};
use std::net::Ipv4Addr;

use ospf_wire::v2::{DbdFlags, DbdV2, LsaHeaderV2, LsaKeyV2, LsaV2, LsrEntry};

use crate::types::NeighborState;

mod description;
#[cfg(test)]
mod tests;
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
    pub(crate) helper: crate::grace::Helper,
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
            helper: crate::grace::Helper::default(),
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
}
