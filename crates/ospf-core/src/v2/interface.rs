//! RFC 2328 §9 OSPFv2 Interface State Machine and §9.4 DR/BDR Election.

use std::net::Ipv4Addr;

use crate::types::{InterfaceConfig, InterfaceState, NetworkType};

/// Events driving the RFC 2328 §9.2 Interface State Machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InterfaceEvent {
    /// Interface became operational (`InterfaceUp`).
    InterfaceUp,
    /// Wait timer expired in `Waiting` state (`WaitTimer`).
    WaitTimer,
    /// Neighbor announced itself as Backup or DR without BDR (`BackupSeen`).
    BackupSeen,
    /// Neighbor bidirectional/priority/DR-declaration change (`NeighborChange`).
    NeighborChange,
    /// Interface entered loopback mode (`LoopInd`).
    LoopInd,
    /// Interface left loopback mode (`UnloopInd`).
    UnloopInd,
    /// Interface went down (`InterfaceDown`).
    InterfaceDown,
}

/// Candidate router participating in RFC 2328 §9.4 DR/BDR election.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ElectionCandidate {
    /// 32-bit Router ID.
    pub router_id: Ipv4Addr,
    /// Interface IPv4 address on this broadcast/NBMA segment.
    pub ip: Ipv4Addr,
    /// Configured router priority (`0` = ineligible).
    pub priority: u8,
    /// Designated Router IP declared in this router's Hello.
    pub declared_dr: Ipv4Addr,
    /// Backup Designated Router IP declared in this router's Hello.
    pub declared_bdr: Ipv4Addr,
}

/// Result of running RFC 2328 §9.4 DR/BDR election.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ElectionResult {
    /// Newly elected Designated Router IP (`0.0.0.0` if none).
    pub dr: Ipv4Addr,
    /// Newly elected Backup Designated Router IP (`0.0.0.0` if none).
    pub bdr: Ipv4Addr,
    /// Resulting interface state (`Dr`, `Backup`, or `DrOther`).
    pub state: InterfaceState,
    /// True if DR or BDR changed compared to the previous values.
    pub changed: bool,
}

/// Runtime state of a single OSPFv2 interface (RFC 2328 §9).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct InterfaceRuntime {
    /// Current interface FSM state.
    pub state: InterfaceState,
    /// Elected Designated Router IPv4 address (`0.0.0.0` if none / P2P).
    pub dr: Ipv4Addr,
    /// Elected Backup Designated Router IPv4 address (`0.0.0.0` if none / P2P).
    pub bdr: Ipv4Addr,
    /// `WaitTimer` deadline in milliseconds (only active in `Waiting`).
    #[serde(skip)]
    pub wait_timer_ms: Option<u64>,
    /// Next Hello transmission deadline in milliseconds.
    #[serde(skip)]
    pub next_hello_ms: u64,
    /// Next NBMA `PollTimer` deadline in milliseconds.
    #[serde(skip)]
    pub next_poll_ms: u64,
    /// Monotonic cryptographic authentication sequence number (RFC 2328 §D.3).
    pub crypto_seq: u32,
}

impl Default for InterfaceRuntime {
    fn default() -> Self {
        Self {
            state: InterfaceState::Down,
            dr: Ipv4Addr::UNSPECIFIED,
            bdr: Ipv4Addr::UNSPECIFIED,
            wait_timer_ms: None,
            next_hello_ms: 0,
            next_poll_ms: 0,
            crypto_seq: 1,
        }
    }
}

impl InterfaceRuntime {
    /// Initialize runtime state for an interface according to its current config.
    #[must_use]
    pub fn from_config(iface: &InterfaceConfig, now_ms: u64) -> Self {
        let mut rt = Self::default();
        if iface.up {
            if iface.network_type == NetworkType::Loopback {
                rt.state = InterfaceState::Loopback;
            } else {
                rt.on_interface_up(iface, now_ms);
            }
        }
        rt
    }

    /// Process `InterfaceUp` (RFC 2328 §9.3).
    pub fn on_interface_up(&mut self, iface: &InterfaceConfig, now_ms: u64) {
        self.dr = Ipv4Addr::UNSPECIFIED;
        self.bdr = Ipv4Addr::UNSPECIFIED;
        self.wait_timer_ms = None;
        self.next_hello_ms = now_ms;
        self.next_poll_ms = now_ms;

        if iface.passive {
            self.state = if iface.network_type == NetworkType::Loopback {
                InterfaceState::Loopback
            } else {
                InterfaceState::PointToPoint
            };
            return;
        }

        match iface.network_type {
            NetworkType::Loopback => self.state = InterfaceState::Loopback,
            NetworkType::PointToPoint | NetworkType::PointToMultipoint => {
                self.state = InterfaceState::PointToPoint;
            }
            NetworkType::Broadcast | NetworkType::Nbma => {
                if iface.priority == 0 {
                    self.state = InterfaceState::DrOther;
                } else {
                    self.state = InterfaceState::Waiting;
                    let wait_ms = u64::from(iface.dead_interval) * 1000;
                    self.wait_timer_ms = Some(now_ms.saturating_add(wait_ms));
                }
            }
        }
    }

    /// Process `InterfaceDown` (RFC 2328 §9.3).
    pub fn on_interface_down(&mut self) {
        self.state = InterfaceState::Down;
        self.dr = Ipv4Addr::UNSPECIFIED;
        self.bdr = Ipv4Addr::UNSPECIFIED;
        self.wait_timer_ms = None;
    }

    /// Process `LoopInd` / `UnloopInd` (RFC 2328 §9.3).
    pub fn on_loop_ind(&mut self, looped: bool) {
        if looped {
            self.on_interface_down();
            self.state = InterfaceState::Loopback;
        } else if self.state == InterfaceState::Loopback {
            self.state = InterfaceState::Down;
        }
    }

    /// True if this interface is currently DR or Backup (joins `224.0.0.6`).
    #[must_use]
    pub const fn is_dr_or_bdr(&self) -> bool {
        matches!(self.state, InterfaceState::Dr | InterfaceState::Backup)
    }

    /// Consume and return the next cryptographic sequence number.
    pub const fn next_crypto_seq(&mut self) -> u32 {
        let seq = self.crypto_seq;
        self.crypto_seq = self.crypto_seq.wrapping_add(1);
        seq
    }
}

/// Determine whether an adjacency should be formed with a neighbor (RFC 2328 §10.4 `AdjOK?`).
#[must_use]
pub fn should_form_adjacency(
    network_type: NetworkType,
    iface_state: InterfaceState,
    designated: Ipv4Addr,
    backup: Ipv4Addr,
    nbr_ip: Ipv4Addr,
) -> bool {
    match network_type {
        NetworkType::PointToPoint | NetworkType::PointToMultipoint => true,
        NetworkType::Loopback => false,
        NetworkType::Broadcast | NetworkType::Nbma => {
            matches!(iface_state, InterfaceState::Dr | InterfaceState::Backup)
                || (!designated.is_unspecified() && nbr_ip == designated)
                || (!backup.is_unspecified() && nbr_ip == backup)
        }
    }
}

/// Run the RFC 2328 §9.4 Designated Router and Backup Designated Router election algorithm.
///
/// `self_cand` is the local router on this interface; `neighbors` must contain all
/// neighbors on this interface currently in state `>= TwoWay`.
#[must_use]
pub fn elect_dr_bdr(
    self_cand: ElectionCandidate,
    neighbors: &[ElectionCandidate],
    prior_designated: Ipv4Addr,
    prior_backup: Ipv4Addr,
) -> ElectionResult {
    let mut eligible: Vec<ElectionCandidate> = Vec::with_capacity(neighbors.len() + 1);
    if self_cand.priority > 0 {
        eligible.push(self_cand);
    }
    for &n in neighbors {
        if n.priority > 0 {
            eligible.push(n);
        }
    }

    let (mut dr, mut bdr) = run_election_pass(&eligible);

    // RFC 2328 §9.4 Step 4: If this router became or ceased to be DR or BDR,
    // repeat Steps 2 and 3 once with the updated DR/BDR roles.
    let was_designated = prior_designated == self_cand.ip;
    let is_designated = dr == self_cand.ip;
    let was_backup = prior_backup == self_cand.ip;
    let is_backup = bdr == self_cand.ip;
    if (was_designated != is_designated) || (was_backup != is_backup) {
        for cand in &mut eligible {
            if cand.ip == self_cand.ip {
                cand.declared_dr = dr;
                cand.declared_bdr = bdr;
            }
        }
        (dr, bdr) = run_election_pass(&eligible);
    }

    let state = if dr == self_cand.ip && !dr.is_unspecified() {
        InterfaceState::Dr
    } else if bdr == self_cand.ip && !bdr.is_unspecified() {
        InterfaceState::Backup
    } else {
        InterfaceState::DrOther
    };

    ElectionResult {
        dr,
        bdr,
        state,
        changed: dr != prior_designated || bdr != prior_backup,
    }
}

fn run_election_pass(eligible: &[ElectionCandidate]) -> (Ipv4Addr, Ipv4Addr) {
    // Step 2: Compute BDR from eligible routers NOT declaring themselves DR.
    let non_dr: Vec<&ElectionCandidate> =
        eligible.iter().filter(|c| c.declared_dr != c.ip).collect();
    let bdr_declaring: Vec<&ElectionCandidate> = non_dr
        .iter()
        .copied()
        .filter(|c| c.declared_bdr == c.ip)
        .collect();
    let bdr_cand = best_candidate(&bdr_declaring).or_else(|| best_candidate(&non_dr));
    let bdr = bdr_cand.map_or(Ipv4Addr::UNSPECIFIED, |c| c.ip);

    // Step 3: Compute DR from eligible routers declaring themselves DR; else DR = BDR.
    let dr_declaring: Vec<&ElectionCandidate> =
        eligible.iter().filter(|c| c.declared_dr == c.ip).collect();
    let dr = best_candidate(&dr_declaring).map_or(bdr, |c| c.ip);

    (dr, bdr)
}

fn best_candidate<'a>(list: &[&'a ElectionCandidate]) -> Option<&'a ElectionCandidate> {
    list.iter()
        .copied()
        .max_by_key(|c| (c.priority, c.router_id))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cand(rid: u8, ip: u8, priority: u8, dr: u8, bdr: u8) -> ElectionCandidate {
        let mk_ip = |x: u8| {
            if x == 0 {
                Ipv4Addr::UNSPECIFIED
            } else {
                Ipv4Addr::new(10, 0, 0, x)
            }
        };
        ElectionCandidate {
            router_id: Ipv4Addr::new(1, 1, 1, rid),
            ip: mk_ip(ip),
            priority,
            declared_dr: mk_ip(dr),
            declared_bdr: mk_ip(bdr),
        }
    }

    #[test]
    fn dr_bdr_election_picks_highest_priority_and_rid() {
        let r1 = cand(1, 1, 10, 0, 0);
        let r2 = cand(2, 2, 20, 0, 0);
        let r3 = cand(3, 3, 20, 0, 0);

        // From R3's perspective: R3 (prio 20, rid 3) wins DR, R2 (prio 20, rid 2) wins BDR.
        let res = elect_dr_bdr(r3, &[r1, r2], Ipv4Addr::UNSPECIFIED, Ipv4Addr::UNSPECIFIED);
        assert_eq!(res.dr, Ipv4Addr::new(10, 0, 0, 3));
        assert_eq!(res.bdr, Ipv4Addr::new(10, 0, 0, 2));
        assert_eq!(res.state, InterfaceState::Dr);
        assert!(res.changed);
    }

    #[test]
    fn dr_bdr_election_is_non_preemptive() {
        // R1 (prio 1) is already DR, R2 (prio 1) is already BDR.
        // R3 joins with prio 100 — must NOT preempt DR or BDR.
        let r1 = cand(1, 1, 1, 1, 2);
        let r2 = cand(2, 2, 1, 1, 2);
        let r3 = cand(3, 3, 100, 0, 0);

        let res = elect_dr_bdr(r3, &[r1, r2], Ipv4Addr::UNSPECIFIED, Ipv4Addr::UNSPECIFIED);
        assert_eq!(res.dr, Ipv4Addr::new(10, 0, 0, 1));
        assert_eq!(res.bdr, Ipv4Addr::new(10, 0, 0, 2));
        assert_eq!(res.state, InterfaceState::DrOther);
    }

    #[test]
    fn priority_zero_router_is_ineligible_and_drother_adjacencies() {
        let r1 = cand(1, 1, 0, 0, 0);
        let r2 = cand(2, 2, 1, 2, 0);
        let res = elect_dr_bdr(r1, &[r2], Ipv4Addr::UNSPECIFIED, Ipv4Addr::UNSPECIFIED);
        assert_eq!(res.dr, Ipv4Addr::new(10, 0, 0, 2));
        assert_eq!(res.bdr, Ipv4Addr::UNSPECIFIED);
        assert_eq!(res.state, InterfaceState::DrOther);

        // DROther forms adjacency with DR, not with another DROther.
        assert!(should_form_adjacency(
            NetworkType::Broadcast,
            InterfaceState::DrOther,
            res.dr,
            res.bdr,
            Ipv4Addr::new(10, 0, 0, 2)
        ));
        assert!(!should_form_adjacency(
            NetworkType::Broadcast,
            InterfaceState::DrOther,
            res.dr,
            res.bdr,
            Ipv4Addr::new(10, 0, 0, 9)
        ));
    }
}
