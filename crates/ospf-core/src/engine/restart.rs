//! Planned graceful restart. Only local LSAs are checkpointed. Remote
//! advertisements must be learned again over each restored adjacency.
use super::OspfEngine;
use crate::{NeighborSnapshot, NeighborState, OspfAction, RouteEntry, v2, v3};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr};

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub(crate) struct Grace {
    pub(crate) router: Ipv4Addr,
    pub(crate) period: u32,
    pub(crate) sequence: i32,
    pub(crate) age: u16,
}

#[derive(Debug, Serialize, Deserialize)]
pub(super) struct Recovery {
    peers: Vec<NeighborSnapshot>,
    grace: Grace,
    deadline: u64,
    pub(super) rejoin: bool,
}

/// Forwarding state and local protocol data for one planned restart.
#[derive(Debug, Serialize, Deserialize)]
pub struct RestartState {
    v2: v2::restart::Local,
    v3: v3::restart::Local,
    routes: Vec<RouteEntry>,
    recovery: Recovery,
}
impl RestartState {
    /// Router that owns this checkpoint.
    #[must_use]
    pub const fn router_id(&self) -> Ipv4Addr {
        self.recovery.grace.router
    }
}

impl OspfEngine {
    fn send_grace(&mut self, peers: &[NeighborSnapshot], grace: Grace, out: &mut Vec<OspfAction>) {
        for peer in peers {
            if grace.age != 0 && grace.age != ospf_wire::MAX_AGE {
                let key = (peer.interface.clone(), peer.router_id);
                if !match peer.address {
                    IpAddr::V4(_) => self.v2.grace_acks.contains_key(&key),
                    IpAddr::V6(_) => self.v3.grace_acks.contains_key(&key),
                } {
                    continue;
                }
            }
            let virtual_iface = self
                .v2
                .vlinks
                .iter()
                .find(|v| v.iface_name == peer.interface)
                .map(crate::v2::virtual_link::VirtualLinkRuntime::as_interface_config);
            let Some(iface) = self
                .config
                .interfaces
                .iter()
                .find(|i| i.name == peer.interface && i.up)
                .or(virtual_iface.as_ref())
            else {
                continue;
            };
            match peer.address {
                IpAddr::V4(dst) => self.v2.grace(iface, peer.router_id, dst, grace, out),
                IpAddr::V6(dst) => self.v3.grace(peer.router_id, iface, dst, grace, out),
            }
        }
    }

    /// Request helper service before stopping. Keep the forwarding plane intact
    /// only after successfully saving the returned state.
    pub fn prepare_restart(&mut self, period: u32) -> Option<(RestartState, Vec<OspfAction>)> {
        if self.recovery.is_some() || !(1..=120).contains(&period) {
            return None;
        }
        let peers: Vec<_> = self
            .snapshot(0)
            .neighbors
            .into_iter()
            .filter(|n| n.state == NeighborState::Full)
            .collect();
        if peers.is_empty() {
            return None;
        }
        let router = self.config.router_id;
        self.grace_sequence = ospf_wire::v2::LsaV2::next_seq(self.grace_sequence);
        let grace = Grace {
            router,
            period,
            sequence: self.grace_sequence,
            age: 0,
        };
        let mut out = Vec::new();
        self.v2.grace_acks.clear();
        self.v3.grace_acks.clear();
        self.send_grace(&peers, grace, &mut out);
        if out.len() != peers.len() {
            return None;
        }
        Some((
            RestartState {
                v2: self.v2.save(router),
                v3: self.v3.save(router),
                routes: self.installed_rib.clone(),
                recovery: Recovery {
                    peers,
                    grace,
                    deadline: 0,
                    rejoin: true,
                },
            },
            out,
        ))
    }

    /// Retransmit outstanding requests or flush all requests with MaxAge on cancellation.
    pub fn retry_grace(&mut self, state: &RestartState, age: u16) -> Vec<OspfAction> {
        let mut out = Vec::new();
        let mut grace = state.recovery.grace;
        grace.age = age;
        self.send_grace(&state.recovery.peers, grace, &mut out);
        out
    }

    /// Finalize local LSAs and transmit counters only after all peers acknowledge.
    pub fn restart_acknowledged(&self, state: &mut RestartState) -> bool {
        if state.recovery.grace.sequence != self.grace_sequence
            || !self.v2.grace_acks.is_empty()
            || !self.v3.grace_acks.is_empty()
            || self.installed_rib != state.routes
            || !self.adjacencies_ready(&state.recovery)
        {
            return false;
        }
        state.v2 = self.v2.save(self.config.router_id);
        state.v3 = self.v3.save(self.config.router_id);
        true
    }

    /// Restore the local database on a fresh engine with a deadline in event time.
    /// The caller must verify the router ID and namespace before resuming.
    ///
    /// # Errors
    /// Returns an error if checkpointed LSAs cannot be decoded.
    pub fn resume(
        &mut self,
        mut state: RestartState,
        deadline_ms: u64,
    ) -> Result<(), ospf_wire::WireError> {
        self.v2.restore(state.v2)?;
        self.v3.restore(state.v3)?;
        self.installed_rib = state.routes;
        self.grace_sequence = state.recovery.grace.sequence;
        state.recovery.deadline = deadline_ms;
        self.recovery = Some(state.recovery);
        Ok(())
    }

    /// Whether the engine is still preserving the previous forwarding table.
    #[must_use]
    pub const fn recovering(&self) -> bool {
        self.recovery.is_some()
    }

    fn adjacencies_ready(&self, state: &Recovery) -> bool {
        state.peers.iter().all(|peer| match peer.address {
            IpAddr::V4(src) => self
                .v2
                .neighbors
                .get(&(peer.interface.clone(), peer.router_id))
                .is_some_and(|n| n.state == NeighborState::Full && n.src_ip == src),
            IpAddr::V6(src) => self.v3.full(&peer.interface, peer.router_id, src),
        })
    }
    pub(super) fn poll_restart(&mut self, now: u64, cancel: bool, out: &mut Vec<OspfAction>) {
        let Some(state) = self.recovery.as_ref() else {
            return;
        };
        let ready = self.adjacencies_ready(state);
        if !cancel && !ready && now < state.deadline {
            return;
        }
        if let Some(mut state) = self.recovery.take() {
            self.v2.recovering = false;
            self.v3.recovering = false;
            state.grace.age = ospf_wire::MAX_AGE;
            self.send_grace(&state.peers, state.grace, out);
            self.v2.refresh_and_flood(&self.config, now, out);
            self.v3.refresh_and_flood(&self.config, out);
            self.run_spf(now, out);
        }
    }
}
