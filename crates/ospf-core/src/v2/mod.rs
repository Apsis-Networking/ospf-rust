//! OSPFv2 (RFC 2328) protocol engine coordinator.
pub(crate) mod restart;

mod exchange;
mod external;
pub mod flooding;
mod hello;
pub mod interface;
pub mod lsdb;
pub mod neighbor;
pub mod originate;
mod receive;
pub mod spf;
mod transmit;
pub mod virtual_link;

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

use ospf_wire::v2::{
    HelloV2, LsaHeaderV2, LsaKeyV2, LsaV2, LsrEntry, OspfV2Body, OspfV2Header, OspfV2Packet,
};
use ospf_wire::{
    ALL_DR_ROUTERS_V4, ALL_SPF_ROUTERS_V4, LS_TYPE_AS_EXTERNAL, OPT_E, decode_authenticated,
    encode_authenticated,
};

use crate::events::OspfAction;
use crate::types::{
    EngineConfig, InterfaceConfig, InterfaceState, LsdbEntrySnapshot, NeighborSnapshot,
    NeighborState, NetworkType, RouteEntry,
};
use crate::v2::flooding::{flood_scoped, is_stub_area, process_received_lsas};
use crate::v2::interface::{
    ElectionCandidate, InterfaceRuntime, elect_dr_bdr, should_form_adjacency,
};
use crate::v2::lsdb::LsdbV2;
use crate::v2::neighbor::{NeighborEvent, NeighborV2};
use crate::v2::originate::{originate_base_lsas, originate_summary_lsas};
use crate::v2::virtual_link::{
    VLINK_IFACE_PREFIX, VirtualLinkRuntime, collect_active_vlinks, sync_virtual_links,
};

/// Self-contained OSPFv2 protocol engine.
#[derive(Debug)]
pub(crate) struct V2Engine {
    pub(crate) grace_acks: BTreeMap<(String, Ipv4Addr), LsaHeaderV2>,
    pub(crate) recovering: bool,
    pub(crate) translators: crate::nssa::Election,
    pub(crate) ifaces: BTreeMap<String, InterfaceRuntime>,
    pub(crate) vlinks: Vec<VirtualLinkRuntime>,
    pub(crate) neighbors: BTreeMap<(String, Ipv4Addr), NeighborV2>,
    pub(crate) lsdb: LsdbV2,
}

impl V2Engine {
    pub(crate) fn new(config: &EngineConfig) -> Self {
        let mut ifaces = BTreeMap::new();
        for iface in &config.interfaces {
            ifaces.insert(iface.name.clone(), InterfaceRuntime::from_config(iface, 0));
        }
        let mut vlinks = Vec::new();
        let mut neighbors = BTreeMap::new();
        sync_virtual_links(config, &mut vlinks, &mut neighbors);
        let mut eng = Self {
            grace_acks: BTreeMap::new(),
            recovering: false,
            translators: crate::nssa::Election::default(),
            ifaces,
            vlinks,
            neighbors,
            lsdb: LsdbV2::default(),
        };
        let _ = originate_base_lsas(config, &eng.ifaces, &eng.neighbors, &[], 0, &mut eng.lsdb);
        eng
    }

    pub(crate) fn collect_snapshots(
        &self,
        now_ms: u64,
        neighbors: &mut Vec<NeighborSnapshot>,
        lsdb: &mut Vec<LsdbEntrySnapshot>,
    ) {
        for ((iface, _), n) in &self.neighbors {
            neighbors.push(NeighborSnapshot {
                family: "ipv4".to_string(),
                interface: iface.clone(),
                router_id: n.router_id,
                address: IpAddr::V4(n.src_ip),
                state: n.state,
                dead_remaining_ms: n.dead_at_ms.saturating_sub(now_ms),
            });
        }
        for lsa in self.lsdb.iter_all() {
            lsdb.push(LsdbEntrySnapshot {
                family: "ipv4".to_string(),
                ls_type: u16::from(lsa.header.ls_type),
                link_state_id: lsa.header.link_state_id.to_string(),
                advertising_router: lsa.header.advertising_router,
                sequence_number: lsa.header.ls_sequence_number,
                age: lsa.header.ls_age,
                checksum: lsa.header.ls_checksum,
            });
        }
    }

    #[must_use]
    pub(crate) fn interface_state(&self, iface_name: &str) -> Option<InterfaceState> {
        self.ifaces.get(iface_name).map(|rt| rt.state)
    }

    #[must_use]
    pub(crate) fn interface_dr_bdr(&self, iface_name: &str) -> Option<(Ipv4Addr, Ipv4Addr)> {
        self.ifaces.get(iface_name).map(|rt| (rt.dr, rt.bdr))
    }

    /// Advance OSPFv2 timers: `WaitTimer`, Hello, NBMA Poll, `DeadTimer`, and DBD/LSR/LSU rxmt.
    pub(crate) fn on_tick(
        &mut self,
        config: &EngineConfig,
        now_ms: u64,
        actions: &mut Vec<OspfAction>,
    ) -> bool {
        let mut topology_changed = false;

        for iface in &config.interfaces {
            if !iface.up || iface.passive {
                continue;
            }
            let wait_expired = self.ifaces.get(&iface.name).is_some_and(|rt| {
                rt.state == InterfaceState::Waiting
                    && rt.wait_timer_ms.is_some_and(|due| now_ms >= due)
            });
            if wait_expired && self.run_dr_election(config, iface, now_ms, actions) {
                topology_changed = true;
            }
        }

        for iface in &config.interfaces {
            if !iface.up || iface.passive || iface.network_type == NetworkType::Loopback {
                continue;
            }
            let due = self
                .ifaces
                .get(&iface.name)
                .map_or(0, |rt| rt.next_hello_ms);
            if now_ms >= due {
                self.emit_hello(config, iface, actions);
                let interval_ms = u64::from(iface.hello_interval).max(1) * 1000;
                if let Some(rt) = self.ifaces.get_mut(&iface.name) {
                    rt.next_hello_ms = now_ms.saturating_add(interval_ms);
                }
            }
        }

        // Send periodic Hellos on active virtual links (RFC 2328 §15).
        for vl in &mut self.vlinks {
            if vl.state == InterfaceState::PointToPoint && now_ms >= vl.next_hello_ms {
                vl.emit_hello(config.router_id, &self.neighbors, actions);
                let interval_ms = u64::from(vl.config.hello_interval).max(1) * 1000;
                vl.next_hello_ms = now_ms.saturating_add(interval_ms);
            }
        }

        let expired: Vec<(String, Ipv4Addr)> = self
            .neighbors
            .iter()
            .filter(|(_, n)| {
                (config.restart_helper_secs == 0 || !n.helper.active(now_ms))
                    && now_ms >= n.dead_at_ms
            })
            .map(|(k, _)| k.clone())
            .collect();
        let mut affected_ifaces = BTreeSet::new();
        for key in expired {
            if let Some(n) = self.neighbors.remove(&key) {
                if n.state == NeighborState::Full {
                    topology_changed = true;
                }
                affected_ifaces.insert(key.0);
            }
        }
        for if_name in affected_ifaces {
            if let Some(iface) = config.interfaces.iter().find(|i| i.name == if_name)
                && matches!(
                    iface.network_type,
                    NetworkType::Broadcast | NetworkType::Nbma
                )
                && self.run_dr_election(config, iface, now_ms, actions)
            {
                topology_changed = true;
            }
        }

        self.process_retransmissions(config, now_ms, actions);

        if topology_changed {
            self.originate_and_flood(config, now_ms, actions);
        }
        topology_changed
    }

    /// Age the LSDB by `elapsed_secs`, refresh self-originated LSAs at `LSRefreshTime`,
    /// flood newly `MaxAge` LSAs, and flush safe `MaxAge` entries (RFC 2328 §14).
    pub(crate) fn age_lsdb(
        &mut self,
        config: &EngineConfig,
        elapsed_secs: u16,
        now_ms: u64,
        actions: &mut Vec<OspfAction>,
    ) -> bool {
        let has_exch_or_load = self
            .neighbors
            .values()
            .any(|n| matches!(n.state, NeighborState::Exchange | NeighborState::Loading));
        let rxmt_keys: BTreeSet<LsaKeyV2> = self
            .neighbors
            .values()
            .flat_map(|n| n.ls_rxmt_list.keys().copied())
            .collect();
        let outcome =
            self.lsdb
                .age_and_maintain(config.router_id, elapsed_secs, has_exch_or_load, |k| {
                    rxmt_keys.contains(k)
                });

        // Refresh self-originated LSAs hitting LSRefreshTime (1800s)
        if !outcome.to_refresh.is_empty() {
            self.originate_and_flood(config, now_ms, actions);
        }

        // Flood LSAs that just reached MaxAge (3600s)
        for (scope_area, lsa) in outcome.newly_max_age {
            flood_scoped(
                config,
                scope_area,
                &[lsa],
                None,
                now_ms,
                &mut self.ifaces,
                &mut self.vlinks,
                &mut self.neighbors,
                actions,
            );
        }

        outcome.topology_changed
    }

    pub(crate) fn on_link_up(&mut self, iface: &InterfaceConfig, now_ms: u64) {
        self.ifaces
            .entry(iface.name.clone())
            .or_default()
            .on_interface_up(iface, now_ms);
    }

    pub(crate) fn on_link_down(&mut self, iface_name: &str, actions: &mut Vec<OspfAction>) {
        if let Some(rt) = self.ifaces.get_mut(iface_name) {
            if rt.is_dr_or_bdr() {
                actions.push(OspfAction::SetAllDRoutersV2 {
                    iface: iface_name.to_string(),
                    join: false,
                });
            }
            rt.on_interface_down();
        }
        self.neighbors.retain(|(i, _), _| i != iface_name);
    }

    pub(crate) fn on_config_updated(&mut self, config: &EngineConfig, now_ms: u64) {
        let valid_ifaces: BTreeSet<String> = config
            .interfaces
            .iter()
            .filter(|i| i.up && !i.passive)
            .map(|i| i.name.clone())
            .collect();
        self.neighbors.retain(|(iface, _), _| {
            valid_ifaces.contains(iface) || iface.starts_with(VLINK_IFACE_PREFIX)
        });
        sync_virtual_links(config, &mut self.vlinks, &mut self.neighbors);
        self.ifaces
            .retain(|name, _| config.interfaces.iter().any(|i| &i.name == name));
        for iface in &config.interfaces {
            self.ifaces
                .entry(iface.name.clone())
                .or_insert_with(|| InterfaceRuntime::from_config(iface, now_ms));
        }
    }

    pub(crate) fn refresh_and_flood(
        &mut self,
        config: &EngineConfig,
        now_ms: u64,
        actions: &mut Vec<OspfAction>,
    ) {
        self.originate_and_flood(config, now_ms, actions);
    }

    pub(crate) fn compute_spf(
        &mut self,
        config: &EngineConfig,
        now_ms: u64,
        actions: &mut Vec<OspfAction>,
    ) -> Vec<RouteEntry> {
        let mut peer_ips: BTreeMap<(String, Ipv4Addr), Ipv4Addr> = self
            .neighbors
            .iter()
            .filter(|(_, n)| n.state == NeighborState::Full)
            .map(|(k, n)| (k.clone(), n.src_ip))
            .collect();
        for (if_name, rt) in &self.ifaces {
            if !rt.dr.is_unspecified() {
                peer_ips.insert((if_name.clone(), rt.dr), rt.dr);
            }
        }
        for vl in &self.vlinks {
            if let (Some(local_if), Some(peer_ip)) = (&vl.local_iface, vl.peer_ip) {
                peer_ips.insert((local_if.clone(), vl.config.neighbor_router_id), peer_ip);
            }
        }

        let (active_vlinks, transit_areas) = collect_active_vlinks(&self.vlinks, &self.neighbors);
        let spf_out = spf::compute_full_spf_v2(config, &self.lsdb, &peer_ips, &transit_areas);

        // Update virtual links from transit-area SPF reachability (RFC 2328 §15).
        let mut vlink_changed = false;
        for vl in &mut self.vlinks {
            if vl.update_from_spf(&spf_out.vlink_endpoints, now_ms) {
                vlink_changed = true;
                if vl.state == InterfaceState::Down {
                    self.neighbors.retain(|(name, _), _| name != &vl.iface_name);
                }
            }
        }
        if vlink_changed {
            self.originate_and_flood(config, now_ms, actions);
        }

        // Originate ABR Type-3 & Type-4 Summary-LSAs (RFC 2328 §12.4.3).
        let mut summaries = originate_summary_lsas(
            config,
            &spf_out.summary_candidates,
            &spf_out.asbr_candidates,
            !active_vlinks.is_empty(),
            now_ms,
            &mut self.lsdb,
        );
        let transit = spf_out
            .asbr_candidates
            .iter()
            .filter(|r| config.area_type(r.source_area) == crate::AreaType::Normal)
            .map(|r| r.asbr_id)
            .collect();
        self.translators
            .elect(config, now_ms, spf_out.borders.iter().copied(), &transit);
        external::sync_externals(
            config,
            now_ms,
            &mut self.lsdb,
            &mut summaries,
            Some((&spf_out, &self.translators)),
        );
        if !summaries.is_empty() {
            self.flood_pairs(config, summaries, now_ms, actions);
        }

        spf_out.routes
    }
}

fn area_options(config: &EngineConfig, area_id: Ipv4Addr) -> u8 {
    if config.area_type(area_id) == crate::AreaType::Nssa {
        ospf_wire::OPT_NP
    } else if is_stub_area(config, area_id) {
        0
    } else {
        OPT_E
    }
}

const fn v2_header(router_id: Ipv4Addr, area: Ipv4Addr) -> OspfV2Header {
    OspfV2Header {
        router_id,
        area_id: area,
        au_type: 0,
        authentication: [0; 8],
    }
}
