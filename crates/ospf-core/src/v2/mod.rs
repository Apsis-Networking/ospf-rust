//! OSPFv2 (RFC 2328) protocol engine coordinator.

pub mod flooding;
pub mod interface;
pub mod lsdb;
pub mod neighbor;
pub mod originate;
pub mod spf;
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
            .filter(|(_, n)| now_ms >= n.dead_at_ms)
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

    pub(crate) fn on_packet(
        &mut self,
        config: &EngineConfig,
        iface: &InterfaceConfig,
        meta: (Ipv4Addr, Ipv4Addr, Option<u8>),
        bytes: &[u8],
        now_ms: u64,
        actions: &mut Vec<OspfAction>,
    ) -> bool {
        let (src, dst, ttl) = meta;
        if !iface.up || iface.passive || iface.network_type == NetworkType::Loopback {
            return false;
        }
        // Check if this packet belongs to a configured virtual link (Area 0.0.0.0 arriving on transit area).
        if let Some(vl_idx) = self.match_virtual_link(iface.area, bytes) {
            let vl_iface = self.vlinks[vl_idx].as_interface_config();
            let vl_auth = self.vlinks[vl_idx].config.auth.to_wire();
            let Ok((pkt, crypto_seq)) = decode_authenticated(bytes, &vl_auth) else {
                return false;
            };
            let peer_rid = pkt.header.router_id;
            if peer_rid == config.router_id || !pkt.header.area_id.is_unspecified() {
                return false;
            }
            return self.dispatch_packet(
                config, &vl_iface, peer_rid, src, pkt, crypto_seq, now_ms, actions,
            );
        }

        // RFC 2328 §8.2: Non-virtual-link packets must have TTL == 1 (when provided),
        // on-link source on multi-access/P2MP subnets, and AllDRouters only when DR/Backup.
        if ttl.is_some_and(|t| t != 1) {
            return false;
        }
        if matches!(
            iface.network_type,
            NetworkType::Broadcast | NetworkType::Nbma | NetworkType::PointToMultipoint
        ) && let Some(v4) = iface.ipv4
            && v4.prefix_len() < 32
            && !v4.contains(&src)
        {
            return false;
        }
        if dst == ALL_DR_ROUTERS_V4
            && !self
                .ifaces
                .get(&iface.name)
                .is_some_and(InterfaceRuntime::is_dr_or_bdr)
        {
            return false;
        }

        let wire_auth = iface.auth.to_wire();
        let Ok((pkt, crypto_seq)) = decode_authenticated(bytes, &wire_auth) else {
            return false;
        };
        let peer_rid = pkt.header.router_id;
        if peer_rid == config.router_id || pkt.header.area_id != iface.area {
            return false;
        }
        self.dispatch_packet(
            config, iface, peer_rid, src, pkt, crypto_seq, now_ms, actions,
        )
    }

    fn match_virtual_link(&self, rx_area: Ipv4Addr, bytes: &[u8]) -> Option<usize> {
        if bytes.len() < 12 || rx_area.is_unspecified() {
            return None;
        }
        let pkt_rid = Ipv4Addr::new(bytes[4], bytes[5], bytes[6], bytes[7]);
        let pkt_area = Ipv4Addr::new(bytes[8], bytes[9], bytes[10], bytes[11]);
        if !pkt_area.is_unspecified() {
            return None;
        }
        self.vlinks.iter().position(|vl| {
            vl.state == InterfaceState::PointToPoint
                && vl.config.transit_area == rx_area
                && vl.config.neighbor_router_id == pkt_rid
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn dispatch_packet(
        &mut self,
        config: &EngineConfig,
        iface: &InterfaceConfig,
        peer_rid: Ipv4Addr,
        src: Ipv4Addr,
        pkt: OspfV2Packet,
        crypto_seq: Option<u32>,
        now_ms: u64,
        actions: &mut Vec<OspfAction>,
    ) -> bool {
        let nbr_key = (iface.name.clone(), peer_rid);
        if let Some(seq) = crypto_seq
            && let Some(nbr) = self.neighbors.get(&nbr_key)
            && let Some(last) = nbr.last_crypto_seq
            && seq < last
        {
            return false;
        }
        if let Some(seq) = crypto_seq
            && let Some(nbr) = self.neighbors.get_mut(&nbr_key)
        {
            nbr.last_crypto_seq = Some(seq);
        }

        match pkt.body {
            OspfV2Body::Hello(hello) => self.handle_hello(
                config, iface, peer_rid, src, &hello, crypto_seq, now_ms, actions,
            ),
            OspfV2Body::Dbd(dbd) => {
                self.handle_dbd(config, iface, peer_rid, src, &dbd, now_ms, actions)
            }
            OspfV2Body::Lsr(entries) => {
                self.handle_lsr(config, iface, peer_rid, src, &entries, now_ms, actions);
                false
            }
            OspfV2Body::Lsu(lsas) => {
                self.handle_lsu(config, iface, peer_rid, src, lsas, now_ms, actions)
            }
            OspfV2Body::LsAck(headers) => {
                self.handle_lsack(iface, peer_rid, &headers);
                false
            }
        }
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
        originate::sync_externals(
            config,
            now_ms,
            &mut self.lsdb,
            &mut summaries,
            Some(&spf_out),
        );
        if !summaries.is_empty() {
            self.flood_pairs(config, summaries, now_ms, actions);
        }

        spf_out.routes
    }

    pub(crate) fn emit_hello(
        &mut self,
        config: &EngineConfig,
        iface: &InterfaceConfig,
        actions: &mut Vec<OspfAction>,
    ) {
        if iface.name.starts_with(VLINK_IFACE_PREFIX) {
            if let Some(vl) = self.vlinks.iter_mut().find(|v| v.iface_name == iface.name) {
                vl.emit_hello(config.router_id, &self.neighbors, actions);
            }
            return;
        }
        let Some(ipv4) = iface.ipv4 else {
            return;
        };
        let (dr, bdr) = self
            .ifaces
            .get(&iface.name)
            .map_or((Ipv4Addr::UNSPECIFIED, Ipv4Addr::UNSPECIFIED), |rt| {
                (rt.dr, rt.bdr)
            });
        let neighbors: Vec<Ipv4Addr> = self
            .neighbors
            .iter()
            .filter(|((name, _), n)| name == &iface.name && n.state >= NeighborState::Init)
            .map(|((_, rid), _)| *rid)
            .collect();
        let pkt = OspfV2Packet {
            header: v2_header(config.router_id, iface.area),
            body: OspfV2Body::Hello(HelloV2 {
                network_mask: ipv4.netmask(),
                hello_interval: iface.hello_interval,
                options: area_options(config, iface.area),
                router_priority: iface.priority,
                dead_interval: iface.dead_interval,
                designated_router: dr,
                backup_designated_router: bdr,
                neighbors,
            }),
        };

        match iface.network_type {
            NetworkType::Nbma => {
                let mut targets: BTreeSet<Ipv4Addr> =
                    iface.static_neighbors.iter().copied().collect();
                for ((name, _), n) in &self.neighbors {
                    if name == &iface.name {
                        targets.insert(n.src_ip);
                    }
                }
                for dst in targets {
                    self.send_packet(iface, dst, &pkt, actions);
                }
            }
            NetworkType::PointToMultipoint if !iface.static_neighbors.is_empty() => {
                for &dst in &iface.static_neighbors {
                    self.send_packet(iface, dst, &pkt, actions);
                }
            }
            _ => self.send_packet(iface, ALL_SPF_ROUTERS_V4, &pkt, actions),
        }
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn handle_hello(
        &mut self,
        config: &EngineConfig,
        iface: &InterfaceConfig,
        peer_rid: Ipv4Addr,
        src: Ipv4Addr,
        hello: &HelloV2,
        crypto_seq: Option<u32>,
        now_ms: u64,
        actions: &mut Vec<OspfAction>,
    ) -> bool {
        if hello.hello_interval != iface.hello_interval
            || hello.dead_interval != iface.dead_interval
        {
            return false;
        }
        if matches!(
            iface.network_type,
            NetworkType::Broadcast | NetworkType::Nbma
        ) && let Some(v4) = iface.ipv4
            && hello.network_mask != v4.netmask()
        {
            return false;
        }
        let expected_e = area_options(config, iface.area) & (OPT_E | ospf_wire::OPT_NP);
        if (hello.options & (OPT_E | ospf_wire::OPT_NP)) != expected_e {
            return false;
        }

        let key = (iface.name.clone(), peer_rid);
        let dead_at = now_ms.saturating_add(u64::from(iface.dead_interval) * 1000);
        let two_way = hello.neighbors.contains(&config.router_id);
        let rxmt_ms = u64::from(iface.retransmit_interval).max(1) * 1000;
        let iface_opts = area_options(config, iface.area);

        let (prev_prio, prior_designated, prior_backup, prev_state) =
            self.neighbors.get(&key).map_or(
                (
                    hello.router_priority,
                    Ipv4Addr::UNSPECIFIED,
                    Ipv4Addr::UNSPECIFIED,
                    NeighborState::Down,
                ),
                |n| (n.priority, n.dr, n.bdr, n.state),
            );

        let rt = self.ifaces.entry(iface.name.clone()).or_default();
        let adj_ok = should_form_adjacency(iface.network_type, rt.state, rt.dr, rt.bdr, src);
        let iface_state = rt.state;

        let nbr = self
            .neighbors
            .entry(key.clone())
            .or_insert_with(|| NeighborV2::new(peer_rid, src, now_ms, iface.dead_interval));
        nbr.src_ip = src;
        nbr.dead_at_ms = dead_at;
        nbr.priority = hello.router_priority;
        nbr.dr = hello.designated_router;
        nbr.bdr = hello.backup_designated_router;
        nbr.options = hello.options;
        if let Some(seq) = crypto_seq {
            nbr.last_crypto_seq = Some(seq);
        }

        nbr.apply_event(
            NeighborEvent::HelloReceived,
            adj_ok,
            iface.mtu,
            iface_opts,
            rxmt_ms,
            now_ms,
            &[],
        );

        let mut topology_changed = false;
        if two_way {
            let eff = nbr.apply_event(
                NeighborEvent::TwoWayReceived,
                adj_ok,
                iface.mtu,
                iface_opts,
                rxmt_ms,
                now_ms,
                &[],
            );
            topology_changed |= eff.full_changed;
            if let Some(dbd) = eff.send_dbd {
                let pkt = OspfV2Packet {
                    header: v2_header(config.router_id, iface.area),
                    body: OspfV2Body::Dbd(dbd),
                };
                self.send_packet(iface, src, &pkt, actions);
            }
        } else {
            let eff = nbr.apply_event(
                NeighborEvent::OneWay,
                adj_ok,
                iface.mtu,
                iface_opts,
                rxmt_ms,
                now_ms,
                &[],
            );
            topology_changed |= eff.full_changed;
            self.emit_hello(config, iface, actions);
        }

        if matches!(
            iface.network_type,
            NetworkType::Broadcast | NetworkType::Nbma
        ) {
            let backup_seen = iface_state == InterfaceState::Waiting
                && ((hello.designated_router == src
                    && hello.backup_designated_router.is_unspecified())
                    || hello.backup_designated_router == src);
            let new_state = self
                .neighbors
                .get(&key)
                .map_or(NeighborState::Down, |n| n.state);
            let bidir_changed =
                (prev_state >= NeighborState::TwoWay) != (new_state >= NeighborState::TwoWay);
            let role_changed = prev_prio != hello.router_priority
                || prior_designated != hello.designated_router
                || prior_backup != hello.backup_designated_router;

            if (backup_seen
                || (iface_state > InterfaceState::Waiting && (bidir_changed || role_changed)))
                && self.run_dr_election(config, iface, now_ms, actions)
            {
                topology_changed = true;
            }
        }

        if topology_changed {
            self.originate_and_flood(config, now_ms, actions);
        }
        topology_changed
    }

    fn run_dr_election(
        &mut self,
        config: &EngineConfig,
        iface: &InterfaceConfig,
        now_ms: u64,
        actions: &mut Vec<OspfAction>,
    ) -> bool {
        let Some(local_v4) = iface.ipv4 else {
            return false;
        };
        let rt = self.ifaces.entry(iface.name.clone()).or_default();
        let prior_designated = rt.dr;
        let prior_backup = rt.bdr;
        let self_cand = ElectionCandidate {
            router_id: config.router_id,
            ip: local_v4.addr(),
            priority: iface.priority,
            declared_dr: rt.dr,
            declared_bdr: rt.bdr,
        };
        let nbr_cands: Vec<ElectionCandidate> = self
            .neighbors
            .iter()
            .filter(|((name, _), n)| name == &iface.name && n.state >= NeighborState::TwoWay)
            .map(|((_, _), n)| ElectionCandidate {
                router_id: n.router_id,
                ip: n.src_ip,
                priority: n.priority,
                declared_dr: n.dr,
                declared_bdr: n.bdr,
            })
            .collect();

        let res = elect_dr_bdr(self_cand, &nbr_cands, prior_designated, prior_backup);
        let was_dr_or_bdr = rt.is_dr_or_bdr();
        rt.dr = res.dr;
        rt.bdr = res.bdr;
        rt.state = res.state;
        rt.wait_timer_ms = None;
        let now_dr_or_bdr = rt.is_dr_or_bdr();
        if was_dr_or_bdr != now_dr_or_bdr {
            actions.push(OspfAction::SetAllDRoutersV2 {
                iface: iface.name.clone(),
                join: now_dr_or_bdr,
            });
        }

        let rxmt_ms = u64::from(iface.retransmit_interval).max(1) * 1000;
        let iface_opts = area_options(config, iface.area);
        let mut topology_changed = res.changed;
        let mut pending_dbds = Vec::new();

        for ((name, _), nbr) in &mut self.neighbors {
            if name != &iface.name || nbr.state < NeighborState::TwoWay {
                continue;
            }
            let adj_ok =
                should_form_adjacency(iface.network_type, res.state, res.dr, res.bdr, nbr.src_ip);
            let eff = nbr.apply_event(
                NeighborEvent::AdjOk,
                adj_ok,
                iface.mtu,
                iface_opts,
                rxmt_ms,
                now_ms,
                &[],
            );
            topology_changed |= eff.full_changed;
            if let Some(dbd) = eff.send_dbd {
                pending_dbds.push((nbr.src_ip, dbd));
            }
        }
        for (dst, dbd) in pending_dbds {
            let pkt = OspfV2Packet {
                header: v2_header(config.router_id, iface.area),
                body: OspfV2Body::Dbd(dbd),
            };
            self.send_packet(iface, dst, &pkt, actions);
        }
        topology_changed
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_dbd(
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
    fn handle_lsr(
        &mut self,
        config: &EngineConfig,
        iface: &InterfaceConfig,
        peer_rid: Ipv4Addr,
        src: Ipv4Addr,
        entries: &[LsrEntry],
        now_ms: u64,
        actions: &mut Vec<OspfAction>,
    ) {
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
                    if let Some(dbd) = eff.send_dbd {
                        let pkt = OspfV2Packet {
                            header: v2_header(config.router_id, iface.area),
                            body: OspfV2Body::Dbd(dbd),
                        };
                        self.send_packet(iface, src, &pkt, actions);
                    }
                }
                return;
            }
        }
        if !lsas.is_empty() {
            let lsu = OspfV2Packet {
                header: v2_header(config.router_id, iface.area),
                body: OspfV2Body::Lsu(lsas),
            };
            self.send_packet(iface, src, &lsu, actions);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_lsu(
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
        let outcome = process_received_lsas(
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
        if !outcome.self_conflicts.is_empty() {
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
        outcome.lsdb_changed
    }

    fn handle_lsack(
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
            if let Some((pending, _)) = nbr.ls_rxmt_list.get(&lsa_key)
                && pending.header.cmp_freshness(hdr) == Ordering::Equal
            {
                nbr.ls_rxmt_list.remove(&lsa_key);
            }
        }
    }

    fn process_retransmissions(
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

    fn flood_pairs(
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

    fn send_packet(
        &mut self,
        iface: &InterfaceConfig,
        dst: Ipv4Addr,
        pkt: &OspfV2Packet,
        actions: &mut Vec<OspfAction>,
    ) {
        if iface.name.starts_with(VLINK_IFACE_PREFIX) {
            if let Some(vl) = self.vlinks.iter_mut().find(|v| v.iface_name == iface.name)
                && let Some(phys) = vl.local_iface.clone()
            {
                let seq = vl.crypto_seq;
                vl.crypto_seq = vl.crypto_seq.wrapping_add(1);
                let bytes = encode_authenticated(pkt, &vl.config.auth.to_wire(), seq);
                actions.push(OspfAction::SendV2 {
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
            iface: iface.name.clone(),
            dst,
            bytes,
        });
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
