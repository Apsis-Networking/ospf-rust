//! OSPFv2 (RFC 2328) protocol engine module.

pub mod interface;
pub mod neighbor;
pub mod spf;

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

use ospf_wire::v2::{
    AsExternalLsaV2, HelloV2, LsaBodyV2, LsaHeaderV2, LsaKeyV2, LsaV2, LsrEntry, NetworkLsaV2,
    OspfV2Body, OspfV2Header, OspfV2Packet, RouterLinkType, RouterLinkV2, RouterLsaV2,
};
use ospf_wire::{
    ALL_DR_ROUTERS_V4, ALL_SPF_ROUTERS_V4, INITIAL_SEQUENCE_NUMBER, MAX_AGE, OPT_E,
    decode_authenticated, encode_authenticated,
};

use crate::events::OspfAction;
use crate::types::{
    AreaType, EngineConfig, InterfaceConfig, InterfaceState, LsdbEntrySnapshot, NeighborSnapshot,
    NeighborState, NetworkType, RouteEntry,
};
use crate::v2::interface::{
    ElectionCandidate, InterfaceRuntime, elect_dr_bdr, should_form_adjacency,
};
use crate::v2::neighbor::{NeighborEvent, NeighborV2};

/// Self-contained OSPFv2 protocol engine.
#[derive(Debug)]
pub(crate) struct V2Engine {
    pub(crate) ifaces: BTreeMap<String, InterfaceRuntime>,
    pub(crate) neighbors: BTreeMap<(String, Ipv4Addr), NeighborV2>,
    pub(crate) lsdb: BTreeMap<LsaKeyV2, LsaV2>,
    pub(crate) self_seq: i32,
}

impl V2Engine {
    pub(crate) fn new(config: &EngineConfig) -> Self {
        let mut ifaces = BTreeMap::new();
        for iface in &config.interfaces {
            ifaces.insert(iface.name.clone(), InterfaceRuntime::from_config(iface, 0));
        }
        let mut eng = Self {
            ifaces,
            neighbors: BTreeMap::new(),
            lsdb: BTreeMap::new(),
            self_seq: INITIAL_SEQUENCE_NUMBER,
        };
        let _ = eng.originate_self_lsas(config);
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
        for lsa in self.lsdb.values() {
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

    /// Return the current interface FSM state for `iface_name` (used in tests/diagnostics).
    #[must_use]
    pub(crate) fn interface_state(&self, iface_name: &str) -> Option<InterfaceState> {
        self.ifaces.get(iface_name).map(|rt| rt.state)
    }

    /// Return `(dr, bdr)` for `iface_name`.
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

        // 1. Check WaitTimer expirations (RFC 2328 §9.2)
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

        // 2. Send periodic Hellos (multicast on P2P/Broadcast/P2MP, unicast on NBMA)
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

        // 3. Expire dead neighbors (InactivityTimer) and trigger NeighborChange on multi-access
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

        // 4. Retransmit unacknowledged DBD, LSR, and LSU packets (RFC 2328 §10.8 / §13.6)
        self.process_retransmissions(config, now_ms, actions);

        if topology_changed {
            let lsas = self.originate_self_lsas(config);
            self.flood(config, &lsas, None, actions);
        }
        topology_changed
    }

    pub(crate) fn emit_hello(
        &mut self,
        config: &EngineConfig,
        iface: &InterfaceConfig,
        actions: &mut Vec<OspfAction>,
    ) {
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
                // RFC 2328 §9.5.1: Unicast Hellos to configured/known NBMA neighbors.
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
            _ => {
                self.send_packet(iface, ALL_SPF_ROUTERS_V4, &pkt, actions);
            }
        }
    }

    pub(crate) fn age_lsdb(&mut self, router_id: Ipv4Addr, elapsed_secs: u16) -> bool {
        let mut aged_out = false;
        self.lsdb.retain(|_, lsa| {
            lsa.header.ls_age = lsa.header.ls_age.saturating_add(elapsed_secs).min(MAX_AGE);
            if lsa.header.is_max_age() && lsa.header.advertising_router != router_id {
                aged_out = true;
                return false;
            }
            true
        });
        aged_out
    }

    pub(crate) fn on_link_up(&mut self, iface: &InterfaceConfig, now_ms: u64) {
        self.ifaces
            .entry(iface.name.clone())
            .or_default()
            .on_interface_up(iface, now_ms);
    }

    pub(crate) fn on_link_down(&mut self, iface_name: &str) {
        if let Some(rt) = self.ifaces.get_mut(iface_name) {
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
        self.neighbors
            .retain(|(iface, _), _| valid_ifaces.contains(iface));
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
        actions: &mut Vec<OspfAction>,
    ) {
        let lsas = self.originate_self_lsas(config);
        self.flood(config, &lsas, None, actions);
    }

    pub(crate) fn on_packet(
        &mut self,
        config: &EngineConfig,
        iface: &InterfaceConfig,
        src: Ipv4Addr,
        bytes: &[u8],
        now_ms: u64,
        actions: &mut Vec<OspfAction>,
    ) -> bool {
        if !iface.up || iface.passive || iface.network_type == NetworkType::Loopback {
            return false;
        }
        // RFC 2328 Appendix D: Authenticate and decode packet.
        let wire_auth = iface.auth.to_wire();
        let Ok((pkt, crypto_seq)) = decode_authenticated(bytes, &wire_auth) else {
            return false;
        };
        let peer_rid = pkt.header.router_id;
        if peer_rid == config.router_id || pkt.header.area_id != iface.area {
            return false;
        }

        // RFC 2328 §D.4.3: Replay protection for cryptographic authentication.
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

    pub(crate) fn compute_spf(&self, config: &EngineConfig) -> Vec<RouteEntry> {
        let mut peer_ips: BTreeMap<(String, Ipv4Addr), Ipv4Addr> = self
            .neighbors
            .iter()
            .filter(|(_, n)| n.state == NeighborState::Full)
            .map(|(k, n)| (k.clone(), n.src_ip))
            .collect();
        // On broadcast/NBMA, transit Network-LSAs use DR IP as link_id.
        for (if_name, rt) in &self.ifaces {
            if !rt.dr.is_unspecified() {
                peer_ips.insert((if_name.clone(), rt.dr), rt.dr);
            }
        }
        spf::compute_spf_v2(config.router_id, &self.lsdb, &config.interfaces, &peer_ips)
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
        // RFC 2328 §10.5: Validate Hello parameters (network mask on broadcast/NBMA,
        // HelloInterval, RouterDeadInterval, and E-bit matching area type).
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
        let expected_e = area_options(config, iface.area) & OPT_E;
        if (hello.options & OPT_E) != expected_e {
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

        // RFC 2328 §10.5: Trigger BackupSeen or NeighborChange on Broadcast/NBMA.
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
            let lsas = self.originate_self_lsas(config);
            self.flood(config, &lsas, None, actions);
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
        rt.dr = res.dr;
        rt.bdr = res.bdr;
        rt.state = res.state;
        rt.wait_timer_ms = None;

        // RFC 2328 §9.4 Step 7: Re-evaluate AdjOK? for all neighbors >= TwoWay.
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
        let summary_headers: Vec<LsaHeaderV2> = self.lsdb.values().map(|l| l.header).collect();
        let lsdb_ref = &self.lsdb;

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
            |k| lsdb_ref.get(k).map(|l| l.header),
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
            let lsas = self.originate_self_lsas(config);
            self.flood(config, &lsas, None, actions);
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
            if let Some(lsa) = self.lsdb.get(&lsa_key) {
                lsas.push(lsa.clone());
            } else {
                // RFC 2328 §10.7: Requested LSA not found -> BadLSReq event!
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
        let mut acks = Vec::new();
        let mut to_flood = Vec::new();
        let mut changed = false;

        for lsa in lsas {
            acks.push(lsa.header);
            let key = lsa.header.key();
            let is_newer = match self.lsdb.get(&key) {
                None => true,
                Some(existing) => lsa.header.cmp_freshness(&existing.header) == Ordering::Greater,
            };
            if is_newer {
                self.lsdb.insert(key, lsa.clone());
                to_flood.push(lsa);
                changed = true;
            }
            if let Some(nbr) = self.neighbors.get_mut(&(iface.name.clone(), peer_rid)) {
                nbr.ls_request_list.remove(&key);
            }
        }

        if !acks.is_empty() {
            let ack_pkt = OspfV2Packet {
                header: v2_header(config.router_id, iface.area),
                body: OspfV2Body::LsAck(acks),
            };
            self.send_packet(iface, src, &ack_pkt, actions);
        }

        if !to_flood.is_empty() {
            self.flood(config, &to_flood, Some((&iface.name, peer_rid)), actions);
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
            let self_lsas = self.originate_self_lsas(config);
            self.flood(config, &self_lsas, None, actions);
            return true;
        }
        changed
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
        let mut to_send: Vec<(String, Ipv4Addr, OspfV2Packet)> = Vec::new();
        for ((iface_name, _), nbr) in &mut self.neighbors {
            let Some(iface) = config.interfaces.iter().find(|i| &i.name == iface_name) else {
                continue;
            };
            let rxmt_ms = u64::from(iface.retransmit_interval).max(1) * 1000;

            // DBD retransmission (ExStart or Exchange as Master)
            if let Some(due) = nbr.dbd_rxmt_at_ms
                && now_ms >= due
                && (nbr.state == NeighborState::ExStart
                    || (nbr.state == NeighborState::Exchange && nbr.is_master))
                && let Some(dbd) = &nbr.last_tx_dbd
            {
                nbr.dbd_rxmt_at_ms = Some(now_ms.saturating_add(rxmt_ms));
                to_send.push((
                    iface_name.clone(),
                    nbr.src_ip,
                    OspfV2Packet {
                        header: v2_header(config.router_id, iface.area),
                        body: OspfV2Body::Dbd(dbd.clone()),
                    },
                ));
            }

            // LSR retransmission (Loading)
            if let Some(due) = nbr.lsr_rxmt_at_ms
                && now_ms >= due
                && nbr.state == NeighborState::Loading
                && !nbr.ls_request_list.is_empty()
            {
                nbr.lsr_rxmt_at_ms = Some(now_ms.saturating_add(rxmt_ms));
                to_send.push((
                    iface_name.clone(),
                    nbr.src_ip,
                    OspfV2Packet {
                        header: v2_header(config.router_id, iface.area),
                        body: OspfV2Body::Lsr(nbr.build_lsr_batch()),
                    },
                ));
            }

            // LSU retransmission
            let mut rxmt_lsas = Vec::new();
            for (lsa, due) in nbr.ls_rxmt_list.values_mut() {
                if now_ms >= *due {
                    *due = now_ms.saturating_add(rxmt_ms);
                    rxmt_lsas.push(lsa.clone());
                }
            }
            if !rxmt_lsas.is_empty() {
                to_send.push((
                    iface_name.clone(),
                    nbr.src_ip,
                    OspfV2Packet {
                        header: v2_header(config.router_id, iface.area),
                        body: OspfV2Body::Lsu(rxmt_lsas),
                    },
                ));
            }
        }

        for (iface_name, dst, pkt) in to_send {
            if let Some(iface) = config.interfaces.iter().find(|i| i.name == iface_name) {
                self.send_packet(iface, dst, &pkt, actions);
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    fn originate_self_lsas(&mut self, config: &EngineConfig) -> Vec<LsaV2> {
        self.self_seq = LsaV2::next_seq(self.self_seq);
        let seq = self.self_seq;
        let mut links = Vec::new();
        let mut generated = Vec::new();

        for iface in &config.interfaces {
            if !iface.up {
                continue;
            }
            let Some(ipv4) = iface.ipv4 else {
                continue;
            };
            let rt = self.ifaces.get(&iface.name);
            let state = rt.map_or(InterfaceState::Down, |r| r.state);

            // RFC 2328 §12.4.1.1: Loopback or passive -> host/stub link.
            if iface.network_type == NetworkType::Loopback || state == InterfaceState::Loopback {
                links.push(RouterLinkV2 {
                    link_id: ipv4.addr(),
                    link_data: Ipv4Addr::BROADCAST,
                    link_type: RouterLinkType::Stub,
                    metric: 0,
                });
                continue;
            }

            match iface.network_type {
                NetworkType::Broadcast | NetworkType::Nbma => {
                    let dr_ip = rt.map_or(Ipv4Addr::UNSPECIFIED, |r| r.dr);
                    let full_nbrs: Vec<Ipv4Addr> = self
                        .neighbors
                        .iter()
                        .filter(|((n, _), nbr)| {
                            n == &iface.name && nbr.state == NeighborState::Full
                        })
                        .map(|((_, rid), _)| *rid)
                        .collect();
                    let dr_is_full = state == InterfaceState::Dr
                        || self.neighbors.iter().any(|((n, _), nbr)| {
                            n == &iface.name
                                && nbr.src_ip == dr_ip
                                && nbr.state == NeighborState::Full
                        });
                    if !dr_ip.is_unspecified() && dr_is_full && !full_nbrs.is_empty() {
                        // Transit link to DR
                        links.push(RouterLinkV2 {
                            link_id: dr_ip,
                            link_data: ipv4.addr(),
                            link_type: RouterLinkType::Transit,
                            metric: iface.cost,
                        });
                        // RFC 2328 §12.4.2: DR originates Network-LSA (Type 2)
                        if state == InterfaceState::Dr {
                            let mut attached = vec![config.router_id];
                            attached.extend(full_nbrs);
                            let net_lsa = LsaV2::new(
                                0,
                                area_options(config, iface.area),
                                ipv4.addr(),
                                config.router_id,
                                seq,
                                LsaBodyV2::Network(NetworkLsaV2 {
                                    network_mask: ipv4.netmask(),
                                    attached_routers: attached,
                                }),
                            );
                            self.lsdb.insert(net_lsa.header.key(), net_lsa.clone());
                            generated.push(net_lsa);
                        }
                    } else {
                        links.push(RouterLinkV2 {
                            link_id: ipv4.network(),
                            link_data: ipv4.netmask(),
                            link_type: RouterLinkType::Stub,
                            metric: if iface.passive { 0 } else { iface.cost },
                        });
                    }
                }
                NetworkType::PointToMultipoint => {
                    links.push(RouterLinkV2 {
                        link_id: ipv4.addr(),
                        link_data: Ipv4Addr::BROADCAST,
                        link_type: RouterLinkType::Stub,
                        metric: 0,
                    });
                    for ((name, rid), nbr) in &self.neighbors {
                        if name == &iface.name && nbr.state == NeighborState::Full {
                            links.push(RouterLinkV2 {
                                link_id: *rid,
                                link_data: ipv4.addr(),
                                link_type: RouterLinkType::PointToPoint,
                                metric: iface.cost,
                            });
                        }
                    }
                }
                NetworkType::PointToPoint | NetworkType::Loopback => {
                    for ((name, rid), nbr) in &self.neighbors {
                        if name == &iface.name && nbr.state == NeighborState::Full {
                            links.push(RouterLinkV2 {
                                link_id: *rid,
                                link_data: ipv4.addr(),
                                link_type: RouterLinkType::PointToPoint,
                                metric: iface.cost,
                            });
                        }
                    }
                    links.push(RouterLinkV2 {
                        link_id: ipv4.network(),
                        link_data: ipv4.netmask(),
                        link_type: RouterLinkType::Stub,
                        metric: if iface.passive { 0 } else { iface.cost },
                    });
                }
            }
        }

        let router_lsa = LsaV2::new(
            0,
            area_options(config, config.area),
            config.router_id,
            config.router_id,
            seq,
            LsaBodyV2::Router(RouterLsaV2 {
                flags: if config.redistribute_connected {
                    0x02
                } else {
                    0
                },
                links,
            }),
        );
        self.lsdb
            .insert(router_lsa.header.key(), router_lsa.clone());
        generated.push(router_lsa);

        if config.redistribute_connected {
            for net in &config.connected_v4 {
                let ext = LsaV2::new(
                    0,
                    OPT_E,
                    net.network(),
                    config.router_id,
                    seq,
                    LsaBodyV2::AsExternal(AsExternalLsaV2 {
                        network_mask: net.netmask(),
                        external_type2: config.external_metric_type != 1,
                        metric: config.external_metric,
                        forwarding_address: Ipv4Addr::UNSPECIFIED,
                        external_route_tag: 0,
                    }),
                );
                self.lsdb.insert(ext.header.key(), ext.clone());
                generated.push(ext);
            }
        }
        generated
    }

    fn flood(
        &mut self,
        config: &EngineConfig,
        lsas: &[LsaV2],
        exclude: Option<(&str, Ipv4Addr)>,
        actions: &mut Vec<OspfAction>,
    ) {
        if lsas.is_empty() {
            return;
        }
        let targets: Vec<(String, Ipv4Addr, Ipv4Addr)> = self
            .neighbors
            .iter()
            .filter(|((iface_name, rid), nbr)| {
                nbr.state >= NeighborState::Exchange
                    && !exclude.is_some_and(|(ex_if, ex_rid)| ex_if == iface_name && ex_rid == *rid)
            })
            .map(|((iface_name, rid), nbr)| (iface_name.clone(), *rid, nbr.src_ip))
            .collect();

        for (iface_name, _rid, dst_ip) in targets {
            let Some(iface) = config.interfaces.iter().find(|i| i.name == iface_name) else {
                continue;
            };
            let rt_state = self
                .ifaces
                .get(&iface_name)
                .map_or(InterfaceState::Down, |r| r.state);
            let dst = match iface.network_type {
                NetworkType::Broadcast if rt_state == InterfaceState::DrOther => ALL_DR_ROUTERS_V4,
                _ => dst_ip,
            };
            let pkt = OspfV2Packet {
                header: v2_header(config.router_id, iface.area),
                body: OspfV2Body::Lsu(lsas.to_vec()),
            };
            self.send_packet(iface, dst, &pkt, actions);
        }
    }

    fn send_packet(
        &mut self,
        iface: &InterfaceConfig,
        dst: Ipv4Addr,
        pkt: &OspfV2Packet,
        actions: &mut Vec<OspfAction>,
    ) {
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
    let is_stub = config
        .areas
        .iter()
        .find(|a| a.id == area_id)
        .is_some_and(|a| matches!(a.area_type, AreaType::Stub { .. }));
    if is_stub { 0 } else { OPT_E }
}

const fn v2_header(router_id: Ipv4Addr, area: Ipv4Addr) -> OspfV2Header {
    OspfV2Header {
        router_id,
        area_id: area,
        au_type: 0,
        authentication: [0; 8],
    }
}
