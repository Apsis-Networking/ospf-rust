//! Hello negotiation and election events.
use super::{
    ALL_SPF_ROUTERS_V4, BTreeSet, ElectionCandidate, EngineConfig, HelloV2, InterfaceConfig,
    InterfaceState, Ipv4Addr, NeighborEvent, NeighborState, NeighborV2, NetworkType, OPT_E,
    OspfAction, OspfV2Body, OspfV2Packet, V2Engine, area_options, elect_dr_bdr,
    should_form_adjacency, v2_header,
};
impl V2Engine {
    pub(crate) fn emit_hello(
        &mut self,
        config: &EngineConfig,
        iface: &InterfaceConfig,
        polling: bool,
        regular: bool,
        actions: &mut Vec<OspfAction>,
    ) {
        if self.vlinks.iter().any(|vl| vl.iface_name == iface.name) {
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
                let active: BTreeSet<_> = self
                    .neighbors
                    .iter()
                    .filter(|((name, _), _)| name == &iface.name)
                    .map(|(_, n)| n.src_ip)
                    .collect();
                let mut targets = BTreeSet::new();
                if polling {
                    targets.extend(
                        iface
                            .static_neighbors
                            .iter()
                            .filter(|ip| !active.contains(*ip))
                            .copied(),
                    );
                }
                if regular {
                    targets.extend(active);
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
    pub(super) fn handle_hello(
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
        if !crate::limits::admit(
            self.neighbors.len(),
            self.neighbors.contains_key(&key),
            crate::limits::NEIGHBORS,
        ) {
            return false;
        }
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
        if config.restart_helper_secs != 0
            && nbr.helper.active(now_ms)
            && !two_way
            && nbr.src_ip == src
        {
            if nbr.state == NeighborState::Full {
                nbr.clear_lists();
                nbr.state = NeighborState::Init;
            }
            nbr.dead_at_ms = dead_at;
            self.emit_hello(config, iface, false, true, actions);
            return false;
        }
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
            self.emit_hello(config, iface, false, true, actions);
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

    pub(super) fn run_dr_election(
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
}
