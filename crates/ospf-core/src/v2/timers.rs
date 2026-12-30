//! Interface, neighbor, retransmission and LSDB timer processing.
use super::flooding::flood_scoped;
use super::{
    EngineConfig, InterfaceState, LsaKeyV2, NeighborState, NetworkType, OspfAction, V2Engine,
};
use std::{collections::BTreeSet, net::Ipv4Addr};

impl V2Engine {
    pub(crate) fn on_tick(
        &mut self,
        config: &EngineConfig,
        now_ms: u64,
        actions: &mut Vec<OspfAction>,
    ) -> bool {
        let mut topology_changed = self.lsdb.origin_due(now_ms);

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
            let Some(rt) = self.ifaces.get_mut(&iface.name) else {
                continue;
            };
            let regular = now_ms >= rt.next_hello_ms;
            let polling = iface.network_type == NetworkType::Nbma && now_ms >= rt.next_poll_ms;
            if polling {
                rt.next_poll_ms =
                    now_ms.saturating_add(u64::from(iface.poll_interval.max(1)) * 1000);
            }
            if regular {
                rt.next_hello_ms =
                    now_ms.saturating_add(u64::from(iface.hello_interval.max(1)) * 1000);
            }
            if regular || polling {
                self.emit_hello(config, iface, polling, regular, actions);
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

        for peer in self.neighbors.values_mut() {
            if peer.helper.release(now_ms, config.restart_helper_secs != 0)
                && peer.state != NeighborState::Full
            {
                topology_changed = true;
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

        // Summaries and translated externals are originated by the SPF pass.
        outcome.topology_changed
            || outcome.to_refresh.iter().any(|(_, key)| {
                matches!(
                    key.ls_type,
                    ospf_wire::LS_TYPE_SUMMARY_NET
                        | ospf_wire::LS_TYPE_SUMMARY_ASBR
                        | ospf_wire::LS_TYPE_AS_EXTERNAL
                )
            })
    }
}
