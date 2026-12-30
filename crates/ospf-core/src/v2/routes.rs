//! SPF results drive virtual links and border advertisements.
use super::{
    EngineConfig, InterfaceState, NeighborState, OspfAction, V2Engine, external,
    originate::originate_summary_lsas, spf, virtual_link::collect_active_vlinks,
};
use crate::RouteEntry;
use std::{collections::BTreeMap, net::Ipv4Addr};

impl V2Engine {
    pub(crate) fn compute_spf(
        &mut self,
        config: &EngineConfig,
        now_ms: u64,
        actions: &mut Vec<OspfAction>,
    ) -> Vec<RouteEntry> {
        let calculate = |engine: &Self| {
            let mut peer_ips: BTreeMap<(String, Ipv4Addr), Ipv4Addr> = engine
                .neighbors
                .iter()
                .filter(|(_, n)| n.state == NeighborState::Full)
                .map(|(k, n)| (k.clone(), n.src_ip))
                .collect();
            for vl in &engine.vlinks {
                if let (Some(local_if), Some(peer_ip)) =
                    (&vl.local_iface, vl.gateway.or(vl.peer_ip))
                {
                    peer_ips.insert((local_if.clone(), vl.config.neighbor_router_id), peer_ip);
                }
            }

            let (_, transit_areas) = collect_active_vlinks(&engine.vlinks, &engine.neighbors);
            spf::compute_full_spf_v2(config, &engine.lsdb, &peer_ips, &transit_areas)
        };
        let mut spf_out = calculate(self);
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
            spf_out = calculate(self);
        }

        // Originate ABR Type-3 & Type-4 Summary-LSAs (RFC 2328 §12.4.3).
        let (active_vlinks, _) = collect_active_vlinks(&self.vlinks, &self.neighbors);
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
