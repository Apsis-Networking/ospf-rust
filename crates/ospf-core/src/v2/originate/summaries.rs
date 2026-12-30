//! ABR network and ASBR summary origination.
use super::{
    AreaType, BTreeSet, EngineConfig, Ipv4Addr, LS_INFINITY, LS_TYPE_SUMMARY_ASBR,
    LS_TYPE_SUMMARY_NET, LsaBodyV2, LsaKeyV2, LsaV2, LsdbV2, OPT_E, SummaryLsaV2, active_areas,
    is_stub_area, next_seq_for,
};
/// Summary of an intra-area route or ASBR used by ABRs to originate Type-3/Type-4 Summary-LSAs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SummaryCandidate {
    /// Source area ID where this route was learned.
    pub source_area: Ipv4Addr,
    /// Network prefix (Type 3).
    pub network: Ipv4Addr,
    /// Network mask (Type 3).
    pub mask: Ipv4Addr,
    /// Cost to reach this prefix.
    pub metric: u32,
}

/// Summary of an ASBR reachable in `source_area` used to originate Type-4 ASBR-Summary-LSAs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AsbrCandidate {
    /// Source area ID where this ASBR is located.
    pub source_area: Ipv4Addr,
    /// ASBR Router ID.
    pub asbr_id: Ipv4Addr,
    /// Cost to reach this ASBR.
    pub metric: u32,
}

/// Originate ABR Type-3 (Network Summary) and Type-4 (ASBR Summary) LSAs into all
/// attached areas according to RFC 2328 §12.4.3 and §3.6 (stub areas & ranges).
pub fn originate_summary_lsas(
    config: &EngineConfig,
    summary_routes: &[SummaryCandidate],
    asbrs: &[AsbrCandidate],
    has_active_vlinks: bool,
    now_ms: u64,
    lsdb: &mut LsdbV2,
) -> Vec<(Option<Ipv4Addr>, LsaV2)> {
    let areas = active_areas(config, has_active_vlinks);
    if areas.len() <= 1 {
        return Vec::new();
    }

    let mut out = Vec::new();
    for &target_area in &areas {
        let (is_stub, no_summary, stub_default_cost) = match config.area_type(target_area) {
            AreaType::Stub {
                no_summary,
                default_cost,
            } => (true, no_summary, default_cost),
            _ => (false, false, 1),
        };
        let opts = if is_stub_area(config, target_area) {
            0
        } else {
            OPT_E
        };
        let mut desired_keys = BTreeSet::new();

        // RFC 2328 §12.4.3: Stub area ABR originates default Summary-LSA (0.0.0.0/0).
        if is_stub {
            let key = LsaKeyV2 {
                ls_type: LS_TYPE_SUMMARY_NET,
                link_state_id: Ipv4Addr::UNSPECIFIED,
                advertising_router: config.router_id,
            };
            desired_keys.insert(key);
            if let Some(lsa) = upsert_summary(
                lsdb,
                target_area,
                key,
                opts,
                Ipv4Addr::UNSPECIFIED,
                stub_default_cost,
                now_ms,
            ) {
                out.push((Some(target_area), lsa));
            }
        }

        // Originate Type-3 Summary-LSAs unless totally stubby (`no_summary`).
        if !no_summary {
            let aggregates = apply_area_ranges(config, summary_routes, target_area);
            for (net, mask, metric) in aggregates {
                if metric >= LS_INFINITY {
                    continue;
                }
                let key = LsaKeyV2 {
                    ls_type: LS_TYPE_SUMMARY_NET,
                    link_state_id: net,
                    advertising_router: config.router_id,
                };
                desired_keys.insert(key);
                if let Some(lsa) =
                    upsert_summary(lsdb, target_area, key, opts, mask, metric, now_ms)
                {
                    out.push((Some(target_area), lsa));
                }
            }
        }

        // Originate Type-4 ASBR-Summary-LSAs into non-stub areas (RFC 2328 §12.4.3).
        if !is_stub_area(config, target_area) {
            for asbr in asbrs {
                if is_stub_area(config, asbr.source_area)
                    || asbr.source_area == target_area
                    || asbr.asbr_id == config.router_id
                {
                    continue;
                }
                if asbr.metric >= LS_INFINITY {
                    continue;
                }
                let key = LsaKeyV2 {
                    ls_type: LS_TYPE_SUMMARY_ASBR,
                    link_state_id: asbr.asbr_id,
                    advertising_router: config.router_id,
                };
                desired_keys.insert(key);
                if let Some(lsa) =
                    upsert_asbr_summary(lsdb, target_area, key, opts, asbr.metric, now_ms)
                {
                    out.push((Some(target_area), lsa));
                }
            }
        }

        // Flush any previously self-originated Type-3/Type-4 Summary-LSAs no longer needed.
        let stale: Vec<LsaKeyV2> = lsdb
            .areas
            .get(&target_area)
            .into_iter()
            .flat_map(|db| db.keys())
            .filter(|k| {
                (k.ls_type == LS_TYPE_SUMMARY_NET || k.ls_type == LS_TYPE_SUMMARY_ASBR)
                    && k.advertising_router == config.router_id
                    && !desired_keys.contains(k)
            })
            .copied()
            .collect();
        for key in stale {
            if let Some(aged) = lsdb.premature_age(Some(target_area), &key) {
                out.push((Some(target_area), aged));
            }
        }
    }

    out
}

fn upsert_summary(
    lsdb: &mut LsdbV2,
    area_id: Ipv4Addr,
    key: LsaKeyV2,
    opts: u8,
    mask: Ipv4Addr,
    metric: u32,
    now_ms: u64,
) -> Option<LsaV2> {
    let body = LsaBodyV2::Summary(SummaryLsaV2 {
        network_mask: mask,
        metric: metric.min(LS_INFINITY),
    });
    if let Some(existing) = lsdb.get(area_id, &key)
        && existing.lsa.body == body
        && !existing.lsa.header.is_max_age()
    {
        return None;
    }
    let seq = next_seq_for(lsdb, area_id, &key);
    let lsa = LsaV2::new(
        0,
        opts,
        key.link_state_id,
        key.advertising_router,
        seq,
        body,
    );
    lsdb.install(area_id, lsa.clone(), now_ms);
    Some(lsa)
}

fn upsert_asbr_summary(
    lsdb: &mut LsdbV2,
    area_id: Ipv4Addr,
    key: LsaKeyV2,
    opts: u8,
    metric: u32,
    now_ms: u64,
) -> Option<LsaV2> {
    let clamped = metric.min(LS_INFINITY);
    if let Some(existing) = lsdb.get(area_id, &key)
        && let LsaBodyV2::Summary(s) = &existing.lsa.body
        && s.metric == clamped
        && !existing.lsa.header.is_max_age()
    {
        return None;
    }
    let seq = next_seq_for(lsdb, area_id, &key);
    let lsa = LsaV2::new_asbr_summary(
        0,
        opts,
        key.link_state_id,
        key.advertising_router,
        seq,
        clamped,
    );
    lsdb.install(area_id, lsa.clone(), now_ms);
    Some(lsa)
}

fn apply_area_ranges(
    config: &EngineConfig,
    summary_routes: &[SummaryCandidate],
    target_area: Ipv4Addr,
) -> Vec<(Ipv4Addr, Ipv4Addr, u32)> {
    let mut summaries = crate::ranges::Summaries::default();
    for cand in summary_routes {
        if cand.source_area != target_area
            && let Ok(net) = ipnet::Ipv4Net::with_netmask(cand.network, cand.mask)
        {
            summaries.add(config, cand.source_area, net.into(), cand.metric);
        }
    }
    summaries
        .finish()
        .into_iter()
        .filter_map(|(net, cost)| match net {
            ipnet::IpNet::V4(n) => Some((n.network(), n.netmask(), cost)),
            ipnet::IpNet::V6(_) => None,
        })
        .collect()
}
