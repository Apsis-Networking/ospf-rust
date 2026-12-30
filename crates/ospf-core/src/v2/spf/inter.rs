//! Inter-area routes and transit area shortcuts.
use super::{
    AsbrCandidate, BTreeMap, BTreeSet, Ipv4Addr, Ipv4Net, LS_INFINITY, LS_TYPE_SUMMARY_ASBR,
    LS_TYPE_SUMMARY_NET, LsaBodyV2, LsdbV2, PathType, RouteRecord, RouterPath, SummaryCandidate,
    insert_net_route, ipv4_net_from_mask,
};
#[allow(clippy::too_many_arguments)]
pub(super) fn process_area_summaries(
    self_router_id: Ipv4Addr,
    area_id: Ipv4Addr,
    lsdb: &LsdbV2,
    border_routers: &BTreeMap<(Ipv4Addr, Ipv4Addr), RouterPath>,
    local_prefixes: &BTreeSet<Ipv4Net>,
    net_table: &mut BTreeMap<Ipv4Net, RouteRecord>,
    asbr_table: &mut BTreeMap<Ipv4Addr, Vec<RouterPath>>,
    summary_candidates: &mut Vec<SummaryCandidate>,
    asbr_candidates: &mut Vec<AsbrCandidate>,
) {
    let Some(area_db) = lsdb.areas.get(&area_id) else {
        return;
    };
    for entry in area_db.values() {
        let lsa = &entry.lsa;
        if lsa.header.is_max_age() || lsa.header.advertising_router == self_router_id {
            continue;
        }
        let LsaBodyV2::Summary(sum) = &lsa.body else {
            continue;
        };
        if sum.metric >= LS_INFINITY {
            continue;
        }
        let Some(abr) = border_routers.get(&(area_id, lsa.header.advertising_router)) else {
            continue;
        };
        let total = abr.cost.saturating_add(sum.metric);

        if lsa.header.ls_type == LS_TYPE_SUMMARY_NET {
            let Some(net) = ipv4_net_from_mask(lsa.header.link_state_id, sum.network_mask) else {
                continue;
            };
            if local_prefixes.contains(&net) {
                continue;
            }
            let installed = insert_net_route(
                net_table,
                net,
                RouteRecord {
                    path_type: PathType::InterArea,
                    area_id,
                    cost: total,
                    type2_cost: 0,
                    nexthops: abr.nexthops.clone(),
                },
            );
            // Backbone inter-area routes are re-summarized into attached non-backbone areas.
            if installed && area_id.is_unspecified() {
                summary_candidates.push(SummaryCandidate {
                    source_area: area_id,
                    network: net.network(),
                    mask: net.netmask(),
                    metric: total,
                });
            }
        } else if lsa.header.ls_type == LS_TYPE_SUMMARY_ASBR {
            let asbr_id = lsa.header.link_state_id;
            asbr_table.entry(asbr_id).or_default().push(RouterPath {
                area_id,
                is_intra: false,
                cost: total,
                nexthops: abr.nexthops.clone(),
            });
            if area_id.is_unspecified() {
                asbr_candidates.push(AsbrCandidate {
                    source_area: area_id,
                    asbr_id,
                    metric: total,
                });
            }
        }
    }
}

pub(super) fn process_transit_summaries(
    self_router_id: Ipv4Addr,
    transit_area: Ipv4Addr,
    lsdb: &LsdbV2,
    border_routers: &BTreeMap<(Ipv4Addr, Ipv4Addr), RouterPath>,
    net_table: &mut BTreeMap<Ipv4Net, RouteRecord>,
    asbr_table: &mut BTreeMap<Ipv4Addr, Vec<RouterPath>>,
) {
    let Some(area_db) = lsdb.areas.get(&transit_area) else {
        return;
    };
    for entry in area_db.values() {
        let lsa = &entry.lsa;
        if lsa.header.is_max_age() || lsa.header.advertising_router == self_router_id {
            continue;
        }
        let LsaBodyV2::Summary(sum) = &lsa.body else {
            continue;
        };
        if sum.metric >= LS_INFINITY {
            continue;
        }
        let Some(abr) = border_routers.get(&(transit_area, lsa.header.advertising_router)) else {
            continue;
        };
        let total = abr.cost.saturating_add(sum.metric);

        if lsa.header.ls_type == LS_TYPE_SUMMARY_NET
            && let Some(net) = ipv4_net_from_mask(lsa.header.link_state_id, sum.network_mask)
            && let Some(existing) = net_table.get_mut(&net)
            && existing.path_type == PathType::InterArea
            && existing.area_id.is_unspecified()
        {
            if total < existing.cost {
                existing.cost = total;
                existing.nexthops.clone_from(&abr.nexthops);
            } else if total == existing.cost {
                existing.nexthops.extend(abr.nexthops.iter().cloned());
            }
        } else if lsa.header.ls_type == LS_TYPE_SUMMARY_ASBR {
            let asbr_id = lsa.header.link_state_id;
            asbr_table.entry(asbr_id).or_default().push(RouterPath {
                area_id: transit_area,
                is_intra: false,
                cost: total,
                nexthops: abr.nexthops.clone(),
            });
        }
    }
}
