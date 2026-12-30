//! RFC 2328 §16 Full OSPFv2 routing table calculation:
//! - §16.1 Intra-area Dijkstra per area (P2P, Transit, Stub, Virtual)
//! - §16.2 Inter-area Type-3 and Type-4 Summary-LSAs
//! - §16.3 Transit area Summary-LSA optimization
//! - §16.4 AS-External Type-5 LSAs with forwarding-address lookup, Type-1/Type-2
//!   tie-breaking, and §16.4.1 RFC 1583 compatibility.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};
use std::net::{IpAddr, Ipv4Addr};

use ipnet::{IpNet, Ipv4Net};
use ospf_wire::v2::{LsaBodyV2, LsaKeyV2, LsaV2, RouterLinkType};
use ospf_wire::{
    LS_INFINITY, LS_TYPE_SUMMARY_ASBR, LS_TYPE_SUMMARY_NET, ROUTER_FLAG_B, ROUTER_FLAG_E,
};

use crate::rib::{ipv4_net_from_mask, relax_vertex};
use crate::types::{EngineConfig, InterfaceConfig, Nexthop, RouteEntry};
use crate::v2::lsdb::LsdbV2;
use crate::v2::originate::{AsbrCandidate, SummaryCandidate, active_areas};

mod external;
mod inter;
mod intra;
#[cfg(test)]
mod tests;
use external::process_external_lsas;
use inter::{process_area_summaries, process_transit_summaries};
use intra::run_area_dijkstra;
/// RFC 2328 §11 route path type ordered from most preferred to least preferred.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum PathType {
    IntraArea = 0,
    InterArea = 1,
    ExternalType1 = 2,
    ExternalType2 = 3,
}

#[derive(Debug, Clone)]
struct RouteRecord {
    path_type: PathType,
    area_id: Ipv4Addr,
    cost: u32,
    type2_cost: u32,
    nexthops: BTreeSet<Nexthop>,
}

#[derive(Debug, Clone)]
struct RouterPath {
    area_id: Ipv4Addr,
    is_intra: bool,
    cost: u32,
    nexthops: BTreeSet<Nexthop>,
}

/// Transit-area reachability info for a virtual link endpoint (RFC 2328 §15).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct VlinkEndpointInfo {
    /// Outgoing physical interface name toward the virtual neighbor.
    pub local_iface: String,
    /// Local IPv4 address on `local_iface`.
    pub local_ip: Ipv4Addr,
    /// Remote ABR's IPv4 address inside the transit area.
    pub peer_ip: Ipv4Addr,
    /// Transit-area next hop to the remote endpoint.
    #[serde(default)]
    pub gateway: Option<Ipv4Addr>,
    /// Intra-area OSPF cost across the transit area.
    pub cost: u16,
}

/// Complete output of RFC 2328 §16 OSPFv2 SPF calculation.
#[derive(Debug, Default)]
pub struct SpfV2Output {
    /// Reachable ABRs for NSSA translator election.
    pub(crate) borders: Vec<(Ipv4Addr, Ipv4Addr, u8)>,
    /// Final sorted IPv4 routing table entries.
    pub routes: Vec<RouteEntry>,
    /// Intra-area & inter-area routes eligible for ABR Type-3 Summary origination.
    pub summary_candidates: Vec<SummaryCandidate>,
    /// Reachable ASBRs eligible for ABR Type-4 ASBR-Summary origination.
    pub asbr_candidates: Vec<AsbrCandidate>,
    /// Discovered virtual link endpoints keyed by `(transit_area, neighbor_router_id)`.
    pub vlink_endpoints: BTreeMap<(Ipv4Addr, Ipv4Addr), VlinkEndpointInfo>,
}

/// Compute the full RFC 2328 §16 OSPFv2 routing table across all areas and AS-External LSAs.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn compute_full_spf_v2(
    config: &EngineConfig,
    lsdb: &LsdbV2,
    peer_ips: &BTreeMap<(String, Ipv4Addr), Ipv4Addr>,
    transit_areas_with_vlinks: &BTreeSet<Ipv4Addr>,
) -> SpfV2Output {
    let areas = active_areas(config, !transit_areas_with_vlinks.is_empty());
    let local_prefixes: BTreeSet<Ipv4Net> = config
        .interfaces
        .iter()
        .filter(|i| i.up)
        .filter_map(|i| i.ipv4.as_ref().map(Ipv4Net::trunc))
        .collect();

    let mut net_table: BTreeMap<Ipv4Net, RouteRecord> = BTreeMap::new();
    let mut borders = Vec::new();
    let mut border_routers: BTreeMap<(Ipv4Addr, Ipv4Addr), RouterPath> = BTreeMap::new();
    let mut asbr_table: BTreeMap<Ipv4Addr, Vec<RouterPath>> = BTreeMap::new();
    let mut summary_candidates: Vec<SummaryCandidate> = Vec::new();
    let mut asbr_candidates: Vec<AsbrCandidate> = Vec::new();
    let mut vlink_endpoints: BTreeMap<(Ipv4Addr, Ipv4Addr), VlinkEndpointInfo> = BTreeMap::new();

    // Also include local interface subnets as ABR summary candidates for their own area.
    for iface in &config.interfaces {
        if iface.up
            && let Some(v4) = iface.ipv4
        {
            let trunc = v4.trunc();
            summary_candidates.push(SummaryCandidate {
                source_area: iface.area,
                network: trunc.network(),
                mask: trunc.netmask(),
                metric: if iface.passive {
                    0
                } else {
                    u32::from(iface.cost)
                },
            });
        }
    }

    // Step 1: RFC 2328 §16.1 Intra-area SPF for every attached area.
    for &area_id in &areas {
        let Some(area_db) = lsdb.areas.get(&area_id) else {
            continue;
        };
        let area_res = run_area_dijkstra(
            config.router_id,
            area_id,
            area_db,
            &config.interfaces,
            peer_ips,
        );

        for (net, cost, hops) in area_res.networks {
            summary_candidates.push(SummaryCandidate {
                source_area: area_id,
                network: net.network(),
                mask: net.netmask(),
                metric: cost,
            });
            if !local_prefixes.contains(&net) {
                insert_net_route(
                    &mut net_table,
                    net,
                    RouteRecord {
                        path_type: PathType::IntraArea,
                        area_id,
                        cost,
                        type2_cost: 0,
                        nexthops: hops,
                    },
                );
            }
        }

        for r in area_res.routers {
            if (r.flags & ROUTER_FLAG_B) != 0 {
                borders.push((area_id, r.router_id, r.flags));
                border_routers.insert(
                    (area_id, r.router_id),
                    RouterPath {
                        area_id,
                        is_intra: true,
                        cost: r.cost,
                        nexthops: r.nexthops.clone(),
                    },
                );
            }
            if (r.flags & ROUTER_FLAG_E) != 0 {
                asbr_candidates.push(AsbrCandidate {
                    source_area: area_id,
                    asbr_id: r.router_id,
                    metric: r.cost,
                });
                asbr_table.entry(r.router_id).or_default().push(RouterPath {
                    area_id,
                    is_intra: true,
                    cost: r.cost,
                    nexthops: r.nexthops.clone(),
                });
            }
            // Virtual link endpoint discovery in non-backbone transit areas (RFC 2328 §15).
            if !area_id.is_unspecified()
                && let Some(remote_ip) = r.remote_ip
                && let Some(first_hop) = r.nexthops.iter().next()
                && let Some(local_iface) = config
                    .interfaces
                    .iter()
                    .find(|i| i.name == first_hop.interface && i.up)
                && let Some(local_v4) = local_iface.ipv4
            {
                vlink_endpoints.insert(
                    (area_id, r.router_id),
                    VlinkEndpointInfo {
                        local_iface: local_iface.name.clone(),
                        local_ip: local_v4.addr(),
                        peer_ip: remote_ip,
                        gateway: match first_hop.gateway {
                            Some(std::net::IpAddr::V4(ip)) => Some(ip),
                            _ => None,
                        },
                        cost: u16::try_from(r.cost).unwrap_or(u16::MAX),
                    },
                );
            }
        }
    }

    // Step 2: RFC 2328 §16.2 Inter-area routes (Type 3 & Type 4 Summary-LSAs).
    let has_active_backbone = areas.contains(&Ipv4Addr::UNSPECIFIED)
        && border_routers.keys().any(|(aid, _)| aid.is_unspecified());
    let summary_areas: Vec<Ipv4Addr> = if areas.len() > 1 && has_active_backbone {
        vec![Ipv4Addr::UNSPECIFIED]
    } else {
        areas.iter().copied().collect()
    };

    for area_id in summary_areas {
        process_area_summaries(
            config.router_id,
            area_id,
            lsdb,
            &border_routers,
            &local_prefixes,
            &mut net_table,
            &mut asbr_table,
            &mut summary_candidates,
            &mut asbr_candidates,
        );
    }

    // Step 3: RFC 2328 §16.3 Examine transit-area Summary-LSAs for shorter paths.
    for &transit_area in transit_areas_with_vlinks {
        process_transit_summaries(
            config.router_id,
            transit_area,
            lsdb,
            &border_routers,
            &mut net_table,
            &mut asbr_table,
        );
    }

    // Step 4: RFC 2328 §16.4 AS-External routes (Type 5).
    process_external_lsas(config, lsdb, &local_prefixes, &asbr_table, &mut net_table);

    let routes = net_table
        .into_iter()
        .map(|(prefix, rec)| RouteEntry {
            prefix: IpNet::V4(prefix),
            nexthops: rec.nexthops.into_iter().collect(),
            metric: if rec.path_type == PathType::ExternalType2 {
                rec.type2_cost
            } else {
                rec.cost
            },
        })
        .collect();

    SpfV2Output {
        borders,
        routes,
        summary_candidates,
        asbr_candidates,
        vlink_endpoints,
    }
}

/// Insert or merge a route candidate obeying RFC 2328 §11/§16 precedence rules.
fn insert_net_route(
    table: &mut BTreeMap<Ipv4Net, RouteRecord>,
    prefix: Ipv4Net,
    cand: RouteRecord,
) -> bool {
    match table.get_mut(&prefix) {
        None => {
            table.insert(prefix, cand);
            true
        }
        Some(existing) => {
            let cmp = cmp_route_preference(&cand, existing);
            match cmp {
                std::cmp::Ordering::Less => {
                    *existing = cand;
                    true
                }
                std::cmp::Ordering::Equal => {
                    existing.nexthops.extend(cand.nexthops);
                    true
                }
                std::cmp::Ordering::Greater => false,
            }
        }
    }
}

/// Compare two route candidates; `Ordering::Less` means `a` is strictly preferred over `b`.
fn cmp_route_preference(a: &RouteRecord, b: &RouteRecord) -> std::cmp::Ordering {
    match a.path_type.cmp(&b.path_type) {
        std::cmp::Ordering::Equal => {}
        ord => return ord,
    }
    if a.path_type == PathType::ExternalType2 {
        match a.type2_cost.cmp(&b.type2_cost) {
            std::cmp::Ordering::Equal => a.cost.cmp(&b.cost),
            ord => ord,
        }
    } else {
        a.cost.cmp(&b.cost)
    }
}

/// Single-area convenience wrapper preserved for backward compatibility.
#[must_use]
pub fn compute_spf_v2(
    self_router_id: Ipv4Addr,
    lsdb_map: &BTreeMap<LsaKeyV2, LsaV2>,
    interfaces: &[InterfaceConfig],
    peer_ips: &BTreeMap<(String, Ipv4Addr), Ipv4Addr>,
) -> Vec<RouteEntry> {
    let mut lsdb = LsdbV2::default();
    let area = interfaces.first().map_or(Ipv4Addr::UNSPECIFIED, |i| i.area);
    for lsa in lsdb_map.values() {
        lsdb.install(area, lsa.clone(), 0);
    }
    let cfg = EngineConfig {
        router_id: self_router_id,
        area,
        interfaces: interfaces.to_vec(),
        ..EngineConfig::default()
    };
    compute_full_spf_v2(&cfg, &lsdb, peer_ips, &BTreeSet::new()).routes
}
