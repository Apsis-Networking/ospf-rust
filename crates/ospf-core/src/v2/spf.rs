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

/// Vertex in the OSPFv2 SPF graph (router or transit network).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum VertexV2 {
    Router(Ipv4Addr),
    Network(Ipv4Addr),
}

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

struct ReachableRouter {
    router_id: Ipv4Addr,
    cost: u32,
    nexthops: BTreeSet<Nexthop>,
    flags: u8,
    remote_ip: Option<Ipv4Addr>,
}

struct AreaSpfResult {
    networks: Vec<(Ipv4Net, u32, BTreeSet<Nexthop>)>,
    routers: Vec<ReachableRouter>,
}

#[allow(clippy::too_many_lines)]
fn run_area_dijkstra(
    self_router_id: Ipv4Addr,
    area_id: Ipv4Addr,
    area_db: &BTreeMap<LsaKeyV2, crate::v2::lsdb::LsdbEntry>,
    interfaces: &[InterfaceConfig],
    peer_ips: &BTreeMap<(String, Ipv4Addr), Ipv4Addr>,
) -> AreaSpfResult {
    let mut dist: BTreeMap<VertexV2, u32> = BTreeMap::new();
    let mut first_hops: BTreeMap<VertexV2, BTreeSet<Nexthop>> = BTreeMap::new();
    let mut heap: BinaryHeap<Reverse<(u32, VertexV2)>> = BinaryHeap::new();

    let root = VertexV2::Router(self_router_id);
    dist.insert(root, 0);
    heap.push(Reverse((0, root)));

    let mut router_lsas: BTreeMap<Ipv4Addr, &LsaV2> = BTreeMap::new();
    let mut network_lsas: BTreeMap<Ipv4Addr, &LsaV2> = BTreeMap::new();
    for entry in area_db.values() {
        let lsa = &entry.lsa;
        if lsa.header.is_max_age() {
            continue;
        }
        match &lsa.body {
            LsaBodyV2::Router(_) => {
                router_lsas.insert(lsa.header.advertising_router, lsa);
            }
            LsaBodyV2::Network(_) => {
                network_lsas.insert(lsa.header.link_state_id, lsa);
            }
            _ => {}
        }
    }

    while let Some(Reverse((cost, u))) = heap.pop() {
        if dist.get(&u).is_some_and(|&best| cost > best) {
            continue;
        }
        let u_hops = first_hops.get(&u).cloned().unwrap_or_default();
        match u {
            VertexV2::Router(rid) => {
                let Some(lsa) = router_lsas.get(&rid) else {
                    continue;
                };
                let LsaBodyV2::Router(rlsa) = &lsa.body else {
                    continue;
                };
                for link in &rlsa.links {
                    let target = match link.link_type {
                        RouterLinkType::PointToPoint | RouterLinkType::Virtual => {
                            VertexV2::Router(link.link_id)
                        }
                        RouterLinkType::Transit => VertexV2::Network(link.link_id),
                        RouterLinkType::Stub => continue,
                    };
                    if !has_back_link_v2(rid, link.link_type, target, &router_lsas, &network_lsas) {
                        continue;
                    }
                    let next_cost = cost.saturating_add(u32::from(link.metric));
                    let hops = if u == root {
                        resolve_root_hop_v2(
                            area_id,
                            link.link_type,
                            link.link_id,
                            link.link_data,
                            interfaces,
                            peer_ips,
                        )
                    } else {
                        u_hops.clone()
                    };
                    if hops.is_empty() {
                        continue;
                    }
                    relax_vertex(
                        target,
                        next_cost,
                        hops,
                        &mut dist,
                        &mut first_hops,
                        &mut heap,
                    );
                }
            }
            VertexV2::Network(dr_ip) => {
                let Some(lsa) = network_lsas.get(&dr_ip) else {
                    continue;
                };
                let LsaBodyV2::Network(nlsa) = &lsa.body else {
                    continue;
                };
                for &attached in &nlsa.attached_routers {
                    let target = VertexV2::Router(attached);
                    if !has_back_link_v2_from_net(dr_ip, attached, &router_lsas) {
                        continue;
                    }
                    if u_hops.is_empty() {
                        continue;
                    }
                    relax_vertex(
                        target,
                        cost,
                        u_hops.clone(),
                        &mut dist,
                        &mut first_hops,
                        &mut heap,
                    );
                }
            }
        }
    }

    let mut networks = Vec::new();
    let mut routers = Vec::new();

    for (&rid, lsa) in &router_lsas {
        if rid == self_router_id {
            continue;
        }
        let Some(&router_cost) = dist.get(&VertexV2::Router(rid)) else {
            continue;
        };
        let Some(hops) = first_hops.get(&VertexV2::Router(rid)) else {
            continue;
        };
        if let LsaBodyV2::Router(rlsa) = &lsa.body {
            let remote_ip = rlsa.links.iter().find_map(|l| match l.link_type {
                RouterLinkType::PointToPoint | RouterLinkType::Transit
                    if !l.link_data.is_unspecified() =>
                {
                    Some(l.link_data)
                }
                _ => None,
            });
            routers.push(ReachableRouter {
                router_id: rid,
                cost: router_cost,
                nexthops: hops.clone(),
                flags: rlsa.flags,
                remote_ip,
            });
            for link in &rlsa.links {
                if link.link_type == RouterLinkType::Stub
                    && let Some(net) = ipv4_net_from_mask(link.link_id, link.link_data)
                {
                    let total = router_cost.saturating_add(u32::from(link.metric));
                    networks.push((net, total, hops.clone()));
                }
            }
        }
    }

    for (&dr_ip, lsa) in &network_lsas {
        let Some(&net_cost) = dist.get(&VertexV2::Network(dr_ip)) else {
            continue;
        };
        let Some(hops) = first_hops.get(&VertexV2::Network(dr_ip)) else {
            continue;
        };
        if let LsaBodyV2::Network(nlsa) = &lsa.body
            && let Some(net) = ipv4_net_from_mask(dr_ip, nlsa.network_mask)
        {
            networks.push((net, net_cost, hops.clone()));
        }
    }

    AreaSpfResult { networks, routers }
}

#[allow(clippy::too_many_arguments)]
fn process_area_summaries(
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

fn process_transit_summaries(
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

fn process_external_lsas(
    config: &EngineConfig,
    lsdb: &LsdbV2,
    local_prefixes: &BTreeSet<Ipv4Net>,
    asbr_table: &BTreeMap<Ipv4Addr, Vec<RouterPath>>,
    net_table: &mut BTreeMap<Ipv4Net, RouteRecord>,
) {
    // Snapshot intra/inter-area routes for forwarding-address longest-prefix match.
    let internal_routes: Vec<(Ipv4Net, RouteRecord)> = net_table
        .iter()
        .filter(|(_, r)| matches!(r.path_type, PathType::IntraArea | PathType::InterArea))
        .map(|(k, v)| (*k, v.clone()))
        .collect();

    for (scope, entry) in lsdb.as_external.values().map(|e| (None, e)).chain(
        lsdb.areas
            .iter()
            .filter(|(area, _)| config.area_type(**area) == crate::AreaType::Nssa)
            .flat_map(|(area, db)| {
                db.values()
                    .filter(|e| e.lsa.header.ls_type == 7)
                    .map(move |e| (Some(*area), e))
            }),
    ) {
        let lsa = &entry.lsa;
        if lsa.header.is_max_age() || lsa.header.advertising_router == config.router_id {
            continue;
        }
        let LsaBodyV2::AsExternal(ext) = &lsa.body else {
            continue;
        };
        if ext.metric >= LS_INFINITY {
            continue;
        }
        let Some(net) = ipv4_net_from_mask(lsa.header.link_state_id, ext.network_mask) else {
            continue;
        };
        if local_prefixes.contains(&net) {
            continue;
        }

        // RFC 2328 §16.4: Resolve forwarding address (if non-zero) or ASBR.
        let resolved = if ext.forwarding_address.is_unspecified() {
            select_best_asbr_path(
                asbr_table.get(&lsa.header.advertising_router),
                config.rfc1583_compatibility,
            )
        } else {
            resolve_forwarding_address(ext.forwarding_address, &config.interfaces, &internal_routes)
        };

        let Some((base_cost, area_id, hops)) = resolved else {
            continue;
        };

        if scope.is_some_and(|id| id != area_id) {
            continue;
        }
        let rec = if ext.external_type2 {
            RouteRecord {
                path_type: PathType::ExternalType2,
                area_id,
                cost: base_cost,
                type2_cost: ext.metric,
                nexthops: hops,
            }
        } else {
            RouteRecord {
                path_type: PathType::ExternalType1,
                area_id,
                cost: base_cost.saturating_add(ext.metric),
                type2_cost: 0,
                nexthops: hops,
            }
        };
        insert_net_route(net_table, net, rec);
    }
}

fn resolve_forwarding_address(
    fa: Ipv4Addr,
    interfaces: &[InterfaceConfig],
    internal_routes: &[(Ipv4Net, RouteRecord)],
) -> Option<(u32, Ipv4Addr, BTreeSet<Nexthop>)> {
    // Check directly connected interfaces first (cost 0, direct gateway = fa).
    for iface in interfaces {
        if iface.up
            && let Some(v4) = iface.ipv4
            && v4.contains(&fa)
        {
            let mut hops = BTreeSet::new();
            hops.insert(Nexthop {
                interface: iface.name.clone(),
                gateway: Some(IpAddr::V4(fa)),
            });
            return Some((0, iface.area, hops));
        }
    }
    // Longest-prefix match in intra/inter-area routing table.
    internal_routes
        .iter()
        .filter(|(prefix, _)| prefix.contains(&fa))
        .max_by_key(|(prefix, _)| prefix.prefix_len())
        .map(|(_, rec)| (rec.cost, rec.area_id, rec.nexthops.clone()))
}

fn select_best_asbr_path(
    paths: Option<&Vec<RouterPath>>,
    rfc1583_compat: bool,
) -> Option<(u32, Ipv4Addr, BTreeSet<Nexthop>)> {
    let paths = paths?;
    if paths.is_empty() {
        return None;
    }
    let key_fn = |p: &RouterPath| -> (u8, u32, Reverse<Ipv4Addr>) {
        // RFC 2328 §16.4.1: Prefer intra-area path through non-backbone area unless RFC 1583 mode.
        let pref = u8::from(!(rfc1583_compat || (p.is_intra && !p.area_id.is_unspecified())));
        (pref, p.cost, Reverse(p.area_id))
    };
    let best_key = paths.iter().map(key_fn).min()?;
    let mut merged_hops = BTreeSet::new();
    let mut best_cost = 0;
    let mut best_area = Ipv4Addr::UNSPECIFIED;
    for p in paths {
        if key_fn(p) == best_key {
            best_cost = p.cost;
            best_area = p.area_id;
            merged_hops.extend(p.nexthops.iter().cloned());
        }
    }
    Some((best_cost, best_area, merged_hops))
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

fn has_back_link_v2(
    src_router: Ipv4Addr,
    link_type: RouterLinkType,
    target: VertexV2,
    router_lsas: &BTreeMap<Ipv4Addr, &LsaV2>,
    network_lsas: &BTreeMap<Ipv4Addr, &LsaV2>,
) -> bool {
    match target {
        VertexV2::Router(nbr_rid) => router_lsas.get(&nbr_rid).is_some_and(|lsa| {
            matches!(&lsa.body, LsaBodyV2::Router(r) if r.links.iter().any(|l| {
                l.link_type == link_type && l.link_id == src_router
            }))
        }),
        VertexV2::Network(dr_ip) => network_lsas.get(&dr_ip).is_some_and(|lsa| {
            matches!(&lsa.body, LsaBodyV2::Network(n) if n.attached_routers.contains(&src_router))
        }),
    }
}

fn has_back_link_v2_from_net(
    dr_ip: Ipv4Addr,
    attached_router: Ipv4Addr,
    router_lsas: &BTreeMap<Ipv4Addr, &LsaV2>,
) -> bool {
    router_lsas.get(&attached_router).is_some_and(|lsa| {
        matches!(&lsa.body, LsaBodyV2::Router(r) if r.links.iter().any(|l| {
            l.link_type == RouterLinkType::Transit && l.link_id == dr_ip
        }))
    })
}

fn resolve_root_hop_v2(
    area_id: Ipv4Addr,
    link_type: RouterLinkType,
    link_id: Ipv4Addr,
    link_data: Ipv4Addr,
    interfaces: &[InterfaceConfig],
    peer_ips: &BTreeMap<(String, Ipv4Addr), Ipv4Addr>,
) -> BTreeSet<Nexthop> {
    let mut hops = BTreeSet::new();
    for iface in interfaces {
        if !iface.up {
            continue;
        }
        // For non-virtual links, match area; for virtual links, link_data is our transit-area IP.
        if link_type != RouterLinkType::Virtual && iface.area != area_id {
            continue;
        }
        if iface.ipv4.is_some_and(|net| net.addr() == link_data) {
            let gw = peer_ips
                .get(&(iface.name.clone(), link_id))
                .copied()
                .map(IpAddr::V4);
            hops.insert(Nexthop {
                interface: iface.name.clone(),
                gateway: gw,
            });
        }
    }
    hops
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

#[cfg(test)]
mod tests {
    use ospf_wire::INITIAL_SEQUENCE_NUMBER;
    use ospf_wire::v2::{AsExternalLsaV2, NetworkLsaV2, RouterLinkV2, RouterLsaV2};

    use super::*;

    #[test]
    fn spf_v2_traverses_transit_network_lsa() {
        let r1 = Ipv4Addr::new(10, 0, 0, 1);
        let r2 = Ipv4Addr::new(10, 0, 0, 2);
        let dr_ip = Ipv4Addr::new(10, 1, 1, 2);
        let mut lsdb = BTreeMap::new();
        let lsa_r1 = LsaV2::new(
            0,
            0x02,
            r1,
            r1,
            INITIAL_SEQUENCE_NUMBER,
            LsaBodyV2::Router(RouterLsaV2 {
                flags: 0,
                links: vec![RouterLinkV2 {
                    link_id: dr_ip,
                    link_data: Ipv4Addr::new(10, 1, 1, 1),
                    link_type: RouterLinkType::Transit,
                    metric: 10,
                }],
            }),
        );
        let lsa_r2 = LsaV2::new(
            0,
            0x02,
            r2,
            r2,
            INITIAL_SEQUENCE_NUMBER,
            LsaBodyV2::Router(RouterLsaV2 {
                flags: 0,
                links: vec![
                    RouterLinkV2 {
                        link_id: dr_ip,
                        link_data: dr_ip,
                        link_type: RouterLinkType::Transit,
                        metric: 10,
                    },
                    RouterLinkV2 {
                        link_id: Ipv4Addr::new(10, 2, 0, 0),
                        link_data: Ipv4Addr::new(255, 255, 255, 0),
                        link_type: RouterLinkType::Stub,
                        metric: 5,
                    },
                ],
            }),
        );
        let lsa_net = LsaV2::new(
            0,
            0x02,
            dr_ip,
            r2,
            INITIAL_SEQUENCE_NUMBER,
            LsaBodyV2::Network(NetworkLsaV2 {
                network_mask: Ipv4Addr::new(255, 255, 255, 0),
                attached_routers: vec![r1, r2],
            }),
        );
        lsdb.insert(lsa_r1.header.key(), lsa_r1);
        lsdb.insert(lsa_r2.header.key(), lsa_r2);
        lsdb.insert(lsa_net.header.key(), lsa_net);

        let ifaces = vec![InterfaceConfig {
            name: "eth0".to_string(),
            if_index: 2,
            ipv4: Ipv4Net::new(Ipv4Addr::new(10, 1, 1, 1), 24).ok(),
            network_type: crate::NetworkType::Broadcast,
            ..InterfaceConfig::default()
        }];
        let mut peer_ips = BTreeMap::new();
        peer_ips.insert(("eth0".to_string(), dr_ip), dr_ip);
        let routes = compute_spf_v2(r1, &lsdb, &ifaces, &peer_ips);
        let target = IpNet::V4(Ipv4Net::new(Ipv4Addr::new(10, 2, 0, 0), 24).unwrap_or_default());
        assert!(routes.iter().any(|r| r.prefix == target && r.metric == 15));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn external_forwarding_address_and_type2_tie_breaking() {
        let r1 = Ipv4Addr::new(1, 1, 1, 1);
        let r2 = Ipv4Addr::new(2, 2, 2, 2);
        let r3 = Ipv4Addr::new(3, 3, 3, 3);
        let area0 = Ipv4Addr::UNSPECIFIED;

        let mut lsdb = LsdbV2::default();
        // R1 <-> R2 (cost 10), R1 <-> R3 (cost 30)
        lsdb.install(
            area0,
            LsaV2::new(
                0,
                0x02,
                r1,
                r1,
                INITIAL_SEQUENCE_NUMBER,
                LsaBodyV2::Router(RouterLsaV2 {
                    flags: 0,
                    links: vec![
                        RouterLinkV2 {
                            link_id: r2,
                            link_data: Ipv4Addr::new(10, 0, 12, 1),
                            link_type: RouterLinkType::PointToPoint,
                            metric: 10,
                        },
                        RouterLinkV2 {
                            link_id: r3,
                            link_data: Ipv4Addr::new(10, 0, 13, 1),
                            link_type: RouterLinkType::PointToPoint,
                            metric: 30,
                        },
                    ],
                }),
            ),
            0,
        );
        lsdb.install(
            area0,
            LsaV2::new(
                0,
                0x02,
                r2,
                r2,
                INITIAL_SEQUENCE_NUMBER,
                LsaBodyV2::Router(RouterLsaV2 {
                    flags: ROUTER_FLAG_E,
                    links: vec![
                        RouterLinkV2 {
                            link_id: r1,
                            link_data: Ipv4Addr::new(10, 0, 12, 2),
                            link_type: RouterLinkType::PointToPoint,
                            metric: 10,
                        },
                        RouterLinkV2 {
                            link_id: Ipv4Addr::new(10, 99, 0, 0),
                            link_data: Ipv4Addr::new(255, 255, 255, 0),
                            link_type: RouterLinkType::Stub,
                            metric: 5,
                        },
                    ],
                }),
            ),
            0,
        );
        lsdb.install(
            area0,
            LsaV2::new(
                0,
                0x02,
                r3,
                r3,
                INITIAL_SEQUENCE_NUMBER,
                LsaBodyV2::Router(RouterLsaV2 {
                    flags: ROUTER_FLAG_E,
                    links: vec![RouterLinkV2 {
                        link_id: r1,
                        link_data: Ipv4Addr::new(10, 0, 13, 2),
                        link_type: RouterLinkType::PointToPoint,
                        metric: 30,
                    }],
                }),
            ),
            0,
        );

        // Both R2 (cost 10) and R3 (cost 30) advertise 198.51.100.0/24 as Type-2 metric 20.
        // RFC 2328 §16.4: tie-break by ASBR cost -> must pick R2 (eth0)!
        for asbr in [r2, r3] {
            lsdb.install(
                area0,
                LsaV2::new(
                    0,
                    0x02,
                    Ipv4Addr::new(198, 51, 100, 0),
                    asbr,
                    INITIAL_SEQUENCE_NUMBER,
                    LsaBodyV2::AsExternal(AsExternalLsaV2 {
                        network_mask: Ipv4Addr::new(255, 255, 255, 0),
                        external_type2: true,
                        metric: 20,
                        forwarding_address: Ipv4Addr::UNSPECIFIED,
                        external_route_tag: 0,
                    }),
                ),
                0,
            );
        }

        // R3 advertises 203.0.113.0/24 with forwarding_address 10.99.0.5 (reachable via R2!)
        lsdb.install(
            area0,
            LsaV2::new(
                0,
                0x02,
                Ipv4Addr::new(203, 0, 113, 0),
                r3,
                INITIAL_SEQUENCE_NUMBER,
                LsaBodyV2::AsExternal(AsExternalLsaV2 {
                    network_mask: Ipv4Addr::new(255, 255, 255, 0),
                    external_type2: false,
                    metric: 7,
                    forwarding_address: Ipv4Addr::new(10, 99, 0, 5),
                    external_route_tag: 0,
                }),
            ),
            0,
        );

        let cfg = EngineConfig {
            router_id: r1,
            interfaces: vec![
                InterfaceConfig {
                    name: "eth0".to_string(),
                    ipv4: Ipv4Net::new(Ipv4Addr::new(10, 0, 12, 1), 30).ok(),
                    ..InterfaceConfig::default()
                },
                InterfaceConfig {
                    name: "eth1".to_string(),
                    ipv4: Ipv4Net::new(Ipv4Addr::new(10, 0, 13, 1), 30).ok(),
                    ..InterfaceConfig::default()
                },
            ],
            ..EngineConfig::default()
        };
        let mut peer_ips = BTreeMap::new();
        peer_ips.insert(("eth0".to_string(), r2), Ipv4Addr::new(10, 0, 12, 2));
        peer_ips.insert(("eth1".to_string(), r3), Ipv4Addr::new(10, 0, 13, 2));

        let out = compute_full_spf_v2(&cfg, &lsdb, &peer_ips, &BTreeSet::new());

        let t2 = IpNet::V4(Ipv4Net::new(Ipv4Addr::new(198, 51, 100, 0), 24).unwrap_or_default());
        let r_t2 = out.routes.iter().find(|r| r.prefix == t2);
        assert!(r_t2.is_some());
        if let Some(r) = r_t2 {
            assert_eq!(r.metric, 20);
            assert_eq!(r.nexthops.len(), 1);
            assert_eq!(r.nexthops[0].interface, "eth0");
        }

        // Forwarding address 10.99.0.5 is at cost 10+5=15 via eth0; Type-1 total = 15+7=22 via eth0!
        let fa_net = IpNet::V4(Ipv4Net::new(Ipv4Addr::new(203, 0, 113, 0), 24).unwrap_or_default());
        let r_fa = out.routes.iter().find(|r| r.prefix == fa_net);
        assert!(r_fa.is_some());
        if let Some(r) = r_fa {
            assert_eq!(r.metric, 22);
            assert_eq!(r.nexthops[0].interface, "eth0");
        }
    }
}
