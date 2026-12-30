//! RFC 2328 §12.4 Origination of Router-LSAs (Type 1), Network-LSAs (Type 2),
//! Summary-LSAs (Types 3 & 4), and AS-External-LSAs (Type 5).

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use ospf_wire::v2::{
    AsExternalLsaV2, LsaBodyV2, LsaKeyV2, LsaV2, NetworkLsaV2, RouterLinkType, RouterLinkV2,
    RouterLsaV2, SummaryLsaV2,
};
use ospf_wire::{
    INITIAL_SEQUENCE_NUMBER, LS_INFINITY, LS_TYPE_AS_EXTERNAL, LS_TYPE_NETWORK, LS_TYPE_ROUTER,
    LS_TYPE_SUMMARY_ASBR, LS_TYPE_SUMMARY_NET, OPT_E, ROUTER_FLAG_B, ROUTER_FLAG_E, ROUTER_FLAG_V,
};

use crate::types::{
    AreaType, EngineConfig, InterfaceConfig, InterfaceState, NeighborState, NetworkType,
};
use crate::v2::flooding::is_stub_area;
use crate::v2::interface::InterfaceRuntime;
use crate::v2::lsdb::LsdbV2;
use crate::v2::neighbor::NeighborV2;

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

/// Virtual link descriptor included in backbone Router-LSA (RFC 2328 §12.4.1.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActiveVirtualLink {
    /// Remote ABR Router ID.
    pub neighbor_router_id: Ipv4Addr,
    /// Local interface IPv4 address used to reach the virtual neighbor.
    pub local_ip: Ipv4Addr,
    /// Transit area ID.
    pub transit_area: Ipv4Addr,
    /// Computed OSPF cost through the transit area.
    pub cost: u16,
}

/// Return all distinct Area IDs this router actively participates in.
#[must_use]
pub fn active_areas(config: &EngineConfig, has_active_vlinks: bool) -> BTreeSet<Ipv4Addr> {
    let mut areas = BTreeSet::new();
    for iface in &config.interfaces {
        if iface.up {
            areas.insert(iface.area);
        }
    }
    if areas.is_empty() {
        areas.insert(config.area);
    }
    if has_active_vlinks {
        areas.insert(Ipv4Addr::UNSPECIFIED);
    }
    areas
}

/// True if this router is an Area Border Router (attached to >= 2 active areas, RFC 2328 §3.3).
#[must_use]
pub fn is_abr(config: &EngineConfig, has_active_vlinks: bool) -> bool {
    active_areas(config, has_active_vlinks).len() > 1
}

/// True if this router is an AS Boundary Router (originates Type-5 LSAs).
#[must_use]
pub const fn is_asbr(config: &EngineConfig) -> bool {
    config.redistribute_connected
}

/// Compute the next sequence number for `(area_id, key)`, advancing past any existing LSDB copy.
#[must_use]
pub fn next_seq_for(lsdb: &LsdbV2, area_id: Ipv4Addr, key: &LsaKeyV2) -> i32 {
    lsdb.get(area_id, key).map_or(INITIAL_SEQUENCE_NUMBER, |e| {
        LsaV2::next_seq(e.lsa.header.ls_sequence_number)
    })
}

/// Originate Router-LSAs (Type 1), Network-LSAs (Type 2), and AS-External-LSAs (Type 5),
/// returning `(scope_area, lsa)` pairs to flood (including MaxAge flushes for stale LSAs).
#[allow(clippy::too_many_arguments)]
pub fn originate_base_lsas(
    config: &EngineConfig,
    ifaces: &BTreeMap<String, InterfaceRuntime>,
    neighbors: &BTreeMap<(String, Ipv4Addr), NeighborV2>,
    active_vlinks: &[ActiveVirtualLink],
    now_ms: u64,
    lsdb: &mut LsdbV2,
) -> Vec<(Option<Ipv4Addr>, LsaV2)> {
    let mut out = Vec::new();
    let areas = active_areas(config, !active_vlinks.is_empty());
    let is_border = areas.len() > 1;
    let is_as_boundary = is_asbr(config);

    for &area_id in &areas {
        let opts = if is_stub_area(config, area_id) {
            0
        } else {
            OPT_E
        };
        let is_transit_for_vl = active_vlinks.iter().any(|vl| vl.transit_area == area_id);
        let mut flags = 0u8;
        if is_border {
            flags |= ROUTER_FLAG_B;
        }
        if (is_as_boundary
            || is_border && areas.iter().any(|a| config.area_type(*a) == AreaType::Nssa))
            && !matches!(config.area_type(area_id), AreaType::Stub { .. })
        {
            flags |= ROUTER_FLAG_E;
        }
        if is_transit_for_vl {
            flags |= ROUTER_FLAG_V;
        }

        let mut links = Vec::new();
        let mut active_net_lsa_ids = BTreeSet::new();

        for iface in &config.interfaces {
            if !iface.up || iface.area != area_id {
                continue;
            }
            if let Some(net_lsa) =
                build_interface_links(config, iface, opts, ifaces, neighbors, lsdb, &mut links)
            {
                active_net_lsa_ids.insert(net_lsa.header.link_state_id);
                lsdb.install(area_id, net_lsa.clone(), now_ms);
                out.push((Some(area_id), net_lsa));
            }
        }

        // RFC 2328 §12.4.1.3: Backbone Router-LSA includes Full virtual links.
        if area_id.is_unspecified() {
            for vl in active_vlinks {
                links.push(RouterLinkV2 {
                    link_id: vl.neighbor_router_id,
                    link_data: vl.local_ip,
                    link_type: RouterLinkType::Virtual,
                    metric: vl.cost,
                });
            }
        }

        let r_key = LsaKeyV2 {
            ls_type: LS_TYPE_ROUTER,
            link_state_id: config.router_id,
            advertising_router: config.router_id,
        };
        let r_seq = next_seq_for(lsdb, area_id, &r_key);
        let router_lsa = LsaV2::new(
            0,
            opts,
            config.router_id,
            config.router_id,
            r_seq,
            LsaBodyV2::Router(RouterLsaV2 { flags, links }),
        );
        lsdb.install(area_id, router_lsa.clone(), now_ms);
        out.push((Some(area_id), router_lsa));

        // Prematurely age any stale self-originated Network-LSAs in this area.
        let stale_net_keys: Vec<LsaKeyV2> = lsdb
            .areas
            .get(&area_id)
            .into_iter()
            .flat_map(|db| db.keys())
            .filter(|k| {
                k.ls_type == LS_TYPE_NETWORK
                    && k.advertising_router == config.router_id
                    && !active_net_lsa_ids.contains(&k.link_state_id)
            })
            .copied()
            .collect();
        for key in stale_net_keys {
            if let Some(aged) = lsdb.premature_age(Some(area_id), &key) {
                out.push((Some(area_id), aged));
            }
        }
    }

    sync_externals(config, now_ms, lsdb, &mut out, None);
    out
}

type ExternalMap = BTreeMap<(Option<Ipv4Addr>, Ipv4Addr), (u8, AsExternalLsaV2)>;
fn local_externals(config: &EngineConfig, areas: &BTreeSet<Ipv4Addr>, normal: bool) -> ExternalMap {
    let mut desired = BTreeMap::new();
    if config.redistribute_connected {
        for net in &config.connected_v4 {
            let ext = AsExternalLsaV2 {
                network_mask: net.netmask(),
                external_type2: config.external_metric_type != 1,
                metric: config.external_metric.min(LS_INFINITY),
                forwarding_address: Ipv4Addr::UNSPECIFIED,
                external_route_tag: 0,
            };
            if normal {
                desired.insert((None, net.network()), (OPT_E, ext.clone()));
            }
            for &area in areas {
                if config.area_type(area) != AreaType::Nssa {
                    continue;
                }
                let fa = config
                    .interfaces
                    .iter()
                    .filter(|i| i.area == area && i.up && !i.passive)
                    .find_map(|i| i.ipv4.map(|addr| addr.addr()))
                    .unwrap_or(Ipv4Addr::UNSPECIFIED);
                let options = if normal || fa.is_unspecified() {
                    0
                } else {
                    ospf_wire::OPT_NP
                };
                desired.insert(
                    (Some(area), net.network()),
                    (
                        options,
                        AsExternalLsaV2 {
                            forwarding_address: fa,
                            ..ext.clone()
                        },
                    ),
                );
            }
        }
    }
    desired
}

pub(super) fn sync_externals(
    config: &EngineConfig,
    now_ms: u64,
    lsdb: &mut LsdbV2,
    out: &mut Vec<(Option<Ipv4Addr>, LsaV2)>,
    spf: Option<&super::spf::SpfV2Output>,
) {
    let areas = active_areas(config, false);
    let normal = areas.iter().any(|a| !is_stub_area(config, *a));
    let mut desired = local_externals(config, &areas, normal);
    if normal && let Some(paths) = spf {
        for (&area, db) in &lsdb.areas {
            if config.area_type(area) != AreaType::Nssa
                || !areas.contains(&area)
                || paths
                    .borders
                    .iter()
                    .any(|(a, r)| *a == area && *r > config.router_id)
            {
                continue;
            }
            for entry in db.values() {
                let h = entry.lsa.header;
                if h.ls_type != 7 || h.is_max_age() || h.options & ospf_wire::OPT_NP == 0 {
                    continue;
                }
                if let LsaBodyV2::AsExternal(ext) = &entry.lsa.body
                    && !ext.forwarding_address.is_unspecified()
                    && paths
                        .asbr_candidates
                        .iter()
                        .any(|r| r.source_area == area && r.asbr_id == h.advertising_router)
                    && paths.summary_candidates.iter().any(|r| {
                        r.source_area == area
                            && (u32::from(ext.forwarding_address) & u32::from(r.mask))
                                == u32::from(r.network)
                    })
                {
                    desired
                        .entry((None, h.link_state_id))
                        .or_insert((OPT_E, ext.clone()));
                }
            }
        }
    }
    let stale: Vec<_> = lsdb
        .areas
        .iter()
        .flat_map(|(&a, db)| {
            db.keys()
                .filter(|k| k.ls_type == 7)
                .map(move |k| (Some(a), *k))
        })
        .chain(lsdb.as_external.keys().map(|k| (None, *k)))
        .filter(|(scope, k)| {
            k.advertising_router == config.router_id
                && !desired.contains_key(&(*scope, k.link_state_id))
                && (scope.is_some()
                    || spf.is_some()
                    || !areas.iter().any(|a| config.area_type(*a) == AreaType::Nssa))
        })
        .collect();
    for (scope, key) in stale {
        if let Some(aged) = lsdb.premature_age(scope, &key) {
            out.push((scope, aged));
        }
    }
    for ((scope, id), (opts, external)) in desired {
        let area = scope.unwrap_or(Ipv4Addr::UNSPECIFIED);
        let key = LsaKeyV2 {
            ls_type: if scope.is_some() {
                7
            } else {
                LS_TYPE_AS_EXTERNAL
            },
            link_state_id: id,
            advertising_router: config.router_id,
        };
        let body = LsaBodyV2::AsExternal(external);
        if lsdb.get(area, &key).is_some_and(|e| {
            e.lsa.body == body
                && e.lsa.header.options == opts
                && e.lsa.header.ls_age < ospf_wire::LS_REFRESH_TIME
        }) {
            continue;
        }
        let mut lsa = LsaV2::new(
            0,
            opts,
            id,
            config.router_id,
            next_seq_for(lsdb, area, &key),
            body,
        );
        lsa.header.ls_type = key.ls_type;
        lsa.finalize();
        lsdb.install(area, lsa.clone(), now_ms);
        out.push((scope, lsa));
    }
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
    let mut best: BTreeMap<(Ipv4Addr, Ipv4Addr), u32> = BTreeMap::new();
    for cand in summary_routes {
        if cand.source_area == target_area {
            continue;
        }
        // Check if cand falls inside an area range configured for cand.source_area
        let range = config
            .areas
            .iter()
            .find(|a| a.id == cand.source_area)
            .and_then(|a| {
                a.ranges.iter().find(|r| {
                    let cand_plen = u32::from(cand.mask).leading_ones();
                    r.prefix.contains(&cand.network)
                        && u32::from(r.prefix.prefix_len()) <= cand_plen
                })
            });

        if let Some(r) = range {
            if !r.advertise {
                continue;
            }
            let key = (r.prefix.network(), r.prefix.netmask());
            // RFC 2328 §12.4.3: Aggregate metric is the largest cost of any covered component.
            best.entry(key)
                .and_modify(|m| *m = (*m).max(cand.metric))
                .or_insert(cand.metric);
        } else {
            let key = (cand.network, cand.mask);
            best.entry(key)
                .and_modify(|m| *m = (*m).min(cand.metric))
                .or_insert(cand.metric);
        }
    }
    best.into_iter().map(|((n, m), c)| (n, m, c)).collect()
}

#[allow(clippy::too_many_lines)]
fn build_interface_links(
    config: &EngineConfig,
    iface: &InterfaceConfig,
    opts: u8,
    ifaces: &BTreeMap<String, InterfaceRuntime>,
    neighbors: &BTreeMap<(String, Ipv4Addr), NeighborV2>,
    lsdb: &LsdbV2,
    links: &mut Vec<RouterLinkV2>,
) -> Option<LsaV2> {
    let ipv4 = iface.ipv4?;
    let rt = ifaces.get(&iface.name);
    let state = rt.map_or(InterfaceState::Down, |r| r.state);

    if iface.network_type == NetworkType::Loopback || state == InterfaceState::Loopback {
        links.push(RouterLinkV2 {
            link_id: ipv4.addr(),
            link_data: Ipv4Addr::BROADCAST,
            link_type: RouterLinkType::Stub,
            metric: 0,
        });
        return None;
    }

    match iface.network_type {
        NetworkType::Broadcast | NetworkType::Nbma => {
            let dr_ip = rt.map_or(Ipv4Addr::UNSPECIFIED, |r| r.dr);
            let full_nbrs: Vec<Ipv4Addr> = neighbors
                .iter()
                .filter(|((n, _), nbr)| n == &iface.name && nbr.state == NeighborState::Full)
                .map(|((_, rid), _)| *rid)
                .collect();
            let dr_is_full = state == InterfaceState::Dr
                || neighbors.iter().any(|((n, _), nbr)| {
                    n == &iface.name && nbr.src_ip == dr_ip && nbr.state == NeighborState::Full
                });
            if !dr_ip.is_unspecified() && dr_is_full && !full_nbrs.is_empty() {
                links.push(RouterLinkV2 {
                    link_id: dr_ip,
                    link_data: ipv4.addr(),
                    link_type: RouterLinkType::Transit,
                    metric: iface.cost,
                });
                if state == InterfaceState::Dr {
                    let mut attached = vec![config.router_id];
                    attached.extend(full_nbrs);
                    let key = LsaKeyV2 {
                        ls_type: LS_TYPE_NETWORK,
                        link_state_id: ipv4.addr(),
                        advertising_router: config.router_id,
                    };
                    let seq = next_seq_for(lsdb, iface.area, &key);
                    return Some(LsaV2::new(
                        0,
                        opts,
                        ipv4.addr(),
                        config.router_id,
                        seq,
                        LsaBodyV2::Network(NetworkLsaV2 {
                            network_mask: ipv4.netmask(),
                            attached_routers: attached,
                        }),
                    ));
                }
            } else {
                links.push(RouterLinkV2 {
                    link_id: ipv4.network(),
                    link_data: ipv4.netmask(),
                    link_type: RouterLinkType::Stub,
                    metric: if iface.passive { 0 } else { iface.cost },
                });
            }
            None
        }
        NetworkType::PointToMultipoint => {
            links.push(RouterLinkV2 {
                link_id: ipv4.addr(),
                link_data: Ipv4Addr::BROADCAST,
                link_type: RouterLinkType::Stub,
                metric: 0,
            });
            for ((name, rid), nbr) in neighbors {
                if name == &iface.name && nbr.state == NeighborState::Full {
                    links.push(RouterLinkV2 {
                        link_id: *rid,
                        link_data: ipv4.addr(),
                        link_type: RouterLinkType::PointToPoint,
                        metric: iface.cost,
                    });
                }
            }
            None
        }
        NetworkType::PointToPoint | NetworkType::Loopback => {
            for ((name, rid), nbr) in neighbors {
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
            None
        }
    }
}
