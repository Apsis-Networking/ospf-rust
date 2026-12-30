//! ASBR selection, forwarding addresses and external metrics.
use super::{
    BTreeMap, BTreeSet, EngineConfig, InterfaceConfig, IpAddr, Ipv4Addr, Ipv4Net, LS_INFINITY,
    LsaBodyV2, LsdbV2, Nexthop, PathType, Reverse, RouteRecord, RouterPath, insert_net_route,
    ipv4_net_from_mask,
};
pub(super) fn process_external_lsas(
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
        if ext.metric >= LS_INFINITY || !asbr_table.contains_key(&lsa.header.advertising_router) {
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
    // Check directly connected interfaces first (direct gateway = fa).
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
            let cost = if iface.passive {
                0
            } else {
                u32::from(iface.cost)
            };
            return Some((cost, iface.area, hops));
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
