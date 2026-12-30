#[cfg(test)]
#[path = "summary_tests.rs"]
mod tests;
use super::{
    EngineConfig, Ipv4Addr, LsaBodyV3, NeighborState, OspfAction, V3Engine, lsdb::Scope, spf,
};
use crate::{
    Nexthop, RouteEntry,
    rib::{finalize_routes, insert_route},
};
use ipnet::{IpNet, Ipv6Net};
use ospf_wire::{LS_INFINITY, v3::OspfV3Prefix};
use std::collections::{BTreeMap, BTreeSet};

pub(super) type Areas = BTreeMap<Ipv4Addr, spf::Paths>;
pub(super) type Paths = BTreeMap<IpNet, (u32, BTreeSet<Nexthop>)>;

pub(super) fn destination(p: OspfV3Prefix) -> Option<IpNet> {
    if p.prefix_options & 1 != 0 || p.address.is_unicast_link_local() || p.address.is_multicast() {
        return None;
    }
    Some(IpNet::V6(
        Ipv6Net::new(p.address, p.prefix_len).ok()?.trunc(),
    ))
}

impl V3Engine {
    pub(crate) fn compute_spf(
        &mut self,
        config: &EngineConfig,
        now_ms: u64,
        actions: &mut Vec<OspfAction>,
    ) -> Vec<RouteEntry> {
        let peers = self
            .neighbors
            .iter()
            .filter(|(_, n)| n.state >= NeighborState::TwoWay)
            .map(|(lsa_key, n)| (lsa_key.clone(), n.src_ip))
            .collect();
        let mut areas = Areas::new();
        let mut intra = Paths::new();
        for area in super::active_areas(config) {
            let db = self
                .lsdb
                .iter()
                .filter(|((scope, _), _)| *scope == Scope::Area(area))
                .map(|((_, lsa_key), v)| (*lsa_key, v.clone()))
                .collect();
            let paths = spf::area_paths(config.router_id, &db, &config.interfaces, &peers);
            for r in &paths.routes {
                insert_route(
                    &mut intra,
                    r.prefix,
                    r.metric,
                    &r.nexthops.iter().cloned().collect(),
                );
            }
            areas.insert(area, paths);
        }
        let mut inter = Paths::new();
        self.summaries(config, &mut areas, &mut inter);
        let transit = areas
            .iter()
            .filter(|(a, _)| config.area_type(**a) == crate::AreaType::Normal)
            .flat_map(|(_, p)| p.routers.iter())
            .filter(|(_, r)| r.2 & 2 != 0)
            .map(|(id, _)| *id)
            .collect();
        let routers = areas
            .iter()
            .flat_map(|(a, p)| p.routers.iter().map(move |(id, r)| (*a, *id, r.2)));
        self.translators.elect_in(
            config,
            now_ms,
            routers,
            &transit,
            areas.keys().copied().collect(),
        );
        self.advertise_border(config, &areas, &inter, actions);
        for (prefix, path) in inter {
            intra.entry(prefix).or_insert(path);
        }
        let external = self.externals(config, &areas, &intra);
        for (prefix, path) in external {
            intra.entry(prefix).or_insert(path);
        }
        for iface in config.interfaces.iter().filter(|i| i.up) {
            for p in &iface.ipv6_prefixes {
                intra.remove(&IpNet::V6(p.trunc()));
            }
        }
        finalize_routes(intra)
    }

    fn summaries(&self, config: &EngineConfig, areas: &mut Areas, inter: &mut Paths) {
        let abr = areas.len() > 1;
        let mut candidates = BTreeMap::new();
        for ((scope, lsa_key), lsa) in &self.lsdb {
            let Scope::Area(a) = scope else {
                continue;
            };
            if abr && !a.is_unspecified()
                || lsa.header.is_max_age()
                || lsa_key.advertising_router == config.router_id
            {
                continue;
            }
            let Some(paths) = areas.get_mut(a) else {
                continue;
            };
            let Some((cost, hops, flags)) = paths.routers.get(&lsa_key.advertising_router) else {
                continue;
            };
            if flags & 1 == 0 {
                continue;
            }
            match lsa.body {
                LsaBodyV3::InterPrefix { prefix, metric } if metric < LS_INFINITY => {
                    if let Some(net) = destination(prefix) {
                        insert_route(inter, net, cost.saturating_add(metric), hops);
                    }
                }
                LsaBodyV3::InterRouter { router, metric, .. }
                    if metric < LS_INFINITY && router != config.router_id =>
                {
                    insert_route(
                        &mut candidates,
                        (*a, router),
                        cost.saturating_add(metric),
                        hops,
                    );
                }
                _ => {}
            }
        }
        for ((area, router), (cost, hops)) in candidates {
            if let Some(paths) = areas.get_mut(&area) {
                paths.routers.entry(router).or_insert((cost, hops, 2));
            }
        }
    }

    fn externals(&self, config: &EngineConfig, areas: &Areas, internal: &Paths) -> Paths {
        let mut best = BTreeMap::new();
        let mut paths = Paths::new();
        for ((scope, lsa_key), lsa) in &self.lsdb {
            let (LsaBodyV3::External(ext) | LsaBodyV3::Nssa(ext)) = lsa.body else {
                continue;
            };
            if lsa_key.advertising_router == config.router_id
                || lsa.header.is_max_age()
                || ext.metric >= LS_INFINITY
            {
                continue;
            }
            let Some(net) = destination(ext.prefix) else {
                continue;
            };
            let mut reachable = None;
            for (cost, hops, _) in areas
                .iter()
                .filter(|(a, _)| *scope == Scope::As || *scope == Scope::Area(**a))
                .filter_map(|(_, p)| p.routers.get(&lsa_key.advertising_router))
                .filter(|r| r.2 & 2 != 0)
            {
                crate::rib::merge_path(
                    reachable.get_or_insert_with(|| (*cost, hops.clone())),
                    *cost,
                    hops,
                );
            }
            let Some((cost, hops)) = reachable else {
                continue;
            };
            let (base, via) =
                if let Some(fa) = ext.forwarding {
                    if fa.is_unspecified() || fa.is_unicast_link_local() {
                        continue;
                    }
                    if let Some(iface) = config.interfaces.iter().find(|iface| {
                        iface.up && iface.ipv6_prefixes.iter().any(|n| n.contains(&fa))
                    }) {
                        (
                            u32::from(iface.cost),
                            BTreeSet::from([Nexthop {
                                interface: iface.name.clone(),
                                gateway: Some(fa.into()),
                            }]),
                        )
                    } else if let Some((_, path)) = internal
                        .iter()
                        .filter(|(n, _)| n.contains(&std::net::IpAddr::V6(fa)))
                        .max_by_key(|(n, _)| n.prefix_len())
                    {
                        path.clone()
                    } else {
                        continue;
                    }
                } else {
                    (cost, hops)
                };
            let metric = if ext.type2 {
                ext.metric
            } else {
                base.saturating_add(ext.metric)
            };
            let rank = (ext.type2, metric, if ext.type2 { base } else { 0 });
            let prev = best.entry(net).or_insert(rank);
            if rank < *prev {
                paths.remove(&net);
                *prev = rank;
            }
            if rank == *prev {
                insert_route(&mut paths, net, metric, &via);
            }
        }
        paths
    }
}
