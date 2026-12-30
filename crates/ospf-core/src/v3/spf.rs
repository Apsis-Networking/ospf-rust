//! OSPFv3 (RFC 5340) Dijkstra SPF computation.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::{IpNet, Ipv6Net};
use ospf_wire::v2::RouterLinkType;
use ospf_wire::v3::{LSA_V3_ROUTER, LsaBodyV3, LsaKeyV3, LsaV3, RouterLsaV3};

use crate::rib::{finalize_routes, insert_route, relax_vertex};
use crate::types::{InterfaceConfig, Nexthop, RouteEntry};

/// Compute the OSPFv3 IPv6 RIB from the current OSPFv3 LSDB using Dijkstra with ECMP.
#[must_use]
pub fn compute_spf_v3(
    self_router_id: Ipv4Addr,
    lsdb: &BTreeMap<LsaKeyV3, LsaV3>,
    interfaces: &[InterfaceConfig],
    peer_ll: &BTreeMap<(String, Ipv4Addr), Ipv6Addr>,
) -> Vec<RouteEntry> {
    area_paths(self_router_id, lsdb, interfaces, peer_ll).routes
}

#[derive(Default)]
pub(super) struct Paths {
    pub routers: BTreeMap<Ipv4Addr, (u32, BTreeSet<Nexthop>, u8)>,
    pub routes: Vec<RouteEntry>,
}

pub(super) fn area_paths(
    self_router_id: Ipv4Addr,
    lsdb: &BTreeMap<LsaKeyV3, LsaV3>,
    interfaces: &[InterfaceConfig],
    peer_ll: &BTreeMap<(String, Ipv4Addr), Ipv6Addr>,
) -> Paths {
    let mut dist: BTreeMap<Ipv4Addr, u32> = BTreeMap::new();
    let mut first_hops: BTreeMap<Ipv4Addr, BTreeSet<Nexthop>> = BTreeMap::new();
    let mut heap: BinaryHeap<Reverse<(u32, Ipv4Addr)>> = BinaryHeap::new();

    let mut router_lsas: BTreeMap<Ipv4Addr, RouterLsaV3> = BTreeMap::new();
    let mut prefix_lsas: Vec<&LsaV3> = Vec::new();
    for lsa in lsdb.values() {
        if lsa.header.is_max_age() {
            continue;
        }
        match &lsa.body {
            LsaBodyV3::Router(router) => {
                // LSDB key order visits the lowest link state ID first. Its flags
                // and options describe the router across all fragments.
                router_lsas
                    .entry(lsa.header.advertising_router)
                    .and_modify(|r| r.links.extend_from_slice(&router.links))
                    .or_insert_with(|| router.clone());
            }
            LsaBodyV3::IntraAreaPrefix(_) => prefix_lsas.push(lsa),
            _ => {}
        }
    }

    dist.insert(self_router_id, 0);
    heap.push(Reverse((0, self_router_id)));

    while let Some(Reverse((cost, u))) = heap.pop() {
        if dist.get(&u).is_some_and(|&best| cost > best) {
            continue;
        }
        let u_hops = first_hops.get(&u).cloned().unwrap_or_default();
        let Some(rlsa) = router_lsas.get(&u) else {
            continue;
        };
        for link in &rlsa.links {
            for nbr in adjacent(lsdb, &router_lsas, u, link) {
                let next_cost = cost.saturating_add(u32::from(link.metric));
                let hops = if u == self_router_id {
                    let mut set = BTreeSet::new();
                    for iface in interfaces {
                        if iface.up && iface.if_index == link.interface_id {
                            let gw = peer_ll
                                .get(&(iface.name.clone(), nbr))
                                .copied()
                                .map(IpAddr::V6);
                            set.insert(Nexthop {
                                interface: iface.name.clone(),
                                gateway: gw,
                            });
                        }
                    }
                    set
                } else {
                    u_hops.clone()
                };
                if hops.is_empty() {
                    continue;
                }
                relax_vertex(nbr, next_cost, hops, &mut dist, &mut first_hops, &mut heap);
            }
        }
    }

    let prefixes = prefix_routes(interfaces, prefix_lsas, lsdb, &dist, &first_hops);
    let routers = first_hops
        .into_iter()
        .filter_map(|(id, hops)| {
            let r = router_lsas.get(&id)?;
            Some((id, (*dist.get(&id)?, hops, r.flags)))
        })
        .collect();
    Paths {
        routes: prefixes,
        routers,
    }
}

fn prefix_routes(
    interfaces: &[InterfaceConfig],
    prefix_lsas: Vec<&LsaV3>,
    db: &BTreeMap<LsaKeyV3, LsaV3>,
    dist: &BTreeMap<Ipv4Addr, u32>,
    first_hops: &BTreeMap<Ipv4Addr, BTreeSet<Nexthop>>,
) -> Vec<RouteEntry> {
    let local_prefixes: BTreeSet<Ipv6Net> = interfaces
        .iter()
        .filter(|i| i.up)
        .flat_map(|i| i.ipv6_prefixes.iter().map(Ipv6Net::trunc))
        .collect();

    let mut routes: BTreeMap<IpNet, (u32, BTreeSet<Nexthop>)> = BTreeMap::new();
    for lsa in prefix_lsas {
        let LsaBodyV3::IntraAreaPrefix(iap) = &lsa.body else {
            continue;
        };
        if iap.ref_advertising_router != lsa.header.advertising_router {
            continue;
        }
        let path = match iap.ref_ls_type {
            LSA_V3_ROUTER => dist
                .get(&iap.ref_advertising_router)
                .zip(first_hops.get(&iap.ref_advertising_router))
                .map(|(cost, hops)| (*cost, hops.clone())),
            ospf_wire::v3::LSA_V3_NETWORK => {
                super::prefix::transit_cost(iap, db, dist, first_hops, interfaces)
            }
            _ => None,
        };
        let Some((router_cost, hops)) = path else {
            continue;
        };
        for p in &iap.prefixes {
            if p.prefix_options & 1 == 0
                && !p.address.is_unicast_link_local()
                && let Ok(net) = Ipv6Net::new(p.address, p.prefix_len)
            {
                let trunc = net.trunc();
                if local_prefixes.contains(&trunc) {
                    continue;
                }
                let total = router_cost.saturating_add(u32::from(p.metric));
                insert_route(&mut routes, IpNet::V6(trunc), total, &hops);
            }
        }
    }

    finalize_routes(routes)
}

fn adjacent(
    db: &BTreeMap<LsaKeyV3, LsaV3>,
    routers: &BTreeMap<Ipv4Addr, RouterLsaV3>,
    from: Ipv4Addr,
    link: &ospf_wire::v3::RouterLinkV3,
) -> Vec<Ipv4Addr> {
    let dr = link.neighbor_router_id;
    let peers = match link.link_type {
        RouterLinkType::Transit => {
            let key = LsaKeyV3 {
                ls_type: 0x2002,
                link_state_id: link.neighbor_interface_id,
                advertising_router: dr,
            };
            let Some(net) = db.get(&key).filter(|l| !l.header.is_max_age()) else {
                return vec![];
            };
            let LsaBodyV3::Network { routers, .. } = &net.body else {
                return vec![];
            };
            if !routers.contains(&from) {
                return vec![];
            }
            routers.as_slice()
        }
        RouterLinkType::PointToPoint => std::slice::from_ref(&dr),
        _ => return vec![],
    };
    peers
        .iter()
        .copied()
        .filter(|id| {
            if *id == from {
                return false;
            }
            let Some(router) = routers.get(id) else {
                return false;
            };
            // RFC 5340 section 4.8.1 requires both R and V6.
            router.options & 0x11 == 0x11
                && router.links.iter().any(|back| {
                    if back.link_type != link.link_type {
                        return false;
                    }
                    if link.link_type == RouterLinkType::Transit {
                        back.neighbor_router_id == dr
                            && back.neighbor_interface_id == link.neighbor_interface_id
                    } else {
                        back.neighbor_router_id == from
                            && back.neighbor_interface_id == link.interface_id
                            && back.interface_id == link.neighbor_interface_id
                    }
                })
        })
        .collect()
}
