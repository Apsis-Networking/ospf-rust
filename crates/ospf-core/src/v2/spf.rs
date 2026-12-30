//! OSPFv2 (RFC 2328) Dijkstra SPF computation.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};
use std::net::{IpAddr, Ipv4Addr};

use ipnet::{IpNet, Ipv4Net};
use ospf_wire::v2::{LsaBodyV2, LsaKeyV2, LsaV2, RouterLinkType};

use crate::rib::{finalize_routes, insert_route, ipv4_net_from_mask, relax_vertex};
use crate::types::{InterfaceConfig, Nexthop, RouteEntry};

/// Vertex in the OSPFv2 SPF graph (router or transit network).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum VertexV2 {
    Router(Ipv4Addr),
    Network(Ipv4Addr),
}

/// Compute the OSPFv2 IPv4 RIB from the current LSDB using Dijkstra with ECMP.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn compute_spf_v2(
    self_router_id: Ipv4Addr,
    lsdb: &BTreeMap<LsaKeyV2, LsaV2>,
    interfaces: &[InterfaceConfig],
    peer_ips: &BTreeMap<(String, Ipv4Addr), Ipv4Addr>,
) -> Vec<RouteEntry> {
    let mut dist: BTreeMap<VertexV2, u32> = BTreeMap::new();
    let mut first_hops: BTreeMap<VertexV2, BTreeSet<Nexthop>> = BTreeMap::new();
    let mut heap: BinaryHeap<Reverse<(u32, VertexV2)>> = BinaryHeap::new();

    let root = VertexV2::Router(self_router_id);
    dist.insert(root, 0);
    heap.push(Reverse((0, root)));

    let mut router_lsas: BTreeMap<Ipv4Addr, &LsaV2> = BTreeMap::new();
    let mut network_lsas: BTreeMap<Ipv4Addr, &LsaV2> = BTreeMap::new();
    let mut external_lsas: Vec<&LsaV2> = Vec::new();
    for lsa in lsdb.values() {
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
            LsaBodyV2::AsExternal(_) => external_lsas.push(lsa),
            LsaBodyV2::Summary(_) | LsaBodyV2::Unknown(_) => {}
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
                        RouterLinkType::PointToPoint => VertexV2::Router(link.link_id),
                        RouterLinkType::Transit => VertexV2::Network(link.link_id),
                        RouterLinkType::Stub | RouterLinkType::Virtual => continue,
                    };
                    if !has_back_link_v2(rid, target, &router_lsas, &network_lsas) {
                        continue;
                    }
                    let next_cost = cost.saturating_add(u32::from(link.metric));
                    let hops = if u == root {
                        resolve_root_hop_v2(link.link_id, link.link_data, interfaces, peer_ips)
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
                    let hops = u_hops.clone();
                    if hops.is_empty() {
                        continue;
                    }
                    relax_vertex(target, cost, hops, &mut dist, &mut first_hops, &mut heap);
                }
            }
        }
    }

    let local_prefixes: BTreeSet<Ipv4Net> = interfaces
        .iter()
        .filter(|i| i.up)
        .filter_map(|i| i.ipv4.as_ref().map(Ipv4Net::trunc))
        .collect();

    let mut routes: BTreeMap<IpNet, (u32, BTreeSet<Nexthop>)> = BTreeMap::new();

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
            for link in &rlsa.links {
                if link.link_type == RouterLinkType::Stub
                    && let Some(net) = ipv4_net_from_mask(link.link_id, link.link_data)
                {
                    if local_prefixes.contains(&net) {
                        continue;
                    }
                    let total = router_cost.saturating_add(u32::from(link.metric));
                    insert_route(&mut routes, IpNet::V4(net), total, hops);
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
            && !local_prefixes.contains(&net)
        {
            insert_route(&mut routes, IpNet::V4(net), net_cost, hops);
        }
    }

    for lsa in external_lsas {
        let adv = lsa.header.advertising_router;
        if adv == self_router_id {
            continue;
        }
        let Some(&router_cost) = dist.get(&VertexV2::Router(adv)) else {
            continue;
        };
        let Some(hops) = first_hops.get(&VertexV2::Router(adv)) else {
            continue;
        };
        if let LsaBodyV2::AsExternal(ext) = &lsa.body
            && let Some(net) = ipv4_net_from_mask(lsa.header.link_state_id, ext.network_mask)
            && !local_prefixes.contains(&net)
        {
            let total = if ext.external_type2 {
                ext.metric
            } else {
                router_cost.saturating_add(ext.metric)
            };
            insert_route(&mut routes, IpNet::V4(net), total, hops);
        }
    }

    finalize_routes(routes)
}

fn has_back_link_v2(
    src_router: Ipv4Addr,
    target: VertexV2,
    router_lsas: &BTreeMap<Ipv4Addr, &LsaV2>,
    network_lsas: &BTreeMap<Ipv4Addr, &LsaV2>,
) -> bool {
    match target {
        VertexV2::Router(nbr_rid) => router_lsas.get(&nbr_rid).is_some_and(|lsa| {
            matches!(&lsa.body, LsaBodyV2::Router(r) if r.links.iter().any(|l| {
                l.link_type == RouterLinkType::PointToPoint && l.link_id == src_router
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spf_v2_traverses_transit_network_lsa() {
        use ospf_wire::INITIAL_SEQUENCE_NUMBER;
        use ospf_wire::v2::{NetworkLsaV2, RouterLinkV2, RouterLsaV2};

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
            ipv6_link_local: None,
            ipv6_prefixes: vec![],
            area: Ipv4Addr::UNSPECIFIED,
            cost: 10,
            hello_interval: 2,
            dead_interval: 6,
            priority: 1,
            mtu: 1500,
            network_type: crate::NetworkType::Broadcast,
            passive: false,
            up: true,
            ..InterfaceConfig::default()
        }];
        let mut peer_ips = BTreeMap::new();
        peer_ips.insert(("eth0".to_string(), dr_ip), dr_ip);
        let routes = compute_spf_v2(r1, &lsdb, &ifaces, &peer_ips);
        let target = IpNet::V4(Ipv4Net::new(Ipv4Addr::new(10, 2, 0, 0), 24).unwrap_or_default());
        assert!(routes.iter().any(|r| r.prefix == target && r.metric == 15));
    }
}
