//! Intra-area shortest paths and next-hop resolution.
use super::{
    BTreeMap, BTreeSet, BinaryHeap, InterfaceConfig, IpAddr, Ipv4Addr, Ipv4Net, LsaBodyV2,
    LsaKeyV2, LsaV2, Nexthop, Reverse, RouterLinkType, ipv4_net_from_mask, relax_vertex,
};
/// Vertex in the OSPFv2 SPF graph (router or transit network).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum VertexV2 {
    // Expand networks first on a cost tie. Their zero-cost edges can add
    // equal-cost first hops before the attached routers propagate them.
    Network(Ipv4Addr),
    Router(Ipv4Addr),
}

pub(super) struct ReachableRouter {
    pub(super) router_id: Ipv4Addr,
    pub(super) cost: u32,
    pub(super) nexthops: BTreeSet<Nexthop>,
    pub(super) flags: u8,
    pub(super) remote_ip: Option<Ipv4Addr>,
}

pub(super) struct AreaSpfResult {
    pub(super) networks: Vec<(Ipv4Net, u32, BTreeSet<Nexthop>)>,
    pub(super) routers: Vec<ReachableRouter>,
}

#[allow(clippy::too_many_lines)]
pub(super) fn run_area_dijkstra(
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
                    let Some(address) = transit_address(dr_ip, attached, &router_lsas) else {
                        continue;
                    };
                    // A directly attached network has only an outgoing interface.
                    // Resolve its gateway from the attached router's backlink.
                    let hops = u_hops
                        .iter()
                        .cloned()
                        .map(|mut hop| {
                            hop.gateway.get_or_insert(IpAddr::V4(address));
                            hop
                        })
                        .collect();
                    relax_vertex(target, cost, hops, &mut dist, &mut first_hops, &mut heap);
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

fn transit_address(
    dr_ip: Ipv4Addr,
    attached_router: Ipv4Addr,
    router_lsas: &BTreeMap<Ipv4Addr, &LsaV2>,
) -> Option<Ipv4Addr> {
    let LsaBodyV2::Router(router) = &router_lsas.get(&attached_router)?.body else {
        return None;
    };
    router
        .links
        .iter()
        .find(|l| l.link_type == RouterLinkType::Transit && l.link_id == dr_ip)
        .map(|l| l.link_data)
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
            let gw = if link_type == RouterLinkType::Transit {
                None
            } else {
                peer_ips
                    .get(&(iface.name.clone(), link_id))
                    .copied()
                    .map(IpAddr::V4)
            };
            hops.insert(Nexthop {
                interface: iface.name.clone(),
                gateway: gw,
            });
        }
    }
    hops
}
