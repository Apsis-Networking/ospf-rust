//! Build router links and originate DR network advertisements.
use super::{
    BTreeMap, EngineConfig, InterfaceConfig, InterfaceRuntime, InterfaceState, Ipv4Addr,
    LS_TYPE_NETWORK, LsaBodyV2, LsaKeyV2, LsaV2, LsdbV2, NeighborState, NeighborV2, NetworkLsaV2,
    NetworkType, RouterLinkType, RouterLinkV2, next_seq_for,
};
#[allow(clippy::too_many_lines)]
pub(super) fn build_interface_links(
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
