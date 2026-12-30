//! IPv6 border advertisements and NSSA translation.
use super::{
    EngineConfig, LsaBodyV3, LsaV2, LsaV3, OspfAction, OspfV3Prefix, V3Engine,
    lsdb::{Scope, Update},
    routes::{Areas, destination},
};
use crate::AreaType;
use ipnet::IpNet;
use ospf_wire::v3::ExternalV3;
use std::collections::BTreeMap;

fn prefix(net: IpNet) -> Option<OspfV3Prefix> {
    let IpNet::V6(n) = net else {
        return None;
    };
    Some(OspfV3Prefix {
        address: n.network(),
        prefix_len: n.prefix_len(),
        prefix_options: 0,
        metric: 0,
    })
}

impl V3Engine {
    pub(super) fn advertise_border(
        &mut self,
        config: &EngineConfig,
        areas: &Areas,
        inter: &super::routes::Paths,
        actions: &mut Vec<OspfAction>,
    ) {
        self.self_seq = LsaV2::next_seq(self.self_seq);
        let mut desired = Vec::new();
        if areas.len() > 1 {
            for &target in areas.keys() {
                let mut nets = BTreeMap::new();
                if let AreaType::Stub { default_cost, .. } = config.area_type(target) {
                    nets.insert(IpNet::V6(ipnet::Ipv6Net::default()), default_cost);
                }
                if !matches!(
                    config.area_type(target),
                    AreaType::Stub {
                        no_summary: true,
                        ..
                    }
                ) {
                    for iface in config
                        .interfaces
                        .iter()
                        .filter(|iface| iface.up && iface.area != target)
                    {
                        for p in &iface.ipv6_prefixes {
                            nets.insert(
                                IpNet::V6(p.trunc()),
                                if iface.passive {
                                    0
                                } else {
                                    u32::from(iface.cost)
                                },
                            );
                        }
                    }
                    if !target.is_unspecified() {
                        for (&net, (cost, _)) in inter {
                            nets.entry(net).or_insert(*cost);
                        }
                    }
                    for (&source, paths) in areas {
                        if source == target {
                            continue;
                        }
                        for r in &paths.routes {
                            let cost = nets.entry(r.prefix).or_insert(r.metric);
                            *cost = (*cost).min(r.metric);
                        }
                        if config.area_type(target) == AreaType::Normal
                            && config.area_type(source) == AreaType::Normal
                        {
                            for (&router, (cost, _, flags)) in &paths.routers {
                                if flags & 2 != 0 {
                                    desired.push((
                                        Scope::Area(target),
                                        LsaV3::new(
                                            0,
                                            router.into(),
                                            config.router_id,
                                            self.self_seq,
                                            LsaBodyV3::InterRouter {
                                                router,
                                                metric: *cost,
                                                options: 0x13,
                                            },
                                        ),
                                    ));
                                }
                            }
                        }
                    }
                }
                for (id, (net, metric)) in (1u32..).zip(nets) {
                    if let Some(prefix) = prefix(net) {
                        desired.push((
                            Scope::Area(target),
                            LsaV3::new(
                                0,
                                id,
                                config.router_id,
                                self.self_seq,
                                LsaBodyV3::InterPrefix { prefix, metric },
                            ),
                        ));
                    }
                }
            }
        }
        desired.extend(self.external_lsas(config, areas));
        let changes = self.reconcile(config.router_id, desired, &[0x2003, 0x2004, 0x4005, 0x2007]);
        self.flood(config, &changes, None, actions);
    }

    fn external_lsas(&self, config: &EngineConfig, areas: &Areas) -> Vec<Update> {
        let normal = areas
            .keys()
            .any(|a| config.area_type(*a) == AreaType::Normal);
        let mut entries = BTreeMap::new();
        if config.redistribute_connected {
            for net in &config.connected_v6 {
                let Some(prefix) = prefix(IpNet::V6(*net)) else {
                    continue;
                };
                let ext = ExternalV3 {
                    prefix,
                    type2: config.external_metric_type != 1,
                    metric: config.external_metric,
                    forwarding: None,
                    tag: None,
                    reference: None,
                };
                if normal {
                    entries.insert((Scope::As, IpNet::V6(*net)), ext);
                }
                for &area in areas
                    .keys()
                    .filter(|a| config.area_type(**a) == AreaType::Nssa)
                {
                    let mut local = ext;
                    if !normal {
                        local.forwarding = config
                            .interfaces
                            .iter()
                            .filter(|iface| iface.up && iface.area == area)
                            .flat_map(|iface| &iface.ipv6_prefixes)
                            .map(ipnet::Ipv6Net::addr)
                            .find(|a| {
                                !a.is_unicast_link_local()
                                    && !a.is_loopback()
                                    && !a.is_unspecified()
                            });
                        if local.forwarding.is_some() {
                            local.prefix.prefix_options |= 8;
                        }
                    }
                    entries.insert((Scope::Area(area), IpNet::V6(*net)), local);
                }
            }
        }
        if normal {
            for ((scope, lsa_key), lsa) in &self.lsdb {
                if let (Scope::Area(area), LsaBodyV3::Nssa(mut ext)) = (scope, lsa.body.clone())
                    && !lsa.header.is_max_age()
                    && ext.prefix.prefix_options & 8 != 0
                    && ext.forwarding.is_some()
                    && let Some(paths) = areas.get(area)
                    && paths.routers.contains_key(&lsa_key.advertising_router)
                    && !paths
                        .routers
                        .iter()
                        .any(|(id, r)| *id > config.router_id && r.2 & 1 != 0)
                    && let Some(net) = destination(ext.prefix)
                {
                    ext.prefix.prefix_options &= !8;
                    entries.entry((Scope::As, net)).or_insert(ext);
                }
            }
        }
        (1u32..)
            .zip(entries)
            .map(|(id, ((scope, _), e))| {
                let body = if scope == Scope::As {
                    LsaBodyV3::External(e)
                } else {
                    LsaBodyV3::Nssa(e)
                };
                (
                    scope,
                    LsaV3::new(0, id, config.router_id, self.self_seq, body),
                )
            })
            .collect()
    }
}
