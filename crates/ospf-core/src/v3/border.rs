//! IPv6 border advertisements.
use super::{
    EngineConfig, LsaBodyV3, LsaV2, LsaV3, OspfAction, OspfV3Prefix, V3Engine, lsdb::Scope,
    routes::Areas,
};
use crate::AreaType;
use ipnet::IpNet;

use std::collections::BTreeMap;

pub(super) fn prefix(net: IpNet) -> Option<OspfV3Prefix> {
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
                let mut summaries = crate::ranges::Summaries::default();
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
                            summaries.add(
                                config,
                                iface.area,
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
                            summaries.add(config, source, r.prefix, r.metric);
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
                nets.extend(summaries.finish());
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
}
