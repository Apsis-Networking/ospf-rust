//! OSPFv3 connected redistribution and Type-7 translation.
use super::{
    EngineConfig, LsaBodyV3, LsaV3, V3Engine,
    border::prefix,
    lsdb::{Scope, Update},
    routes::{Areas, destination},
};
use crate::AreaType;
use ipnet::IpNet;
use ospf_wire::v3::ExternalV3;
use std::collections::BTreeMap;

impl V3Engine {
    pub(super) fn external_lsas(&self, config: &EngineConfig, areas: &Areas) -> Vec<Update> {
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
            self.translate(config, areas, &mut entries);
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
                    LsaV3::new(
                        0,
                        id,
                        config.router_id,
                        ospf_wire::INITIAL_SEQUENCE_NUMBER,
                        body,
                    ),
                )
            })
            .collect()
    }

    fn translate(
        &self,
        config: &EngineConfig,
        areas: &Areas,
        entries: &mut BTreeMap<(Scope, IpNet), ExternalV3>,
    ) {
        let mut translations = BTreeMap::<_, crate::nssa::Translations>::new();
        for ((scope, lsa_key), lsa) in &self.lsdb {
            if let (Scope::Area(area), LsaBodyV3::Nssa(ext)) = (scope, lsa.body.clone())
                && !lsa.header.is_max_age()
                && ext.prefix.prefix_options & 8 != 0
                && let Some(fa) = ext.forwarding
                && !fa.is_unspecified()
                && !fa.is_unicast_link_local()
                && let Some(policy) = config.translator(*area)
                && let Some(paths) = areas.get(area)
                && paths
                    .routers
                    .get(&lsa_key.advertising_router)
                    .is_some_and(|r| r.2 & 2 != 0)
                && self.translators.active(*area)
                && let Some(net) = destination(ext.prefix)
            {
                translations.entry(*area).or_default().add(
                    policy,
                    net,
                    crate::nssa::External {
                        type2: ext.type2,
                        metric: ext.metric,
                        forwarding: Some(fa.into()),
                        tag: ext.tag,
                    },
                );
            }
        }

        for area in translations.into_values() {
            for (net, ext) in area.finish() {
                let Some(prefix) = prefix(net) else {
                    continue;
                };
                let forwarding = match ext.forwarding {
                    Some(std::net::IpAddr::V6(ip)) => Some(ip),
                    _ => None,
                };
                entries.entry((Scope::As, net)).or_insert(ExternalV3 {
                    prefix,
                    type2: ext.type2,
                    metric: ext.metric,
                    forwarding,
                    tag: ext.tag,
                    reference: None,
                });
            }
        }
    }
}
