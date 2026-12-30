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
