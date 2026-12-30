//! Connected external origination, NSSA translation and withdrawal.
use super::flooding::is_stub_area;
use super::lsdb::LsdbV2;
use super::originate::{active_areas, next_seq_for};
use crate::{AreaType, EngineConfig};
use ospf_wire::v2::{AsExternalLsaV2, LsaBodyV2, LsaKeyV2, LsaV2};
use ospf_wire::{LS_INFINITY, LS_TYPE_AS_EXTERNAL, OPT_E};
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
type ExternalMap = BTreeMap<(Option<Ipv4Addr>, ipnet::Ipv4Net), (u8, AsExternalLsaV2)>;
fn local_externals(config: &EngineConfig, areas: &BTreeSet<Ipv4Addr>, normal: bool) -> ExternalMap {
    let mut desired = BTreeMap::new();
    if config.redistribute_connected {
        for net in &config.connected_v4 {
            let ext = AsExternalLsaV2 {
                network_mask: net.netmask(),
                external_type2: config.external_metric_type != 1,
                metric: config.external_metric.min(LS_INFINITY),
                forwarding_address: Ipv4Addr::UNSPECIFIED,
                external_route_tag: 0,
            };
            if normal {
                desired.insert((None, net.trunc()), (OPT_E, ext.clone()));
            }
            for &area in areas {
                if config.area_type(area) != AreaType::Nssa {
                    continue;
                }
                let fa = config
                    .interfaces
                    .iter()
                    .filter(|i| i.area == area && i.up && !i.passive)
                    .find_map(|i| i.ipv4.map(|addr| addr.addr()))
                    .unwrap_or(Ipv4Addr::UNSPECIFIED);
                let options = if normal || fa.is_unspecified() {
                    0
                } else {
                    ospf_wire::OPT_NP
                };
                desired.insert(
                    (Some(area), net.trunc()),
                    (
                        options,
                        AsExternalLsaV2 {
                            forwarding_address: fa,
                            ..ext.clone()
                        },
                    ),
                );
            }
        }
    }
    desired
}

pub(super) fn sync_externals(
    config: &EngineConfig,
    now_ms: u64,
    lsdb: &mut LsdbV2,
    out: &mut Vec<(Option<Ipv4Addr>, LsaV2)>,
    spf: Option<(&super::spf::SpfV2Output, &crate::nssa::Election)>,
) {
    let areas = active_areas(config, false);
    let normal = areas.iter().any(|a| !is_stub_area(config, *a));
    let mut desired = local_externals(config, &areas, normal);
    if normal && let Some((paths, election)) = spf {
        translate(config, lsdb, paths, election, &mut desired);
    }
    let mut ids = BTreeMap::<_, super::originate::PrefixIds>::new();
    let desired: BTreeMap<_, _> = desired
        .into_iter()
        .rev()
        .filter_map(|((scope, net), value)| {
            let id = ids.entry(scope).or_default().allocate(net)?;
            Some(((scope, id), value))
        })
        .collect();
    let stale: Vec<_> = lsdb
        .areas
        .iter()
        .flat_map(|(&a, db)| {
            db.keys()
                .filter(|k| k.ls_type == 7)
                .map(move |k| (Some(a), *k))
        })
        .chain(lsdb.as_external.keys().map(|k| (None, *k)))
        .filter(|(scope, k)| {
            k.advertising_router == config.router_id
                && !desired.contains_key(&(*scope, k.link_state_id))
                && (scope.is_some()
                    || spf.is_some()
                    || !areas.iter().any(|a| config.area_type(*a) == AreaType::Nssa))
        })
        .collect();
    for (scope, key) in stale {
        if let Some(aged) = lsdb.premature_age(scope, &key) {
            out.push((scope, aged));
        }
    }
    for ((scope, id), (opts, external)) in desired {
        let area = scope.unwrap_or(Ipv4Addr::UNSPECIFIED);
        let key = LsaKeyV2 {
            ls_type: if scope.is_some() {
                7
            } else {
                LS_TYPE_AS_EXTERNAL
            },
            link_state_id: id,
            advertising_router: config.router_id,
        };
        let body = LsaBodyV2::AsExternal(external);
        if lsdb.get(area, &key).is_some_and(|e| {
            e.lsa.body == body
                && e.lsa.header.options == opts
                && e.lsa.header.ls_age < ospf_wire::LS_REFRESH_TIME
        }) {
            continue;
        }
        let mut lsa = LsaV2::new(
            0,
            opts,
            id,
            config.router_id,
            next_seq_for(lsdb, area, &key),
            body,
        );
        lsa.header.ls_type = key.ls_type;
        lsa.finalize();
        if let Some(lsa) = lsdb.originate(area, lsa, now_ms) {
            out.push((scope, lsa));
        }
    }
}

fn translate(
    config: &EngineConfig,
    lsdb: &LsdbV2,
    paths: &super::spf::SpfV2Output,
    election: &crate::nssa::Election,
    desired: &mut ExternalMap,
) {
    for (&area, db) in &lsdb.areas {
        if config.area_type(area) != AreaType::Nssa || !election.active(area) {
            continue;
        }
        let Some(policy) = config.translator(area) else {
            continue;
        };
        let mut translations = crate::nssa::Translations::default();
        for entry in db.values() {
            let h = entry.lsa.header;
            if h.ls_type != 7 || h.is_max_age() || h.options & ospf_wire::OPT_NP == 0 {
                continue;
            }
            if let LsaBodyV2::AsExternal(ext) = &entry.lsa.body
                && !ext.forwarding_address.is_unspecified()
                && paths
                    .asbr_candidates
                    .iter()
                    .any(|r| r.source_area == area && r.asbr_id == h.advertising_router)
                && paths.summary_candidates.iter().any(|r| {
                    r.source_area == area
                        && (u32::from(ext.forwarding_address) & u32::from(r.mask))
                            == u32::from(r.network)
                })
                && let Ok(net) = ipnet::Ipv4Net::with_netmask(h.link_state_id, ext.network_mask)
            {
                translations.add(
                    policy,
                    net.trunc().into(),
                    crate::nssa::External {
                        metric: ext.metric,
                        type2: ext.external_type2,
                        forwarding: Some(ext.forwarding_address.into()),
                        tag: Some(ext.external_route_tag),
                    },
                );
            }
        }
        for (net, ext) in translations.finish() {
            let ipnet::IpNet::V4(net) = net else {
                continue;
            };
            let forwarding_address = match ext.forwarding {
                Some(std::net::IpAddr::V4(ip)) => ip,
                _ => Ipv4Addr::UNSPECIFIED,
            };
            desired.entry((None, net.trunc())).or_insert((
                OPT_E,
                AsExternalLsaV2 {
                    network_mask: net.netmask(),
                    external_type2: ext.type2,
                    metric: ext.metric,
                    forwarding_address,
                    external_route_tag: ext.tag.unwrap_or_default(),
                },
            ));
        }
    }
}
