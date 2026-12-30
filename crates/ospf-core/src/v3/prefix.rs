//! Network-referenced prefix origination and transit vertex costs.
use super::{
    InterfaceConfig, IntraAreaPrefixLsaV3, LsaBodyV3, LsaKeyV3, LsaV3, OspfV3Prefix,
    RouterLinkType, V3Engine, lsdb::Scope,
};
use crate::Nexthop;
use ospf_wire::v3::LSA_V3_NETWORK;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::Ipv4Addr,
};

impl V3Engine {
    pub(super) fn network_prefixes(
        &self,
        iface: &InterfaceConfig,
        dr: Ipv4Addr,
        routers: &[Ipv4Addr],
    ) -> LsaV3 {
        let mut prefixes = BTreeMap::new();
        for p in &iface.ipv6_prefixes {
            if p.prefix_len() != 128 {
                prefixes.insert((p.network(), p.prefix_len()), 0);
            }
        }
        for ((scope, key), lsa) in &self.lsdb {
            if *scope != Scope::Link(iface.if_index)
                || key.advertising_router == dr
                || !routers.contains(&key.advertising_router)
                || lsa.header.is_max_age()
            {
                continue;
            }
            if let LsaBodyV3::Link(link) = &lsa.body {
                for p in &link.prefixes {
                    if p.prefix_options & 2 == 0 && !p.address.is_unicast_link_local() {
                        *prefixes.entry((p.address, p.prefix_len)).or_default() |= p.prefix_options;
                    }
                }
            }
        }
        let prefixes = prefixes
            .into_iter()
            .map(|((address, prefix_len), prefix_options)| OspfV3Prefix {
                address,
                prefix_len,
                prefix_options,
                metric: 0,
            })
            .collect();
        LsaV3::new(
            0,
            iface.if_index,
            dr,
            ospf_wire::INITIAL_SEQUENCE_NUMBER,
            LsaBodyV3::IntraAreaPrefix(IntraAreaPrefixLsaV3 {
                ref_ls_type: LSA_V3_NETWORK,
                ref_link_state_id: iface.if_index,
                ref_advertising_router: dr,
                prefixes,
            }),
        )
    }
}

pub(super) fn transit_cost(
    iap: &IntraAreaPrefixLsaV3,
    db: &BTreeMap<LsaKeyV3, LsaV3>,
    dist: &BTreeMap<Ipv4Addr, u32>,
    hops: &BTreeMap<Ipv4Addr, BTreeSet<Nexthop>>,
    interfaces: &[InterfaceConfig],
) -> Option<(u32, BTreeSet<Nexthop>)> {
    let key = LsaKeyV3 {
        ls_type: LSA_V3_NETWORK,
        link_state_id: iap.ref_link_state_id,
        advertising_router: iap.ref_advertising_router,
    };
    let LsaBodyV3::Network { routers, .. } = &db.get(&key).filter(|l| !l.header.is_max_age())?.body
    else {
        return None;
    };
    let mut best = u32::MAX;
    let mut via = BTreeSet::new();
    for lsa in db.values() {
        let id = lsa.header.advertising_router;
        if !routers.contains(&id) || lsa.header.is_max_age() {
            continue;
        }
        let (LsaBodyV3::Router(router), Some(base)) = (&lsa.body, dist.get(&id)) else {
            continue;
        };
        for link in &router.links {
            if link.link_type == RouterLinkType::Transit
                && link.neighbor_router_id == key.advertising_router
                && link.neighbor_interface_id == key.link_state_id
            {
                let cost = base.saturating_add(u32::from(link.metric));
                if cost < best {
                    best = cost;
                    via.clear();
                }
                if cost != best {
                    continue;
                }
                if let Some(paths) = hops.get(&id) {
                    via.extend(paths.iter().cloned());
                } else if *base == 0
                    && let Some(local) = interfaces
                        .iter()
                        .find(|i| i.up && i.if_index == link.interface_id)
                {
                    via.insert(Nexthop {
                        interface: local.name.clone(),
                        gateway: None,
                    });
                }
            }
        }
    }
    (!via.is_empty()).then_some((best, via))
}
