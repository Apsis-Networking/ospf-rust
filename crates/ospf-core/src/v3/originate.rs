//! Local topology origination.
use super::lsdb::{Scope, Update};
use super::{
    EngineConfig, IntraAreaPrefixLsaV3, LSA_V3_ROUTER, LinkLsaV3, LsaBodyV3, LsaV2, LsaV3,
    NeighborState, OspfV3Prefix, RouterLinkType, RouterLinkV3, RouterLsaV3, V3Engine,
};
impl V3Engine {
    pub(super) fn originate_self_lsas(&mut self, config: &EngineConfig) -> Vec<Update> {
        if self.recovering {
            return Vec::new();
        }
        self.self_seq = LsaV2::next_seq(self.self_seq);
        let mut desired = Vec::new();
        let areas = crate::v2::originate::active_areas(config, false);
        for &area in &areas {
            desired.extend(self.area_lsas(config, area, areas.len() > 1));
        }
        self.reconcile(config.router_id, desired, &[0x2001, 8, 0x2009, 0x2002])
    }

    fn area_lsas(&self, config: &EngineConfig, area: std::net::Ipv4Addr, abr: bool) -> Vec<Update> {
        let seq = self.self_seq;
        let mut links = Vec::new();
        let mut prefixes = Vec::new();
        let mut generated = Vec::new();

        for iface in &config.interfaces {
            if !iface.up || iface.area != area {
                continue;
            }
            let before = links.len();
            if iface.network_type == crate::NetworkType::Broadcast {
                links.extend(self.transit(config, iface, &mut generated));
            } else {
                for ((name, rid), nbr) in &self.neighbors {
                    if name == &iface.name && nbr.state == NeighborState::Full {
                        links.push(RouterLinkV3 {
                            link_type: RouterLinkType::PointToPoint,
                            metric: iface.cost,
                            interface_id: iface.if_index,
                            neighbor_interface_id: nbr.peer_if_id,
                            neighbor_router_id: *rid,
                        });
                    }
                }
            }
            let mut link_prefixes = Vec::new();
            for p in &iface.ipv6_prefixes {
                let entry = OspfV3Prefix {
                    prefix_len: p.prefix_len(),
                    prefix_options: if p.prefix_len() == 128 { 0x02 } else { 0 },
                    metric: if iface.passive { 0 } else { iface.cost },
                    address: p.network(),
                };
                if iface.network_type != crate::NetworkType::Broadcast
                    || before == links.len()
                    || p.prefix_len() == 128
                {
                    prefixes.push(entry);
                }
                link_prefixes.push(OspfV3Prefix { metric: 0, ..entry });
            }
            if let Some(ll) = iface.ipv6_link_local
                && !iface.passive
            {
                let link_lsa = LsaV3::new(
                    0,
                    iface.if_index,
                    config.router_id,
                    seq,
                    LsaBodyV3::Link(LinkLsaV3 {
                        router_priority: iface.priority,
                        options: super::options(config, area),
                        link_local_address: ll,
                        prefixes: link_prefixes,
                    }),
                );
                generated.push((Scope::Link(iface.if_index), link_lsa));
            }
        }
        let r_lsa = LsaV3::new(
            0,
            0,
            config.router_id,
            seq,
            LsaBodyV3::Router(RouterLsaV3 {
                flags: u8::from(abr)
                    | if abr { config.nt_flag(area) } else { 0 }
                    | (u8::from(
                        config.redistribute_connected
                            || abr
                                && config
                                    .areas
                                    .iter()
                                    .any(|a| a.area_type == crate::AreaType::Nssa),
                    ) << 1),
                options: super::options(config, area),
                links,
            }),
        );
        generated.push((Scope::Area(area), r_lsa));

        let iap_lsa = LsaV3::new(
            0,
            0,
            config.router_id,
            seq,
            LsaBodyV3::IntraAreaPrefix(IntraAreaPrefixLsaV3 {
                ref_ls_type: LSA_V3_ROUTER,
                ref_link_state_id: 0,
                ref_advertising_router: config.router_id,
                prefixes,
            }),
        );
        generated.push((Scope::Area(area), iap_lsa));
        generated
    }
}
