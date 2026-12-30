//! RFC 2328 §12.4 Origination of Router-LSAs (Type 1), Network-LSAs (Type 2),
//! Summary-LSAs (Types 3 & 4), and AS-External-LSAs (Type 5).

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use ospf_wire::v2::{
    LsaBodyV2, LsaKeyV2, LsaV2, NetworkLsaV2, RouterLinkType, RouterLinkV2, RouterLsaV2,
    SummaryLsaV2,
};
use ospf_wire::{
    INITIAL_SEQUENCE_NUMBER, LS_INFINITY, LS_TYPE_NETWORK, LS_TYPE_ROUTER, LS_TYPE_SUMMARY_ASBR,
    LS_TYPE_SUMMARY_NET, OPT_E, ROUTER_FLAG_B, ROUTER_FLAG_E, ROUTER_FLAG_V,
};

use crate::types::{
    AreaType, EngineConfig, InterfaceConfig, InterfaceState, NeighborState, NetworkType,
};
use crate::v2::flooding::is_stub_area;
use crate::v2::interface::InterfaceRuntime;
use crate::v2::lsdb::LsdbV2;
use crate::v2::neighbor::NeighborV2;
mod links;
mod summaries;
use links::build_interface_links;
pub use summaries::{AsbrCandidate, SummaryCandidate, originate_summary_lsas};
/// Virtual link descriptor included in backbone Router-LSA (RFC 2328 §12.4.1.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActiveVirtualLink {
    /// Remote ABR Router ID.
    pub neighbor_router_id: Ipv4Addr,
    /// Local interface IPv4 address used to reach the virtual neighbor.
    pub local_ip: Ipv4Addr,
    /// Transit area ID.
    pub transit_area: Ipv4Addr,
    /// Computed OSPF cost through the transit area.
    pub cost: u16,
}

/// Return all distinct Area IDs this router actively participates in.
#[must_use]
pub fn active_areas(config: &EngineConfig, has_active_vlinks: bool) -> BTreeSet<Ipv4Addr> {
    let mut areas = BTreeSet::new();
    for iface in &config.interfaces {
        if iface.up {
            areas.insert(iface.area);
        }
    }
    if areas.is_empty() {
        areas.insert(config.area);
    }
    if has_active_vlinks {
        areas.insert(Ipv4Addr::UNSPECIFIED);
    }
    areas
}

/// True if this router is an Area Border Router (attached to >= 2 active areas, RFC 2328 §3.3).
#[must_use]
pub fn is_abr(config: &EngineConfig, has_active_vlinks: bool) -> bool {
    active_areas(config, has_active_vlinks).len() > 1
}

/// True if this router is an AS Boundary Router (originates Type-5 LSAs).
#[must_use]
pub const fn is_asbr(config: &EngineConfig) -> bool {
    config.redistribute_connected
}

/// Compute the next sequence number for `(area_id, key)`, advancing past any existing LSDB copy.
#[must_use]
pub fn next_seq_for(lsdb: &LsdbV2, area_id: Ipv4Addr, key: &LsaKeyV2) -> i32 {
    lsdb.get(area_id, key).map_or(INITIAL_SEQUENCE_NUMBER, |e| {
        LsaV2::next_seq(e.lsa.header.ls_sequence_number)
    })
}

/// Originate Router-LSAs (Type 1), Network-LSAs (Type 2), and AS-External-LSAs (Type 5),
/// returning `(scope_area, lsa)` pairs to flood (including MaxAge flushes for stale LSAs).
#[allow(clippy::too_many_arguments)]
pub fn originate_base_lsas(
    config: &EngineConfig,
    ifaces: &BTreeMap<String, InterfaceRuntime>,
    neighbors: &BTreeMap<(String, Ipv4Addr), NeighborV2>,
    active_vlinks: &[ActiveVirtualLink],
    now_ms: u64,
    lsdb: &mut LsdbV2,
) -> Vec<(Option<Ipv4Addr>, LsaV2)> {
    let mut out = Vec::new();
    let areas = active_areas(config, !active_vlinks.is_empty());
    let is_border = areas.len() > 1;
    let is_as_boundary = is_asbr(config);

    for &area_id in &areas {
        let opts = if is_stub_area(config, area_id) {
            0
        } else {
            OPT_E
        };
        let is_transit_for_vl = active_vlinks.iter().any(|vl| vl.transit_area == area_id);
        let mut flags = 0u8;
        if is_border {
            flags |= ROUTER_FLAG_B;
            flags |= config.nt_flag(area_id);
        }
        if (is_as_boundary
            || is_border && areas.iter().any(|a| config.area_type(*a) == AreaType::Nssa))
            && !matches!(config.area_type(area_id), AreaType::Stub { .. })
        {
            flags |= ROUTER_FLAG_E;
        }
        if is_transit_for_vl {
            flags |= ROUTER_FLAG_V;
        }

        let mut links = Vec::new();
        let mut active_net_lsa_ids = BTreeSet::new();

        for iface in &config.interfaces {
            if !iface.up || iface.area != area_id {
                continue;
            }
            if let Some(net_lsa) =
                build_interface_links(config, iface, opts, ifaces, neighbors, lsdb, &mut links)
            {
                active_net_lsa_ids.insert(net_lsa.header.link_state_id);
                if let Some(lsa) = lsdb.originate(area_id, net_lsa, now_ms) {
                    out.push((Some(area_id), lsa));
                }
            }
        }

        // RFC 2328 §12.4.1.3: Backbone Router-LSA includes Full virtual links.
        if area_id.is_unspecified() {
            for vl in active_vlinks {
                links.push(RouterLinkV2 {
                    link_id: vl.neighbor_router_id,
                    link_data: vl.local_ip,
                    link_type: RouterLinkType::Virtual,
                    metric: vl.cost,
                });
            }
        }

        let r_key = LsaKeyV2 {
            ls_type: LS_TYPE_ROUTER,
            link_state_id: config.router_id,
            advertising_router: config.router_id,
        };
        let r_seq = next_seq_for(lsdb, area_id, &r_key);
        let router_lsa = LsaV2::new(
            0,
            opts,
            config.router_id,
            config.router_id,
            r_seq,
            LsaBodyV2::Router(RouterLsaV2 { flags, links }),
        );
        if let Some(lsa) = lsdb.originate(area_id, router_lsa, now_ms) {
            out.push((Some(area_id), lsa));
        }

        // Prematurely age any stale self-originated Network-LSAs in this area.
        let stale_net_keys: Vec<LsaKeyV2> = lsdb
            .areas
            .get(&area_id)
            .into_iter()
            .flat_map(|db| db.keys())
            .filter(|k| {
                k.ls_type == LS_TYPE_NETWORK
                    && k.advertising_router == config.router_id
                    && !active_net_lsa_ids.contains(&k.link_state_id)
            })
            .copied()
            .collect();
        for key in stale_net_keys {
            if let Some(aged) = lsdb.premature_age(Some(area_id), &key) {
                out.push((Some(area_id), aged));
            }
        }
    }

    super::external::sync_externals(config, now_ms, lsdb, &mut out, None);
    out
}

/// Allocate unique IDs within one scope and LSA type (RFC 2328 Appendix E).
/// Visit prefixes in reverse network order so nested subnets get first choice.
#[derive(Default)]
pub(super) struct PrefixIds(BTreeSet<Ipv4Addr>);
impl PrefixIds {
    pub(super) fn allocate(&mut self, net: ipnet::Ipv4Net) -> Option<Ipv4Addr> {
        if self.0.insert(net.network()) {
            return Some(net.network());
        }
        (u32::from(net.network())..=u32::from(net.broadcast()))
            .rev()
            .map(Ipv4Addr::from)
            .find(|id| self.0.insert(*id))
    }
}
