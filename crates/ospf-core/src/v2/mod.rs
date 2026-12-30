//! OSPFv2 (RFC 2328) protocol engine coordinator.
pub(crate) mod restart;

mod exchange;
mod external;
pub mod flooding;
mod hello;
pub mod interface;
pub mod lsdb;
pub mod neighbor;
pub mod originate;
mod receive;
mod routes;
pub mod spf;
mod timers;
mod transmit;
pub mod virtual_link;

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

use ospf_wire::v2::{
    HelloV2, LsaHeaderV2, LsaKeyV2, LsaV2, LsrEntry, OspfV2Body, OspfV2Header, OspfV2Packet,
};
use ospf_wire::{
    ALL_DR_ROUTERS_V4, ALL_SPF_ROUTERS_V4, LS_TYPE_AS_EXTERNAL, OPT_E, decode_authenticated,
    encode_authenticated,
};

use crate::events::OspfAction;
use crate::types::{
    EngineConfig, InterfaceConfig, InterfaceState, LsdbEntrySnapshot, NeighborSnapshot,
    NeighborState, NetworkType,
};
use crate::v2::flooding::{flood_scoped, is_stub_area, process_received_lsas};
use crate::v2::interface::{
    ElectionCandidate, InterfaceRuntime, elect_dr_bdr, should_form_adjacency,
};
use crate::v2::lsdb::LsdbV2;
use crate::v2::neighbor::{NeighborEvent, NeighborV2};
use crate::v2::originate::originate_base_lsas;
use crate::v2::virtual_link::{
    VLINK_IFACE_PREFIX, VirtualLinkRuntime, collect_active_vlinks, sync_virtual_links,
};

/// Self-contained OSPFv2 protocol engine.
#[derive(Debug)]
pub(crate) struct V2Engine {
    pub(crate) grace_acks: BTreeMap<(String, Ipv4Addr), LsaHeaderV2>,
    pub(crate) recovering: bool,
    pub(crate) translators: crate::nssa::Election,
    pub(crate) ifaces: BTreeMap<String, InterfaceRuntime>,
    pub(crate) vlinks: Vec<VirtualLinkRuntime>,
    pub(crate) neighbors: BTreeMap<(String, Ipv4Addr), NeighborV2>,
    pub(crate) lsdb: LsdbV2,
}

impl V2Engine {
    pub(crate) fn new(config: &EngineConfig, now_ms: u64) -> Self {
        let mut ifaces = BTreeMap::new();
        for iface in &config.interfaces {
            ifaces.insert(
                iface.name.clone(),
                InterfaceRuntime::from_config(iface, now_ms),
            );
        }
        let mut vlinks = Vec::new();
        let mut neighbors = BTreeMap::new();
        sync_virtual_links(config, &mut vlinks, &mut neighbors);
        let mut eng = Self {
            grace_acks: BTreeMap::new(),
            recovering: false,
            translators: crate::nssa::Election::default(),
            ifaces,
            vlinks,
            neighbors,
            lsdb: LsdbV2::default(),
        };
        let _ = originate_base_lsas(
            config,
            &eng.ifaces,
            &eng.neighbors,
            &[],
            now_ms,
            &mut eng.lsdb,
        );
        eng
    }

    pub(crate) fn collect_snapshots(
        &self,
        now_ms: u64,
        neighbors: &mut Vec<NeighborSnapshot>,
        lsdb: &mut Vec<LsdbEntrySnapshot>,
    ) {
        for ((iface, _), n) in &self.neighbors {
            neighbors.push(NeighborSnapshot {
                family: "ipv4".to_string(),
                interface: iface.clone(),
                router_id: n.router_id,
                address: IpAddr::V4(n.src_ip),
                state: n.state,
                dead_remaining_ms: n.dead_at_ms.saturating_sub(now_ms),
            });
        }
        for lsa in self.lsdb.iter_all() {
            lsdb.push(LsdbEntrySnapshot {
                family: "ipv4".to_string(),
                ls_type: u16::from(lsa.header.ls_type),
                link_state_id: lsa.header.link_state_id.to_string(),
                advertising_router: lsa.header.advertising_router,
                sequence_number: lsa.header.ls_sequence_number,
                age: lsa.header.ls_age,
                checksum: lsa.header.ls_checksum,
            });
        }
    }

    #[must_use]
    pub(crate) fn interface_state(&self, iface_name: &str) -> Option<InterfaceState> {
        self.ifaces.get(iface_name).map(|rt| rt.state)
    }

    #[must_use]
    pub(crate) fn interface_dr_bdr(&self, iface_name: &str) -> Option<(Ipv4Addr, Ipv4Addr)> {
        self.ifaces.get(iface_name).map(|rt| (rt.dr, rt.bdr))
    }

    /// Advance OSPFv2 timers: `WaitTimer`, Hello, NBMA Poll, `DeadTimer`, and DBD/LSR/LSU rxmt.
    pub(crate) fn on_link_up(&mut self, iface: &InterfaceConfig, now_ms: u64) {
        self.ifaces
            .entry(iface.name.clone())
            .or_default()
            .on_interface_up(iface, now_ms);
    }

    pub(crate) fn on_link_down(&mut self, iface_name: &str, actions: &mut Vec<OspfAction>) {
        if let Some(rt) = self.ifaces.get_mut(iface_name) {
            if rt.is_dr_or_bdr() {
                actions.push(OspfAction::SetAllDRoutersV2 {
                    iface: iface_name.to_string(),
                    join: false,
                });
            }
            rt.on_interface_down();
        }
        self.neighbors.retain(|(i, _), _| i != iface_name);
    }

    pub(crate) fn on_config_updated(&mut self, config: &EngineConfig, now_ms: u64) {
        let valid_ifaces: BTreeSet<String> = config
            .interfaces
            .iter()
            .filter(|i| i.up && !i.passive)
            .map(|i| i.name.clone())
            .collect();
        self.neighbors.retain(|(iface, _), _| {
            valid_ifaces.contains(iface) || iface.starts_with(VLINK_IFACE_PREFIX)
        });
        sync_virtual_links(config, &mut self.vlinks, &mut self.neighbors);
        self.ifaces
            .retain(|name, _| config.interfaces.iter().any(|i| &i.name == name));
        for iface in &config.interfaces {
            self.ifaces
                .entry(iface.name.clone())
                .or_insert_with(|| InterfaceRuntime::from_config(iface, now_ms));
        }
    }

    pub(crate) fn refresh_and_flood(
        &mut self,
        config: &EngineConfig,
        now_ms: u64,
        actions: &mut Vec<OspfAction>,
    ) {
        self.originate_and_flood(config, now_ms, actions);
    }
}

fn area_options(config: &EngineConfig, area_id: Ipv4Addr) -> u8 {
    if config.area_type(area_id) == crate::AreaType::Nssa {
        ospf_wire::OPT_NP
    } else if is_stub_area(config, area_id) {
        0
    } else {
        OPT_E
    }
}

const fn v2_header(router_id: Ipv4Addr, area: Ipv4Addr) -> OspfV2Header {
    OspfV2Header {
        router_id,
        area_id: area,
        au_type: 0,
        authentication: [0; 8],
    }
}
