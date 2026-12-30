//! Broadcast election and transit network advertisements, keyed by router ID.
use super::{
    EngineConfig, InterfaceConfig, Ipv4Addr, LsaBodyV3, LsaV3, NeighborState, OspfAction,
    RouterLinkType, RouterLinkV3, V3Engine,
    lsdb::{Scope, Update},
};
use crate::{
    NetworkType,
    v2::interface::{ElectionCandidate, InterfaceRuntime, elect_dr_bdr},
};

impl V3Engine {
    pub(crate) fn is_designated(&self, name: &str) -> bool {
        self.lans
            .get(name)
            .is_some_and(InterfaceRuntime::is_dr_or_bdr)
    }

    pub(super) fn elect(
        &mut self,
        config: &EngineConfig,
        iface: &InterfaceConfig,
        now: u64,
        actions: &mut Vec<OspfAction>,
    ) -> bool {
        if iface.network_type != NetworkType::Broadcast
            || !iface.up
            || iface.passive
            || iface.ipv6_link_local.is_none()
        {
            return false;
        }
        let rt = self
            .lans
            .entry(iface.name.clone())
            .or_insert_with(|| InterfaceRuntime::from_config(iface, now));
        let peers: Vec<_> = self
            .neighbors
            .iter()
            .filter(|((name, _), neighbor)| {
                *name == iface.name && neighbor.state >= NeighborState::TwoWay
            })
            .map(|(_, neighbor)| neighbor.candidate)
            .collect();
        if rt.wait_timer_ms.is_some_and(|end| now < end)
            && !peers.iter().any(|p| {
                p.ip == p.declared_bdr || (p.ip == p.declared_dr && p.declared_bdr.is_unspecified())
            })
        {
            return false;
        }
        rt.wait_timer_ms = None;
        let local = ElectionCandidate {
            router_id: config.router_id,
            ip: config.router_id,
            priority: iface.priority,
            declared_dr: rt.dr,
            declared_bdr: rt.bdr,
        };
        let election = elect_dr_bdr(local, &peers, rt.dr, rt.bdr);
        let joined = rt.is_dr_or_bdr();
        rt.dr = election.dr;
        rt.bdr = election.bdr;
        rt.state = election.state;
        if joined != rt.is_dr_or_bdr() {
            actions.push(OspfAction::SetAllDRoutersV3 {
                iface: iface.name.clone(),
                join: !joined,
            });
        }
        if election.changed {
            self.emit_hello(config, iface, actions);
        }
        election.changed
    }

    pub(super) fn designated(&self, name: &str) -> (Ipv4Addr, Ipv4Addr) {
        self.lans
            .get(name)
            .map_or((Ipv4Addr::UNSPECIFIED, Ipv4Addr::UNSPECIFIED), |r| {
                (r.dr, r.bdr)
            })
    }

    pub(super) fn transit(
        &self,
        config: &EngineConfig,
        iface: &InterfaceConfig,
        out: &mut Vec<Update>,
    ) -> Option<RouterLinkV3> {
        let (dr, _) = self.designated(&iface.name);
        if dr.is_unspecified() {
            return None;
        }
        let dr_id = if dr == config.router_id {
            let mut routers = vec![dr];
            routers.extend(
                self.neighbors
                    .iter()
                    .filter(|((name, _), neighbor)| {
                        *name == iface.name && neighbor.state == NeighborState::Full
                    })
                    .map(|((_, id), _)| *id),
            );
            if routers.len() < 2 {
                return None;
            }
            out.push((
                Scope::Area(iface.area),
                self.network_prefixes(iface, dr, &routers),
            ));
            out.push((
                Scope::Area(iface.area),
                LsaV3::new(
                    0,
                    iface.if_index,
                    dr,
                    ospf_wire::INITIAL_SEQUENCE_NUMBER,
                    LsaBodyV3::Network {
                        options: super::options(config, iface.area),
                        routers,
                    },
                ),
            ));
            iface.if_index
        } else {
            self.neighbors
                .get(&(iface.name.clone(), dr))
                .filter(|neighbor| neighbor.state == NeighborState::Full)?
                .peer_if_id
        };
        Some(RouterLinkV3 {
            link_type: RouterLinkType::Transit,
            metric: iface.cost,
            interface_id: iface.if_index,
            neighbor_interface_id: dr_id,
            neighbor_router_id: dr,
        })
    }
}
