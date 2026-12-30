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
        c: &EngineConfig,
        i: &InterfaceConfig,
        now: u64,
        actions: &mut Vec<OspfAction>,
    ) -> bool {
        if i.network_type != NetworkType::Broadcast
            || !i.up
            || i.passive
            || i.ipv6_link_local.is_none()
        {
            return false;
        }
        let rt = self
            .lans
            .entry(i.name.clone())
            .or_insert_with(|| InterfaceRuntime::from_config(i, now));
        let peers: Vec<_> = self
            .neighbors
            .iter()
            .filter(|((name, _), n)| *name == i.name && n.state >= NeighborState::TwoWay)
            .map(|(_, n)| n.candidate)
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
            router_id: c.router_id,
            ip: c.router_id,
            priority: i.priority,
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
                iface: i.name.clone(),
                join: !joined,
            });
        }
        if election.changed {
            self.emit_hello(c, i, actions);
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
        c: &EngineConfig,
        i: &InterfaceConfig,
        out: &mut Vec<Update>,
    ) -> Option<RouterLinkV3> {
        let (dr, _) = self.designated(&i.name);
        if dr.is_unspecified() {
            return None;
        }
        let dr_id = if dr == c.router_id {
            let mut routers = vec![dr];
            routers.extend(
                self.neighbors
                    .iter()
                    .filter(|((name, _), n)| *name == i.name && n.state == NeighborState::Full)
                    .map(|((_, id), _)| *id),
            );
            if routers.len() < 2 {
                return None;
            }
            out.push((
                Scope::Area(i.area),
                LsaV3::new(
                    0,
                    i.if_index,
                    dr,
                    self.self_seq,
                    LsaBodyV3::Network {
                        options: super::options(c, i.area),
                        routers,
                    },
                ),
            ));
            i.if_index
        } else {
            self.neighbors
                .get(&(i.name.clone(), dr))
                .filter(|n| n.state == NeighborState::Full)?
                .peer_if_id
        };
        Some(RouterLinkV3 {
            link_type: RouterLinkType::Transit,
            metric: i.cost,
            interface_id: i.if_index,
            neighbor_interface_id: dr_id,
            neighbor_router_id: dr,
        })
    }
}
