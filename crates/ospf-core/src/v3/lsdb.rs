//! Scope selection, refresh, withdrawal and aging.
use super::{EngineConfig, InterfaceConfig, Ipv4Addr, LsaKeyV3, LsaV3, OspfAction, V3Engine};
use crate::AreaType;
use ospf_wire::v3::{LSA_V3_INTER_ROUTER, LSA_V3_NSSA};
use ospf_wire::{LS_REFRESH_TIME, MAX_AGE};
use std::collections::BTreeSet;

#[derive(
    serde::Serialize, serde::Deserialize, Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd,
)]
pub(super) enum Scope {
    Link(u32),
    Area(Ipv4Addr),
    As,
}
pub(super) type Update = (Scope, LsaV3);

pub(super) fn scope(config: &EngineConfig, i: &InterfaceConfig, k: LsaKeyV3) -> Option<Scope> {
    let area = config.area_type(i.area);
    match k.ls_type {
        LSA_V3_NSSA if area != AreaType::Nssa => None,
        LSA_V3_INTER_ROUTER if area != AreaType::Normal => None,
        ty if ty & 0x6000 == 0x2000 => Some(Scope::Area(i.area)),
        ty if ty & 0x6000 == 0x4000 => (area == AreaType::Normal).then_some(Scope::As),
        ty if ty & 0x6000 == 0 => Some(Scope::Link(i.if_index)),
        _ => None,
    }
}

impl V3Engine {
    pub(super) fn reconcile(
        &mut self,
        router: Ipv4Addr,
        desired: Vec<Update>,
        types: &[u16],
    ) -> Vec<Update> {
        let mut keep = BTreeSet::new();
        let mut changes = Vec::new();
        for (scope, lsa) in desired {
            let key = (scope, lsa.header.key());
            keep.insert(key);
            if self
                .lsdb
                .get(&key)
                .is_some_and(|old| old.body == lsa.body && old.header.ls_age < LS_REFRESH_TIME)
            {
                continue;
            }
            self.lsdb.insert(key, lsa.clone());
            changes.push((scope, lsa));
        }
        for (&(scope, key), lsa) in &mut self.lsdb {
            if key.advertising_router == router
                && types.contains(&key.ls_type)
                && !keep.contains(&(scope, key))
                && !lsa.header.is_max_age()
            {
                lsa.header.ls_age = MAX_AGE;
                changes.push((scope, lsa.clone()));
            }
        }
        changes
    }

    pub(crate) fn age_lsdb(
        &mut self,
        config: &EngineConfig,
        elapsed: u16,
        actions: &mut Vec<OspfAction>,
    ) -> bool {
        let mut updates = Vec::new();
        let mut refresh = false;
        self.lsdb.retain(|(scope, _), lsa| {
            if lsa.header.is_max_age() {
                return self.neighbors.iter().any(|((name, _), n)| {
                    n.pending.contains_key(&lsa.header.key())
                        && config.interfaces.iter().any(|i| {
                            i.name == *name
                                && self::scope(config, i, lsa.header.key()) == Some(*scope)
                        })
                });
            }
            lsa.header.ls_age = lsa.header.ls_age.saturating_add(elapsed).min(MAX_AGE);
            if lsa.header.advertising_router == config.router_id {
                refresh |= lsa.header.ls_age >= LS_REFRESH_TIME;
            } else if lsa.header.is_max_age() {
                updates.push((*scope, lsa.clone()));
            }
            true
        });
        if refresh {
            updates.extend(self.originate_self_lsas(config));
        }
        self.flood(config, &updates, None, actions);
        refresh || !updates.is_empty()
    }
}

impl V3Engine {
    pub(super) fn correct_self_lsa(&mut self, scope: Scope, mut received: LsaV3) -> LsaV3 {
        let key = (scope, received.header.key());
        self.self_seq = self.self_seq.max(received.header.ls_sequence_number);
        if let Some(local) = self.lsdb.get(&key).filter(|lsa| !lsa.header.is_max_age()) {
            received = local.clone();
            self.self_seq = super::LsaV2::next_seq(self.self_seq);
            received.header.ls_sequence_number = self.self_seq;
            received.header.ls_age = 0;
            received.finalize();
        } else {
            received.header.ls_age = MAX_AGE;
        }
        self.lsdb.insert(key, received.clone());
        received
    }
}
