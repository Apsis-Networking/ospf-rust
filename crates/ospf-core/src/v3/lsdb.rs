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
        for (scope, mut lsa) in desired {
            let key = (scope, lsa.header.key());
            keep.insert(key);
            if let Some(old) = self.lsdb.get_mut(&key) {
                if old.body == lsa.body && old.header.ls_age < LS_REFRESH_TIME {
                    continue;
                }
                if old.header.ls_sequence_number == ospf_wire::MAX_SEQUENCE_NUMBER {
                    if !old.header.is_max_age() {
                        old.header.ls_age = MAX_AGE;
                        changes.push((scope, old.clone()));
                    }
                    continue;
                }
                lsa.header.ls_sequence_number = old.header.ls_sequence_number + 1;
                lsa.finalize();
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
                let pending = self.neighbors.iter().any(|((name, _), n)| {
                    (matches!(
                        n.state,
                        crate::NeighborState::Exchange | crate::NeighborState::Loading
                    ) || n.pending.contains_key(&lsa.header.key()))
                        && config.interfaces.iter().any(|i| {
                            i.name == *name
                                && self::scope(config, i, lsa.header.key()) == Some(*scope)
                        })
                });
                refresh |= !pending
                    && lsa.header.advertising_router == config.router_id
                    && lsa.header.ls_sequence_number == ospf_wire::MAX_SEQUENCE_NUMBER;
                return pending;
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
        let seq = received.header.ls_sequence_number;
        if seq != ospf_wire::MAX_SEQUENCE_NUMBER
            && let Some(local) = self.lsdb.get(&key).filter(|lsa| !lsa.header.is_max_age())
        {
            received = local.clone();
            received.header.ls_sequence_number = seq + 1;
            received.header.ls_age = 0;
            received.finalize();
        } else {
            received.header.ls_age = MAX_AGE;
        }
        self.lsdb.insert(key, received.clone());
        received
    }
}

#[test]
fn flush_before_restarting_sequence() {
    let config = EngineConfig::default();
    let mut engine = V3Engine::new(&config);
    let scope = Scope::Area(config.area);
    let mut lsa = LsaV3::new(
        0,
        0,
        config.router_id,
        i32::MAX,
        super::LsaBodyV3::Unknown(vec![]),
    );
    lsa.header.ls_type = 0x2001;
    lsa.finalize();
    let key = (scope, lsa.header.key());
    engine.lsdb.insert(key, lsa.clone());
    let flushed = engine.correct_self_lsa(scope, lsa);
    assert!(flushed.header.is_max_age());
    assert_eq!(flushed.header.ls_sequence_number, i32::MAX);
    assert!(engine.age_lsdb(&config, 1, &mut Vec::new()));
    assert!(
        !engine.lsdb.contains_key(&key)
            || engine.lsdb[&key].header.ls_sequence_number == ospf_wire::INITIAL_SEQUENCE_NUMBER
    );
}
