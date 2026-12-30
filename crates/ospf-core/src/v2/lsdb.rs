//! RFC 2328 §12 & §14 Area-scoped and AS-scoped Link State Database with aging,
//! `LSRefreshTime`, `MinLSArrival`, and `MaxAge` flushing.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use ospf_wire::v2::{LsaHeaderV2, LsaKeyV2, LsaV2};
use ospf_wire::{LS_REFRESH_TIME, LS_TYPE_AS_EXTERNAL, MAX_AGE, MIN_LS_ARRIVAL};

/// Single LSDB entry with local installation timestamp for rate limiting.
#[derive(Debug, Clone)]
pub struct LsdbEntry {
    /// Stored LSA (age updated once per second).
    pub lsa: LsaV2,
    /// Monotonic timestamp (ms) when this LSA instance was installed.
    pub installed_at_ms: u64,
    locally_originated: bool,
}

/// Result of one 1-second LSDB aging & maintenance pass (RFC 2328 §14).
#[derive(Debug, Default)]
pub struct AgingOutcome {
    /// Self-originated LSAs reaching `LSRefreshTime` (1800s) that must be refreshed: `(area_id, key)`.
    pub to_refresh: Vec<(Option<Ipv4Addr>, LsaKeyV2)>,
    /// LSAs that just reached `MaxAge` (3600s) and must be flooded: `(area_id, lsa)`.
    pub newly_max_age: Vec<(Option<Ipv4Addr>, LsaV2)>,
    /// True if any LSA reached `MaxAge` or was flushed from the LSDB.
    pub topology_changed: bool,
}

/// Area-scoped + AS-scoped OSPFv2 Link State Database (RFC 2328 §12).
#[derive(Debug, Default)]
pub struct LsdbV2 {
    // Rebuild from current state instead of queuing stale copies of LSAs.
    next_origin_ms: Option<u64>,
    // Retain deadlines even if a withdrawal removes the LSDB entry.
    earliest: BTreeMap<(Ipv4Addr, LsaKeyV2), u64>,
    /// Area-scoped LSAs (Types 1, 2, 3, 4) keyed by `area_id -> LsaKeyV2`.
    pub areas: BTreeMap<Ipv4Addr, BTreeMap<LsaKeyV2, LsdbEntry>>,
    /// AS-scoped LSAs (Type 5 AS-External).
    pub as_external: BTreeMap<LsaKeyV2, LsdbEntry>,
}

impl LsdbV2 {
    /// Install or replace an LSA in the appropriate scope (AS-wide for Type 5, area-scoped otherwise).
    pub fn install(&mut self, area_id: Ipv4Addr, lsa: LsaV2, now_ms: u64) {
        self.store(area_id, lsa, now_ms, false);
    }

    fn store(&mut self, area_id: Ipv4Addr, lsa: LsaV2, now_ms: u64, locally_originated: bool) {
        let key = lsa.header.key();
        let entry = LsdbEntry {
            lsa,
            installed_at_ms: now_ms,
            locally_originated,
        };
        if key.ls_type == LS_TYPE_AS_EXTERNAL {
            self.as_external.insert(key, entry);
        } else {
            self.areas.entry(area_id).or_default().insert(key, entry);
        }
    }

    pub(super) fn origin_due(&mut self, now_ms: u64) -> bool {
        self.earliest.retain(|_, due| *due > now_ms);
        self.next_origin_ms.take_if(|due| *due <= now_ms).is_some()
    }

    /// Flush the last sequence before reusing the initial sequence (RFC 2328 §12.1.6).
    pub(super) fn originate(&mut self, area: Ipv4Addr, lsa: LsaV2, now_ms: u64) -> Option<LsaV2> {
        let key = lsa.header.key();
        if let Some(old) = self.get(area, &key)
            && old.lsa.header.ls_sequence_number == ospf_wire::MAX_SEQUENCE_NUMBER
        {
            if old.lsa.header.is_max_age() {
                return None;
            }
            return self.premature_age(Some(area), &key);
        }
        let scope = if key.ls_type == LS_TYPE_AS_EXTERNAL {
            Ipv4Addr::UNSPECIFIED
        } else {
            area
        };
        if self.get(area, &key).is_some_and(|old| {
            old.locally_originated
                && old.lsa.header.options == lsa.header.options
                && old.lsa.body == lsa.body
                && old.lsa.header.ls_age < LS_REFRESH_TIME
        }) {
            return None;
        }
        if let Some(&due) = self.earliest.get(&(scope, key))
            && now_ms < due
        {
            self.next_origin_ms = Some(
                self.next_origin_ms
                    .map_or(due, |scheduled| scheduled.min(due)),
            );
            return None;
        }
        let deadline = now_ms.saturating_add(u64::from(ospf_wire::MIN_LS_INTERVAL) * 1000);
        self.earliest.insert((scope, key), deadline);
        self.store(area, lsa.clone(), now_ms, true);
        Some(lsa)
    }

    /// Look up an LSA by scope and key.
    #[must_use]
    pub fn get(&self, area_id: Ipv4Addr, key: &LsaKeyV2) -> Option<&LsdbEntry> {
        if key.ls_type == LS_TYPE_AS_EXTERNAL {
            self.as_external.get(key)
        } else {
            self.areas.get(&area_id).and_then(|db| db.get(key))
        }
    }

    /// Check whether an incoming LSA instance violates `MinLSArrival` (1s, RFC 2328 §13).
    #[must_use]
    pub fn within_min_ls_arrival(&self, area_id: Ipv4Addr, key: &LsaKeyV2, now_ms: u64) -> bool {
        let Some(existing) = self.get(area_id, key) else {
            return false;
        };
        now_ms.saturating_sub(existing.installed_at_ms) < u64::from(MIN_LS_ARRIVAL) * 1000
    }

    /// Return all LSA headers visible in `area_id` for DBD exchange.
    ///
    /// Stub areas omit Type-5 AS-External LSAs (RFC 2328 §3.6).
    #[must_use]
    pub fn headers_for_area(&self, area_id: Ipv4Addr, is_stub: bool) -> Vec<LsaHeaderV2> {
        let mut headers = Vec::new();
        if let Some(area_db) = self.areas.get(&area_id) {
            for entry in area_db.values() {
                headers.push(entry.lsa.header);
            }
        }
        if !is_stub {
            for entry in self.as_external.values() {
                headers.push(entry.lsa.header);
            }
        }
        headers
    }

    /// Prematurely age an LSA to `MaxAge` (RFC 2328 §14.1) and return a clone for flooding.
    pub fn premature_age(&mut self, area_id: Option<Ipv4Addr>, key: &LsaKeyV2) -> Option<LsaV2> {
        let entry = if key.ls_type == LS_TYPE_AS_EXTERNAL {
            self.as_external.get_mut(key)
        } else {
            area_id.and_then(|aid| self.areas.get_mut(&aid).and_then(|db| db.get_mut(key)))
        }?;
        entry.lsa.header.ls_age = MAX_AGE;
        Some(entry.lsa.clone())
    }

    /// Age all LSAs by `elapsed_secs`, detect `LSRefreshTime` and `MaxAge` transitions,
    /// and flush `MaxAge` LSAs when safe (RFC 2328 §14 / §14.1).
    pub fn age_and_maintain(
        &mut self,
        self_router_id: Ipv4Addr,
        elapsed_secs: u16,
        has_exchange_or_loading: bool,
        is_on_rxmt_list: impl Fn(&LsaKeyV2) -> bool,
    ) -> AgingOutcome {
        let mut outcome = AgingOutcome::default();

        for (&area_id, db) in &mut self.areas {
            age_map(
                db,
                Some(area_id),
                self_router_id,
                elapsed_secs,
                has_exchange_or_loading,
                &is_on_rxmt_list,
                &mut outcome,
            );
        }
        age_map(
            &mut self.as_external,
            None,
            self_router_id,
            elapsed_secs,
            has_exchange_or_loading,
            &is_on_rxmt_list,
            &mut outcome,
        );

        outcome
    }

    /// Return a flattened map of LSAs for a single area plus AS-External LSAs.
    #[must_use]
    pub fn area_lsas_cloned(&self, area_id: Ipv4Addr) -> BTreeMap<LsaKeyV2, LsaV2> {
        let mut out = BTreeMap::new();
        if let Some(db) = self.areas.get(&area_id) {
            for (&k, entry) in db {
                out.insert(k, entry.lsa.clone());
            }
        }
        out
    }

    /// Return all AS-External LSAs.
    #[must_use]
    pub fn external_lsas_cloned(&self) -> Vec<LsaV2> {
        self.as_external.values().map(|e| e.lsa.clone()).collect()
    }

    /// Iterate over every LSA in the database across all areas and AS-external scope.
    pub fn iter_all(&self) -> impl Iterator<Item = &LsaV2> {
        self.areas
            .values()
            .flat_map(|db| db.values().map(|e| &e.lsa))
            .chain(self.as_external.values().map(|e| &e.lsa))
    }
}

fn age_map(
    db: &mut BTreeMap<LsaKeyV2, LsdbEntry>,
    area_id: Option<Ipv4Addr>,
    self_router_id: Ipv4Addr,
    elapsed_secs: u16,
    has_exchange_or_loading: bool,
    is_on_rxmt_list: &impl Fn(&LsaKeyV2) -> bool,
    outcome: &mut AgingOutcome,
) {
    db.retain(|key, entry| {
        let was_max_age = entry.lsa.header.is_max_age();
        let was_refresh_due = entry.lsa.header.ls_age >= LS_REFRESH_TIME;
        entry.lsa.header.ls_age = entry
            .lsa
            .header
            .ls_age
            .saturating_add(elapsed_secs)
            .min(MAX_AGE);

        if entry.lsa.header.advertising_router == self_router_id
            && !was_refresh_due
            && entry.lsa.header.ls_age >= LS_REFRESH_TIME
            && !entry.lsa.header.is_max_age()
        {
            outcome.to_refresh.push((area_id, *key));
        }

        if !was_max_age && entry.lsa.header.is_max_age() {
            outcome.newly_max_age.push((area_id, entry.lsa.clone()));
            outcome.topology_changed = true;
        }

        // RFC 2328 §14.1: Flush MaxAge LSA only when no neighbor is in Exchange/Loading
        // and it is not on any neighbor's Link State Retransmission list.
        if entry.lsa.header.is_max_age() && !has_exchange_or_loading && !is_on_rxmt_list(key) {
            if key.advertising_router == self_router_id
                && entry.lsa.header.ls_sequence_number == ospf_wire::MAX_SEQUENCE_NUMBER
            {
                outcome.to_refresh.push((area_id, *key));
            }
            outcome.topology_changed = true;
            return false;
        }
        true
    });
}

#[cfg(test)]
mod tests {
    use ospf_wire::INITIAL_SEQUENCE_NUMBER;
    use ospf_wire::v2::{LsaBodyV2, RouterLsaV2};

    use super::*;

    #[test]
    fn lsdb_triggers_refresh_and_respects_rxmt_before_flush() {
        let r1 = Ipv4Addr::new(1, 1, 1, 1);
        let r2 = Ipv4Addr::new(2, 2, 2, 2);
        let area0 = Ipv4Addr::UNSPECIFIED;
        let mut lsdb = LsdbV2::default();

        let self_lsa = LsaV2::new(
            0,
            0x02,
            r1,
            r1,
            INITIAL_SEQUENCE_NUMBER,
            LsaBodyV2::Router(RouterLsaV2 {
                flags: 0,
                links: vec![],
            }),
        );
        let peer_lsa = LsaV2::new(
            3599,
            0x02,
            r2,
            r2,
            INITIAL_SEQUENCE_NUMBER,
            LsaBodyV2::Router(RouterLsaV2 {
                flags: 0,
                links: vec![],
            }),
        );
        let self_key = self_lsa.header.key();
        let peer_key = peer_lsa.header.key();
        lsdb.install(area0, self_lsa, 0);
        lsdb.install(area0, peer_lsa, 0);

        // Advance 1800s: self_lsa hits LSRefreshTime; peer_lsa hits MaxAge, but is on rxmt list so not flushed!
        let out = lsdb.age_and_maintain(r1, 1800, false, |k| *k == peer_key);
        assert_eq!(out.to_refresh, vec![(Some(area0), self_key)]);
        assert_eq!(out.newly_max_age.len(), 1);
        assert!(lsdb.get(area0, &peer_key).is_some());

        // Once removed from rxmt list and no Exchange/Loading, peer_lsa is flushed.
        let out2 = lsdb.age_and_maintain(r1, 1, false, |_| false);
        assert!(out2.topology_changed);
        assert!(lsdb.get(area0, &peer_key).is_none());
    }
}
