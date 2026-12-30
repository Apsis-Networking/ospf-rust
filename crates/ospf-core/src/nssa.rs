//! Shared NSSA translator policy.
mod aggregate;
pub(crate) use aggregate::{External, Translations};
#[test]
fn elected_translator_observes_stability_interval() {
    let mut election = Election::default();
    let area = std::net::Ipv4Addr::LOCALHOST;
    election.update(area, true, 40, 0);
    election.update(area, false, 40, 500);
    election.update(area, false, 40, 35000);
    assert!(!election.expire(40499));
    assert!(election.active(area));
    assert!(election.expire(40500));
    assert!(!election.active(area));
}
use crate::{AreaType, EngineConfig};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::Ipv4Addr,
};

pub(crate) const NT: u8 = 0x10;

/// Type-7 aggregate advertised into the normal areas.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TranslationRange {
    /// IPv4 or IPv6 destination range.
    pub prefix: IpNet,
    /// Suppress covered translations when false.
    pub advertise: bool,
    /// External route tag on the aggregate.
    pub tag: u32,
}

/// Per-NSSA translator policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TranslatorPolicy {
    /// Announce the Nt flag and always translate as an ABR.
    pub always: bool,
    /// Seconds to continue after losing election.
    pub stability_secs: u16,
    /// Type-7 translation ranges.
    pub type7_ranges: Vec<TranslationRange>,
}

impl Default for TranslatorPolicy {
    fn default() -> Self {
        Self {
            always: false,
            stability_secs: 40,
            type7_ranges: Vec::new(),
        }
    }
}

impl EngineConfig {
    pub(crate) fn translator(&self, area: Ipv4Addr) -> Option<&TranslatorPolicy> {
        self.areas
            .iter()
            .find(|a| a.id == area && a.area_type == AreaType::Nssa)
            .map(|a| &a.translator)
    }
    pub(crate) fn nt_flag(&self, area: Ipv4Addr) -> u8 {
        if self.translator(area).is_some_and(|p| p.always) {
            NT
        } else {
            0
        }
    }
}

#[derive(Default, Debug)]
pub(crate) struct Election(BTreeMap<Ipv4Addr, Option<u64>>);
impl Election {
    pub(crate) fn elect(
        &mut self,
        config: &EngineConfig,
        now: u64,
        routers: impl Iterator<Item = (Ipv4Addr, Ipv4Addr, u8)>,
        transit: &BTreeSet<Ipv4Addr>,
    ) {
        self.elect_in(
            config,
            now,
            routers,
            transit,
            crate::v2::originate::active_areas(config, false),
        );
    }
    pub(crate) fn elect_in(
        &mut self,
        config: &EngineConfig,
        now: u64,
        routers: impl Iterator<Item = (Ipv4Addr, Ipv4Addr, u8)>,
        transit: &BTreeSet<Ipv4Addr>,
        areas: BTreeSet<Ipv4Addr>,
    ) {
        if !areas
            .iter()
            .any(|a| config.area_type(*a) == AreaType::Normal)
        {
            self.0.clear();
            return;
        }
        let preferred: BTreeSet<_> = routers
            .filter(|(_, id, flags)| {
                *id != config.router_id
                    && flags & 1 != 0
                    && transit.contains(id)
                    && (*id > config.router_id || flags & NT != 0)
            })
            .map(|(area, _, _)| area)
            .collect();
        self.0
            .retain(|a, _| areas.contains(a) && config.translator(*a).is_some());
        for area in areas {
            if let Some(policy) = config.translator(area) {
                self.update(
                    area,
                    policy.always || !preferred.contains(&area),
                    policy.stability_secs,
                    now,
                );
            }
        }
    }

    fn update(&mut self, area: Ipv4Addr, win: bool, secs: u16, now: u64) {
        if win {
            self.0.insert(area, None);
        } else if secs == 0 {
            self.0.remove(&area);
        } else if let Some(end) = self.0.get_mut(&area) {
            end.get_or_insert(now.saturating_add(u64::from(secs) * 1000));
        }
    }
    pub(crate) fn expire(&mut self, now: u64) -> bool {
        let count = self.0.len();
        self.0
            .retain(|_, deadline| deadline.is_none_or(|t| t > now));
        count != self.0.len()
    }
    pub(crate) fn active(&self, area: Ipv4Addr) -> bool {
        self.0.contains_key(&area)
    }
}

#[test]
fn forced_translator_must_be_reachable_over_both_areas() {
    let area = Ipv4Addr::from(1);
    let peer = Ipv4Addr::from(2);
    let mut config = EngineConfig {
        router_id: Ipv4Addr::from(3),
        areas: vec![crate::AreaConfig {
            id: area,
            area_type: AreaType::Nssa,
            ranges: vec![],
            translator: TranslatorPolicy {
                stability_secs: 0,
                ..TranslatorPolicy::default()
            },
        }],
        interfaces: vec![
            crate::InterfaceConfig::default(),
            crate::InterfaceConfig {
                area,
                ..crate::InterfaceConfig::default()
            },
        ],
        ..EngineConfig::default()
    };
    let routers = [(area, peer, NT | 1)];
    let mut election = Election::default();
    election.elect(&config, 0, routers.into_iter(), &BTreeSet::new());
    assert!(election.active(area));
    election.elect(&config, 1, routers.into_iter(), &[peer].into());
    assert!(!election.active(area));
    config.areas[0].translator.always = true;
    election.elect(&config, 2, routers.into_iter(), &[peer].into());
    assert!(election.active(area));
    assert_eq!(config.nt_flag(area), NT);
}
