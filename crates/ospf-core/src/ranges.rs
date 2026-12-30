//! Area summaries use the maximum component cost within each source area.
use crate::{AreaRange, EngineConfig};
use ipnet::IpNet;
use std::{collections::BTreeMap, net::Ipv4Addr};

pub(crate) fn covering(ranges: &[AreaRange], net: IpNet) -> Option<AreaRange> {
    ranges
        .iter()
        .copied()
        .filter(|r| r.prefix.contains(&net))
        .max_by_key(|r| r.prefix.prefix_len())
}

#[derive(Default)]
pub(crate) struct Summaries(BTreeMap<(Ipv4Addr, IpNet), u32>);

impl Summaries {
    pub(crate) fn add(&mut self, config: &EngineConfig, source: Ipv4Addr, net: IpNet, cost: u32) {
        let range = config
            .areas
            .iter()
            .find(|a| a.id == source)
            .and_then(|a| covering(&a.ranges, net));
        if let Some(range) = range {
            if range.advertise {
                let metric = self.0.entry((source, range.prefix.trunc())).or_insert(cost);
                *metric = (*metric).max(cost);
            }
        } else {
            let metric = self.0.entry((source, net.trunc())).or_insert(cost);
            *metric = (*metric).min(cost);
        }
    }

    pub(crate) fn finish(self) -> BTreeMap<IpNet, u32> {
        let mut best = BTreeMap::new();
        for ((_, net), cost) in self.0 {
            let metric = best.entry(net).or_insert(cost);
            *metric = (*metric).min(cost);
        }
        best
    }
}

#[test]
fn aggregate_and_suppress_more_specific_ipv6_range() -> Result<(), ipnet::AddrParseError> {
    let source = Ipv4Addr::LOCALHOST;
    let aggregate = "2001:db8::/32".parse()?;
    let config = EngineConfig {
        areas: vec![crate::AreaConfig {
            translator: crate::TranslatorPolicy::default(),
            id: source,
            area_type: crate::AreaType::Normal,
            ranges: vec![
                AreaRange {
                    prefix: aggregate,
                    advertise: true,
                },
                AreaRange {
                    prefix: "2001:db8:2::/48".parse()?,
                    advertise: false,
                },
            ],
        }],
        ..EngineConfig::default()
    };
    let mut summaries = Summaries::default();
    for (net, cost) in [
        ("2001:db8::/64", 30),
        ("2001:db8:1::/64", 10),
        ("2001:db8:2::/64", 50),
    ] {
        summaries.add(&config, source, net.parse()?, cost);
    }
    assert_eq!(summaries.finish(), BTreeMap::from([(aggregate, 30)]));
    Ok(())
}
