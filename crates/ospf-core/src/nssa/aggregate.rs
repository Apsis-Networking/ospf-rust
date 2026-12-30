//! Group eligible Type-7 routes by their most specific translation range.
use super::TranslatorPolicy;
use ipnet::IpNet;
use ospf_wire::LS_INFINITY;
use std::collections::BTreeMap;
use std::net::IpAddr;

#[derive(Clone, Copy)]
pub(crate) struct External {
    pub(crate) type2: bool,
    pub(crate) metric: u32,
    pub(crate) forwarding: Option<IpAddr>,
    pub(crate) tag: Option<u32>,
}

#[derive(Default)]
pub(crate) struct Translations {
    direct: BTreeMap<IpNet, External>,
    aggregates: BTreeMap<IpNet, External>,
}

impl Translations {
    pub(crate) fn add(&mut self, policy: &TranslatorPolicy, net: IpNet, ext: External) {
        if ext.metric >= LS_INFINITY {
            return;
        }
        let range = policy
            .type7_ranges
            .iter()
            .filter(|r| r.prefix.contains(&net))
            .max_by_key(|r| r.prefix.prefix_len());
        if let Some(range) = range {
            if !range.advertise {
                return;
            }
            let prefix = range.prefix.trunc();
            if prefix != net {
                let agg = self.aggregates.entry(prefix).or_insert(External {
                    type2: false,
                    metric: 0,
                    tag: Some(range.tag),
                    forwarding: None,
                });
                (agg.type2, agg.metric) = (agg.type2, agg.metric).max((ext.type2, ext.metric));
                return;
            }
        }
        let best = self.direct.entry(net).or_insert(ext);
        if (ext.type2, ext.metric) < (best.type2, best.metric) {
            *best = ext;
        }
    }

    pub(crate) fn finish(mut self) -> BTreeMap<IpNet, External> {
        for (net, mut agg) in self.aggregates {
            if let Some(exact) = self.direct.remove(&net) {
                (agg.type2, agg.metric) = (agg.type2, agg.metric).max((exact.type2, exact.metric));
            }
            if agg.type2 {
                agg.metric += 1;
            }
            if agg.metric < LS_INFINITY {
                self.direct.insert(net, agg);
            }
        }
        self.direct
    }
}

#[test]
fn aggregate_has_range_tag_and_highest_type_two_cost_plus_one() -> Result<(), ipnet::AddrParseError>
{
    let prefix = "2001:db8::/32".parse()?;
    let policy = TranslatorPolicy {
        type7_ranges: vec![crate::TranslationRange {
            prefix,
            advertise: true,
            tag: 22,
        }],
        ..TranslatorPolicy::default()
    };
    let mut translations = Translations::default();
    for (net, type2, metric) in [
        ("2001:db8:1::/48", true, 17),
        ("2001:db8:2::/48", false, 80),
        ("2001:db8:3::/48", true, 9),
    ] {
        translations.add(
            &policy,
            net.parse()?,
            External {
                type2,
                metric,
                forwarding: Some(std::net::Ipv6Addr::LOCALHOST.into()),
                tag: None,
            },
        );
    }
    let entries = translations.finish();
    assert_eq!(entries.len(), 1);
    let agg = entries[&prefix];
    assert_eq!(
        (agg.type2, agg.metric, agg.tag, agg.forwarding),
        (true, 18, Some(22), None)
    );
    Ok(())
}
