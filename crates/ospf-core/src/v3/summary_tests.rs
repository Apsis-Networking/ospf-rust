//! Compute intra-area, inter-area and external routes.
use super::{Areas, Paths, Scope, V3Engine, spf};
use crate::{EngineConfig, Nexthop};
use ospf_wire::v3::{LsaBodyV3, LsaV3};
use std::net::Ipv4Addr;

#[test]
fn inter_router_uses_lowest_cost_and_merges_equal_paths() {
    let config = EngineConfig::default();
    let mut engine = V3Engine::new(&config);
    let area = Ipv4Addr::UNSPECIFIED;
    let mut paths = spf::Paths::default();
    let router = Ipv4Addr::from(42);
    for (id, metric) in [(4, 90), (2, 20), (3, 20)] {
        let abr = Ipv4Addr::from(id);
        paths.routers.insert(
            abr,
            (
                10,
                [Nexthop {
                    interface: abr.to_string(),
                    gateway: None,
                }]
                .into(),
                1,
            ),
        );
        let lsa = LsaV3::new(
            0,
            1,
            abr,
            1,
            LsaBodyV3::InterRouter {
                router,
                metric,
                options: 0x13,
            },
        );
        engine
            .lsdb
            .insert((Scope::Area(area), lsa.header.key()), lsa);
    }
    let mut areas = Areas::from([(area, paths)]);
    engine.summaries(&config, &mut areas, &mut Paths::new());
    let (cost, hops, _) = &areas[&area].routers[&router];
    assert_eq!((*cost, hops.len()), (30, 2));
}
