use super::*;
#[test]
#[allow(clippy::too_many_lines)]
fn stub_area_blocks_external_lsas_and_receives_default_route() {
    let bus = border_network(AreaType::Stub {
        no_summary: false,
        default_cost: 5,
    });
    check_stub(&bus);
}

#[test]
fn nssa_type7_translation_and_scope() -> Result<(), Box<dyn std::error::Error>> {
    let bus = border_network(AreaType::Nssa);
    let prefix = "198.51.100.0/24".parse::<IpNet>()?;
    let inside = bus.routers["R3"].snapshot(bus.now_ms);
    let outside = bus.routers["R1"].snapshot(bus.now_ms);
    assert!(inside.lsdb.iter().any(|e| e.ls_type == 7));
    assert!(!inside.lsdb.iter().any(|e| e.ls_type == 5));
    assert!(!outside.lsdb.iter().any(|e| e.ls_type == 7));
    assert!(
        bus.routers["R2"]
            .routes()
            .iter()
            .any(|r| r.prefix == prefix)
    );
    assert!(outside.routes.iter().any(|r| r.prefix == prefix));
    Ok(())
}

fn border_network(area_type: AreaType) -> MultiNetBus {
    configured_border(area_type, vec![])
}

fn configured_border(
    area_type: AreaType,
    type7_ranges: Vec<ospf_core::TranslationRange>,
) -> MultiNetBus {
    let mut bus = MultiNetBus::new();
    let area0 = Ipv4Addr::UNSPECIFIED;
    let area1 = Ipv4Addr::new(0, 0, 0, 1);

    let r1 = Ipv4Addr::new(10, 255, 0, 1);
    let r2 = Ipv4Addr::new(10, 255, 0, 2);
    let r3 = Ipv4Addr::new(10, 255, 0, 3);

    let stub_cfg = AreaConfig {
        translator: ospf_core::TranslatorPolicy {
            type7_ranges,
            ..Default::default()
        },
        id: area1,
        area_type,
        ranges: vec![],
    };

    bus.add_router(
        "R1",
        EngineConfig {
            router_id: r1,
            area: area0,
            redistribute_connected: true,
            spf_delay: fast_spf(),
            interfaces: vec![
                lo(r1, area0),
                p2p(
                    "eth0",
                    Ipv4Net::new(Ipv4Addr::new(10, 0, 12, 1), 30).unwrap_or_default(),
                    area0,
                    10,
                ),
            ],
            connected_v4: vec![Ipv4Net::new(Ipv4Addr::new(203, 0, 113, 0), 24).unwrap_or_default()],
            ..EngineConfig::default()
        },
    );
    bus.add_router(
        "R2",
        EngineConfig {
            router_id: r2,
            area: area0,
            spf_delay: fast_spf(),
            areas: vec![stub_cfg.clone()],
            interfaces: vec![
                lo(r2, area0),
                p2p(
                    "eth0",
                    Ipv4Net::new(Ipv4Addr::new(10, 0, 12, 2), 30).unwrap_or_default(),
                    area0,
                    10,
                ),
                p2p(
                    "eth1",
                    Ipv4Net::new(Ipv4Addr::new(10, 1, 23, 1), 30).unwrap_or_default(),
                    area1,
                    10,
                ),
            ],
            ..EngineConfig::default()
        },
    );
    bus.add_router(
        "R3",
        EngineConfig {
            router_id: r3,
            area: area1,
            spf_delay: fast_spf(),
            areas: vec![stub_cfg],
            redistribute_connected: area_type == AreaType::Nssa,
            connected_v4: vec![
                Ipv4Net::new(Ipv4Addr::new(198, 51, 100, 0), 24).unwrap_or_default(),
            ],
            interfaces: vec![
                lo(r3, area1),
                p2p(
                    "eth0",
                    Ipv4Net::new(Ipv4Addr::new(10, 1, 23, 2), 30).unwrap_or_default(),
                    area1,
                    10,
                ),
            ],
            ..EngineConfig::default()
        },
    );

    bus.attach("l12", "R1", "eth0");
    bus.attach("l12", "R2", "eth0");
    bus.attach("l23", "R2", "eth1");
    bus.attach("l23", "R3", "eth0");

    for _ in 0..60 {
        bus.step(100);
    }

    bus
}
fn check_stub(bus: &MultiNetBus) {
    // R3 (stub area) must have NO Type-5 LSAs, and MUST have default route 0.0.0.0/0 (cost 10+5=15)
    let r3_snap = bus.routers["R3"].snapshot(bus.now_ms);
    assert!(
        !r3_snap
            .lsdb
            .iter()
            .any(|e| e.ls_type == u16::from(LS_TYPE_AS_EXTERNAL)),
        "stub area must not receive Type-5 AS-External LSAs"
    );
    let default_net = IpNet::V4(Ipv4Net::new(Ipv4Addr::UNSPECIFIED, 0).unwrap_or_default());
    let def_route = bus.routers["R3"]
        .routes()
        .iter()
        .find(|r| r.prefix == default_net);
    assert!(
        def_route.is_some(),
        "stub router must receive default route 0.0.0.0/0"
    );
    if let Some(r) = def_route {
        assert_eq!(r.metric, 15);
    }
}

#[test]
fn nssa_range_replaces_component_outside_area() -> Result<(), Box<dyn std::error::Error>> {
    let prefix = "198.51.0.0/16".parse::<IpNet>()?;
    let component = "198.51.100.0/24".parse::<IpNet>()?;
    for advertise in [true, false] {
        let bus = configured_border(
            AreaType::Nssa,
            vec![ospf_core::TranslationRange {
                prefix,
                advertise,
                tag: 55,
            }],
        );
        let outside = bus.routers["R1"].routes();
        assert_eq!(outside.iter().any(|r| r.prefix == prefix), advertise);
        assert!(!outside.iter().any(|r| r.prefix == component));
        assert!(
            bus.routers["R2"]
                .routes()
                .iter()
                .any(|r| r.prefix == component)
        );
    }
    Ok(())
}

#[test]
fn border_router_flushes_summaries_when_it_loses_its_second_area() {
    let mut bus = border_network(AreaType::Normal);
    let border = bus.routers["R2"].config().router_id;
    let summaries = |bus: &MultiNetBus| {
        bus.routers["R1"]
            .snapshot(bus.now_ms)
            .lsdb
            .into_iter()
            .filter(|l| {
                l.advertising_router == border && l.ls_type == 3 && l.age < ospf_wire::MAX_AGE
            })
            .count()
    };
    assert!(summaries(&bus) > 0);
    bus.drain(VecDeque::from([(
        "R2".into(),
        OspfEvent::LinkStateChanged {
            iface: "eth1".into(),
            up: false,
            now_ms: bus.now_ms,
        },
    )]));
    for _ in 0..30 {
        bus.step(100);
    }
    assert_eq!(summaries(&bus), 0);
}

#[test]
fn stable_border_refreshes_network_and_asbr_summaries() {
    let mut bus = border_network(AreaType::Normal);
    let border = bus.routers["R2"].config().router_id;
    let summaries = |bus: &MultiNetBus| {
        bus.routers["R3"]
            .snapshot(bus.now_ms)
            .lsdb
            .into_iter()
            .filter(|l| l.advertising_router == border && matches!(l.ls_type, 3 | 4))
            .map(|l| ((l.ls_type, l.link_state_id), l.sequence_number))
            .collect::<BTreeMap<_, _>>()
    };
    let initial = summaries(&bus);
    for ty in [3, 4] {
        assert!(initial.keys().any(|(t, _)| *t == ty));
    }
    for _ in 0..=ospf_wire::LS_REFRESH_TIME {
        bus.step(1000);
    }
    let refreshed = summaries(&bus);
    for (key, seq) in initial {
        assert!(refreshed.get(&key).is_some_and(|s| *s > seq), "{key:?}");
    }
}
