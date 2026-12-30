use super::*;
#[test]
#[allow(clippy::too_many_lines)]
fn four_router_ring_ecmp_and_link_failure_reconvergence() {
    let mut bus = VirtualBus::new();
    let lo = |i: u8| Ipv4Addr::new(10, 255, 0, i);
    let lo6 = |i: u16| Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, i);

    let mk_v4 = |a: u8, b: u8| Ipv4Net::new(Ipv4Addr::new(10, 0, a, b), 30).unwrap_or_default();
    let mk_v6 = |a: u16, b: u16| {
        Ipv6Net::new(Ipv6Addr::new(0x2001, 0xdb8, a, 0, 0, 0, 0, b), 64).unwrap_or_default()
    };
    let ll = |i: u16| Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, i);

    // Ring: R1 - R2 - R3 - R4 - R1
    bus.add_router(
        "R1",
        EngineConfig {
            router_id: lo(1),
            area: Ipv4Addr::UNSPECIFIED,
            ipv6_enabled: false,
            redistribute_connected: false,
            spf_delay: fast_spf(),
            interfaces: vec![
                lo_iface(lo(1), lo6(1)),
                p2p_iface("eth0", 2, mk_v4(12, 1), ll(1), mk_v6(12, 1), 10),
                p2p_iface("eth1", 3, mk_v4(14, 1), ll(1), mk_v6(14, 1), 10),
            ],
            connected_v4: vec![],
            connected_v6: vec![],
            ..EngineConfig::default()
        },
    );
    bus.add_router(
        "R2",
        EngineConfig {
            router_id: lo(2),
            area: Ipv4Addr::UNSPECIFIED,
            ipv6_enabled: false,
            redistribute_connected: false,
            spf_delay: fast_spf(),
            interfaces: vec![
                lo_iface(lo(2), lo6(2)),
                p2p_iface("eth0", 2, mk_v4(12, 2), ll(2), mk_v6(12, 2), 10),
                p2p_iface("eth1", 3, mk_v4(23, 1), ll(2), mk_v6(23, 1), 10),
            ],
            connected_v4: vec![],
            connected_v6: vec![],
            ..EngineConfig::default()
        },
    );
    bus.add_router(
        "R3",
        EngineConfig {
            router_id: lo(3),
            area: Ipv4Addr::UNSPECIFIED,
            ipv6_enabled: false,
            redistribute_connected: false,
            spf_delay: fast_spf(),
            interfaces: vec![
                lo_iface(lo(3), lo6(3)),
                p2p_iface("eth0", 2, mk_v4(23, 2), ll(3), mk_v6(23, 2), 10),
                p2p_iface("eth1", 3, mk_v4(34, 1), ll(3), mk_v6(34, 1), 10),
            ],
            connected_v4: vec![],
            connected_v6: vec![],
            ..EngineConfig::default()
        },
    );
    bus.add_router(
        "R4",
        EngineConfig {
            router_id: lo(4),
            area: Ipv4Addr::UNSPECIFIED,
            ipv6_enabled: false,
            redistribute_connected: false,
            spf_delay: fast_spf(),
            interfaces: vec![
                lo_iface(lo(4), lo6(4)),
                p2p_iface("eth0", 2, mk_v4(34, 2), ll(4), mk_v6(34, 2), 10),
                p2p_iface("eth1", 3, mk_v4(14, 2), ll(4), mk_v6(14, 2), 10),
            ],
            connected_v4: vec![],
            connected_v6: vec![],
            ..EngineConfig::default()
        },
    );

    bus.connect(("R1", "eth0"), ("R2", "eth0"));
    bus.connect(("R2", "eth1"), ("R3", "eth0"));
    bus.connect(("R3", "eth1"), ("R4", "eth0"));
    bus.connect(("R4", "eth1"), ("R1", "eth1"));

    for _ in 0..60 {
        bus.step(100);
    }

    let r3_prefix = IpNet::V4(Ipv4Net::new(lo(3), 32).unwrap_or_default());
    let route = bus.routers["R1"]
        .routes()
        .iter()
        .find(|r| r.prefix == r3_prefix);
    assert!(route.is_some());
    if let Some(r) = route {
        assert_eq!(r.metric, 20);
        assert_eq!(r.nexthops.len(), 2, "R1->R3 should have 2 ECMP paths");
    }

    // Drop link R1<->R2: R1->R3 must reconverge to single path via R4 (eth1).
    bus.set_link_state("R1", "eth0", false);
    for _ in 0..10 {
        bus.step(100);
    }
    let route_after = bus.routers["R1"]
        .routes()
        .iter()
        .find(|r| r.prefix == r3_prefix);
    assert!(route_after.is_some());
    if let Some(r) = route_after {
        assert_eq!(r.metric, 20);
        assert_eq!(r.nexthops.len(), 1);
        assert_eq!(r.nexthops[0].interface, "eth1");
    }

    // Live config reload with redistributed connected prefix and metric change.
    let mut updated_cfg = bus.routers["R1"].config().clone();
    updated_cfg.redistribute_connected = true;
    updated_cfg
        .connected_v4
        .push(Ipv4Net::new(Ipv4Addr::new(192, 168, 99, 0), 24).unwrap_or_default());
    updated_cfg.interfaces[2].cost = 50;
    let mut q = VecDeque::new();
    q.push_back((
        "R1".to_string(),
        OspfEvent::ConfigUpdated {
            config: updated_cfg,
            now_ms: bus.now_ms,
        },
    ));
    bus.drain(q);
    for _ in 0..55 {
        bus.step(100);
    }
    let ext_prefix =
        IpNet::V4(Ipv4Net::new(Ipv4Addr::new(192, 168, 99, 0), 24).unwrap_or_default());
    assert!(
        bus.routers["R3"]
            .routes()
            .iter()
            .any(|r| r.prefix == ext_prefix)
    );

    // Dead timer expiration when link is silently blackholed.
    bus.links.clear();
    for _ in 0..45 {
        bus.step(100);
    }
    assert!(bus.routers["R1"].snapshot(bus.now_ms).neighbors.is_empty());

    // Graceful shutdown withdraws all routes.
    if let Some(r3) = bus.routers.get_mut("R3") {
        let _ = r3.withdraw_all_routes();
    }
    assert!(bus.routers["R3"].routes().is_empty());
}
