use super::*;
#[test]
#[allow(clippy::too_many_lines)]
fn three_router_dual_stack_chain_converges_and_installs_routes() {
    let mut bus = VirtualBus::new();

    let r1_lo_v4 = Ipv4Addr::new(10, 255, 0, 1);
    let r2_lo_v4 = Ipv4Addr::new(10, 255, 0, 2);
    let r3_lo_v4 = Ipv4Addr::new(10, 255, 0, 3);
    let r1_lo_v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
    let r2_lo_v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2);
    let r3_lo_v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 3);

    let link12_v4_a = Ipv4Net::new(Ipv4Addr::new(10, 0, 12, 1), 30).unwrap_or_default();
    let link12_v4_b = Ipv4Net::new(Ipv4Addr::new(10, 0, 12, 2), 30).unwrap_or_default();
    let link23_v4_a = Ipv4Net::new(Ipv4Addr::new(10, 0, 23, 1), 30).unwrap_or_default();
    let link23_v4_b = Ipv4Net::new(Ipv4Addr::new(10, 0, 23, 2), 30).unwrap_or_default();

    let link12_v6_a =
        Ipv6Net::new(Ipv6Addr::new(0x2001, 0xdb8, 12, 0, 0, 0, 0, 1), 64).unwrap_or_default();
    let link12_v6_b =
        Ipv6Net::new(Ipv6Addr::new(0x2001, 0xdb8, 12, 0, 0, 0, 0, 2), 64).unwrap_or_default();
    let link23_v6_a =
        Ipv6Net::new(Ipv6Addr::new(0x2001, 0xdb8, 23, 0, 0, 0, 0, 1), 64).unwrap_or_default();
    let link23_v6_b =
        Ipv6Net::new(Ipv6Addr::new(0x2001, 0xdb8, 23, 0, 0, 0, 0, 2), 64).unwrap_or_default();

    bus.add_router(
        "R1",
        EngineConfig {
            router_id: r1_lo_v4,
            area: Ipv4Addr::UNSPECIFIED,
            ipv6_enabled: true,
            redistribute_connected: false,
            spf_delay: fast_spf(),
            interfaces: vec![
                lo_iface(r1_lo_v4, r1_lo_v6),
                p2p_iface(
                    "eth0",
                    2,
                    link12_v4_a,
                    Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
                    link12_v6_a,
                    10,
                ),
            ],
            connected_v4: vec![],
            connected_v6: vec![],
            ..EngineConfig::default()
        },
    );
    bus.add_router(
        "R2",
        EngineConfig {
            router_id: r2_lo_v4,
            area: Ipv4Addr::UNSPECIFIED,
            ipv6_enabled: true,
            redistribute_connected: false,
            spf_delay: fast_spf(),
            interfaces: vec![
                lo_iface(r2_lo_v4, r2_lo_v6),
                p2p_iface(
                    "eth0",
                    2,
                    link12_v4_b,
                    Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2),
                    link12_v6_b,
                    10,
                ),
                p2p_iface(
                    "eth1",
                    3,
                    link23_v4_a,
                    Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2),
                    link23_v6_a,
                    10,
                ),
            ],
            connected_v4: vec![],
            connected_v6: vec![],
            ..EngineConfig::default()
        },
    );
    bus.add_router(
        "R3",
        EngineConfig {
            router_id: r3_lo_v4,
            area: Ipv4Addr::UNSPECIFIED,
            ipv6_enabled: true,
            redistribute_connected: false,
            spf_delay: fast_spf(),
            interfaces: vec![
                lo_iface(r3_lo_v4, r3_lo_v6),
                p2p_iface(
                    "eth0",
                    2,
                    link23_v4_b,
                    Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 3),
                    link23_v6_b,
                    10,
                ),
            ],
            connected_v4: vec![],
            connected_v6: vec![],
            ..EngineConfig::default()
        },
    );

    bus.connect(("R1", "eth0"), ("R2", "eth0"));
    bus.connect(("R2", "eth1"), ("R3", "eth0"));

    // Run 3 seconds of simulated time in 100ms ticks.
    for _ in 0..30 {
        bus.step(100);
    }

    // All adjacencies must be Full.
    let r1 = &bus.routers["R1"];
    let snap = r1.snapshot(bus.now_ms);
    assert_eq!(snap.neighbors.len(), 2); // 1 IPv4 + 1 IPv6
    assert_eq!(
        snap.lsdb
            .iter()
            .filter(|l| l.family == "ipv6" && l.ls_type == 8)
            .count(),
        2,
        "link LSAs must stay on the originating link"
    );
    assert!(
        snap.neighbors
            .iter()
            .all(|n| n.state == NeighborState::Full)
    );

    // R1 must have IPv4 and IPv6 routes to R3's loopback with metric 20 via R2.
    let r3_v4_prefix = IpNet::V4(Ipv4Net::new(r3_lo_v4, 32).unwrap_or_default());
    let r3_v6_prefix = IpNet::V6(Ipv6Net::new(r3_lo_v6, 128).unwrap_or_default());

    let route_v4 = r1.routes().iter().find(|r| r.prefix == r3_v4_prefix);
    assert!(route_v4.is_some(), "R1 missing IPv4 route to R3 loopback");
    if let Some(r) = route_v4 {
        assert_eq!(r.metric, 20);
        assert_eq!(
            r.nexthops[0].gateway,
            Some(IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2)))
        );
    }

    let route_v6 = r1.routes().iter().find(|r| r.prefix == r3_v6_prefix);
    assert!(route_v6.is_some(), "R1 missing IPv6 route to R3 loopback");
    if let Some(r) = route_v6 {
        assert_eq!(r.metric, 20);
        assert_eq!(
            r.nexthops[0].gateway,
            Some(IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2)))
        );
    }
}
