use super::*;
#[test]
#[allow(clippy::too_many_lines)]
fn multi_area_abr_summary_lsa_and_asbr_type4_routing() {
    let mut bus = MultiNetBus::new();
    let area0 = Ipv4Addr::UNSPECIFIED;
    let area1 = Ipv4Addr::new(0, 0, 0, 1);
    let area2 = Ipv4Addr::new(0, 0, 0, 2);

    let r1 = Ipv4Addr::new(10, 255, 0, 1);
    let r2 = Ipv4Addr::new(10, 255, 0, 2);
    let r3 = Ipv4Addr::new(10, 255, 0, 3);
    let r4 = Ipv4Addr::new(10, 255, 0, 4);

    // R1 (Area 1) -- R2 (ABR: Area 1 + 0) -- R3 (ABR: Area 0 + 2) -- R4 (Area 2 ASBR)
    bus.add_router(
        "R1",
        EngineConfig {
            router_id: r1,
            area: area1,
            spf_delay: fast_spf(),
            interfaces: vec![
                lo(r1, area1),
                p2p(
                    "eth0",
                    Ipv4Net::new(Ipv4Addr::new(10, 1, 12, 1), 30).unwrap_or_default(),
                    area1,
                    10,
                ),
            ],
            ..EngineConfig::default()
        },
    );
    bus.add_router(
        "R2",
        EngineConfig {
            router_id: r2,
            area: area0,
            spf_delay: fast_spf(),
            interfaces: vec![
                lo(r2, area0),
                p2p(
                    "eth0",
                    Ipv4Net::new(Ipv4Addr::new(10, 1, 12, 2), 30).unwrap_or_default(),
                    area1,
                    10,
                ),
                p2p(
                    "eth1",
                    Ipv4Net::new(Ipv4Addr::new(10, 0, 23, 1), 30).unwrap_or_default(),
                    area0,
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
            area: area0,
            spf_delay: fast_spf(),
            interfaces: vec![
                lo(r3, area0),
                p2p(
                    "eth0",
                    Ipv4Net::new(Ipv4Addr::new(10, 0, 23, 2), 30).unwrap_or_default(),
                    area0,
                    10,
                ),
                p2p(
                    "eth1",
                    Ipv4Net::new(Ipv4Addr::new(10, 2, 34, 1), 30).unwrap_or_default(),
                    area2,
                    10,
                ),
            ],
            ..EngineConfig::default()
        },
    );
    bus.add_router(
        "R4",
        EngineConfig {
            router_id: r4,
            area: area2,
            redistribute_connected: true,
            external_metric_type: 1,
            external_metric: 5,
            spf_delay: fast_spf(),
            interfaces: vec![
                lo(r4, area2),
                p2p(
                    "eth0",
                    Ipv4Net::new(Ipv4Addr::new(10, 2, 34, 2), 30).unwrap_or_default(),
                    area2,
                    10,
                ),
            ],
            connected_v4: vec![
                Ipv4Net::new(Ipv4Addr::new(198, 51, 100, 0), 24).unwrap_or_default(),
            ],
            ..EngineConfig::default()
        },
    );

    bus.attach("l12", "R1", "eth0");
    bus.attach("l12", "R2", "eth0");
    bus.attach("l23", "R2", "eth1");
    bus.attach("l23", "R3", "eth0");
    bus.attach("l34", "R3", "eth1");
    bus.attach("l34", "R4", "eth0");

    for _ in 0..80 {
        bus.step(100);
    }

    // R1 (Area 1) must learn inter-area route to R4's loopback (metric 30) and Type-1 external route (metric 35)
    let r4_lo = IpNet::V4(Ipv4Net::new(r4, 32).unwrap_or_default());
    let ext = IpNet::V4(Ipv4Net::new(Ipv4Addr::new(198, 51, 100, 0), 24).unwrap_or_default());

    let r1_to_r4 = bus.routers["R1"]
        .routes()
        .iter()
        .find(|r| r.prefix == r4_lo);
    assert!(r1_to_r4.is_some(), "R1 should learn inter-area route to R4");
    if let Some(r) = r1_to_r4 {
        assert_eq!(r.metric, 30);
    }

    let r1_to_ext = bus.routers["R1"].routes().iter().find(|r| r.prefix == ext);
    assert!(
        r1_to_ext.is_some(),
        "R1 should learn external route via Type-4 ASBR summary"
    );
    if let Some(r) = r1_to_ext {
        assert_eq!(r.metric, 35);
    }
}
