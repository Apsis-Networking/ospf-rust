use super::*;
#[test]
fn broadcast_lan_dr_bdr_election_and_network_lsa_convergence() {
    let mut bus = MultiNetBus::new();
    let area0 = Ipv4Addr::UNSPECIFIED;
    let r1_id = Ipv4Addr::new(10, 255, 0, 1);
    let r2_id = Ipv4Addr::new(10, 255, 0, 2);
    let r3_id = Ipv4Addr::new(10, 255, 0, 3);

    bus.add_router(
        "R1",
        EngineConfig {
            router_id: r1_id,
            spf_delay: fast_spf(),
            interfaces: vec![
                lo(r1_id, area0),
                bcast(
                    "eth0",
                    Ipv4Net::new(Ipv4Addr::new(10, 1, 0, 1), 24).unwrap_or_default(),
                    area0,
                    10,
                ),
            ],
            ..EngineConfig::default()
        },
    );
    bus.add_router(
        "R2",
        EngineConfig {
            router_id: r2_id,
            spf_delay: fast_spf(),
            interfaces: vec![
                lo(r2_id, area0),
                bcast(
                    "eth0",
                    Ipv4Net::new(Ipv4Addr::new(10, 1, 0, 2), 24).unwrap_or_default(),
                    area0,
                    20,
                ),
            ],
            ..EngineConfig::default()
        },
    );
    bus.add_router(
        "R3",
        EngineConfig {
            router_id: r3_id,
            spf_delay: fast_spf(),
            interfaces: vec![
                lo(r3_id, area0),
                bcast(
                    "eth0",
                    Ipv4Net::new(Ipv4Addr::new(10, 1, 0, 3), 24).unwrap_or_default(),
                    area0,
                    5,
                ),
            ],
            ..EngineConfig::default()
        },
    );

    bus.attach("lan0", "R1", "eth0");
    bus.attach("lan0", "R2", "eth0");
    bus.attach("lan0", "R3", "eth0");

    // WaitTimer = dead_interval = 3s, plus DBD/SPF convergence -> run 7s
    for _ in 0..70 {
        bus.step(100);
    }

    assert_eq!(
        bus.routers["R2"].interface_state_v2("eth0"),
        Some(InterfaceState::Dr)
    );
    assert_eq!(
        bus.routers["R1"].interface_state_v2("eth0"),
        Some(InterfaceState::Backup)
    );
    assert_eq!(
        bus.routers["R3"].interface_state_v2("eth0"),
        Some(InterfaceState::DrOther)
    );

    // DR must originate Network-LSA (Type 2)
    let r3_snap = bus.routers["R3"].snapshot(bus.now_ms);
    assert!(
        r3_snap
            .lsdb
            .iter()
            .any(|e| e.ls_type == u16::from(LS_TYPE_NETWORK) && e.advertising_router == r2_id),
        "R3 LSDB should contain DR's Type-2 Network-LSA"
    );

    // R3 must have route to R1's loopback via the transit broadcast network
    let r1_lo = IpNet::V4(Ipv4Net::new(r1_id, 32).unwrap_or_default());
    assert!(
        bus.routers["R3"].routes().iter().any(|r| r.prefix == r1_lo),
        "R3 should reach R1 loopback across broadcast LAN"
    );

    // RFC 2328 §8.2: TTL != 1 and off-link source must be dropped
    let bad_ttl = bus.routers.get_mut("R3").map(|r| {
        r.handle_event(OspfEvent::PacketV2 {
            iface: "eth0".to_string(),
            src: Ipv4Addr::new(10, 1, 0, 99),
            dst: ALL_SPF_ROUTERS_V4,
            ttl: Some(64),
            bytes: vec![0; 48],
            now_ms: bus.now_ms,
        })
    });
    assert!(bad_ttl.is_some_and(|a| a.is_empty()));
    restart_border(&mut bus, 2);
}
