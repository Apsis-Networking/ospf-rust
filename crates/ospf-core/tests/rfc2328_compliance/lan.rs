use super::*;
#[test]
fn broadcast_lan_dr_bdr_election_and_network_lsa_convergence() {
    let mut bus = MultiNetBus::new();
    let area0 = Ipv4Addr::UNSPECIFIED;
    let r1_id = Ipv4Addr::new(10, 255, 0, 1);
    let r2_id = Ipv4Addr::new(10, 255, 0, 2);
    for (name, id, router_id, priority) in [
        ("R1", 1, r1_id, 10),
        ("R2", 2, r2_id, 20),
        ("R3", 3, Ipv4Addr::new(10, 255, 0, 3), 5),
    ] {
        let ip = Ipv4Net::new(Ipv4Addr::new(10, 1, 0, id), 24).unwrap_or_default();
        bus.add_router(
            name,
            EngineConfig {
                router_id,
                spf_delay: fast_spf(),
                interfaces: vec![lo(router_id, area0), bcast("eth0", ip, area0, priority)],
                ..EngineConfig::default()
            },
        );
        bus.attach("lan0", name, "eth0");
    }

    // Allow the DR election and two successive Network-LSA originations.
    for _ in 0..120 {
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

    // Both the DR and a non-DR should use the attached router directly.
    let r1_lo = IpNet::V4(Ipv4Net::new(r1_id, 32).unwrap_or_default());
    let expected = [ospf_core::Nexthop {
        interface: "eth0".into(),
        gateway: Some(Ipv4Addr::new(10, 1, 0, 1).into()),
    }];
    for router in ["R3", "R2"] {
        let route = bus.routers[router]
            .routes()
            .iter()
            .find(|r| r.prefix == r1_lo);
        assert_eq!(
            route.map(|r| r.nexthops.as_slice()),
            Some(expected.as_slice()),
            "{router} should reach R1 directly across the LAN"
        );
    }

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

#[test]
fn equal_cost_lan_and_point_to_point_paths_reach_downstream_router()
-> Result<(), Box<dyn std::error::Error>> {
    let area = Ipv4Addr::UNSPECIFIED;
    let mut bus = MultiNetBus::new();
    for id in 1..=3u8 {
        let name = format!("R{id}");
        let router_id = Ipv4Addr::new(10, 255, 0, id);
        let mut interfaces = vec![lo(router_id, area)];
        if id <= 2 {
            interfaces.push(bcast("lan", format!("10.1.0.{id}/24").parse()?, area, id));
            interfaces.push(p2p("direct", format!("10.2.0.{id}/24").parse()?, area, 10));
        }
        if id >= 2 {
            interfaces.push(p2p("tail", format!("10.3.0.{id}/24").parse()?, area, 10));
        }
        bus.add_router(
            &name,
            EngineConfig {
                router_id,
                interfaces,
                spf_delay: fast_spf(),
                ..Default::default()
            },
        );
        for port in ["lan", "direct", "tail"] {
            if bus.iface_ip.contains_key(&(name.clone(), port.to_string())) {
                bus.attach(port, &name, port);
            }
        }
    }
    for _ in 0..100 {
        bus.step(100);
    }
    let dest = "10.255.0.3/32".parse::<IpNet>()?;
    let route = bus.routers["R1"]
        .routes()
        .iter()
        .find(|r| r.prefix == dest)
        .ok_or("missing route")?;
    assert_eq!(route.metric, 20);
    assert_eq!(
        route.nexthops,
        [
            ospf_core::Nexthop {
                interface: "direct".into(),
                gateway: Some("10.2.0.2".parse()?)
            },
            ospf_core::Nexthop {
                interface: "lan".into(),
                gateway: Some("10.1.0.2".parse()?)
            },
        ]
    );
    Ok(())
}
