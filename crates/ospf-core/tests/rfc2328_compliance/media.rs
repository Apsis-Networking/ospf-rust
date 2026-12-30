use super::*;
#[test]
#[allow(clippy::too_many_lines)]
fn md5_authentication_and_nbma_p2mp_convergence() {
    let mut bus = MultiNetBus::new();
    let area0 = Ipv4Addr::UNSPECIFIED;
    let r1 = Ipv4Addr::new(10, 255, 0, 1);
    let r2 = Ipv4Addr::new(10, 255, 0, 2);
    let r3 = Ipv4Addr::new(10, 255, 0, 3);

    let md5_auth = AuthConfig::Md5 {
        key_id: 3,
        key: "ospf-rfc2328-key".to_string(),
    };

    // R1 --(NBMA + MD5)-- R2 --(P2MP + Simple)-- R3
    bus.add_router(
        "R1",
        EngineConfig {
            router_id: r1,
            spf_delay: fast_spf(),
            interfaces: vec![
                lo(r1, area0),
                InterfaceConfig {
                    name: "eth0".to_string(),
                    if_index: 2,
                    ipv4: Ipv4Net::new(Ipv4Addr::new(10, 10, 0, 1), 24).ok(),
                    hello_interval: 1,
                    dead_interval: 3,
                    retransmit_interval: 2,
                    priority: 10,
                    network_type: NetworkType::Nbma,
                    auth: md5_auth.clone(),
                    static_neighbors: vec![Ipv4Addr::new(10, 10, 0, 2)],
                    ..InterfaceConfig::default()
                },
            ],
            ..EngineConfig::default()
        },
    );
    bus.add_router(
        "R2",
        EngineConfig {
            router_id: r2,
            spf_delay: fast_spf(),
            interfaces: vec![
                lo(r2, area0),
                InterfaceConfig {
                    name: "eth0".to_string(),
                    if_index: 2,
                    ipv4: Ipv4Net::new(Ipv4Addr::new(10, 10, 0, 2), 24).ok(),
                    hello_interval: 1,
                    dead_interval: 3,
                    retransmit_interval: 2,
                    priority: 20,
                    network_type: NetworkType::Nbma,
                    auth: md5_auth,
                    static_neighbors: vec![Ipv4Addr::new(10, 10, 0, 1)],
                    ..InterfaceConfig::default()
                },
                InterfaceConfig {
                    name: "eth1".to_string(),
                    if_index: 3,
                    ipv4: Ipv4Net::new(Ipv4Addr::new(10, 20, 0, 1), 24).ok(),
                    hello_interval: 1,
                    dead_interval: 3,
                    retransmit_interval: 2,
                    network_type: NetworkType::PointToMultipoint,
                    auth: AuthConfig::Simple("pass1234".to_string()),
                    static_neighbors: vec![Ipv4Addr::new(10, 20, 0, 2)],
                    ..InterfaceConfig::default()
                },
            ],
            ..EngineConfig::default()
        },
    );
    bus.add_router(
        "R3",
        EngineConfig {
            router_id: r3,
            spf_delay: fast_spf(),
            interfaces: vec![
                lo(r3, area0),
                InterfaceConfig {
                    name: "eth0".to_string(),
                    if_index: 2,
                    ipv4: Ipv4Net::new(Ipv4Addr::new(10, 20, 0, 2), 24).ok(),
                    hello_interval: 1,
                    dead_interval: 3,
                    retransmit_interval: 2,
                    network_type: NetworkType::PointToMultipoint,
                    auth: AuthConfig::Simple("pass1234".to_string()),
                    static_neighbors: vec![Ipv4Addr::new(10, 20, 0, 1)],
                    ..InterfaceConfig::default()
                },
            ],
            ..EngineConfig::default()
        },
    );

    bus.attach("nbma0", "R1", "eth0");
    bus.attach("nbma0", "R2", "eth0");
    bus.attach("p2mp0", "R2", "eth1");
    bus.attach("p2mp0", "R3", "eth0");

    for _ in 0..70 {
        bus.step(100);
    }

    assert!(
        bus.routers["R1"]
            .snapshot(bus.now_ms)
            .neighbors
            .iter()
            .any(|n| n.router_id == r2 && n.state == NeighborState::Full)
    );
    let r3_lo = IpNet::V4(Ipv4Net::new(r3, 32).unwrap_or_default());
    assert!(
        bus.routers["R1"].routes().iter().any(|r| r.prefix == r3_lo),
        "R1 should reach R3 loopback over MD5-authenticated NBMA + Simple-authenticated P2MP"
    );
}
