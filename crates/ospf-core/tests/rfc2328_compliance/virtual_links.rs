use super::*;
#[test]
#[allow(clippy::too_many_lines)]
fn virtual_link_bridges_discontiguous_backbone_across_transit_area() {
    let mut bus = MultiNetBus::new();
    let area0 = Ipv4Addr::UNSPECIFIED;
    let area1 = Ipv4Addr::new(0, 0, 0, 1);
    let area2 = Ipv4Addr::new(0, 0, 0, 2);

    let r1 = Ipv4Addr::new(10, 255, 0, 1);
    let r2 = Ipv4Addr::new(10, 255, 0, 2);
    let r3 = Ipv4Addr::new(10, 255, 0, 3);
    let r4 = Ipv4Addr::new(10, 255, 0, 4);

    // R1 (Area 0) -- R2 (ABR: Area 0 + 1) --[Area 1 transit + Virtual Link]-- R3 (ABR: Area 1 + 2) -- R4 (Area 2)
    bus.add_router(
        "R1",
        EngineConfig {
            router_id: r1,
            area: area0,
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
            ..EngineConfig::default()
        },
    );
    bus.add_router(
        "R2",
        EngineConfig {
            router_id: r2,
            area: area0,
            spf_delay: fast_spf(),
            virtual_links: vec![VirtualLinkConfig {
                transit_area: area1,
                neighbor_router_id: r3,
                hello_interval: 1,
                dead_interval: 3,
                retransmit_interval: 2,
                transmit_delay: 1,
                auth: AuthConfig::Null,
            }],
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
            virtual_links: vec![VirtualLinkConfig {
                transit_area: area1,
                neighbor_router_id: r2,
                hello_interval: 1,
                dead_interval: 3,
                retransmit_interval: 2,
                transmit_delay: 1,
                auth: AuthConfig::Null,
            }],
            interfaces: vec![
                lo(r3, area1),
                p2p(
                    "eth0",
                    Ipv4Net::new(Ipv4Addr::new(10, 1, 53, 2), 30).unwrap_or_default(),
                    area1,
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
            ..EngineConfig::default()
        },
    );

    bus.attach("l12", "R1", "eth0");
    bus.attach("l12", "R2", "eth0");
    bus.attach("l23", "R2", "eth1");
    bus.add_router(
        "Transit",
        EngineConfig {
            router_id: Ipv4Addr::new(10, 255, 0, 5),
            area: area1,
            spf_delay: fast_spf(),
            interfaces: vec![
                p2p(
                    "left",
                    Ipv4Net::new(Ipv4Addr::new(10, 1, 23, 2), 30).unwrap_or_default(),
                    area1,
                    10,
                ),
                p2p(
                    "right",
                    Ipv4Net::new(Ipv4Addr::new(10, 1, 53, 1), 30).unwrap_or_default(),
                    area1,
                    10,
                ),
            ],
            ..EngineConfig::default()
        },
    );
    bus.attach("l23", "Transit", "left");
    bus.attach("l53", "Transit", "right");
    bus.attach("l53", "R3", "eth0");
    bus.attach("l34", "R3", "eth1");
    bus.attach("l34", "R4", "eth0");

    for _ in 0..100 {
        bus.step(100);
    }

    // R2 must have a Full virtual link adjacency with R3
    let r2_snap = bus.routers["R2"].snapshot(bus.now_ms);
    let r3_snap = bus.routers["R3"].snapshot(bus.now_ms);
    assert!(
        r2_snap
            .neighbors
            .iter()
            .any(|n| n.interface.starts_with("vlink-")
                && n.router_id == r3
                && n.state == NeighborState::Full),
        "R2 must form Full virtual link adjacency with R3; R2={:?}, R3={:?}",
        r2_snap.neighbors,
        r3_snap.neighbors
    );

    // R1 (Area 0) must learn R4's Area 2 loopback across the virtual link!
    let r4_lo = IpNet::V4(Ipv4Net::new(r4, 32).unwrap_or_default());
    assert!(
        bus.routers["R1"].routes().iter().any(|r| r.prefix == r4_lo),
        "R1 should reach R4 loopback across virtual link"
    );
    assert!(bus.routers["R2"].routes().iter().any(|r| {
        r.prefix == r4_lo
            && r.nexthops
                .iter()
                .any(|n| n.gateway == Some(Ipv4Addr::new(10, 1, 23, 2).into()))
    }));
    restart_border(&mut bus, r2_snap.neighbors.len());
    assert!(bus.routers["R1"].routes().iter().any(|r| r.prefix == r4_lo));
}
