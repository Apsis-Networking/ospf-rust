//! End-to-end multi-router RFC 2328 compliance simulation tests.

use std::collections::{BTreeMap, VecDeque};
use std::net::Ipv4Addr;

use ipnet::{IpNet, Ipv4Net};
use ospf_core::{
    AreaConfig, AreaType, AuthConfig, EngineConfig, InterfaceConfig, InterfaceState, NeighborState,
    NetworkType, OspfAction, OspfEngine, OspfEvent, SpfDelayConfig, VirtualLinkConfig,
};
use ospf_wire::{ALL_DR_ROUTERS_V4, ALL_SPF_ROUTERS_V4, LS_TYPE_AS_EXTERNAL, LS_TYPE_NETWORK};

/// Multi-segment deterministic network simulator supporting both P2P and shared Broadcast/NBMA LANs.
struct MultiNetBus {
    routers: BTreeMap<String, OspfEngine>,
    /// Shared broadcast/NBMA segments: `segment_id -> Vec<(router_name, iface_name, ip)>`.
    segments: BTreeMap<String, Vec<(String, String, Ipv4Addr)>>,
    /// Map `(router, iface) -> segment_id`.
    port_to_seg: BTreeMap<(String, String), String>,
    /// Map `(router, iface) -> ipv4`.
    iface_ip: BTreeMap<(String, String), Ipv4Addr>,
    now_ms: u64,
}

impl MultiNetBus {
    fn new() -> Self {
        Self {
            routers: BTreeMap::new(),
            segments: BTreeMap::new(),
            port_to_seg: BTreeMap::new(),
            iface_ip: BTreeMap::new(),
            now_ms: 0,
        }
    }

    fn add_router(&mut self, name: &str, cfg: EngineConfig) {
        for iface in &cfg.interfaces {
            if let Some(v4) = iface.ipv4 {
                self.iface_ip
                    .insert((name.to_string(), iface.name.clone()), v4.addr());
            }
        }
        self.routers.insert(name.to_string(), OspfEngine::new(cfg));
    }

    fn attach(&mut self, seg: &str, router: &str, iface: &str) {
        let ip = self
            .iface_ip
            .get(&(router.to_string(), iface.to_string()))
            .copied()
            .unwrap_or(Ipv4Addr::UNSPECIFIED);
        self.segments.entry(seg.to_string()).or_default().push((
            router.to_string(),
            iface.to_string(),
            ip,
        ));
        self.port_to_seg
            .insert((router.to_string(), iface.to_string()), seg.to_string());
    }

    fn step(&mut self, delta_ms: u64) {
        self.now_ms += delta_ms;
        let names: Vec<String> = self.routers.keys().cloned().collect();
        let mut queue = VecDeque::new();
        for name in names {
            queue.push_back((
                name,
                OspfEvent::Tick {
                    now_ms: self.now_ms,
                },
            ));
        }
        self.drain(queue);
    }

    fn drain(&mut self, mut queue: VecDeque<(String, OspfEvent)>) {
        let mut guard = 0usize;
        while let Some((target, event)) = queue.pop_front() {
            guard += 1;
            assert!(
                guard < 50_000,
                "simulation event loop exceeded safety bound"
            );
            let Some(engine) = self.routers.get_mut(&target) else {
                continue;
            };
            let actions = engine.handle_event(event);
            for action in actions {
                if let OspfAction::SendV2 { iface, dst, bytes } = action {
                    let src = self
                        .iface_ip
                        .get(&(target.clone(), iface.clone()))
                        .copied()
                        .unwrap_or(Ipv4Addr::UNSPECIFIED);
                    if let Some(seg) = self.port_to_seg.get(&(target.clone(), iface)).cloned()
                        && let Some(members) = self.segments.get(&seg)
                    {
                        for (peer, peer_if, peer_ip) in members {
                            if peer == &target {
                                continue;
                            }
                            let deliver = dst == ALL_SPF_ROUTERS_V4
                                || dst == ALL_DR_ROUTERS_V4
                                || dst == *peer_ip;
                            if deliver {
                                queue.push_back((
                                    peer.clone(),
                                    OspfEvent::PacketV2 {
                                        iface: peer_if.clone(),
                                        src,
                                        dst,
                                        ttl: Some(1),
                                        bytes: bytes.clone(),
                                        now_ms: self.now_ms,
                                    },
                                ));
                            }
                        }
                    }
                }
            }
        }
    }
}

fn fast_spf() -> SpfDelayConfig {
    SpfDelayConfig {
        init_delay_ms: 50,
        short_delay_ms: 50,
        long_delay_ms: 100,
        holddown_ms: 200,
        time_to_learn_ms: 100,
    }
}

fn lo(ip: Ipv4Addr, area: Ipv4Addr) -> InterfaceConfig {
    InterfaceConfig {
        name: "lo".to_string(),
        if_index: 1,
        ipv4: Ipv4Net::new(ip, 32).ok(),
        area,
        cost: 0,
        network_type: NetworkType::Loopback,
        passive: true,
        up: true,
        ..InterfaceConfig::default()
    }
}

fn p2p(name: &str, ip: Ipv4Net, area: Ipv4Addr, cost: u16) -> InterfaceConfig {
    InterfaceConfig {
        name: name.to_string(),
        if_index: 2,
        ipv4: Some(ip),
        area,
        cost,
        hello_interval: 1,
        dead_interval: 3,
        retransmit_interval: 2,
        network_type: NetworkType::PointToPoint,
        ..InterfaceConfig::default()
    }
}

fn bcast(name: &str, ip: Ipv4Net, area: Ipv4Addr, priority: u8) -> InterfaceConfig {
    InterfaceConfig {
        name: name.to_string(),
        if_index: 2,
        ipv4: Some(ip),
        area,
        cost: 10,
        hello_interval: 1,
        dead_interval: 3,
        retransmit_interval: 2,
        priority,
        network_type: NetworkType::Broadcast,
        ..InterfaceConfig::default()
    }
}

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
                    Ipv4Net::new(Ipv4Addr::new(10, 1, 23, 2), 30).unwrap_or_default(),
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
    bus.attach("l23", "R3", "eth0");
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
    restart_border(&mut bus, r2_snap.neighbors.len());
    assert!(bus.routers["R1"].routes().iter().any(|r| r.prefix == r4_lo));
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

fn restart_border(bus: &mut MultiNetBus, peer_count: usize) {
    let before = bus.routers["R2"].interface_dr_bdr_v2("eth0");
    let Some(engine) = bus.routers.get_mut("R2") else {
        return;
    };
    let restart = engine.prepare_restart(20);
    assert!(restart.is_some());
    if let Some((state, requests)) = restart {
        assert_eq!(requests.len(), peer_count);
        let mut next = OspfEngine::new(engine.config().clone());
        assert!(next.resume(state, bus.now_ms + 20000).is_ok());
        assert_eq!(next.interface_dr_bdr_v2("eth0"), before);
        *engine = next;
        for _ in 0..100 {
            bus.step(100);
        }
        assert!(!bus.routers["R2"].recovering());
    }
}
