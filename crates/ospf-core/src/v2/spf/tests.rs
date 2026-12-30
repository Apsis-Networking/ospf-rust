use ospf_wire::INITIAL_SEQUENCE_NUMBER;
use ospf_wire::v2::{AsExternalLsaV2, NetworkLsaV2, RouterLinkV2, RouterLsaV2};

use super::*;

#[test]
fn spf_v2_traverses_transit_network_lsa() {
    let r1 = Ipv4Addr::new(10, 0, 0, 1);
    let r2 = Ipv4Addr::new(10, 0, 0, 2);
    let dr_ip = Ipv4Addr::new(10, 1, 1, 2);
    let mut lsdb = BTreeMap::new();
    let lsa_r1 = LsaV2::new(
        0,
        0x02,
        r1,
        r1,
        INITIAL_SEQUENCE_NUMBER,
        LsaBodyV2::Router(RouterLsaV2 {
            flags: 0,
            links: vec![RouterLinkV2 {
                link_id: dr_ip,
                link_data: Ipv4Addr::new(10, 1, 1, 1),
                link_type: RouterLinkType::Transit,
                metric: 10,
            }],
        }),
    );
    let lsa_r2 = LsaV2::new(
        0,
        0x02,
        r2,
        r2,
        INITIAL_SEQUENCE_NUMBER,
        LsaBodyV2::Router(RouterLsaV2 {
            flags: 0,
            links: vec![
                RouterLinkV2 {
                    link_id: dr_ip,
                    link_data: dr_ip,
                    link_type: RouterLinkType::Transit,
                    metric: 10,
                },
                RouterLinkV2 {
                    link_id: Ipv4Addr::new(10, 2, 0, 0),
                    link_data: Ipv4Addr::new(255, 255, 255, 0),
                    link_type: RouterLinkType::Stub,
                    metric: 5,
                },
            ],
        }),
    );
    let lsa_net = LsaV2::new(
        0,
        0x02,
        dr_ip,
        r2,
        INITIAL_SEQUENCE_NUMBER,
        LsaBodyV2::Network(NetworkLsaV2 {
            network_mask: Ipv4Addr::new(255, 255, 255, 0),
            attached_routers: vec![r1, r2],
        }),
    );
    lsdb.insert(lsa_r1.header.key(), lsa_r1);
    lsdb.insert(lsa_r2.header.key(), lsa_r2);
    lsdb.insert(lsa_net.header.key(), lsa_net);

    let ifaces = vec![InterfaceConfig {
        name: "eth0".to_string(),
        if_index: 2,
        ipv4: Ipv4Net::new(Ipv4Addr::new(10, 1, 1, 1), 24).ok(),
        network_type: crate::NetworkType::Broadcast,
        ..InterfaceConfig::default()
    }];
    let mut peer_ips = BTreeMap::new();
    peer_ips.insert(("eth0".to_string(), dr_ip), dr_ip);
    let routes = compute_spf_v2(r1, &lsdb, &ifaces, &peer_ips);
    let target = IpNet::V4(Ipv4Net::new(Ipv4Addr::new(10, 2, 0, 0), 24).unwrap_or_default());
    assert!(routes.iter().any(|r| r.prefix == target && r.metric == 15));
}

#[test]
#[allow(clippy::too_many_lines)]
fn external_forwarding_address_and_type2_tie_breaking() {
    let r1 = Ipv4Addr::new(1, 1, 1, 1);
    let r2 = Ipv4Addr::new(2, 2, 2, 2);
    let r3 = Ipv4Addr::new(3, 3, 3, 3);
    let area0 = Ipv4Addr::UNSPECIFIED;

    let mut lsdb = LsdbV2::default();
    // R1 <-> R2 (cost 10), R1 <-> R3 (cost 30)
    lsdb.install(
        area0,
        LsaV2::new(
            0,
            0x02,
            r1,
            r1,
            INITIAL_SEQUENCE_NUMBER,
            LsaBodyV2::Router(RouterLsaV2 {
                flags: 0,
                links: vec![
                    RouterLinkV2 {
                        link_id: r2,
                        link_data: Ipv4Addr::new(10, 0, 12, 1),
                        link_type: RouterLinkType::PointToPoint,
                        metric: 10,
                    },
                    RouterLinkV2 {
                        link_id: r3,
                        link_data: Ipv4Addr::new(10, 0, 13, 1),
                        link_type: RouterLinkType::PointToPoint,
                        metric: 30,
                    },
                ],
            }),
        ),
        0,
    );
    lsdb.install(
        area0,
        LsaV2::new(
            0,
            0x02,
            r2,
            r2,
            INITIAL_SEQUENCE_NUMBER,
            LsaBodyV2::Router(RouterLsaV2 {
                flags: ROUTER_FLAG_E,
                links: vec![
                    RouterLinkV2 {
                        link_id: r1,
                        link_data: Ipv4Addr::new(10, 0, 12, 2),
                        link_type: RouterLinkType::PointToPoint,
                        metric: 10,
                    },
                    RouterLinkV2 {
                        link_id: Ipv4Addr::new(10, 99, 0, 0),
                        link_data: Ipv4Addr::new(255, 255, 255, 0),
                        link_type: RouterLinkType::Stub,
                        metric: 5,
                    },
                ],
            }),
        ),
        0,
    );
    lsdb.install(
        area0,
        LsaV2::new(
            0,
            0x02,
            r3,
            r3,
            INITIAL_SEQUENCE_NUMBER,
            LsaBodyV2::Router(RouterLsaV2 {
                flags: ROUTER_FLAG_E,
                links: vec![RouterLinkV2 {
                    link_id: r1,
                    link_data: Ipv4Addr::new(10, 0, 13, 2),
                    link_type: RouterLinkType::PointToPoint,
                    metric: 30,
                }],
            }),
        ),
        0,
    );

    // Both R2 (cost 10) and R3 (cost 30) advertise 198.51.100.0/24 as Type-2 metric 20.
    // RFC 2328 §16.4: tie-break by ASBR cost -> must pick R2 (eth0)!
    for asbr in [r2, r3] {
        lsdb.install(
            area0,
            LsaV2::new(
                0,
                0x02,
                Ipv4Addr::new(198, 51, 100, 0),
                asbr,
                INITIAL_SEQUENCE_NUMBER,
                LsaBodyV2::AsExternal(AsExternalLsaV2 {
                    network_mask: Ipv4Addr::new(255, 255, 255, 0),
                    external_type2: true,
                    metric: 20,
                    forwarding_address: Ipv4Addr::UNSPECIFIED,
                    external_route_tag: 0,
                }),
            ),
            0,
        );
    }

    // R3 advertises 203.0.113.0/24 with forwarding_address 10.99.0.5 (reachable via R2!)
    lsdb.install(
        area0,
        LsaV2::new(
            0,
            0x02,
            Ipv4Addr::new(203, 0, 113, 0),
            r3,
            INITIAL_SEQUENCE_NUMBER,
            LsaBodyV2::AsExternal(AsExternalLsaV2 {
                network_mask: Ipv4Addr::new(255, 255, 255, 0),
                external_type2: false,
                metric: 7,
                forwarding_address: Ipv4Addr::new(10, 99, 0, 5),
                external_route_tag: 0,
            }),
        ),
        0,
    );

    let cfg = EngineConfig {
        router_id: r1,
        interfaces: vec![
            InterfaceConfig {
                name: "eth0".to_string(),
                ipv4: Ipv4Net::new(Ipv4Addr::new(10, 0, 12, 1), 30).ok(),
                ..InterfaceConfig::default()
            },
            InterfaceConfig {
                name: "eth1".to_string(),
                ipv4: Ipv4Net::new(Ipv4Addr::new(10, 0, 13, 1), 30).ok(),
                ..InterfaceConfig::default()
            },
        ],
        ..EngineConfig::default()
    };
    let mut peer_ips = BTreeMap::new();
    peer_ips.insert(("eth0".to_string(), r2), Ipv4Addr::new(10, 0, 12, 2));
    peer_ips.insert(("eth1".to_string(), r3), Ipv4Addr::new(10, 0, 13, 2));

    let out = compute_full_spf_v2(&cfg, &lsdb, &peer_ips, &BTreeSet::new());

    let t2 = IpNet::V4(Ipv4Net::new(Ipv4Addr::new(198, 51, 100, 0), 24).unwrap_or_default());
    let r_t2 = out.routes.iter().find(|r| r.prefix == t2);
    assert!(r_t2.is_some());
    if let Some(r) = r_t2 {
        assert_eq!(r.metric, 20);
        assert_eq!(r.nexthops.len(), 1);
        assert_eq!(r.nexthops[0].interface, "eth0");
    }

    // Forwarding address 10.99.0.5 is at cost 10+5=15 via eth0; Type-1 total = 15+7=22 via eth0!
    let fa_net = IpNet::V4(Ipv4Net::new(Ipv4Addr::new(203, 0, 113, 0), 24).unwrap_or_default());
    let r_fa = out.routes.iter().find(|r| r.prefix == fa_net);
    assert!(r_fa.is_some());
    if let Some(r) = r_fa {
        assert_eq!(r.metric, 22);
        assert_eq!(r.nexthops[0].interface, "eth0");
    }
}
