//! IPv6 multi-area and media simulations.
use super::{EngineConfig, InterfaceConfig, IpNet, Ipv4Addr, NetworkType, VirtualBus, fast_spf};
use ospf_core::{AreaConfig, AreaType};

fn chain(
    network_type: NetworkType,
    area_type: AreaType,
) -> Result<VirtualBus, Box<dyn std::error::Error>> {
    let mut bus = VirtualBus::new();
    let area = Ipv4Addr::from(1);
    for id in 1..=3u32 {
        let home = if id == 3 { area } else { Ipv4Addr::UNSPECIFIED };
        let mut interfaces = vec![InterfaceConfig {
            name: "lo".into(),
            area: home,
            passive: true,
            ipv6_prefixes: vec![format!("2001:db8::{id}/128").parse()?],
            ..Default::default()
        }];
        for index in 1..=2 {
            if index == id || index + 1 == id {
                interfaces.push(InterfaceConfig {
                    name: format!("if{index}"),
                    if_index: index,
                    area: if index == 1 {
                        Ipv4Addr::UNSPECIFIED
                    } else {
                        area
                    },
                    network_type,
                    ipv6_link_local: Some(format!("fe80::{id}").parse()?),
                    ipv6_prefixes: vec![format!("2001:db8:{index}::{id}/64").parse()?],
                    hello_interval: 1,
                    dead_interval: 3,
                    ..Default::default()
                });
            }
        }
        bus.add_router(
            &id.to_string(),
            EngineConfig {
                router_id: Ipv4Addr::from(id),
                interfaces,
                ipv6_enabled: true,
                spf_delay: fast_spf(),
                areas: vec![AreaConfig {
                    translator: ospf_core::TranslatorPolicy::default(),
                    id: area,
                    area_type,
                    ranges: vec![],
                }],
                redistribute_connected: id == 3,
                connected_v6: if id == 3 {
                    vec!["2001:db8:99::/48".parse()?]
                } else {
                    vec![]
                },
                external_metric_type: 1,
                external_metric: 7,
                ..Default::default()
            },
        );
    }
    bus.connect(("1", "if1"), ("2", "if1"));
    bus.connect(("2", "if2"), ("3", "if2"));
    for _ in 0..100 {
        bus.step(100);
    }
    Ok(bus)
}

#[test]
fn ipv6_summaries_and_external_routes() -> Result<(), Box<dyn std::error::Error>> {
    let bus = chain(NetworkType::PointToPoint, AreaType::Normal)?;
    let snap = bus.routers["1"].snapshot(bus.now_ms);
    for ty in [0x2003, 0x2004, 0x4005] {
        assert!(snap.lsdb.iter().any(|e| e.ls_type == ty), "missing {ty:x}");
    }
    for (net, cost) in [("2001:db8::3/128", 20), ("2001:db8:99::/48", 27)] {
        let prefix = net.parse::<IpNet>()?;
        assert!(
            snap.routes
                .iter()
                .any(|r| r.prefix == prefix && r.metric == cost),
            "{:?}",
            snap.routes
        );
    }
    Ok(())
}

#[test]
fn ipv6_nssa_scope() -> Result<(), Box<dyn std::error::Error>> {
    let bus = chain(NetworkType::PointToPoint, AreaType::Nssa)?;
    assert!(
        bus.routers["2"]
            .snapshot(0)
            .lsdb
            .iter()
            .any(|e| e.ls_type == 0x2007)
    );
    assert!(
        !bus.routers["1"]
            .snapshot(0)
            .lsdb
            .iter()
            .any(|e| e.ls_type == 0x2007)
    );
    let prefix = "2001:db8:99::/48".parse::<IpNet>()?;
    assert!(bus.routers["1"].routes().iter().any(|r| r.prefix == prefix));
    Ok(())
}

#[test]
fn disconnected_asbr_withdraws_summaries_and_external_routes()
-> Result<(), Box<dyn std::error::Error>> {
    let mut bus = chain(NetworkType::PointToPoint, AreaType::Normal)?;
    bus.set_link_state("2", "if2", false);
    for _ in 0..10 {
        bus.step(100);
    }
    for net in ["2001:db8::3/128", "2001:db8:99::/48"] {
        let prefix = net.parse::<IpNet>()?;
        assert!(!bus.routers["1"].routes().iter().any(|r| r.prefix == prefix));
    }
    Ok(())
}

#[test]
fn ipv6_broadcast_election_and_transit() -> Result<(), Box<dyn std::error::Error>> {
    let bus = chain(NetworkType::Broadcast, AreaType::Normal)?;
    let snap = bus.routers["1"].snapshot(bus.now_ms);
    let networks: Vec<_> = snap.lsdb.iter().filter(|l| l.ls_type == 0x2002).collect();
    assert_eq!(networks.len(), 1);
    assert!(snap.lsdb.iter().any(|e| e.ls_type == 0x2009
        && e.advertising_router == Ipv4Addr::from(2)
        && e.link_state_id == "0x00000001"));
    assert_eq!(networks[0].advertising_router, Ipv4Addr::from(2));
    let prefix = "2001:db8::3/128".parse::<IpNet>()?;
    assert!(
        snap.routes
            .iter()
            .any(|r| r.prefix == prefix && r.metric == 20)
    );
    Ok(())
}

#[test]
fn address_change_invalidates_old_adjacency() -> Result<(), Box<dyn std::error::Error>> {
    let mut bus = chain(NetworkType::PointToPoint, AreaType::Normal)?;
    let engine = bus.routers.get_mut("1").ok_or("missing first router")?;
    let mut config = engine.config().clone();
    config.interfaces[1].ipv6_link_local = Some("fe80::100".parse()?);
    engine.handle_event(ospf_core::OspfEvent::ConfigUpdated {
        config,
        now_ms: bus.now_ms,
    });
    assert!(engine.snapshot(bus.now_ms).neighbors.is_empty());
    for _ in 0..50 {
        bus.step(100);
    }
    assert!(
        bus.routers["1"]
            .snapshot(bus.now_ms)
            .neighbors
            .iter()
            .any(|n| n.state == ospf_core::NeighborState::Full)
    );
    Ok(())
}

#[test]
fn exchange_retries_lost_packets_and_pages_large_databases()
-> Result<(), Box<dyn std::error::Error>> {
    let mut bus = VirtualBus::new();
    for id in 1..=2u32 {
        let mut cfg = EngineConfig {
            router_id: Ipv4Addr::from(id),
            ipv6_enabled: true,
            redistribute_connected: id == 1,
            interfaces: vec![InterfaceConfig {
                name: "lan".into(),
                if_index: 1,
                mtu: 1280,
                ipv6_link_local: Some(format!("fe80::{id}").parse()?),
                ..Default::default()
            }],
            ..Default::default()
        };
        if id == 1 {
            for net in 1..=180 {
                cfg.connected_v6
                    .push(format!("2001:db8:{net}::/48").parse()?);
            }
        }
        bus.add_router(&id.to_string(), cfg);
    }
    bus.dropped = [2, 2, 3, 4, 5].into();
    bus.connect(("1", "lan"), ("2", "lan"));
    for _ in 0..250 {
        bus.step(100);
    }
    assert!(bus.dropped.is_empty());
    assert!(bus.largest_packet <= 1240);
    assert_eq!(bus.routers["2"].routes().len(), 180);
    let mut late = bus.routers["2"].config().clone();
    late.router_id = Ipv4Addr::from(3);
    late.interfaces[0].ipv6_link_local = Some("fe80::3".parse()?);
    bus.add_router("3", late);
    bus.connect(("1", "lan"), ("3", "lan"));
    for _ in 0..150 {
        bus.step(100);
    }
    assert_eq!(bus.routers["3"].routes().len(), 180);
    assert!(bus.largest_packet <= 1240);
    Ok(())
}

#[test]
fn down_interface_allows_remote_ipv6_fallback() -> Result<(), Box<dyn std::error::Error>> {
    let mut bus = chain(NetworkType::PointToPoint, AreaType::Normal)?;
    let prefix = "2001:db8::2/128".parse::<IpNet>()?;
    let learned = |bus: &VirtualBus| bus.routers["1"].routes().iter().any(|r| r.prefix == prefix);
    assert!(learned(&bus));
    let engine = bus.routers.get_mut("1").ok_or("missing first router")?;
    let mut config = engine.config().clone();
    config.interfaces[0]
        .ipv6_prefixes
        .push("2001:db8::2/128".parse()?);
    engine.handle_event(ospf_core::OspfEvent::ConfigUpdated {
        config,
        now_ms: bus.now_ms,
    });
    bus.step(100);
    assert!(!learned(&bus));
    bus.set_link_state("1", "lo", false);
    bus.step(100);
    assert!(learned(&bus));
    bus.set_link_state("1", "lo", true);
    bus.step(100);
    assert!(!learned(&bus));
    Ok(())
}
