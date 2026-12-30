//! Adjacency, flooding and route convergence scenarios.
use super::*;
type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;
fn cfg(id: u8) -> Result<EngineConfig> {
    Ok(EngineConfig {
        router_id: Ipv4Addr::from(u32::from(id)),
        ipv6_enabled: true,
        spf_delay: fast_spf(),
        interfaces: vec![
            p2p_iface(
                "eth0",
                2,
                format!("10.0.0.{id}/30").parse()?,
                format!("fe80::{id}").parse()?,
                format!("2001:db8:1::{id}/64").parse()?,
                10,
            ),
            lo_iface(
                format!("192.0.2.{id}").parse()?,
                format!("2001:db8::{id}").parse()?,
            ),
        ],
        ..Default::default()
    })
}
fn advance(bus: &mut VirtualBus, secs: u32) {
    for _ in 0..secs * 10 {
        bus.step(100);
    }
}
fn pair(a: EngineConfig, b: EngineConfig) -> VirtualBus {
    let mut bus = VirtualBus::new();
    bus.add_router("a", a);
    bus.add_router("b", b);
    bus.connect(("a", "eth0"), ("b", "eth0"));
    advance(&mut bus, 10);
    bus
}
fn reload(bus: &mut VirtualBus, name: &str, config: EngineConfig) {
    bus.drain(VecDeque::from([(
        name.to_owned(),
        OspfEvent::ConfigUpdated {
            config,
            now_ms: bus.now_ms,
        },
    )]));
}

#[test]
fn hello_reload() -> Result {
    let mut a = cfg(1)?;
    a.interfaces[0].hello_interval = 30;
    a.interfaces[0].dead_interval = 120;
    let mut b = cfg(2)?;
    b.interfaces[0].hello_interval = 30;
    b.interfaces[0].dead_interval = 120;
    let mut bus = pair(a, b);
    assert_eq!(bus.routers["a"].snapshot(0).neighbors.len(), 2);
    reload(&mut bus, "a", cfg(1)?);
    reload(&mut bus, "b", cfg(2)?);
    advance(&mut bus, 5);
    let neighbors = bus.routers["a"].snapshot(bus.now_ms).neighbors;
    assert!(
        neighbors.len() == 2
            && neighbors
                .iter()
                .all(|n| n.state == NeighborState::Full && n.dead_remaining_ms <= 3000),
        "{neighbors:?}"
    );
    Ok(())
}

#[test]
fn priority_reload() -> Result {
    let mut a = cfg(1)?;
    a.interfaces[0].network_type = NetworkType::Broadcast;
    let mut e = OspfEngine::new(a.clone());
    e.handle_event(OspfEvent::Tick { now_ms: 4000 });
    assert_eq!(
        e.interface_state_v2("eth0"),
        Some(ospf_core::InterfaceState::Dr)
    );
    a.interfaces[0].priority = 0;
    e.handle_event(OspfEvent::ConfigUpdated {
        config: a,
        now_ms: 5000,
    });
    e.handle_event(OspfEvent::Tick { now_ms: 25000 });
    assert_eq!(
        e.interface_state_v2("eth0"),
        Some(ospf_core::InterfaceState::DrOther)
    );
    Ok(())
}

#[test]
fn v3_loopback() -> Result {
    let mut a = cfg(1)?;
    a.interfaces[0].network_type = NetworkType::Loopback;
    let mut e = OspfEngine::new(a);
    assert!(e.handle_event(OspfEvent::Tick { now_ms: 100 }).is_empty());
    Ok(())
}

#[test]
fn stale_deadline_on_spf_trigger() {
    let mut delay = ospf_core::SpfDelay::new(SpfDelayConfig {
        init_delay_ms: 50,
        short_delay_ms: 100,
        long_delay_ms: 1000,
        holddown_ms: 2000,
        time_to_learn_ms: 500,
    });
    delay.trigger(0);
    assert!(delay.poll(100));
    assert!(!delay.poll(1999));
    delay.trigger(2001);
    assert!(delay.poll(2051));
}

#[test]
fn physical_name() -> Result {
    let mut a = cfg(1)?;
    a.ipv6_enabled = false;
    a.interfaces[0].name = "vlink-east".to_owned();
    let mut e = OspfEngine::new(a);
    assert!(!e.handle_event(OspfEvent::Tick { now_ms: 100 }).is_empty());
    Ok(())
}

#[test]
fn v3_dead_interval() -> Result {
    let mut a = cfg(1)?;
    let mut b = cfg(2)?;
    for cfg in [&mut a, &mut b] {
        cfg.interfaces[0].dead_interval = 65536;
    }
    let bus = pair(a, b);
    let n = bus.routers["b"].snapshot(0).neighbors;
    assert_eq!(n.len(), 2, "{n:?}");
    Ok(())
}

use ospf_wire::v2::{AsExternalLsaV2, LsaBodyV2, LsaV2, RouterLinkType, RouterLinkV2, RouterLsaV2};

fn fa_route(reachable: bool) -> Result<Vec<ospf_core::RouteEntry>> {
    let cfg = cfg(1)?;
    let mut db = BTreeMap::new();
    let mut insert = |l: LsaV2| {
        db.insert(l.header.key(), l);
    };
    let peer = Ipv4Addr::from(2);
    if reachable {
        for (rid, nbr, addr, flags) in [
            (cfg.router_id, peer, "10.0.0.1", 0),
            (peer, cfg.router_id, "10.0.0.2", 2),
        ] {
            insert(LsaV2::new(
                0,
                2,
                rid,
                rid,
                1,
                LsaBodyV2::Router(RouterLsaV2 {
                    flags,
                    links: vec![RouterLinkV2 {
                        link_id: nbr,
                        link_type: RouterLinkType::PointToPoint,
                        link_data: addr.parse()?,
                        metric: 10,
                    }],
                }),
            ));
        }
    }
    insert(LsaV2::new(
        0,
        2,
        "172.16.0.0".parse()?,
        peer,
        1,
        LsaBodyV2::AsExternal(AsExternalLsaV2 {
            network_mask: "255.255.0.0".parse()?,
            external_type2: false,
            metric: 7,
            forwarding_address: "10.0.0.2".parse()?,
            external_route_tag: 0,
        }),
    ));
    Ok(ospf_core::compute_spf_v2(
        cfg.router_id,
        &db,
        &cfg.interfaces,
        &BTreeMap::from([(("eth0".into(), peer), "10.0.0.2".parse()?)]),
    ))
}
#[test]
fn disconnected_asbr() -> Result {
    let r = fa_route(false)?;
    assert!(r.is_empty(), "{r:?}");
    Ok(())
}

#[test]
fn external_metric() -> Result {
    let r = fa_route(true)?;
    assert_eq!(r.first().map(|r| r.metric), Some(17));
    Ok(())
}
