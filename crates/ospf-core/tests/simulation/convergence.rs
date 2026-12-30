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

use ospf_wire::v3::{
    IntraAreaPrefixLsaV3, LsaBodyV3, LsaV3, OspfV3Prefix, RouterLinkV3, RouterLsaV3,
};

fn v3_paths(split: bool, options: u32) -> Result<Vec<ospf_core::RouteEntry>> {
    let cfg = cfg(1)?;
    let mut db = BTreeMap::new();
    let mut insert = |id: u32, rid: u32, body| {
        let l = LsaV3::new(0, id, Ipv4Addr::from(rid), 1, body);
        db.insert(l.header.key(), l);
    };
    let link = |local, remote, rid: u32| RouterLinkV3 {
        link_type: RouterLinkType::PointToPoint,
        metric: 10,
        interface_id: local,
        neighbor_interface_id: remote,
        neighbor_router_id: Ipv4Addr::from(rid),
    };
    let router = |options, links| {
        LsaBodyV3::Router(RouterLsaV3 {
            flags: 0,
            options,
            links,
        })
    };
    insert(0, 1, router(19, vec![link(2, 2, 2)]));
    if split {
        insert(0, 2, router(options, vec![link(2, 2, 1)]));
        insert(1, 2, router(options, vec![link(3, 2, 3)]));
    } else {
        insert(0, 2, router(options, vec![link(2, 2, 1), link(3, 2, 3)]));
    }
    insert(0, 3, router(19, vec![link(2, 3, 2)]));
    insert(
        0,
        3,
        LsaBodyV3::IntraAreaPrefix(IntraAreaPrefixLsaV3 {
            ref_ls_type: 0x2001,
            ref_link_state_id: 0,
            ref_advertising_router: Ipv4Addr::from(3),
            prefixes: vec![OspfV3Prefix {
                prefix_len: 128,
                prefix_options: 2,
                metric: 0,
                address: "2001:db8::3".parse()?,
            }],
        }),
    );
    let peers = BTreeMap::from([(("eth0".to_string(), Ipv4Addr::from(2)), "fe80::2".parse()?)]);
    Ok(ospf_core::compute_spf_v3(
        cfg.router_id,
        &db,
        &cfg.interfaces,
        &peers,
    ))
}
#[test]
fn v3_router_fragments() -> Result {
    let expected = v3_paths(false, 19)?;
    assert_eq!(expected.len(), 1);
    assert_eq!(v3_paths(true, 19)?, expected);
    Ok(())
}

#[test]
fn v3_transit_capability() -> Result {
    assert_eq!(v3_paths(false, 19)?.len(), 1);
    assert!(v3_paths(false, 18)?.is_empty());
    let r = v3_paths(false, 3)?;
    assert!(r.is_empty(), "{r:?}");
    Ok(())
}

#[test]
fn shared_lan_ipv6_prefix() -> Result {
    let mut a = cfg(1)?;
    let mut b = cfg(2)?;
    for cfg in [&mut a, &mut b] {
        cfg.interfaces[0].network_type = NetworkType::Broadcast;
    }
    let prefix = "2001:db8:321::/64".parse::<IpNet>()?;
    b.interfaces[0]
        .ipv6_prefixes
        .push("2001:db8:321::2/64".parse()?);
    let bus = pair(a, b);
    let r = bus.routers["a"].routes();
    assert!(
        r.iter()
            .any(|e| e.prefix == prefix && e.nexthops[0].gateway.is_none()),
        "{r:?}"
    );
    Ok(())
}

#[test]
fn family_specific_area() -> Result {
    let area = Ipv4Addr::from(1);
    let mut a = cfg(1)?;
    a.interfaces[0].area = area;
    let mut b = cfg(2)?;
    for i in &mut b.interfaces {
        i.area = area;
    }
    let mut bus = pair(a, b.clone());
    let prefix = "2001:db8::1/128".parse::<IpNet>()?;
    let learned = |bus: &VirtualBus| bus.routers["b"].routes().iter().any(|r| r.prefix == prefix);
    assert!(learned(&bus));
    b.interfaces.push(InterfaceConfig {
        name: "v4only".to_owned(),
        if_index: 3,
        ipv4: Some("10.2.0.1/24".parse()?),
        area: Ipv4Addr::UNSPECIFIED,
        ..Default::default()
    });
    reload(&mut bus, "b", b);
    advance(&mut bus, 10);
    assert!(learned(&bus), "{:?}", bus.routers["b"].routes());
    Ok(())
}

#[test]
fn v2_lost_adjacency_after_request() -> Result {
    use ospf_wire::v2::{LsrEntry, OspfV2Body, OspfV2Header, OspfV2Packet};
    let mut bus = pair(cfg(1)?, cfg(2)?);
    let e = bus.routers.get_mut("a").ok_or("a")?;
    let now_ms = bus.now_ms;
    let msg = OspfV2Packet {
        header: OspfV2Header {
            router_id: Ipv4Addr::from(2),
            area_id: Ipv4Addr::UNSPECIFIED,
            au_type: 0,
            authentication: [0; 8],
        },
        body: OspfV2Body::Lsr(vec![LsrEntry {
            ls_type: 5,
            link_state_id: "192.168.1.0".parse()?,
            advertising_router: Ipv4Addr::from(1),
        }]),
    };
    let event = OspfEvent::PacketV2 {
        iface: "eth0".into(),
        src: "10.0.0.2".parse()?,
        dst: "10.0.0.1".parse()?,
        ttl: Some(1),
        bytes: msg.encode(),
        now_ms,
    };
    e.handle_event(event);
    assert!(
        e.snapshot(now_ms)
            .neighbors
            .iter()
            .any(|n| n.family == "ipv4" && n.state == NeighborState::ExStart)
    );
    for t in 1..=50 {
        e.handle_event(OspfEvent::Tick {
            now_ms: now_ms + t * 100,
        });
    }
    let r = e.routes();
    assert!(r.iter().all(|r| !matches!(r.prefix, IpNet::V4(_))), "{r:?}");
    Ok(())
}

#[test]
fn independent_area_retransmits() -> Result {
    use ospf_core::v2::{flooding::process_received_lsas, lsdb::LsdbV2, neighbor::NeighborV2};
    let mut db = LsdbV2::default();
    let orig = Ipv4Addr::from(2);
    let rid = Ipv4Addr::from(3);
    let lsa = LsaV2::new(
        0,
        2,
        orig,
        orig,
        1,
        LsaBodyV2::Router(RouterLsaV2 {
            flags: 1,
            links: vec![],
        }),
    );
    let key = lsa.header.key();
    db.install(Ipv4Addr::from(1), lsa.clone(), 0);
    let mut n = NeighborV2::new(rid, "10.1.1.3".parse()?, 0, 20);
    n.state = NeighborState::Full;
    n.ls_rxmt_list.insert(key, (lsa.clone(), 5000));
    let mut neighbors = BTreeMap::from([(("area1".into(), rid), n)]);
    let _ = process_received_lsas(
        Ipv4Addr::from(1),
        Ipv4Addr::UNSPECIFIED,
        false,
        "area0",
        orig,
        vec![lsa],
        2000,
        &mut db,
        &mut neighbors,
    );
    assert!(
        neighbors[&("area1".into(), rid)]
            .ls_rxmt_list
            .contains_key(&key)
    );
    Ok(())
}

#[test]
fn v2_pending_request_version() -> Result {
    use ospf_core::v2::{flooding::process_received_lsas, lsdb::LsdbV2, neighbor::NeighborV2};
    let mut db = LsdbV2::default();
    let orig = Ipv4Addr::from(2);
    let lsa = LsaV2::new(
        0,
        2,
        orig,
        orig,
        1,
        LsaBodyV2::Router(RouterLsaV2 {
            flags: 1,
            links: vec![],
        }),
    );
    let key = lsa.header.key();
    let mut n = NeighborV2::new(orig, "10.0.0.2".parse()?, 0, 20);
    n.state = NeighborState::Loading;
    let mut requested = lsa.clone();
    requested.header.ls_sequence_number = 2;
    requested.finalize();
    n.ls_request_list.insert(key, requested.header);
    let peer = ("eth0".into(), orig);
    let mut neighbors = BTreeMap::from([(peer.clone(), n)]);
    let _ = process_received_lsas(
        Ipv4Addr::from(1),
        Ipv4Addr::UNSPECIFIED,
        false,
        "eth0",
        orig,
        vec![lsa],
        2000,
        &mut db,
        &mut neighbors,
    );
    assert!(
        neighbors[&peer].ls_request_list.contains_key(&key)
            || neighbors[&peer].state == NeighborState::ExStart
    );
    Ok(())
}

#[test]
fn v2_replies_to_older_lsa_with_newer_copy() -> Result {
    let mut a = cfg(1)?;
    let mut bus = pair(a.clone(), cfg(2)?);
    a.interfaces[0].cost = 11;
    let now_ms = bus.now_ms;
    let e = bus.routers.get_mut("a").ok_or("a")?;
    let actions = e.handle_event(OspfEvent::ConfigUpdated {
        config: a.clone(),
        now_ms,
    });
    let mut older = None;
    for action in actions {
        if let OspfAction::SendV2 {
            iface, dst, bytes, ..
        } = action
        {
            older = Some(OspfEvent::PacketV2 {
                iface,
                dst,
                src: "10.0.0.1".parse()?,
                ttl: Some(1),
                bytes,
                now_ms: now_ms + 7000,
            });
        }
    }
    advance(&mut bus, 5);
    a.interfaces[0].cost = 12;
    reload(&mut bus, "a", a);
    advance(&mut bus, 2);
    let b = bus.routers.get_mut("b").ok_or("b")?;
    let actions = b.handle_event(older.ok_or("no update")?);
    assert!(
        actions
            .iter()
            .any(|a| matches!(a,OspfAction::SendV2{bytes,..} if bytes.get(1)==Some(&4)))
    );
    Ok(())
}

#[test]
fn first_v3_hello_lost_on_restart() -> Result {
    let mut bus = pair(cfg(1)?, cfg(2)?);
    let peers = bus.routers["b"].snapshot(0).neighbors;
    assert!(peers.iter().all(|n| n.state == NeighborState::Full));
    bus.add_router("a", cfg(1)?);
    bus.dropped.push_back(1);
    advance(&mut bus, 30);
    assert!(bus.dropped.is_empty());
    assert_eq!(bus.routers["a"].snapshot(0).neighbors.len(), 2);
    let a = bus.routers["a"].snapshot(bus.now_ms).neighbors;
    let b = bus.routers["b"].snapshot(bus.now_ms).neighbors;
    assert!(
        a.iter().chain(&b).all(|n| n.state == NeighborState::Full),
        "{a:?} {b:?}"
    );
    Ok(())
}

#[test]
fn v3_missing_lsa_request() -> Result {
    use ospf_wire::v3::{LsrEntryV3, OspfV3Body, OspfV3Header, OspfV3Packet};
    let mut bus = pair(cfg(1)?, cfg(2)?);
    let e = bus.routers.get_mut("a").ok_or("a")?;
    let now_ms = bus.now_ms;
    let msg = OspfV3Packet {
        header: OspfV3Header {
            router_id: Ipv4Addr::from(2),
            area_id: Ipv4Addr::UNSPECIFIED,
            instance_id: 0,
        },
        body: OspfV3Body::Lsr(vec![LsrEntryV3 {
            ls_type: 0x4005,
            link_state_id: 1,
            advertising_router: Ipv4Addr::from(1),
        }]),
    };
    let src = "fe80::2".parse()?;
    let dst = "fe80::1".parse()?;
    let event = OspfEvent::PacketV3 {
        iface: "eth0".into(),
        src,
        dst,
        bytes: msg.encode(src, dst),
        now_ms,
    };
    e.handle_event(event);
    assert!(
        e.snapshot(now_ms)
            .neighbors
            .iter()
            .any(|n| n.family == "ipv6" && n.state == NeighborState::ExStart)
    );
    Ok(())
}

#[test]
fn restart_v6() -> Result {
    let mut a = cfg(1)?;
    let mut bus = pair(a.clone(), cfg(2)?);
    for id in 3..=7 {
        a.interfaces[1].ipv6_prefixes = vec![format!("2001:db8::{id}/128").parse()?];
        reload(&mut bus, "a", a.clone());
        advance(&mut bus, 2);
    }
    let old = "2001:db8::7/128".parse::<IpNet>()?;
    assert!(bus.routers["b"].routes().iter().any(|e| e.prefix == old));
    bus.add_router("a", cfg(1)?);
    advance(&mut bus, 30);
    let r = bus.routers["b"].routes();
    let current = "2001:db8::1/128".parse::<IpNet>()?;
    assert!(r.iter().any(|e| e.prefix == current));
    assert!(
        !r.iter().any(|e| e.prefix == old),
        "{r:?} {:?}",
        bus.routers["b"].snapshot(0).neighbors
    );
    Ok(())
}

#[test]
fn v3_transmit_delay() -> Result {
    let mut bus = pair(cfg(1)?, cfg(2)?);
    let mut next = cfg(1)?;
    next.interfaces[0].transmit_delay = 4;
    next.interfaces[0].cost = 11;
    let actions = bus
        .routers
        .get_mut("a")
        .ok_or("a")?
        .handle_event(OspfEvent::ConfigUpdated {
            config: next,
            now_ms: bus.now_ms,
        });
    let mut seen = false;
    for action in actions {
        if let OspfAction::SendV3 {
            src, dst, bytes, ..
        } = action
            && let ospf_wire::v3::OspfV3Body::Lsu(lsas) =
                ospf_wire::v3::OspfV3Packet::decode(&bytes, src, dst)?.body
        {
            for lsa in lsas {
                seen = true;
                assert!(lsa.header.ls_age >= 4, "age {}", lsa.header.ls_age);
            }
        }
    }
    assert!(seen);
    Ok(())
}

#[test]
fn same_base_prefixes() -> Result {
    let mut a = cfg(1)?;
    a.redistribute_connected = true;
    a.connected_v4 = vec!["172.16.0.0/16".parse()?, "172.16.0.0/24".parse()?];
    let bus = pair(a, cfg(2)?);
    let r = bus.routers["b"].routes();
    assert_eq!(
        r.iter()
            .filter(|e| e.prefix.to_string().starts_with("172.16."))
            .count(),
        2,
        "{r:?}"
    );
    Ok(())
}

#[test]
fn v2_summary_mask_collision() -> Result {
    use ospf_core::v2::{
        lsdb::LsdbV2,
        originate::{SummaryCandidate, originate_summary_lsas},
    };
    let mut a = cfg(1)?;
    let source = Ipv4Addr::from(1);
    a.interfaces[1].area = source;
    let mut db = LsdbV2::default();
    let mut nets = Vec::new();
    for mask in ["255.255.0.0", "255.255.255.0"] {
        nets.push(SummaryCandidate {
            source_area: source,
            network: "172.16.0.0".parse()?,
            mask: mask.parse()?,
            metric: 20,
        });
    }
    originate_summary_lsas(&a, &nets, &[], false, 0, &mut db);
    assert_eq!(db.headers_for_area(Ipv4Addr::UNSPECIFIED, false).len(), 2);
    Ok(())
}

#[test]
fn v2_poll() -> Result {
    let mut a = cfg(1)?;
    a.ipv6_enabled = false;
    a.interfaces[0].network_type = NetworkType::Nbma;
    a.interfaces[0].static_neighbors = vec!["10.0.0.2".parse()?];
    a.interfaces[0].poll_interval = 90;
    let mut e = OspfEngine::new(a);
    for n in 0..10 {
        e.handle_event(OspfEvent::Tick { now_ms: n * 1000 });
    }
    assert!(e.handle_event(OspfEvent::Tick { now_ms: 10000 }).is_empty());
    assert!(
        !e.handle_event(OspfEvent::Tick { now_ms: 90_000 })
            .is_empty()
    );
    Ok(())
}

#[test]
fn v2_packet_size() -> Result {
    let mut a = cfg(1)?;
    let mut bus = pair(a.clone(), cfg(2)?);
    a.redistribute_connected = true;
    for n in 1..=140 {
        a.connected_v4.push(format!("172.16.{n}.0/24").parse()?);
    }
    let actions = bus
        .routers
        .get_mut("a")
        .ok_or("a")?
        .handle_event(OspfEvent::ConfigUpdated {
            config: a,
            now_ms: bus.now_ms,
        });
    assert!(actions.len() > 1);
    for action in actions {
        if let OspfAction::SendV2 { bytes, .. } = action {
            assert!(
                bytes.len() + 20 <= 1500,
                "{} bytes incl. IP",
                bytes.len() + 20
            );
        }
    }
    Ok(())
}

#[test]
fn refresh_at_sequence_limit() -> Result {
    use ospf_core::v2::{lsdb::LsdbV2, originate::originate_base_lsas};
    let mut db = LsdbV2::default();
    let a = cfg(1)?;
    let mut own = originate_base_lsas(&a, &BTreeMap::new(), &BTreeMap::new(), &[], 0, &mut db)
        .into_iter()
        .next()
        .ok_or("no router LSA")?
        .1;
    own.header.ls_sequence_number = i32::MAX;
    own.finalize();
    db.install(a.area, own, 0);
    let next = originate_base_lsas(
        &a,
        &BTreeMap::new(),
        &BTreeMap::new(),
        &[],
        1_800_000,
        &mut db,
    );
    assert!(
        next.iter()
            .any(|(_, l)| l.header.ls_sequence_number == i32::MAX && l.header.is_max_age()),
        "{next:?}"
    );
    db.age_and_maintain(a.router_id, 1, false, |_| true);
    assert!(
        originate_base_lsas(
            &a,
            &BTreeMap::new(),
            &BTreeMap::new(),
            &[],
            1_801_000,
            &mut db
        )
        .is_empty()
    );
    let outcome = db.age_and_maintain(a.router_id, 1, false, |_| false);
    assert!(!outcome.to_refresh.is_empty());
    let restarted = originate_base_lsas(
        &a,
        &BTreeMap::new(),
        &BTreeMap::new(),
        &[],
        1_802_000,
        &mut db,
    );
    assert!(
        restarted
            .iter()
            .any(|(_, l)| l.header.ls_sequence_number == ospf_wire::INITIAL_SEQUENCE_NUMBER)
    );
    Ok(())
}

#[test]
fn v2_origination_spacing() -> Result {
    let mut a = cfg(1)?;
    let mut e = OspfEngine::new(a.clone());
    let seq = |e: &OspfEngine| {
        e.snapshot(0)
            .lsdb
            .into_iter()
            .find(|l| l.family == "ipv4" && l.ls_type == 1)
            .map(|l| l.sequence_number)
    };
    let initial = seq(&e).ok_or("no router LSA")?;
    a.interfaces[0].cost = 11;
    e.handle_event(OspfEvent::ConfigUpdated {
        config: a,
        now_ms: 100,
    });
    assert_eq!(seq(&e), Some(initial));
    let mut latest = e.config().clone();
    latest.interfaces[0].cost = 12;
    e.handle_event(OspfEvent::ConfigUpdated {
        config: latest,
        now_ms: 4999,
    });
    assert_eq!(seq(&e), Some(initial));
    e.handle_event(OspfEvent::Tick { now_ms: 5000 });
    assert_eq!(seq(&e), Some(initial + 1));
    e.handle_event(OspfEvent::Tick { now_ms: 10000 });
    assert_eq!(seq(&e), Some(initial + 1));
    Ok(())
}
