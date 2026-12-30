//! Planned restart and expiry with the peer unavailable.
use super::{EngineConfig, VirtualBus, fast_spf, lo_iface, p2p_iface};
use ospf_core::{FibUpdate, NeighborState, OspfAction, OspfEngine, OspfEvent};
use std::net::Ipv4Addr;

fn pair() -> Result<VirtualBus, Box<dyn std::error::Error>> {
    let mut bus = VirtualBus::new();
    for id in 1..=2 {
        let router_id = Ipv4Addr::from(id);
        bus.add_router(
            &id.to_string(),
            EngineConfig {
                router_id,
                ipv6_enabled: true,
                restart_helper_secs: 20,
                spf_delay: fast_spf(),
                interfaces: vec![
                    lo_iface(router_id, format!("2001:db8::{id}").parse()?),
                    p2p_iface(
                        "eth",
                        2,
                        format!("192.0.2.{id}/24").parse()?,
                        format!("fe80::{id}").parse()?,
                        format!("2001:db8:1::{id}/64").parse()?,
                        10,
                    ),
                ],
                ..EngineConfig::default()
            },
        );
    }
    bus.connect(("1", "eth"), ("2", "eth"));
    for _ in 0..90 {
        bus.step(100);
    }
    Ok(bus)
}

#[test]
fn restart_expiry_reconciles_old_forwarding_state() -> Result<(), Box<dyn std::error::Error>> {
    let mut bus = pair()?;
    let old = bus.routers.get_mut("1").ok_or("missing engine")?;
    let (state, requests) = old.prepare_restart(10).ok_or("missing checkpoint")?;
    assert_eq!(requests.len(), 2);
    let mut fresh = OspfEngine::new(old.config().clone());
    fresh.resume(state, 2000)?;
    assert!(fresh.recovering());
    assert!(!fresh.routes().is_empty());
    assert!(
        fresh
            .handle_event(OspfEvent::Tick { now_ms: 1999 })
            .iter()
            .all(|a| !matches!(a, OspfAction::Fib(_)))
    );
    assert_eq!(old.routes(), fresh.routes());
    let actions = fresh.handle_event(OspfEvent::Tick { now_ms: 2000 });
    assert!(!fresh.recovering());
    assert!(fresh.routes().is_empty());
    assert!(actions.iter().any(|a|matches!(a,OspfAction::Fib(updates) if updates.len()==old.routes().len() && updates.iter().all(|u|matches!(u,FibUpdate::Remove(_))))));
    Ok(())
}

#[test]
fn restart_rebuilds_both_remote_databases() -> Result<(), Box<dyn std::error::Error>> {
    let mut bus = pair()?;
    for id in ["1", "2"] {
        let old = bus.routers.get_mut(id).ok_or("missing engine")?;
        let (state, _) = old.prepare_restart(20).ok_or("no checkpoint")?;
        let expected = old.routes().to_vec();
        let mut fresh = OspfEngine::new(old.config().clone());
        fresh.resume(state, bus.now_ms + 20000)?;
        bus.routers.insert(id.to_string(), fresh);
        for _ in 0..100 {
            bus.step(100);
        }
        let router = &bus.routers[id];
        assert!(!router.recovering());
        assert_eq!(router.routes(), expected);
        assert!(
            router
                .snapshot(bus.now_ms)
                .neighbors
                .iter()
                .all(|n| n.state == NeighborState::Full)
        );
    }
    Ok(())
}

#[test]
fn grace_requests_require_all_acknowledgments() -> Result<(), Box<dyn std::error::Error>> {
    let mut bus = pair()?;
    let old = bus.routers.get_mut("1").ok_or("missing engine")?;
    let (mut plan, _) = old.prepare_restart(10).ok_or("no checkpoint")?;
    assert!(!old.restart_acknowledged(&mut plan));
    let retries = old.retry_grace(&plan, 1);
    assert_eq!(retries.len(), 2);
    for action in retries {
        for reply in deliver(&mut bus, action, "2")? {
            deliver(&mut bus, reply, "1")?;
        }
    }
    let old = bus.routers.get_mut("1").ok_or("missing engine")?;
    assert!(old.restart_acknowledged(&mut plan));
    assert!(old.retry_grace(&plan, 2).is_empty());
    assert_eq!(old.retry_grace(&plan, ospf_wire::MAX_AGE).len(), 2);
    Ok(())
}

fn deliver(
    bus: &mut VirtualBus,
    action: OspfAction,
    target: &str,
) -> Result<Vec<OspfAction>, Box<dyn std::error::Error>> {
    let peer = bus.routers.get_mut(target).ok_or("missing engine")?;
    let event = match action {
        OspfAction::SendV2 {
            iface, dst, bytes, ..
        } => OspfEvent::PacketV2 {
            iface,
            src: if target == "2" {
                "192.0.2.1"
            } else {
                "192.0.2.2"
            }
            .parse()?,
            dst,
            bytes,
            ttl: Some(1),
            now_ms: bus.now_ms,
        },
        OspfAction::SendV3 {
            iface,
            src,
            dst,
            bytes,
        } => OspfEvent::PacketV3 {
            iface,
            src,
            dst,
            bytes,
            now_ms: bus.now_ms,
        },
        _ => return Ok(Vec::new()),
    };
    Ok(peer.handle_event(event))
}

#[test]
fn helper_withdraws_when_restart_stalls_after_one_way_hello()
-> Result<(), Box<dyn std::error::Error>> {
    let mut bus = pair()?;
    let old = bus.routers.get_mut("1").ok_or("missing engine")?;
    let mut fresh = OspfEngine::new(old.config().clone());
    let (_, requests) = old.prepare_restart(10).ok_or("missing state")?;
    for request in requests {
        deliver(&mut bus, request, "2")?;
    }
    for hello in fresh.handle_event(OspfEvent::Tick { now_ms: bus.now_ms }) {
        deliver(&mut bus, hello, "2")?;
    }
    let peer = bus.routers.get_mut("2").ok_or("missing peer")?;
    peer.handle_event(OspfEvent::Tick {
        now_ms: bus.now_ms + 5000,
    });
    assert!(!peer.routes().is_empty());
    for elapsed in [10000, 11000, 12000] {
        peer.handle_event(OspfEvent::Tick {
            now_ms: bus.now_ms + elapsed,
        });
    }
    assert!(peer.routes().is_empty(), "{:?}", peer.routes());
    Ok(())
}
