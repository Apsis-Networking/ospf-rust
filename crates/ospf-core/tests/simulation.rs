//! Deterministic multi-router simulation tests for `ospf-core`.

use std::collections::{BTreeMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use ospf_core::{
    EngineConfig, InterfaceConfig, NeighborState, NetworkType, OspfAction, OspfEngine, OspfEvent,
    SpfDelayConfig,
};

struct VirtualBus {
    dropped: VecDeque<u8>,
    largest_packet: usize,
    routers: BTreeMap<String, OspfEngine>,
    /// Point-to-point links: `(router_a, if_a) <-> (router_b, if_b)`.
    links: BTreeMap<(String, String), (String, String)>,
    /// Interface IPv4 source addresses for packet delivery.
    iface_v4: BTreeMap<(String, String), Ipv4Addr>,
    now_ms: u64,
}

impl VirtualBus {
    fn new() -> Self {
        Self {
            routers: BTreeMap::new(),
            dropped: VecDeque::new(),
            largest_packet: 0,
            links: BTreeMap::new(),
            iface_v4: BTreeMap::new(),
            now_ms: 0,
        }
    }

    fn add_router(&mut self, name: &str, cfg: EngineConfig) {
        for iface in &cfg.interfaces {
            if let Some(v4) = iface.ipv4 {
                self.iface_v4
                    .insert((name.to_string(), iface.name.clone()), v4.addr());
            }
        }
        self.routers.insert(name.to_string(), OspfEngine::new(cfg));
    }

    fn connect(&mut self, a: (&str, &str), b: (&str, &str)) {
        self.links.insert(
            (a.0.to_string(), a.1.to_string()),
            (b.0.to_string(), b.1.to_string()),
        );
        self.links.insert(
            (b.0.to_string(), b.1.to_string()),
            (a.0.to_string(), a.1.to_string()),
        );
    }

    fn step(&mut self, delta_ms: u64) {
        self.now_ms += delta_ms;
        let names: Vec<String> = self.routers.keys().cloned().collect();
        let mut queue: VecDeque<(String, OspfEvent)> = VecDeque::new();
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

    fn set_link_state(&mut self, router: &str, iface: &str, up: bool) {
        let mut queue = VecDeque::new();
        queue.push_back((
            router.to_string(),
            OspfEvent::LinkStateChanged {
                iface: iface.to_string(),
                up,
                now_ms: self.now_ms,
            },
        ));
        if let Some((peer, peer_if)) = self.links.get(&(router.to_string(), iface.to_string())) {
            queue.push_back((
                peer.clone(),
                OspfEvent::LinkStateChanged {
                    iface: peer_if.clone(),
                    up,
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
                guard < 10_000,
                "simulation event loop exceeded safety bound"
            );
            let Some(engine) = self.routers.get_mut(&target) else {
                continue;
            };
            let actions = engine.handle_event(event);
            for action in actions {
                match action {
                    OspfAction::SendV2 {
                        iface, dst, bytes, ..
                    } => {
                        if let Some((peer, peer_if)) =
                            self.links.get(&(target.clone(), iface.clone()))
                        {
                            let src = self
                                .iface_v4
                                .get(&(target.clone(), iface))
                                .copied()
                                .unwrap_or(Ipv4Addr::UNSPECIFIED);
                            queue.push_back((
                                peer.clone(),
                                OspfEvent::PacketV2 {
                                    iface: peer_if.clone(),
                                    src,
                                    dst,
                                    ttl: Some(1),
                                    bytes,
                                    now_ms: self.now_ms,
                                },
                            ));
                        }
                    }
                    OspfAction::SendV3 {
                        iface,
                        src,
                        dst,
                        bytes,
                    } => {
                        self.largest_packet = self.largest_packet.max(bytes.len());
                        if self.dropped.front() == bytes.get(1) {
                            self.dropped.pop_front();
                            continue;
                        }
                        if let Some((peer, peer_if)) = self.links.get(&(target.clone(), iface)) {
                            queue.push_back((
                                peer.clone(),
                                OspfEvent::PacketV3 {
                                    iface: peer_if.clone(),
                                    src,
                                    dst,
                                    bytes,
                                    now_ms: self.now_ms,
                                },
                            ));
                        }
                    }
                    OspfAction::SetAllDRoutersV3 { .. }
                    | OspfAction::Fib(_)
                    | OspfAction::SetAllDRoutersV2 { .. } => {}
                }
            }
        }
    }
}

fn p2p_iface(
    name: &str,
    if_index: u32,
    v4: Ipv4Net,
    ll: Ipv6Addr,
    v6: Ipv6Net,
    cost: u16,
) -> InterfaceConfig {
    InterfaceConfig {
        name: name.to_string(),
        if_index,
        ipv4: Some(v4),
        ipv6_link_local: Some(ll),
        ipv6_prefixes: vec![v6],
        area: Ipv4Addr::UNSPECIFIED,
        cost,
        hello_interval: 1,
        dead_interval: 3,
        priority: 1,
        mtu: 1500,
        network_type: NetworkType::PointToPoint,
        passive: false,
        up: true,
        ..InterfaceConfig::default()
    }
}

fn lo_iface(v4: Ipv4Addr, v6: Ipv6Addr) -> InterfaceConfig {
    InterfaceConfig {
        name: "lo".to_string(),
        if_index: 1,
        ipv4: Ipv4Net::new(v4, 32).ok(),
        ipv6_link_local: None,
        ipv6_prefixes: Ipv6Net::new(v6, 128).into_iter().collect(),
        area: Ipv4Addr::UNSPECIFIED,
        cost: 0,
        hello_interval: 1,
        dead_interval: 3,
        priority: 1,
        mtu: 65535,
        network_type: NetworkType::PointToPoint,
        passive: true,
        up: true,
        ..InterfaceConfig::default()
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

#[path = "simulation/chain.rs"]
mod chain;
#[path = "simulation/instances.rs"]
mod instances;
#[path = "simulation/ring.rs"]
mod ring;
#[path = "simulation/v3.rs"]
mod v3;

#[path = "simulation/restart.rs"]
mod restart;

#[test]
fn irregular_ticks_preserve_partial_seconds_in_both_databases() {
    let mut engine = OspfEngine::new(EngineConfig {
        ipv6_enabled: true,
        ..Default::default()
    });
    for now_ms in [1_500, 2_500, 3_000] {
        engine.handle_event(OspfEvent::Tick { now_ms });
    }
    let snap = engine.snapshot(3_000);
    for family in ["ipv4", "ipv6"] {
        let lsa = snap.lsdb.iter().find(|l| l.family == family);
        assert_eq!(lsa.map(|l| l.age), Some(3), "{family}");
    }
}

#[path = "simulation/convergence.rs"]
mod convergence;
