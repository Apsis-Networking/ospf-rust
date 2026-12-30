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
                if let OspfAction::SendV2 {
                    iface,
                    dst,
                    bytes,
                    ttl,
                } = action
                {
                    let src = self
                        .iface_ip
                        .get(&(target.clone(), iface.clone()))
                        .copied()
                        .unwrap_or(Ipv4Addr::UNSPECIFIED);
                    if ttl > 1 {
                        assert!(!dst.is_multicast());
                        assert_eq!(bytes.get(8..12), Some([0; 4].as_slice()));
                        if let Some(((peer, peer_if), _)) =
                            self.iface_ip.iter().find(|(_, ip)| **ip == dst)
                        {
                            queue.push_back((
                                peer.clone(),
                                OspfEvent::PacketV2 {
                                    iface: peer_if.clone(),
                                    src,
                                    dst,
                                    ttl: Some(ttl - 1),
                                    bytes,
                                    now_ms: self.now_ms,
                                },
                            ));
                        }
                        continue;
                    }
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

#[path = "rfc2328_compliance/areas.rs"]
mod areas;
#[path = "rfc2328_compliance/lan.rs"]
mod lan;
#[path = "rfc2328_compliance/media.rs"]
mod media;
#[path = "rfc2328_compliance/summaries.rs"]
mod summaries;
#[path = "rfc2328_compliance/virtual_links.rs"]
mod virtual_links;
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
        for _ in 0..180 {
            bus.step(100);
        }
        assert!(!bus.routers["R2"].recovering());
    }
}
