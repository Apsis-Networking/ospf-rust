use super::*;
#[test]
fn v3_instance_isolation() -> Result<(), Box<dyn std::error::Error>> {
    let mut bus = VirtualBus::new();
    for (name, id, instance_id) in [("a", 1u32, 7), ("b", 2, 0)] {
        bus.add_router(
            name,
            EngineConfig {
                router_id: Ipv4Addr::from(id),
                ipv6_enabled: true,
                interfaces: vec![InterfaceConfig {
                    name: "lan".into(),
                    instance_id,
                    up: true,
                    ipv6_link_local: Some(format!("fe80::{id}").parse()?),
                    ..Default::default()
                }],
                ..Default::default()
            },
        );
    }
    bus.connect(("a", "lan"), ("b", "lan"));
    bus.step(100);
    assert!(
        bus.routers
            .values()
            .all(|r| r.snapshot(100).neighbors.is_empty())
    );
    let mut cfg = bus.routers["b"].config().clone();
    cfg.interfaces[0].instance_id = 7;
    bus.add_router("b", cfg);
    for _ in 0..10 {
        bus.step(1000);
    }
    assert!(bus.routers.values().all(|r| {
        r.snapshot(100)
            .neighbors
            .iter()
            .any(|n| n.state == NeighborState::Full)
    }));
    Ok(())
}
