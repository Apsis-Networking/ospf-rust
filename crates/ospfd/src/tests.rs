use super::*;

#[test]
fn build_engine_config_merges_kernel_interfaces() {
    let cfg = OspfConfig::from_yaml_str(
        "router_id: 10.255.0.1\nipv6: true\ninterfaces:\n  - name: lo\n    passive: true\n  - name: eth0\n    cost: 15\n",
    );
    assert!(cfg.is_ok());
    let Ok(cfg) = cfg else { return };
    let k_ifaces = vec![
        KernelInterface {
            name: "lo".to_string(),
            if_index: 1,
            mtu: 65535,
            up: true,
            ipv4: ipnet::Ipv4Net::new(Ipv4Addr::new(10, 255, 0, 1), 32).ok(),
            ipv6_link_local: None,
            ipv6_prefixes: vec![],
        },
        KernelInterface {
            name: "eth0".to_string(),
            if_index: 2,
            mtu: 1500,
            up: true,
            ipv4: ipnet::Ipv4Net::new(Ipv4Addr::new(10, 0, 1, 1), 30).ok(),
            ipv6_link_local: Some(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)),
            ipv6_prefixes: vec![],
        },
    ];
    let eng = build_engine_config(&cfg, &k_ifaces);
    assert_eq!(eng.interfaces.len(), 2);
    assert_eq!(eng.interfaces[1].if_index, 2);
    assert_eq!(eng.interfaces[1].cost, 15);
    assert!(matches!(to_rpc_ok(&eng.router_id), RpcResponse::Ok { .. }));
}

#[test]
fn cli_parses_flags() {
    let cli = Cli::try_parse_from([
        "ospfd",
        "--config",
        "/tmp/ospf.yaml",
        "--control-socket",
        "/tmp/ospf.sock",
        "--netns",
        "sat-1",
        "--log-format",
        "json",
    ]);
    assert!(cli.is_ok());
}

#[tokio::test]
async fn apply_actions_and_prepare_socket_listener_work() {
    let fib = ospf_net::FakeFibBackend::new();
    let Ok(cfg) =
        OspfConfig::from_yaml_str("router_id: 1.1.1.1\ninterfaces: [{name: lo, passive: true}]")
    else {
        return;
    };
    let Ok(mut sockets) = Sockets::bind(&EngineConfig::default(), &cfg) else {
        return;
    };
    let p =
        ipnet::IpNet::V4(ipnet::Ipv4Net::new(Ipv4Addr::new(10, 9, 0, 0), 24).unwrap_or_default());
    let actions = vec![
        OspfAction::SendV2 {
            ttl: 1,
            iface: "eth0".to_string(),
            dst: Ipv4Addr::new(224, 0, 0, 5),
            bytes: vec![],
        },
        OspfAction::SendV3 {
            iface: "eth0".to_string(),
            src: Ipv6Addr::LOCALHOST,
            dst: ALL_SPF_ROUTERS_V6,
            bytes: vec![],
        },
        OspfAction::Fib(vec![ospf_core::FibUpdate::Install(ospf_core::RouteEntry {
            prefix: p,
            nexthops: vec![],
            metric: 10,
        })]),
    ];
    apply_actions(actions, &EngineConfig::default(), &mut sockets, &fib).await;
    assert_eq!(fib.snapshot().len(), 1);

    let dir = tempfile::tempdir();
    assert!(dir.is_ok());
    if let Ok(d) = dir {
        let sock = d.path().join("sub").join("ospfd.sock");
        assert!(prepare_socket_listener(&sock).is_ok());
        assert!(prepare_socket_listener(&sock).is_ok());
    }
}

#[tokio::test]
async fn control_preserves_existing_files() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("socket");
    std::fs::write(&path, "keep")?;
    assert!(prepare_socket_listener(&path).is_err());
    assert_eq!(std::fs::read_to_string(path)?, "keep");
    Ok(())
}

#[test]
fn accepts_service_identity() {
    assert!(Cli::try_parse_from(["ospfd", "-c", "file", "--run-as", "1001:1001"]).is_ok());
    assert!(Cli::try_parse_from(["ospfd", "-c", "file", "--run-as", "0:0"]).is_err());
}

#[tokio::test]
async fn reload_after_an_hour_starts_a_fresh_database() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("router.yaml");
    std::fs::write(
        &path,
        "router_id: 2.2.2.2\ninterfaces: [{name: lo, passive: true}]",
    )?;
    let file =
        OspfConfig::from_yaml_str("router_id: 1.1.1.1\ninterfaces: [{name: lo, passive: true}]")?;
    let (handle, _events) = ospf_net::monitor::watch_interfaces()?;
    let cfg = build_engine_config(&file, &discover_interfaces(&handle).await?);
    let mut sockets = Sockets::bind(&cfg, &file)?;
    let mut active = reconfigure::Active { file, handle };
    let mut engine = OspfEngine::new(cfg);
    let fib = ospf_net::FakeFibBackend::new();
    let now_ms = 3_600_000;
    active
        .refresh(Some(&path), &mut engine, &mut sockets, &fib, now_ms)
        .await?;
    engine.handle_event(OspfEvent::Tick { now_ms });
    let snap = engine.snapshot(now_ms);
    assert_eq!(snap.router_id, Ipv4Addr::new(2, 2, 2, 2));
    assert!(
        snap.lsdb
            .iter()
            .any(|l| l.ls_type == 1 && l.advertising_router == snap.router_id && l.age == 0)
    );
    Ok(())
}
