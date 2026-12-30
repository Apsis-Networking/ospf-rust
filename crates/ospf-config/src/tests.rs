use super::*;

#[test]
fn yaml_config_parses_and_validates() {
    let yaml = r"
router_id: 10.255.0.1
area: 0.0.0.0
ipv6: true
hello_interval: 2
dead_interval: 6
areas:
  - id: 0.0.0.1
    area_type:
      type: stub
      no_summary: true
      default_cost: 5
    ranges:
      - prefix: 10.1.0.0/16
        advertise: true
      - prefix: 2001:db8::/32
  - id: 0.0.0.2
    area_type:
      type: normal
virtual_links:
  - transit_area: 0.0.0.2
    neighbor_router_id: 10.255.0.2
    auth:
      type: md5
      key_id: 1
      key: supersecret
interfaces:
  - name: lo
    passive: true
    network_type: loopback
  - name: eth0
    cost: 10
    network_type: point-to-point
    auth:
      type: simple
      password: ospfpwd
  - name: eth1
    cost: 20
    network_type: nbma
    neighbors:
      - 10.0.2.2
";
    let cfg = OspfConfig::from_yaml_str(yaml);
    assert!(cfg.is_ok(), "unexpected error: {cfg:?}");
    if let Ok(c) = cfg {
        assert_eq!(c.router_id, Ipv4Addr::new(10, 255, 0, 1));
        assert!(c.ipv6);
        assert_eq!(c.interfaces.len(), 3);
        assert_eq!(c.areas.len(), 2);
        assert_eq!(c.virtual_links.len(), 1);
    }
}

#[test]
fn rejects_invalid_rfc2328_config_invariants() {
    // Stub backbone
    assert!(
            OspfConfig::from_yaml_str(
                "router_id: 1.1.1.1\nareas:\n  - id: 0.0.0.0\n    area_type:\n      type: stub\ninterfaces:\n  - name: eth0\n"
            )
            .is_err()
        );
    // Virtual link through stub area
    assert!(
            OspfConfig::from_yaml_str(
                "router_id: 1.1.1.1\nareas:\n  - id: 0.0.0.1\n    area_type:\n      type: stub\nvirtual_links:\n  - transit_area: 0.0.0.1\n    neighbor_router_id: 2.2.2.2\ninterfaces:\n  - name: eth0\n"
            )
            .is_err()
        );
    // Virtual link through backbone
    assert!(
            OspfConfig::from_yaml_str(
                "router_id: 1.1.1.1\nvirtual_links:\n  - transit_area: 0.0.0.0\n    neighbor_router_id: 2.2.2.2\ninterfaces:\n  - name: eth0\n"
            )
            .is_err()
        );
    // Simple password > 8 bytes
    assert!(
            OspfConfig::from_yaml_str(
                "router_id: 1.1.1.1\ninterfaces:\n  - name: eth0\n    auth:\n      type: simple\n      password: toolongpassword\n"
            )
            .is_err()
        );
    // MD5 key > 16 bytes
    assert!(
            OspfConfig::from_yaml_str(
                "router_id: 1.1.1.1\ninterfaces:\n  - name: eth0\n    auth:\n      type: md5\n      key_id: 1\n      key: 0123456789abcdef0\n"
            )
            .is_err()
        );
    // Invalid external_metric_type
    assert!(
        OspfConfig::from_yaml_str(
            "router_id: 1.1.1.1\nexternal_metric_type: 3\ninterfaces:\n  - name: eth0\n"
        )
        .is_err()
    );
}

#[test]
fn rejects_invalid_router_id_and_duplicate_interfaces() {
    let bad_rid = "router_id: 0.0.0.0\ninterfaces:\n  - name: eth0\n";
    assert!(OspfConfig::from_yaml_str(bad_rid).is_err());

    let dup = "router_id: 1.1.1.1\ninterfaces:\n  - name: eth0\n  - name: eth0\n";
    assert!(OspfConfig::from_yaml_str(dup).is_err());
}

#[test]
fn rejects_unknown_fields() {
    let unknown = "router_id: 1.1.1.1\nlegacy_option: true\ninterfaces:\n  - name: eth0\n";
    assert!(OspfConfig::from_yaml_str(unknown).is_err());
}

#[test]
fn json_and_file_loading_and_validation_edges() {
    let json = r#"{"router_id":"2.2.2.2","interfaces":[{"name":"eth0","cost":5}]}"#;
    let cfg = OspfConfig::from_json_str(json);
    assert!(cfg.is_ok());

    let dir = tempfile::tempdir();
    assert!(dir.is_ok());
    if let Ok(d) = dir {
        let yaml_path = d.path().join("ospf.yaml");
        let json_path = d.path().join("ospf.json");
        let _ = std::fs::write(
            &yaml_path,
            "router_id: 1.1.1.1\ninterfaces:\n  - name: eth0\n",
        );
        let _ = std::fs::write(&json_path, json);
        assert!(OspfConfig::from_file(&yaml_path).is_ok());
        assert!(OspfConfig::from_file(&json_path).is_ok());
    }

    assert!(
        OspfConfig::from_yaml_str(
            "router_id: 1.1.1.1\nhello_interval: 0\ninterfaces:\n  - name: eth0\n"
        )
        .is_err()
    );
    assert!(
        OspfConfig::from_yaml_str(
            "router_id: 1.1.1.1\nhello_interval: 5\ndead_interval: 5\ninterfaces:\n  - name: eth0\n"
        )
        .is_err()
    );
    assert!(OspfConfig::from_yaml_str("router_id: 1.1.1.1\ninterfaces: []\n").is_err());
    assert!(
        OspfConfig::from_yaml_str("router_id: 1.1.1.1\ninterfaces:\n  - name: \"\"\n").is_err()
    );
    assert!(
        OspfConfig::from_yaml_str("router_id: 1.1.1.1\ninterfaces:\n  - name: eth0\n    cost: 0\n")
            .is_err()
    );
    assert!(OspfConfig::from_yaml_str("router_id: 1.1.1.1\ninterfaces:\n  - name: eth0\n    hello_interval: 10\n    dead_interval: 5\n").is_err());
}

#[test]
fn bundled_example_configs_validate() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples");
    for name in ["minimal.yaml", "dual-stack.yaml"] {
        let p = root.join(name);
        assert!(
            OspfConfig::from_file(&p).is_ok(),
            "example config {} failed validation",
            p.display()
        );
    }
}

#[test]
fn auth_debug_omits_secrets() {
    let simple = ConfigAuth::Simple {
        password: "password".into(),
    };
    let md5 = ConfigAuth::Md5 {
        key_id: 1,
        key: "example-key".into(),
    };
    assert_eq!(format!("{simple:?}"), "Simple");
    assert_eq!(format!("{md5:?}"), "Md5");
}
