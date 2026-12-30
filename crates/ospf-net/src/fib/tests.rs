use ipnet::{Ipv4Net, Ipv6Net};
#[test]
fn ipv6_ecmp_preserves_link_local_scope() -> Result<(), Box<dyn std::error::Error>> {
    let indices = BTreeMap::from([("a".to_owned(), 3), ("b".to_owned(), 5)]);
    let gateway = "fe80::1".parse::<Ipv6Addr>()?;
    let entry = RouteEntry {
        prefix: "2001:db8::/64".parse()?,
        metric: 30,
        nexthops: indices
            .keys()
            .map(|name| ospf_core::Nexthop {
                interface: name.clone(),
                gateway: Some(IpAddr::V6(gateway)),
            })
            .collect(),
    };
    let msg = RtnetlinkFibBackend::build_route_message(&entry, &indices)?;
    assert!(
        msg.attributes
            .iter()
            .any(|a| matches!(a, RouteAttribute::MultiPath(hops)
        if hops.iter().map(|h|h.interface_index).eq([3,5]) && hops.iter().all(|h|
            h.attributes == [RouteAttribute::Gateway(RouteAddress::Inet6(gateway))])))
    );
    assert!(
        RtnetlinkFibBackend::build_route_message(&entry, &BTreeMap::from([("a".into(), 3)]))
            .is_err()
    );
    Ok(())
}

#[test]
fn withdrawal_selects_only_the_previous_protocol_priority() -> Result<(), ipnet::AddrParseError> {
    use netlink_packet_route::route::RouteAttribute;
    for address in ["10.128.0.1/32", "2001:db8::1/128"] {
        let prefix = address.parse()?;
        let old = RtnetlinkFibBackend::withdrawal(prefix, 27);
        assert_eq!(old.header.protocol, RouteProtocol::Other(RTPROT_OSPF));
        assert_eq!(old.header.destination_prefix_length, prefix.prefix_len());
        assert!(old.attributes.contains(&RouteAttribute::Priority(27)));
        assert!(!old.attributes.contains(&RouteAttribute::Priority(29)));
    }
    Ok(())
}

use ospf_core::Nexthop;

use super::*;

#[tokio::test]
async fn fake_fib_applies_install_and_remove() {
    let fib = FakeFibBackend::new();
    let p = IpNet::V4(Ipv4Net::new(Ipv4Addr::new(10, 1, 0, 0), 24).unwrap_or_default());
    let entry = RouteEntry {
        prefix: p,
        nexthops: vec![Nexthop {
            interface: "eth0".to_string(),
            gateway: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
        }],
        metric: 10,
    };
    assert!(fib.apply(&[FibUpdate::Install(entry)]).await.is_ok());
    assert_eq!(fib.snapshot().len(), 1);
    assert!(fib.apply(&[FibUpdate::Remove(p)]).await.is_ok());
    assert!(fib.snapshot().is_empty());
}

#[test]
fn build_route_message_supports_v4_ecmp_v6_and_missing_iface() {
    let mut if_map = BTreeMap::new();
    if_map.insert("eth0".to_string(), 2);
    if_map.insert("eth1".to_string(), 3);

    let v4_single = RouteEntry {
        prefix: IpNet::V4(Ipv4Net::new(Ipv4Addr::new(10, 1, 0, 0), 24).unwrap_or_default()),
        nexthops: vec![Nexthop {
            interface: "eth0".to_string(),
            gateway: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
        }],
        metric: 10,
    };
    assert!(
        RtnetlinkFibBackend::build_route_message(&v4_single, &if_map).is_ok_and(|msg| {
            msg.header.kind == netlink_packet_route::route::RouteType::Unicast
                && msg.header.table == netlink_packet_route::route::RouteHeader::RT_TABLE_MAIN
                && msg.header.scope == netlink_packet_route::route::RouteScope::Universe
        })
    );

    let v4_ecmp = RouteEntry {
        prefix: IpNet::V4(Ipv4Net::new(Ipv4Addr::new(10, 2, 0, 0), 24).unwrap_or_default()),
        nexthops: vec![
            Nexthop {
                interface: "eth0".to_string(),
                gateway: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
            },
            Nexthop {
                interface: "eth1".to_string(),
                gateway: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 1, 2))),
            },
        ],
        metric: 20,
    };
    assert!(RtnetlinkFibBackend::build_route_message(&v4_ecmp, &if_map).is_ok());

    let v6_single = RouteEntry {
        prefix: IpNet::V6(
            Ipv6Net::new(Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 0), 64).unwrap_or_default(),
        ),
        nexthops: vec![Nexthop {
            interface: "eth0".to_string(),
            gateway: Some(IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2))),
        }],
        metric: 10,
    };
    assert!(
        RtnetlinkFibBackend::build_route_message(&v6_single, &if_map).is_ok_and(|msg| {
            msg.header.kind == netlink_packet_route::route::RouteType::Unicast
                && msg.header.table == netlink_packet_route::route::RouteHeader::RT_TABLE_MAIN
                && msg.header.scope == netlink_packet_route::route::RouteScope::Universe
        })
    );

    let missing = RouteEntry {
        prefix: v4_single.prefix,
        nexthops: vec![Nexthop {
            interface: "eth99".to_string(),
            gateway: None,
        }],
        metric: 10,
    };
    assert!(RtnetlinkFibBackend::build_route_message(&missing, &if_map).is_err());
}

#[tokio::test]
async fn discover_interfaces_lists_loopback_unprivileged() {
    let Ok((conn, handle, _)) = rtnetlink::new_connection() else {
        return;
    };
    tokio::spawn(conn);
    let ifaces = discover_interfaces(&handle).await;
    assert!(ifaces.is_ok());
    if let Ok(list) = ifaces {
        assert!(list.iter().any(|i| i.name == "lo"));
    }
}
