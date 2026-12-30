//! Compare the main table with this daemon's confirmed route keys.
use super::{
    FibUpdate, Installed, IpNet, Ipv4Addr, Ipv6Addr, NetError, RTPROT_OSPF, RouteAddress,
    RouteAttribute, RouteEntry, RouteMessage, RouteMessageBuilder, RtnetlinkFibBackend,
};
use futures_util::TryStreamExt;
use netlink_packet_route::{AddressFamily, route::RouteHeader};
use std::collections::{BTreeMap, BTreeSet};

fn kernel_key(msg: &RouteMessage) -> Option<(IpNet, u32)> {
    if u8::from(msg.header.protocol) != RTPROT_OSPF {
        return None;
    }
    let mut table = u32::from(msg.header.table);
    let mut priority = 0;
    let mut address = match msg.header.address_family {
        AddressFamily::Inet => std::net::IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        AddressFamily::Inet6 => std::net::IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        _ => return None,
    };
    for attr in &msg.attributes {
        match attr {
            RouteAttribute::Table(id) => table = *id,
            RouteAttribute::Priority(metric) => priority = *metric,
            RouteAttribute::Destination(RouteAddress::Inet(ip)) => address = (*ip).into(),
            RouteAttribute::Destination(RouteAddress::Inet6(ip)) => address = (*ip).into(),
            _ => {}
        }
    }
    if table != u32::from(RouteHeader::RT_TABLE_MAIN) {
        return None;
    }
    Some((
        IpNet::new(address, msg.header.destination_prefix_length).ok()?,
        priority,
    ))
}

impl RtnetlinkFibBackend {
    pub(super) async fn kernel_keys(&self) -> Result<BTreeSet<(IpNet, u32)>, NetError> {
        let mut keys = BTreeSet::new();
        for query in [
            RouteMessageBuilder::<Ipv4Addr>::new().build(),
            RouteMessageBuilder::<Ipv6Addr>::new().build(),
        ] {
            let mut messages = self.handle.route().get(query).execute();
            while let Some(msg) =
                messages
                    .try_next()
                    .await
                    .map_err(|source| NetError::Rtnetlink {
                        context: "list routes".to_owned(),
                        source,
                    })?
            {
                if let Some(key) = kernel_key(&msg) {
                    keys.insert(key);
                }
            }
        }
        Ok(keys)
    }

    pub(super) async fn sync_routes(
        &self,
        installed: &mut Installed,
        desired: &[RouteEntry],
    ) -> Result<(), NetError> {
        let mut updates = BTreeMap::new();
        for route in installed.values() {
            updates.insert(route.prefix, FibUpdate::Remove(route.prefix));
        }
        for route in desired {
            let prefix = route.prefix;
            if installed.get(&(prefix, route.metric)) == Some(route)
                && installed.range((prefix, 0)..=(prefix, u32::MAX)).count() == 1
            {
                updates.remove(&prefix);
            } else {
                updates.insert(prefix, FibUpdate::Install(route.clone()));
            }
        }
        self.apply_batch(installed, &updates.into_values().collect::<Vec<_>>())
            .await
    }
}

#[test]
fn kernel_keys_filter_protocol_and_table() -> Result<(), ipnet::AddrParseError> {
    for prefix in ["0.0.0.0/0", "::/0", "10.0.0.0/16", "2001:db8::/32"] {
        let prefix = prefix.parse()?;
        let mut msg = RtnetlinkFibBackend::withdrawal(prefix, 27);
        if prefix.prefix_len() == 0 {
            msg.attributes
                .retain(|a| !matches!(a, RouteAttribute::Destination(_)));
        }
        assert_eq!(kernel_key(&msg), Some((prefix, 27)));
        msg.attributes.push(RouteAttribute::Table(1234));
        assert_eq!(kernel_key(&msg), None);
        msg.attributes.pop();
        msg.header.protocol = super::RouteProtocol::Static;
        assert_eq!(kernel_key(&msg), None);
    }
    Ok(())
}
