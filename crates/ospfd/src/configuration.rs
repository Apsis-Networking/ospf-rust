//! Map validated configuration and kernel discovery into protocol inputs.
use super::{BTreeMap, EngineConfig, KernelInterface, OspfConfig};
use ospf_config::{ConfigAreaType, ConfigAuth, ConfigNetworkType};
use ospf_core::{
    AreaConfig, AreaRange, AreaType, AuthConfig, InterfaceConfig, NetworkType, SpfDelayConfig,
    VirtualLinkConfig,
};
fn map_auth(auth: Option<&ConfigAuth>) -> AuthConfig {
    match auth {
        None | Some(ConfigAuth::Null) => AuthConfig::Null,
        Some(ConfigAuth::Simple { password }) => AuthConfig::Simple(password.clone()),
        Some(ConfigAuth::Md5 { key_id, key }) => AuthConfig::Md5 {
            key_id: *key_id,
            key: key.clone(),
        },
    }
}

fn map_areas_and_vlinks(file_cfg: &OspfConfig) -> (Vec<AreaConfig>, Vec<VirtualLinkConfig>) {
    let areas = file_cfg
        .areas
        .iter()
        .map(|a| AreaConfig {
            translator: a
                .translator
                .as_ref()
                .map(|t| ospf_core::TranslatorPolicy {
                    always: t.always,
                    stability_secs: t.stability_secs,
                    type7_ranges: t
                        .type7_ranges
                        .iter()
                        .map(|r| ospf_core::TranslationRange {
                            prefix: r.prefix,
                            advertise: r.advertise,
                            tag: r.tag,
                        })
                        .collect(),
                })
                .unwrap_or_default(),
            id: a.id,
            area_type: match a.area_type {
                ConfigAreaType::Nssa => AreaType::Nssa,
                ConfigAreaType::Normal => AreaType::Normal,
                ConfigAreaType::Stub {
                    no_summary,
                    default_cost,
                } => AreaType::Stub {
                    no_summary,
                    default_cost,
                },
            },
            ranges: a
                .ranges
                .iter()
                .map(|r| AreaRange {
                    prefix: r.prefix,
                    advertise: r.advertise,
                })
                .collect(),
        })
        .collect();
    let virtual_links = file_cfg
        .virtual_links
        .iter()
        .map(|vl| VirtualLinkConfig {
            transit_area: vl.transit_area,
            neighbor_router_id: vl.neighbor_router_id,
            hello_interval: vl.hello_interval.unwrap_or(file_cfg.hello_interval),
            dead_interval: vl.dead_interval.unwrap_or(file_cfg.dead_interval),
            retransmit_interval: vl.retransmit_interval,
            transmit_delay: vl.transmit_delay,
            auth: map_auth(vl.auth.as_ref()),
        })
        .collect();
    (areas, virtual_links)
}

pub(super) fn build_engine_config(
    file_cfg: &OspfConfig,
    kernel_ifaces: &[KernelInterface],
) -> EngineConfig {
    let by_name: BTreeMap<&str, &KernelInterface> =
        kernel_ifaces.iter().map(|k| (k.name.as_str(), k)).collect();
    let mut interfaces = Vec::with_capacity(file_cfg.interfaces.len());
    for ic in &file_cfg.interfaces {
        let kernel = by_name.get(ic.name.as_str()).copied();
        interfaces.push(InterfaceConfig {
            name: ic.name.clone(),
            instance_id: ic.instance_id,
            if_index: kernel.map_or(0, |k| k.if_index),
            ipv4: kernel.and_then(|k| k.ipv4),
            ipv6_link_local: kernel.and_then(|k| k.ipv6_link_local),
            ipv6_prefixes: kernel.map_or_else(Vec::new, |k| k.ipv6_prefixes.clone()),
            area: ic.area.unwrap_or(file_cfg.area),
            cost: ic.cost,
            hello_interval: ic.hello_interval.unwrap_or(file_cfg.hello_interval),
            dead_interval: ic.dead_interval.unwrap_or(file_cfg.dead_interval),
            retransmit_interval: ic.retransmit_interval,
            transmit_delay: ic.transmit_delay,
            poll_interval: ic.poll_interval,
            priority: ic.priority,
            mtu: kernel.map_or(1500, |k| k.mtu),
            network_type: match ic.network_type {
                ConfigNetworkType::PointToPoint => NetworkType::PointToPoint,
                ConfigNetworkType::Broadcast => NetworkType::Broadcast,
                ConfigNetworkType::Nbma => NetworkType::Nbma,
                ConfigNetworkType::PointToMultipoint => NetworkType::PointToMultipoint,
                ConfigNetworkType::Loopback => NetworkType::Loopback,
            },
            passive: ic.passive,
            up: kernel.is_some_and(|k| k.up),
            auth: map_auth(ic.auth.as_ref()),
            static_neighbors: ic.neighbors.clone(),
        });
    }
    let (areas, virtual_links) = map_areas_and_vlinks(file_cfg);
    let ospf_names: std::collections::BTreeSet<&str> = file_cfg
        .interfaces
        .iter()
        .map(|i| i.name.as_str())
        .collect();
    let connected_v4 = if file_cfg.redistribute_connected {
        kernel_ifaces
            .iter()
            .filter(|k| k.up && !ospf_names.contains(k.name.as_str()))
            .filter_map(|k| k.ipv4.map(|n| n.trunc()))
            .collect()
    } else {
        Vec::new()
    };
    EngineConfig {
        router_id: file_cfg.router_id,
        area: file_cfg.area,
        ipv6_enabled: file_cfg.ipv6,
        restart_helper_secs: file_cfg.restart_helper_secs,
        redistribute_connected: file_cfg.redistribute_connected,
        external_metric_type: file_cfg.external_metric_type,
        external_metric: file_cfg.external_metric,
        rfc1583_compatibility: file_cfg.rfc1583_compatibility,
        spf_delay: SpfDelayConfig {
            init_delay_ms: file_cfg.spf_delay.init_delay_ms,
            short_delay_ms: file_cfg.spf_delay.short_delay_ms,
            long_delay_ms: file_cfg.spf_delay.long_delay_ms,
            holddown_ms: file_cfg.spf_delay.holddown_ms,
            time_to_learn_ms: file_cfg.spf_delay.time_to_learn_ms,
        },
        areas,
        virtual_links,
        interfaces,
        connected_v4,
        connected_v6: kernel_ifaces
            .iter()
            .filter(|k| {
                file_cfg.ipv6
                    && file_cfg.redistribute_connected
                    && k.up
                    && !ospf_names.contains(k.name.as_str())
            })
            .flat_map(|k| k.ipv6_prefixes.iter().map(ipnet::Ipv6Net::trunc))
            .collect(),
    }
}
