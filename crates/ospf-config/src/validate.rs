//! Semantic validation rules for [`crate::OspfConfig`].

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use crate::{ConfigAreaType, ConfigAuth, ConfigError, ConfigNetworkType, OspfConfig};

/// Validate semantic invariants of an [`OspfConfig`].
///
/// # Errors
///
/// Returns [`ConfigError::Validation`] if any invariant is violated.
pub(crate) fn validate_config(cfg: &OspfConfig) -> Result<(), ConfigError> {
    if cfg.router_id.is_unspecified() {
        return Err(ConfigError::Validation(
            "router_id must not be 0.0.0.0".to_string(),
        ));
    }
    if cfg.restart_helper_secs > 120 {
        return Err(ConfigError::Validation(
            "restart_helper_secs must be at most 120".into(),
        ));
    }
    if cfg.hello_interval == 0 {
        return Err(ConfigError::Validation(
            "hello_interval must be >= 1".to_string(),
        ));
    }
    if cfg.dead_interval <= u32::from(cfg.hello_interval) {
        return Err(ConfigError::Validation(
            "dead_interval must be strictly greater than hello_interval".to_string(),
        ));
    }
    if cfg.external_metric_type != 1 && cfg.external_metric_type != 2 {
        return Err(ConfigError::Validation(format!(
            "external_metric_type must be 1 or 2, got {}",
            cfg.external_metric_type
        )));
    }
    if cfg.external_metric > 0x00ff_ffff {
        return Err(ConfigError::Validation(
            "external_metric must fit in 24 bits (<= 16777215)".to_string(),
        ));
    }
    if cfg.interfaces.is_empty() {
        return Err(ConfigError::Validation(
            "at least one interface must be configured".to_string(),
        ));
    }

    let area_types = validate_areas(cfg)?;
    validate_interfaces(cfg)?;
    validate_virtual_links(cfg, &area_types)?;
    Ok(())
}

fn validate_areas(cfg: &OspfConfig) -> Result<BTreeMap<Ipv4Addr, &ConfigAreaType>, ConfigError> {
    let mut area_types = BTreeMap::new();
    for area in &cfg.areas {
        if area.translator.is_some() && area.area_type != ConfigAreaType::Nssa {
            return Err(ConfigError::Validation("translator requires NSSA".into()));
        }
        if area_types.insert(area.id, &area.area_type).is_some() {
            return Err(ConfigError::Validation(format!(
                "duplicate area configuration: {}",
                area.id
            )));
        }
        if matches!(
            area.area_type,
            ConfigAreaType::Stub { .. } | ConfigAreaType::Nssa
        ) && area.id.is_unspecified()
        {
            return Err(ConfigError::Validation(
                "backbone area 0.0.0.0 cannot be configured as a stub area or NSSA".to_string(),
            ));
        }
        if let ConfigAreaType::Stub { default_cost, .. } = area.area_type
            && default_cost > 0x00ff_ffff
        {
            return Err(ConfigError::Validation(format!(
                "stub area {} default_cost must be <= 16777215",
                area.id
            )));
        }
    }
    Ok(area_types)
}

fn validate_interfaces(cfg: &OspfConfig) -> Result<(), ConfigError> {
    let mut seen = BTreeSet::new();
    for iface in &cfg.interfaces {
        if let Some(at) = &iface.auth_v3
            && (!cfg.ipv6
                || iface.ipsec_reqid.is_some()
                || at.key.is_empty()
                || !at.epoch_file.is_absolute())
        {
            return Err(ConfigError::Validation(
                "auth_v3 requires ipv6, a key, an absolute epoch_file and no ipsec_reqid".into(),
            ));
        }
        if let Some(at) = &iface.auth_v3 {
            at.validate()?;
        }
        if iface.ipsec_reqid.is_some() && !cfg.ipv6 {
            return Err(ConfigError::Validation("ipsec_reqid requires ipv6".into()));
        }
        if iface.name.trim().is_empty() {
            return Err(ConfigError::Validation(
                "interface name must not be empty".to_string(),
            ));
        }
        if !seen.insert(iface.name.as_str()) {
            return Err(ConfigError::Validation(format!(
                "duplicate interface name: {}",
                iface.name
            )));
        }
        let hi = iface.hello_interval.unwrap_or(cfg.hello_interval);
        let di = iface.dead_interval.unwrap_or(cfg.dead_interval);
        if hi == 0 || di <= u32::from(hi) {
            return Err(ConfigError::Validation(format!(
                "interface {} has invalid hello/dead intervals ({hi}/{di})",
                iface.name
            )));
        }
        if cfg.ipv6
            && !iface.passive
            && iface.network_type != ConfigNetworkType::Loopback
            && di > u32::from(u16::MAX)
        {
            return Err(ConfigError::Validation(format!(
                "interface {} IPv6 dead interval exceeds 65535",
                iface.name
            )));
        }
        if !iface.passive && iface.network_type != ConfigNetworkType::Loopback && iface.cost == 0 {
            return Err(ConfigError::Validation(format!(
                "non-passive interface {} must have cost >= 1",
                iface.name
            )));
        }
        if iface.retransmit_interval == 0 {
            return Err(ConfigError::Validation(format!(
                "interface {} retransmit_interval must be >= 1",
                iface.name
            )));
        }
        if iface.transmit_delay == 0 {
            return Err(ConfigError::Validation(format!(
                "interface {} transmit_delay must be >= 1",
                iface.name
            )));
        }
        if let Some(auth) = &iface.auth {
            validate_auth(auth, &format!("interface {}", iface.name))?;
        }
    }
    Ok(())
}

fn validate_virtual_links(
    cfg: &OspfConfig,
    area_types: &BTreeMap<Ipv4Addr, &ConfigAreaType>,
) -> Result<(), ConfigError> {
    let mut seen = BTreeSet::new();
    for vl in &cfg.virtual_links {
        if vl.transit_area.is_unspecified() {
            return Err(ConfigError::Validation(
                "virtual link transit_area cannot be backbone 0.0.0.0 (RFC 2328 §15)".to_string(),
            ));
        }
        if matches!(
            area_types.get(&vl.transit_area),
            Some(ConfigAreaType::Stub { .. } | ConfigAreaType::Nssa)
        ) {
            return Err(ConfigError::Validation(format!(
                "virtual link transit_area {} cannot be a stub area or NSSA",
                vl.transit_area
            )));
        }
        if vl.neighbor_router_id.is_unspecified() || vl.neighbor_router_id == cfg.router_id {
            return Err(ConfigError::Validation(format!(
                "virtual link neighbor_router_id {} is invalid",
                vl.neighbor_router_id
            )));
        }
        if !seen.insert((vl.transit_area, vl.neighbor_router_id)) {
            return Err(ConfigError::Validation(format!(
                "duplicate virtual link ({}, {})",
                vl.transit_area, vl.neighbor_router_id
            )));
        }
        let hi = vl.hello_interval.unwrap_or(cfg.hello_interval);
        let di = vl.dead_interval.unwrap_or(cfg.dead_interval);
        if hi == 0 || di <= u32::from(hi) {
            return Err(ConfigError::Validation(format!(
                "virtual link to {} has invalid hello/dead intervals ({hi}/{di})",
                vl.neighbor_router_id
            )));
        }
        if vl.retransmit_interval == 0 || vl.transmit_delay == 0 {
            return Err(ConfigError::Validation(format!(
                "virtual link to {} must have retransmit_interval >= 1 and transmit_delay >= 1",
                vl.neighbor_router_id
            )));
        }
        if let Some(auth) = &vl.auth {
            validate_auth(auth, &format!("virtual link {}", vl.neighbor_router_id))?;
        }
    }
    Ok(())
}

fn validate_auth(auth: &ConfigAuth, ctx: &str) -> Result<(), ConfigError> {
    match auth {
        ConfigAuth::Null => Ok(()),
        ConfigAuth::Simple { password } => {
            if password.len() > 8 {
                return Err(ConfigError::Validation(format!(
                    "{ctx}: simple password must be at most 8 bytes"
                )));
            }
            Ok(())
        }
        ConfigAuth::Md5 { key, .. } => {
            if key.is_empty() || key.len() > 16 {
                return Err(ConfigError::Validation(format!(
                    "{ctx}: MD5 key must be 1..=16 bytes"
                )));
            }
            Ok(())
        }
    }
}

#[test]
fn esp_requires_ipv6_and_nonzero_request_id() {
    for (enabled, id, valid) in [(true, 4, true), (true, 0, false), (false, 2, false)] {
        let text = format!(
            "router_id: 1.1.1.1\nipv6: {enabled}\ninterfaces:\n  - name: test\n    ipsec_reqid: {id}\n"
        );
        assert_eq!(OspfConfig::from_yaml_str(&text).is_ok(), valid);
    }
}

#[test]
fn v3_dead_interval_limit() {
    for (enabled, limit, valid) in [
        (true, 65536, false),
        (true, 65535, true),
        (false, 65536, true),
    ] {
        let yaml = format!(
            "router_id: 1.1.1.1\nipv6: {enabled}\ndead_interval: {limit}\ninterfaces: [{{name: lan}}]"
        );
        assert_eq!(OspfConfig::from_yaml_str(&yaml).is_ok(), valid);
    }
}
