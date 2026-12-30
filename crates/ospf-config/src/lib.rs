//! Declarative YAML/JSON configuration schema and validator for `ospfd`.

mod nssa;
mod trailer;
mod validate;
pub use nssa::{TranslationRange, TranslatorConfig};
pub use trailer::{Lifetime, ScheduledKey, TrailerConfig};

use std::net::Ipv4Addr;
use std::path::Path;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Errors returned when loading or validating an `ospfd` configuration.
#[derive(Debug, Error)]
pub enum ConfigError {
    /// Underlying filesystem error.
    #[error("failed to read config file: {0}")]
    Io(#[from] std::io::Error),
    /// YAML deserialization error.
    #[error("invalid YAML config: {0}")]
    Yaml(#[from] serde_yaml_ng::Error),
    /// JSON deserialization error.
    #[error("invalid JSON config: {0}")]
    Json(#[from] serde_json::Error),
    /// Semantic validation failure.
    #[error("invalid OSPF configuration: {0}")]
    Validation(String),
}

/// Interface network type in config files (RFC 2328 §9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ConfigNetworkType {
    /// Point-to-point link.
    #[default]
    PointToPoint,
    /// Broadcast multi-access link.
    Broadcast,
    /// Non-Broadcast Multi-Access (NBMA) link.
    Nbma,
    /// Point-to-Multipoint link.
    PointToMultipoint,
    /// Loopback interface.
    Loopback,
}

/// OSPFv2 packet authentication configuration (RFC 2328 Appendix D).
#[derive(Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum ConfigAuth {
    /// `AuType` 0: No authentication.
    #[default]
    Null,
    /// `AuType` 1: Simple password (up to 8 bytes).
    Simple {
        /// Cleartext password (at most 8 bytes).
        password: String,
    },
    /// `AuType` 2: Keyed MD5 cryptographic authentication.
    Md5 {
        /// Key ID (`0..=255`).
        key_id: u8,
        /// Secret key (1..=16 bytes).
        key: String,
    },
}

impl std::fmt::Debug for ConfigAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Null => "Null",
            Self::Simple { .. } => "Simple",
            Self::Md5 { .. } => "Md5",
        })
    }
}

mod areas;
pub use areas::{AreaFileConfig, AreaRangeFileConfig, ConfigAreaType, VirtualLinkFileConfig};
/// IETF RFC 8405 SPF delay timers in milliseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpfDelayFileConfig {
    /// Initial delay before first SPF run (ms).
    #[serde(default = "default_init_delay")]
    pub init_delay_ms: u64,
    /// Short delay during transient bursts (ms).
    #[serde(default = "default_short_delay")]
    pub short_delay_ms: u64,
    /// Long delay during sustained instability (ms).
    #[serde(default = "default_long_delay")]
    pub long_delay_ms: u64,
    /// Holddown timer before returning to Quiet state (ms).
    #[serde(default = "default_holddown")]
    pub holddown_ms: u64,
    /// Time-to-learn window before entering `LongWait` (ms).
    #[serde(default = "default_time_to_learn")]
    pub time_to_learn_ms: u64,
}

impl Default for SpfDelayFileConfig {
    fn default() -> Self {
        Self {
            init_delay_ms: default_init_delay(),
            short_delay_ms: default_short_delay(),
            long_delay_ms: default_long_delay(),
            holddown_ms: default_holddown(),
            time_to_learn_ms: default_time_to_learn(),
        }
    }
}

const fn default_init_delay() -> u64 {
    50
}
const fn default_short_delay() -> u64 {
    100
}
const fn default_long_delay() -> u64 {
    2000
}
const fn default_holddown() -> u64 {
    2000
}
const fn default_time_to_learn() -> u64 {
    500
}
const fn default_area() -> Ipv4Addr {
    Ipv4Addr::UNSPECIFIED
}
const fn default_hello_interval() -> u16 {
    2
}
const fn default_dead_interval() -> u32 {
    6
}
const fn default_cost() -> u16 {
    10
}
const fn default_priority() -> u8 {
    1
}
const fn default_true() -> bool {
    true
}
const fn default_retransmit_interval() -> u16 {
    5
}
const fn default_transmit_delay() -> u16 {
    1
}
const fn default_poll_interval() -> u32 {
    120
}
const fn default_stub_cost() -> u32 {
    1
}
const fn default_external_metric_type() -> u8 {
    2
}
const fn default_external_metric() -> u32 {
    20
}

/// Per-interface OSPF configuration block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InterfaceFileConfig {
    /// Optional OSPFv3 authentication trailer.
    #[serde(default)]
    pub auth_v3: Option<TrailerConfig>,
    /// Require Linux ESP transport policies with this XFRM request ID.
    #[serde(default)]
    pub ipsec_reqid: Option<std::num::NonZeroU32>,
    /// OSPFv3 Instance ID for this link.
    #[serde(default)]
    pub instance_id: u8,
    /// Linux interface name (e.g. `lo`, `eth0`).
    pub name: String,
    /// Optional per-interface area override.
    #[serde(default)]
    pub area: Option<Ipv4Addr>,
    /// OSPF link cost (`1..=65535`).
    #[serde(default = "default_cost")]
    pub cost: u16,
    /// Optional per-interface hello interval override (seconds).
    #[serde(default)]
    pub hello_interval: Option<u16>,
    /// Optional per-interface dead interval override (seconds).
    #[serde(default)]
    pub dead_interval: Option<u32>,
    /// Retransmission interval (`RxmtInterval`, seconds).
    #[serde(default = "default_retransmit_interval")]
    pub retransmit_interval: u16,
    /// Interface transit delay (`InfTransDelay`, seconds).
    #[serde(default = "default_transmit_delay")]
    pub transmit_delay: u16,
    /// NBMA poll interval (seconds).
    #[serde(default = "default_poll_interval")]
    pub poll_interval: u32,
    /// Router priority (0..=255).
    #[serde(default = "default_priority")]
    pub priority: u8,
    /// Network type (`point-to-point`, `broadcast`, `nbma`, `point-to-multipoint`, `loopback`).
    #[serde(default)]
    pub network_type: ConfigNetworkType,
    /// Passive interface (advertised as stub without sending Hellos).
    #[serde(default)]
    pub passive: bool,
    /// Optional OSPFv2 authentication configuration.
    #[serde(default)]
    pub auth: Option<ConfigAuth>,
    /// Static neighbor IPv4 addresses (required for NBMA, optional for P2MP).
    #[serde(default)]
    pub neighbors: Vec<Ipv4Addr>,
}

/// Top-level `ospfd` configuration file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OspfConfig {
    /// 32-bit OSPF Router ID (must be non-zero).
    pub router_id: Ipv4Addr,
    /// Default OSPF area ID (default `0.0.0.0`).
    #[serde(default = "default_area")]
    pub area: Ipv4Addr,
    /// Enable OSPFv3 (IPv6) alongside OSPFv2 (IPv4).
    #[serde(default)]
    pub ipv6: bool,
    /// Allow bounded graceful restart assistance for Full neighbors.
    #[serde(default)]
    pub restart_helper_secs: u16,
    /// Redistribute connected non-OSPF prefixes as external LSAs.
    #[serde(default = "default_true")]
    pub redistribute_connected: bool,
    /// External metric type for redistributed routes (`1` or `2`).
    #[serde(default = "default_external_metric_type")]
    pub external_metric_type: u8,
    /// External metric value for redistributed routes (24-bit).
    #[serde(default = "default_external_metric")]
    pub external_metric: u32,
    /// RFC 1583 external route cost compatibility mode (RFC 2328 §16.4.1).
    #[serde(default)]
    pub rfc1583_compatibility: bool,
    /// Default hello interval in seconds.
    #[serde(default = "default_hello_interval")]
    pub hello_interval: u16,
    /// Default dead interval in seconds.
    #[serde(default = "default_dead_interval")]
    pub dead_interval: u32,
    /// IETF RFC 8405 SPF delay parameters.
    #[serde(default)]
    pub spf_delay: SpfDelayFileConfig,
    /// Optional per-area parameters (stub areas, address ranges).
    #[serde(default)]
    pub areas: Vec<AreaFileConfig>,
    /// Optional RFC 2328 §15 virtual links.
    #[serde(default)]
    pub virtual_links: Vec<VirtualLinkFileConfig>,
    /// Participating interfaces.
    pub interfaces: Vec<InterfaceFileConfig>,
}

impl OspfConfig {
    /// Parse and validate configuration from a YAML string.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] on syntax or semantic validation failure.
    pub fn from_yaml_str(input: &str) -> Result<Self, ConfigError> {
        let cfg: Self = serde_yaml_ng::from_str(input)?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Parse and validate configuration from a JSON string.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] on syntax or semantic validation failure.
    pub fn from_json_str(input: &str) -> Result<Self, ConfigError> {
        let cfg: Self = serde_json::from_str(input)?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Load and validate configuration from a YAML or JSON file path.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] on I/O, parse, or validation error.
    pub fn from_file(path: &Path) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path)?;
        if path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
        {
            Self::from_json_str(&text)
        } else {
            Self::from_yaml_str(&text)
        }
    }

    /// Validate semantic invariants of this configuration.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Validation`] if any invariant is violated.
    pub fn validate(&self) -> Result<(), ConfigError> {
        validate::validate_config(self)
    }
}

#[cfg(test)]
mod tests;
