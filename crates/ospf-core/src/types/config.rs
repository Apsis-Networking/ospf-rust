//! Protocol configuration consumed by the deterministic engine.
use super::NetworkType;
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use ospf_wire::AuthV2;
use serde::{Deserialize, Serialize};
use std::net::{Ipv4Addr, Ipv6Addr};
/// OSPFv2 authentication configuration (RFC 2328 Appendix D).
#[derive(Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum AuthConfig {
    /// `AuType` 0: No authentication.
    #[default]
    Null,
    /// `AuType` 1: Simple password (up to 8 bytes).
    Simple(String),
    /// `AuType` 2: Keyed MD5 cryptographic authentication.
    Md5 {
        /// Key ID (`0..=255`).
        key_id: u8,
        /// Secret key (up to 16 bytes).
        key: String,
    },
}

impl std::fmt::Debug for AuthConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Null => "Null",
            Self::Simple(..) => "Simple",
            Self::Md5 { .. } => "Md5",
        })
    }
}

impl AuthConfig {
    /// Convert to wire-level [`AuthV2`].
    #[must_use]
    pub fn to_wire(&self) -> AuthV2 {
        match self {
            Self::Null => AuthV2::Null,
            Self::Simple(pwd) => AuthV2::simple(pwd.as_bytes()),
            Self::Md5 { key_id, key } => AuthV2::md5(*key_id, key.as_bytes()),
        }
    }
}

/// OSPF area type (RFC 2328 §3.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum AreaType {
    /// Standard area accepting all LSA types.
    #[default]
    Normal,
    /// Not-so-stubby area with local Type-7 redistribution.
    Nssa,
    /// Stub area blocking Type-5 AS-External LSAs.
    Stub {
        /// Suppress Type-3 Summary-LSAs except default route (totally stubby).
        no_summary: bool,
        /// Metric for ABR-originated default Summary-LSA (`0.0.0.0/0`).
        default_cost: u32,
    },
}

/// ABR address range summarization entry (RFC 2328 §3.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AreaRange {
    /// Summarized IPv4 or IPv6 prefix.
    pub prefix: IpNet,
    /// Advertise aggregate if true, suppress if false.
    pub advertise: bool,
}

/// Per-area configuration (RFC 2328 §6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AreaConfig {
    /// Optional NSSA election and aggregation settings.
    #[serde(default)]
    pub translator: crate::TranslatorPolicy,
    /// 32-bit Area ID.
    pub id: Ipv4Addr,
    /// Area type (`Normal` or `Stub`).
    pub area_type: AreaType,
    /// Optional ABR address ranges.
    pub ranges: Vec<AreaRange>,
}

/// Virtual link configuration (RFC 2328 §15).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VirtualLinkConfig {
    /// Non-backbone, non-stub transit area ID.
    pub transit_area: Ipv4Addr,
    /// Remote ABR Router ID.
    pub neighbor_router_id: Ipv4Addr,
    /// Hello interval in seconds.
    pub hello_interval: u16,
    /// Dead interval in seconds.
    pub dead_interval: u32,
    /// Retransmission interval in seconds.
    pub retransmit_interval: u16,
    /// Interface transit delay in seconds.
    pub transmit_delay: u16,
    /// Authentication configuration.
    pub auth: AuthConfig,
}

/// IETF RFC 8405 SPF delay parameters (milliseconds).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpfDelayConfig {
    /// Initial delay before first SPF run (ms).
    pub init_delay_ms: u64,
    /// Short delay during transient bursts (ms).
    pub short_delay_ms: u64,
    /// Long delay during sustained instability (ms).
    pub long_delay_ms: u64,
    /// Holddown timer before resetting to Quiet state (ms).
    pub holddown_ms: u64,
    /// Time-to-learn window before entering `LongWait` (ms).
    pub time_to_learn_ms: u64,
}

impl Default for SpfDelayConfig {
    fn default() -> Self {
        Self {
            init_delay_ms: 50,
            short_delay_ms: 100,
            long_delay_ms: 2000,
            holddown_ms: 2000,
            time_to_learn_ms: 500,
        }
    }
}

/// Per-interface runtime configuration passed into [`crate::OspfEngine`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterfaceConfig {
    /// OSPFv3 Instance ID for this link.
    pub instance_id: u8,
    /// Linux interface name (e.g. `eth0`, `lo`).
    pub name: String,
    /// Kernel interface index (used as OSPFv3 interface ID).
    pub if_index: u32,
    /// Primary IPv4 address + mask on this interface, if any.
    pub ipv4: Option<Ipv4Net>,
    /// Link-local IPv6 address on this interface, if any.
    pub ipv6_link_local: Option<Ipv6Addr>,
    /// Global/ULA IPv6 prefixes configured on this interface.
    pub ipv6_prefixes: Vec<Ipv6Net>,
    /// OSPF area ID.
    pub area: Ipv4Addr,
    /// Interface OSPF cost (`1..=65535`).
    pub cost: u16,
    /// Hello interval in seconds.
    pub hello_interval: u16,
    /// Dead interval in seconds.
    pub dead_interval: u32,
    /// Retransmission interval (`RxmtInterval`, seconds).
    #[serde(default = "default_retransmit_interval")]
    pub retransmit_interval: u16,
    /// Interface transit delay (`InfTransDelay`, seconds).
    #[serde(default = "default_transmit_delay")]
    pub transmit_delay: u16,
    /// NBMA poll interval (seconds).
    #[serde(default = "default_poll_interval")]
    pub poll_interval: u32,
    /// Router priority (for broadcast/NBMA DR/BDR election).
    pub priority: u8,
    /// Interface MTU in bytes.
    pub mtu: u16,
    /// Network type (`point-to-point`, `broadcast`, `nbma`, `point-to-multipoint`, `loopback`).
    pub network_type: NetworkType,
    /// Passive interface (advertised as stub, no Hellos sent).
    pub passive: bool,
    /// Whether the interface link is currently administratively/carrier up.
    pub up: bool,
    /// OSPFv2 authentication configuration.
    #[serde(default)]
    pub auth: AuthConfig,
    /// Static neighbor IPv4 addresses (for NBMA / P2MP).
    #[serde(default)]
    pub static_neighbors: Vec<Ipv4Addr>,
}

impl Default for InterfaceConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            if_index: 0,
            instance_id: 0,
            ipv4: None,
            ipv6_link_local: None,
            ipv6_prefixes: Vec::new(),
            area: Ipv4Addr::UNSPECIFIED,
            cost: 10,
            hello_interval: 2,
            dead_interval: 6,
            retransmit_interval: default_retransmit_interval(),
            transmit_delay: default_transmit_delay(),
            poll_interval: default_poll_interval(),
            priority: 1,
            mtu: 1500,
            network_type: NetworkType::PointToPoint,
            passive: false,
            up: true,
            auth: AuthConfig::Null,
            static_neighbors: Vec::new(),
        }
    }
}

const fn default_retransmit_interval() -> u16 {
    2
}
const fn default_transmit_delay() -> u16 {
    1
}
const fn default_poll_interval() -> u32 {
    120
}
const fn default_external_metric_type() -> u8 {
    2
}
const fn default_external_metric() -> u32 {
    20
}

/// Complete engine configuration snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineConfig {
    /// 32-bit OSPF Router ID.
    pub router_id: Ipv4Addr,
    /// Primary area ID (default `0.0.0.0`).
    pub area: Ipv4Addr,
    /// Enable OSPFv3 (IPv6) alongside OSPFv2 (IPv4).
    pub ipv6_enabled: bool,
    /// Assist restarting neighbors.
    pub restart_helper_secs: u16,
    /// Redistribute connected non-OSPF prefixes as external LSAs.
    pub redistribute_connected: bool,
    /// External metric type (`1` or `2`).
    #[serde(default = "default_external_metric_type")]
    pub external_metric_type: u8,
    /// External metric value (24-bit).
    #[serde(default = "default_external_metric")]
    pub external_metric: u32,
    /// RFC 1583 compatibility mode (RFC 2328 §16.4.1).
    #[serde(default)]
    pub rfc1583_compatibility: bool,
    /// IETF RFC 8405 SPF backoff timers.
    pub spf_delay: SpfDelayConfig,
    /// Per-area configuration overrides (stub areas, ranges).
    #[serde(default)]
    pub areas: Vec<AreaConfig>,
    /// Virtual link definitions (RFC 2328 §15).
    #[serde(default)]
    pub virtual_links: Vec<VirtualLinkConfig>,
    /// Configured OSPF interfaces.
    pub interfaces: Vec<InterfaceConfig>,
    /// Extra connected IPv4 prefixes to redistribute when `redistribute_connected` is true.
    pub connected_v4: Vec<Ipv4Net>,
    /// Extra connected IPv6 prefixes to advertise when `ipv6_enabled` is true.
    pub connected_v6: Vec<Ipv6Net>,
}

impl EngineConfig {
    pub(crate) fn area_type(&self, id: Ipv4Addr) -> AreaType {
        self.areas
            .iter()
            .find(|a| a.id == id)
            .map_or(AreaType::Normal, |a| a.area_type)
    }
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            router_id: Ipv4Addr::new(0, 0, 0, 1),
            area: Ipv4Addr::UNSPECIFIED,
            ipv6_enabled: false,
            restart_helper_secs: 0,
            redistribute_connected: false,
            external_metric_type: default_external_metric_type(),
            external_metric: default_external_metric(),
            rfc1583_compatibility: false,
            spf_delay: SpfDelayConfig::default(),
            areas: Vec::new(),
            virtual_links: Vec::new(),
            interfaces: Vec::new(),
            connected_v4: Vec::new(),
            connected_v6: Vec::new(),
        }
    }
}

#[test]
fn auth_debug_omits_secrets() {
    let simple = AuthConfig::Simple("password".into());
    let md5 = AuthConfig::Md5 {
        key_id: 1,
        key: "example-key".into(),
    };
    assert_eq!(format!("{simple:?}"), "Simple");
    assert_eq!(format!("{md5:?}"), "Md5");
}
