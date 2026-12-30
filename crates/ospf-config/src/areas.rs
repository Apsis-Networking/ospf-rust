//! Area types, ranges and virtual-link settings.
use super::{
    ConfigAuth, Deserialize, Ipv4Addr, Serialize, TranslatorConfig, default_retransmit_interval,
    default_stub_cost, default_transmit_delay, default_true,
};
use ipnet::IpNet;
/// OSPF area type configuration (RFC 2328 §3.6).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum ConfigAreaType {
    /// Standard area accepting all LSA types.
    #[default]
    Normal,
    /// Not-so-stubby area with local Type-7 redistribution.
    Nssa,
    /// Stub area blocking Type-5 AS-External LSAs.
    Stub {
        /// If true, also suppress Type-3 Summary-LSAs except default route (totally stubby).
        #[serde(default)]
        no_summary: bool,
        /// Cost advertised by ABRs for the default route `0.0.0.0/0`.
        #[serde(default = "default_stub_cost")]
        default_cost: u32,
    },
}

/// ABR address range summarization entry (RFC 2328 §3.5 / §12.4.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AreaRangeFileConfig {
    /// Summarized IPv4 or IPv6 prefix.
    pub prefix: IpNet,
    /// Whether to advertise this aggregate into other areas (false = suppress).
    #[serde(default = "default_true")]
    pub advertise: bool,
}

/// Per-area configuration block (RFC 2328 §6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AreaFileConfig {
    /// Optional NSSA translation policy.
    #[serde(default)]
    pub translator: Option<TranslatorConfig>,
    /// 32-bit Area ID.
    pub id: Ipv4Addr,
    /// Area type (`normal` or `stub`).
    #[serde(default)]
    pub area_type: ConfigAreaType,
    /// Optional ABR address summarization ranges.
    #[serde(default)]
    pub ranges: Vec<AreaRangeFileConfig>,
}

/// Virtual link configuration block (RFC 2328 §15).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VirtualLinkFileConfig {
    /// Non-backbone, non-stub transit area ID.
    pub transit_area: Ipv4Addr,
    /// Router ID of the remote ABR endpoint.
    pub neighbor_router_id: Ipv4Addr,
    /// Optional Hello interval override (seconds).
    #[serde(default)]
    pub hello_interval: Option<u16>,
    /// Optional Dead interval override (seconds).
    #[serde(default)]
    pub dead_interval: Option<u32>,
    /// Retransmission interval (`RxmtInterval`) in seconds.
    #[serde(default = "default_retransmit_interval")]
    pub retransmit_interval: u16,
    /// Interface transit delay (`InfTransDelay`) in seconds.
    #[serde(default = "default_transmit_delay")]
    pub transmit_delay: u16,
    /// Optional OSPFv2 authentication for this virtual link.
    #[serde(default)]
    pub auth: Option<ConfigAuth>,
}
