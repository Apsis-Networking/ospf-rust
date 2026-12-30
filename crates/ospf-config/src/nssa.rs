//! NSSA translator policy configuration.
use serde::{Deserialize, Serialize};
/// Optional per-NSSA election policy and external ranges.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TranslatorConfig {
    /// Always translate on a border router.
    #[serde(default)]
    pub always: bool,
    /// Hold time after losing election.
    #[serde(default = "stability")]
    pub stability_secs: u16,
    /// External translation ranges.
    #[serde(default)]
    pub type7_ranges: Vec<TranslationRange>,
}
const fn stability() -> u16 {
    40
}
/// Type-7 translation range.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TranslationRange {
    /// Address range.
    pub prefix: ipnet::IpNet,
    /// Suppress translation if false.
    #[serde(default = "crate::default_true")]
    pub advertise: bool,
    /// External route tag on the aggregate.
    #[serde(default)]
    pub tag: u32,
}
