//! Interface and neighbor state, configuration and routing data.
mod config;
mod snapshot;
pub use config::{
    AreaConfig, AreaRange, AreaType, AuthConfig, EngineConfig, InterfaceConfig, SpfDelayConfig,
    VirtualLinkConfig,
};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
pub use snapshot::{EngineSnapshot, LsdbEntrySnapshot, NeighborSnapshot};
use std::net::IpAddr;
/// OSPF interface network type (RFC 2328 §9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NetworkType {
    /// Point-to-point link (no DR/BDR election).
    #[default]
    PointToPoint,
    /// Multi-access broadcast network (DR/BDR election).
    Broadcast,
    /// Non-Broadcast Multi-Access network (DR/BDR election, unicast Hellos).
    Nbma,
    /// Point-to-Multipoint network (no DR/BDR election, unicast/multicast).
    PointToMultipoint,
    /// Loopback interface (advertised as /32 stub).
    Loopback,
}

/// OSPF interface state machine state (RFC 2328 §9.1).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
pub enum InterfaceState {
    /// Interface is non-functional.
    #[default]
    Down,
    /// Interface is looped back (host stub route).
    Loopback,
    /// Waiting for `BackupSeen` or `WaitTimer` before DR/BDR election.
    Waiting,
    /// Operational point-to-point, P2MP, or virtual link.
    PointToPoint,
    /// Multi-access router that is neither DR nor BDR.
    DrOther,
    /// Backup Designated Router.
    Backup,
    /// Designated Router.
    Dr,
}

/// OSPF neighbor state machine state (RFC 2328 §10.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum NeighborState {
    /// Initial state; no recent Hellos received.
    Down,
    /// NBMA-only state after Start event before Hello received.
    Attempt,
    /// Hello received from neighbor, but our Router ID not yet listed.
    Init,
    /// Bidirectional communication established.
    TwoWay,
    /// Negotiating DBD master/slave and initial DD sequence number.
    ExStart,
    /// Exchanging Database Description packets.
    Exchange,
    /// Requesting missing/newer LSAs via LSR/LSU.
    Loading,
    /// Fully adjacent; LSDBs synchronized.
    Full,
}

/// Single next-hop for a computed RIB entry.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Nexthop {
    /// Outgoing interface name.
    pub interface: String,
    /// Next-hop IP address (`None` for directly connected / P2P unnumbered).
    pub gateway: Option<IpAddr>,
}

/// Computed routing table entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteEntry {
    /// Destination prefix.
    pub prefix: IpNet,
    /// Equal-cost next-hops (sorted & deduplicated).
    pub nexthops: Vec<Nexthop>,
    /// Total OSPF path metric.
    pub metric: u32,
}

/// Incremental FIB update emitted by [`crate::OspfEngine`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FibUpdate {
    /// Install or replace a route in the kernel FIB.
    Install(RouteEntry),
    /// Delete a previously installed route from the kernel FIB.
    Remove(IpNet),
}
