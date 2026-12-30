//! Read-only snapshots used by the control plane.
use super::{NeighborState, RouteEntry};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr};
/// Serializable neighbor status snapshot for RPC/CLI inspection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NeighborSnapshot {
    /// Address family (`"ipv4"` or `"ipv6"`).
    pub family: String,
    /// Interface name.
    pub interface: String,
    /// Neighbor Router ID.
    pub router_id: Ipv4Addr,
    /// Neighbor source IP address.
    pub address: IpAddr,
    /// Current FSM state.
    pub state: NeighborState,
    /// Remaining dead timer in milliseconds.
    pub dead_remaining_ms: u64,
}

/// Serializable LSDB entry summary for RPC/CLI inspection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LsdbEntrySnapshot {
    /// Address family (`"ipv4"` or `"ipv6"`).
    pub family: String,
    /// Numeric LS type.
    pub ls_type: u16,
    /// Link State ID (dotted IPv4 or hex u32).
    pub link_state_id: String,
    /// Advertising Router ID.
    pub advertising_router: Ipv4Addr,
    /// Sequence number (hex).
    pub sequence_number: i32,
    /// Current LSA age in seconds.
    pub age: u16,
    /// Checksum.
    pub checksum: u16,
}

/// Full daemon status snapshot returned over `ospf-rpc`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineSnapshot {
    /// Local Router ID.
    pub router_id: Ipv4Addr,
    /// Active neighbors across OSPFv2 and OSPFv3.
    pub neighbors: Vec<NeighborSnapshot>,
    /// Installed LSDB summaries.
    pub lsdb: Vec<LsdbEntrySnapshot>,
    /// Currently installed routes.
    pub routes: Vec<RouteEntry>,
}
