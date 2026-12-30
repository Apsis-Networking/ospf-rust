//! Input events and output side-effects for [`crate::OspfEngine`].

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::types::{EngineConfig, FibUpdate};

/// Input event fed into [`crate::OspfEngine::handle_event`].
#[derive(Debug, Clone)]
pub enum OspfEvent {
    /// Periodic clock tick (monotonic milliseconds).
    Tick {
        /// Current monotonic timestamp in milliseconds.
        now_ms: u64,
    },
    /// Inbound OSPFv2 packet received on `iface`.
    PacketV2 {
        /// Receiving interface name.
        iface: String,
        /// Source IPv4 address.
        src: Ipv4Addr,
        /// Destination IPv4 address.
        dst: Ipv4Addr,
        /// Outer IPv4 TTL (`Some(1)` for on-link packets; `None` if unknown).
        ttl: Option<u8>,
        /// Raw OSPFv2 payload bytes (IP header stripped).
        bytes: Vec<u8>,
        /// Current monotonic timestamp in milliseconds.
        now_ms: u64,
    },
    /// Inbound OSPFv3 packet received on `iface`.
    PacketV3 {
        /// Receiving interface name.
        iface: String,
        /// Source link-local IPv6 address.
        src: Ipv6Addr,
        /// Destination IPv6 address.
        dst: Ipv6Addr,
        /// Raw OSPFv3 payload bytes.
        bytes: Vec<u8>,
        /// Current monotonic timestamp in milliseconds.
        now_ms: u64,
    },
    /// Kernel carrier/admin link state transition.
    LinkStateChanged {
        /// Interface name.
        iface: String,
        /// New link state (`true` = up, `false` = down).
        up: bool,
        /// Current monotonic timestamp in milliseconds.
        now_ms: u64,
    },
    /// Live configuration reload.
    ConfigUpdated {
        /// New engine configuration.
        config: EngineConfig,
        /// Current monotonic timestamp in milliseconds.
        now_ms: u64,
    },
}

/// Output side-effect emitted by [`crate::OspfEngine`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OspfAction {
    /// Transmit an OSPFv2 packet on `iface` to `dst`.
    SendV2 {
        /// Outgoing interface name.
        iface: String,
        /// Destination IPv4 address (multicast or neighbor unicast).
        dst: Ipv4Addr,
        /// IPv4 time to live, one except for virtual links.
        ttl: u8,
        /// Encoded OSPFv2 packet bytes.
        bytes: Vec<u8>,
    },
    /// Transmit an OSPFv3 packet on `iface` to `dst`.
    SendV3 {
        /// Outgoing interface name.
        iface: String,
        /// Source link-local IPv6 address.
        src: Ipv6Addr,
        /// Destination IPv6 address.
        dst: Ipv6Addr,
        /// Encoded OSPFv3 packet bytes.
        bytes: Vec<u8>,
    },
    /// Join or leave the `AllDRouters` (`224.0.0.6`) IPv4 multicast group on `iface`.
    SetAllDRoutersV2 {
        /// Interface name.
        iface: String,
        /// `true` to join `224.0.0.6` (DR/Backup), `false` to leave.
        join: bool,
    },
    /// Change IPv6 AllDRouters multicast membership.
    SetAllDRoutersV3 {
        /// Local link.
        iface: String,
        /// Join on becoming DR or BDR.
        join: bool,
    },
    /// Apply incremental route updates to the kernel FIB.
    Fib(Vec<FibUpdate>),
}
