//! Zero-panic OSPFv2 (RFC 2328) and OSPFv3 (RFC 5340) wire codecs and checksums.

use std::net::{Ipv4Addr, Ipv6Addr};

pub mod auth;
pub mod checksum;
pub mod error;
pub mod grace;
pub mod v2;
pub mod v3;

pub use auth::{AuthV2, decode_authenticated, encode_authenticated};
pub use error::WireError;

/// IP protocol number for OSPF (`IPPROTO_OSPF`).
pub const OSPF_IP_PROTO: i32 = 89;
/// `AllSPFRouters` IPv4 multicast address (`224.0.0.5`).
pub const ALL_SPF_ROUTERS_V4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 5);
/// `AllDRouters` IPv4 multicast address (`224.0.0.6`).
pub const ALL_DR_ROUTERS_V4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 6);
/// `AllSPFRouters` IPv6 multicast address (`ff02::5`).
pub const ALL_SPF_ROUTERS_V6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 5);
/// `AllDRouters` IPv6 multicast address (`ff02::6`).
pub const ALL_DR_ROUTERS_V6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 6);
/// Maximum LSA age in seconds (`MaxAge`, RFC 2328 §B).
pub const MAX_AGE: u16 = 3600;
/// Maximum age difference considered equal (`MaxAgeDiff`, RFC 2328 §B).
pub const MAX_AGE_DIFF: u16 = 900;
/// Interval between periodic LSA refreshes in seconds (`LSRefreshTime`, RFC 2328 §B).
pub const LS_REFRESH_TIME: u16 = 1800;
/// Minimum interval between distinct originations of any LSA in seconds (`MinLSInterval`, RFC 2328 §B).
pub const MIN_LS_INTERVAL: u16 = 5;
/// Minimum interval between accepting distinct instances of any LSA in seconds (`MinLSArrival`, RFC 2328 §B).
pub const MIN_LS_ARRIVAL: u16 = 1;
/// Unreachable 24-bit metric (`LSInfinity`, RFC 2328 §B).
pub const LS_INFINITY: u32 = 0x00ff_ffff;
/// Initial LSA sequence number (`0x80000001`, RFC 2328 §B).
pub const INITIAL_SEQUENCE_NUMBER: i32 = i32::MIN + 1;
/// Maximum LSA sequence number (`0x7fffffff`, RFC 2328 §B).
pub const MAX_SEQUENCE_NUMBER: i32 = i32::MAX;
/// OSPFv2 Options: E-bit (AS-External-LSA capability, RFC 2328 §A.2).
pub const OPT_E: u8 = 0x02;
/// OSPFv2 Options: MC-bit (Multicast capability).
pub const OPT_MC: u8 = 0x04;
/// OSPFv2 Options: N/P-bit (NSSA capability).
pub const OPT_NP: u8 = 0x08;
/// OSPFv2 Options: EA-bit (External-Attributes-LSA capability).
pub const OPT_EA: u8 = 0x10;
/// OSPFv2 Options: DC-bit (Demand Circuits capability).
pub const OPT_DC: u8 = 0x20;
/// OSPFv2 Router-LSA flag: B-bit (Area Border Router, RFC 2328 §A.4.2).
pub const ROUTER_FLAG_B: u8 = 0x01;
/// OSPFv2 Router-LSA flag: E-bit (AS Boundary Router, RFC 2328 §A.4.2).
pub const ROUTER_FLAG_E: u8 = 0x02;
/// OSPFv2 Router-LSA flag: V-bit (Virtual link endpoint, RFC 2328 §A.4.2).
pub const ROUTER_FLAG_V: u8 = 0x04;
/// OSPFv2 LS Type 1: Router-LSA.
pub const LS_TYPE_ROUTER: u8 = 1;
/// OSPFv2 LS Type 2: Network-LSA.
pub const LS_TYPE_NETWORK: u8 = 2;
/// OSPFv2 LS Type 3: Summary-LSA (IP network).
pub const LS_TYPE_SUMMARY_NET: u8 = 3;
/// OSPFv2 LS Type 4: Summary-LSA (ASBR).
pub const LS_TYPE_SUMMARY_ASBR: u8 = 4;
/// OSPFv2 LS Type 5: AS-External-LSA.
pub const LS_TYPE_AS_EXTERNAL: u8 = 5;

#[cfg(test)]
mod tests;
