//! OSPFv3 packet codec and LSA exports.
mod header;
mod lsa;
mod prefix;
mod routing;
pub mod trailer;
use crate::checksum::ospfv3_checksum;
use crate::error::WireError;
use crate::v2::{DbdFlags, PacketType};
pub use header::{LsaHeaderV3, LsaKeyV3};
pub use lsa::*;
pub use prefix::OspfV3Prefix;
pub use routing::{ExternalV3, LSA_V3_INTER_PREFIX, LSA_V3_INTER_ROUTER, LSA_V3_NSSA};
use std::net::{Ipv4Addr, Ipv6Addr};
/// 16-byte OSPFv3 common header (RFC 5340 §A.3.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OspfV3Header {
    /// Originating Router ID (32-bit, formatted as IPv4).
    pub router_id: Ipv4Addr,
    /// Area ID.
    pub area_id: Ipv4Addr,
    /// Instance ID (0 for default IPv6 unicast).
    pub instance_id: u8,
}

/// Complete OSPFv3 packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OspfV3Packet {
    /// Common 16-byte header.
    pub header: OspfV3Header,
    /// Typed body.
    pub body: OspfV3Body,
}

/// OSPFv3 packet body variants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OspfV3Body {
    /// Hello (Type 1).
    Hello(HelloV3),
    /// Database Description (Type 2).
    Dbd(DbdV3),
    /// Link State Request (Type 3).
    Lsr(Vec<LsrEntryV3>),
    /// Link State Update (Type 4).
    Lsu(Vec<LsaV3>),
    /// Link State Ack (Type 5).
    LsAck(Vec<LsaHeaderV3>),
}

/// OSPFv3 Hello body (RFC 5340 §A.3.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelloV3 {
    /// Interface ID on the originating router.
    pub interface_id: u32,
    /// Router priority.
    pub router_priority: u8,
    /// 24-bit OSPFv3 options (`V6 | E | R = 0x000013`).
    pub options: u32,
    /// Hello interval in seconds.
    pub hello_interval: u16,
    /// Dead interval in seconds.
    pub dead_interval: u16,
    /// Designated Router ID.
    pub designated_router: Ipv4Addr,
    /// Backup Designated Router ID.
    pub backup_designated_router: Ipv4Addr,
    /// Seen neighbor Router IDs.
    pub neighbors: Vec<Ipv4Addr>,
}

/// OSPFv3 Database Description body (RFC 5340 §A.3.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbdV3 {
    /// 24-bit options.
    pub options: u32,
    /// Interface MTU.
    pub interface_mtu: u16,
    /// `I`, `M`, `MS` flags.
    pub flags: DbdFlags,
    /// DD sequence number.
    pub dd_seq_number: u32,
    /// Summarized LSA headers.
    pub lsa_headers: Vec<LsaHeaderV3>,
}

/// OSPFv3 Link State Request entry (RFC 5340 §A.3.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LsrEntryV3 {
    /// 16-bit LS Type.
    pub ls_type: u16,
    /// Link State ID.
    pub link_state_id: u32,
    /// Advertising Router ID.
    pub advertising_router: Ipv4Addr,
}

impl OspfV3Packet {
    /// Encode this OSPFv3 packet using `src` and `dst` IPv6 addresses for the checksum.
    #[must_use]
    pub fn encode(&self, src: Ipv6Addr, dst: Ipv6Addr) -> Vec<u8> {
        let mut out = Vec::with_capacity(64);
        let ptype = match &self.body {
            OspfV3Body::Hello(_) => PacketType::Hello,
            OspfV3Body::Dbd(_) => PacketType::DatabaseDescription,
            OspfV3Body::Lsr(_) => PacketType::LinkStateRequest,
            OspfV3Body::Lsu(_) => PacketType::LinkStateUpdate,
            OspfV3Body::LsAck(_) => PacketType::LinkStateAck,
        };
        out.push(3); // version
        out.push(ptype as u8);
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&self.header.router_id.octets());
        out.extend_from_slice(&self.header.area_id.octets());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.push(self.header.instance_id);
        out.push(0);

        match &self.body {
            OspfV3Body::Hello(h) => {
                out.extend_from_slice(&h.interface_id.to_be_bytes());
                let opt = h.options.to_be_bytes();
                out.extend_from_slice(&[h.router_priority, opt[1], opt[2], opt[3]]);
                out.extend_from_slice(&h.hello_interval.to_be_bytes());
                out.extend_from_slice(&h.dead_interval.to_be_bytes());
                out.extend_from_slice(&h.designated_router.octets());
                out.extend_from_slice(&h.backup_designated_router.octets());
                for nbr in &h.neighbors {
                    out.extend_from_slice(&nbr.octets());
                }
            }
            OspfV3Body::Dbd(d) => {
                let opt = d.options.to_be_bytes();
                out.extend_from_slice(&[0, opt[1], opt[2], opt[3]]);
                out.extend_from_slice(&d.interface_mtu.to_be_bytes());
                out.push(0);
                out.push(d.flags.to_byte());
                out.extend_from_slice(&d.dd_seq_number.to_be_bytes());
                for hdr in &d.lsa_headers {
                    hdr.encode_into(&mut out);
                }
            }
            OspfV3Body::Lsr(entries) => {
                for e in entries {
                    out.extend_from_slice(&0u16.to_be_bytes());
                    out.extend_from_slice(&e.ls_type.to_be_bytes());
                    out.extend_from_slice(&e.link_state_id.to_be_bytes());
                    out.extend_from_slice(&e.advertising_router.octets());
                }
            }
            OspfV3Body::Lsu(lsas) => {
                let count = u32::try_from(lsas.len()).unwrap_or(u32::MAX);
                out.extend_from_slice(&count.to_be_bytes());
                for lsa in lsas {
                    lsa.encode_into(&mut out);
                }
            }
            OspfV3Body::LsAck(headers) => {
                for hdr in headers {
                    hdr.encode_into(&mut out);
                }
            }
        }

        let len = u16::try_from(out.len()).unwrap_or(u16::MAX);
        out[2..4].copy_from_slice(&len.to_be_bytes());
        let csum = ospfv3_checksum(src, dst, &out);
        out[12..14].copy_from_slice(&csum.to_be_bytes());
        out
    }

    /// Decode and validate an OSPFv3 packet.
    ///
    /// # Errors
    ///
    /// Returns [`WireError`] on truncation, version mismatch, bad checksum, or malformed body.
    pub fn decode(buf: &[u8], src: Ipv6Addr, dst: Ipv6Addr) -> Result<Self, WireError> {
        if buf.len() < 16 {
            return Err(WireError::Truncated {
                context: "OSPFv3 header",
                needed: 16,
                actual: buf.len(),
            });
        }
        if buf[0] != 3 {
            return Err(WireError::InvalidVersion {
                expected: 3,
                actual: buf[0],
            });
        }
        let ptype = PacketType::try_from(buf[1])?;
        let declared = usize::from(u16::from_be_bytes([buf[2], buf[3]]));
        if declared < 16 || declared > buf.len() {
            return Err(WireError::InvalidLength {
                declared,
                actual: buf.len(),
            });
        }
        let pkt = &buf[..declared];
        let actual_csum = u16::from_be_bytes([pkt[12], pkt[13]]);
        let expected_csum = ospfv3_checksum(src, dst, pkt);
        if actual_csum != expected_csum {
            return Err(WireError::InvalidChecksum {
                kind: "OSPFv3",
                expected: expected_csum,
                actual: actual_csum,
            });
        }
        let header = OspfV3Header {
            router_id: Ipv4Addr::new(pkt[4], pkt[5], pkt[6], pkt[7]),
            area_id: Ipv4Addr::new(pkt[8], pkt[9], pkt[10], pkt[11]),
            instance_id: pkt[14],
        };
        let payload = &pkt[16..];
        let body = match ptype {
            PacketType::Hello => OspfV3Body::Hello(decode_hello_v3(payload)?),
            PacketType::DatabaseDescription => OspfV3Body::Dbd(decode_dbd_v3(payload)?),
            PacketType::LinkStateRequest => OspfV3Body::Lsr(decode_lsr_v3(payload)),
            PacketType::LinkStateUpdate => OspfV3Body::Lsu(decode_lsu_v3(payload)?),
            PacketType::LinkStateAck => OspfV3Body::LsAck(decode_lsack_v3(payload)?),
        };
        Ok(Self { header, body })
    }
}

fn decode_hello_v3(buf: &[u8]) -> Result<HelloV3, WireError> {
    if buf.len() < 20 {
        return Err(WireError::Truncated {
            context: "OSPFv3 Hello",
            needed: 20,
            actual: buf.len(),
        });
    }
    let mut neighbors = Vec::new();
    for chunk in buf[20..].chunks_exact(4) {
        neighbors.push(Ipv4Addr::new(chunk[0], chunk[1], chunk[2], chunk[3]));
    }
    Ok(HelloV3 {
        interface_id: u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]),
        router_priority: buf[4],
        options: u32::from_be_bytes([0, buf[5], buf[6], buf[7]]),
        hello_interval: u16::from_be_bytes([buf[8], buf[9]]),
        dead_interval: u16::from_be_bytes([buf[10], buf[11]]),
        designated_router: Ipv4Addr::new(buf[12], buf[13], buf[14], buf[15]),
        backup_designated_router: Ipv4Addr::new(buf[16], buf[17], buf[18], buf[19]),
        neighbors,
    })
}

fn decode_dbd_v3(buf: &[u8]) -> Result<DbdV3, WireError> {
    if buf.len() < 12 {
        return Err(WireError::Truncated {
            context: "OSPFv3 DBD",
            needed: 12,
            actual: buf.len(),
        });
    }
    let mut lsa_headers = Vec::new();
    let mut offset = 12;
    while offset + LsaHeaderV3::LEN <= buf.len() {
        lsa_headers.push(LsaHeaderV3::decode(&buf[offset..])?);
        offset += LsaHeaderV3::LEN;
    }
    Ok(DbdV3 {
        options: u32::from_be_bytes([0, buf[1], buf[2], buf[3]]),
        interface_mtu: u16::from_be_bytes([buf[4], buf[5]]),
        flags: DbdFlags::from_byte(buf[7]),
        dd_seq_number: u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]),
        lsa_headers,
    })
}

fn decode_lsr_v3(buf: &[u8]) -> Vec<LsrEntryV3> {
    let mut entries = Vec::new();
    for chunk in buf.chunks_exact(12) {
        entries.push(LsrEntryV3 {
            ls_type: u16::from_be_bytes([chunk[2], chunk[3]]),
            link_state_id: u32::from_be_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]),
            advertising_router: Ipv4Addr::new(chunk[8], chunk[9], chunk[10], chunk[11]),
        });
    }
    entries
}

fn decode_lsu_v3(buf: &[u8]) -> Result<Vec<LsaV3>, WireError> {
    if buf.len() < 4 {
        return Err(WireError::Truncated {
            context: "OSPFv3 LSU count",
            needed: 4,
            actual: buf.len(),
        });
    }
    let count = usize::try_from(u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]])).unwrap_or(0);
    let mut offset = 4;
    let mut lsas = Vec::with_capacity(count.min(buf.len() / LsaHeaderV3::LEN));
    for _ in 0..count {
        let (lsa, used) = LsaV3::decode(&buf[offset..])?;
        lsas.push(lsa);
        offset += used;
    }
    Ok(lsas)
}

fn decode_lsack_v3(buf: &[u8]) -> Result<Vec<LsaHeaderV3>, WireError> {
    let mut headers = Vec::new();
    let mut offset = 0;
    while offset + LsaHeaderV3::LEN <= buf.len() {
        headers.push(LsaHeaderV3::decode(&buf[offset..])?);
        offset += LsaHeaderV3::LEN;
    }
    Ok(headers)
}
