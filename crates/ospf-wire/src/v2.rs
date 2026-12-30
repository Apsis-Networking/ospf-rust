//! OSPFv2 (RFC 2328) packet and LSA wire codec.

mod header;
mod lsa;
mod packet;
use crate::{WireError, checksum::ospfv2_checksum};
pub use header::{LsaHeaderV2, LsaKeyV2};
pub use lsa::{
    AsExternalLsaV2, LsaBodyV2, LsaV2, NetworkLsaV2, RouterLinkType, RouterLinkV2, RouterLsaV2,
    SummaryLsaV2,
};
use std::net::Ipv4Addr;
/// OSPF packet type discriminator (RFC 2328 §A.3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum PacketType {
    /// Type 1: Hello.
    Hello = 1,
    /// Type 2: Database Description.
    DatabaseDescription = 2,
    /// Type 3: Link State Request.
    LinkStateRequest = 3,
    /// Type 4: Link State Update.
    LinkStateUpdate = 4,
    /// Type 5: Link State Acknowledgment.
    LinkStateAck = 5,
}

impl TryFrom<u8> for PacketType {
    type Error = WireError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Hello),
            2 => Ok(Self::DatabaseDescription),
            3 => Ok(Self::LinkStateRequest),
            4 => Ok(Self::LinkStateUpdate),
            5 => Ok(Self::LinkStateAck),
            other => Err(WireError::InvalidPacketType(other)),
        }
    }
}

/// 24-byte OSPFv2 common header (RFC 2328 §A.3.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OspfV2Header {
    /// Router ID of the originating router.
    pub router_id: Ipv4Addr,
    /// Area ID of the packet.
    pub area_id: Ipv4Addr,
    /// Authentication type (0 = Null).
    pub au_type: u16,
    /// 8-byte authentication field.
    pub authentication: [u8; 8],
}

/// Complete OSPFv2 packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OspfV2Packet {
    /// Common 24-byte header.
    pub header: OspfV2Header,
    /// Typed packet body.
    pub body: OspfV2Body,
}

/// OSPFv2 packet body variants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OspfV2Body {
    /// Hello packet (Type 1).
    Hello(HelloV2),
    /// Database Description packet (Type 2).
    Dbd(DbdV2),
    /// Link State Request packet (Type 3).
    Lsr(Vec<LsrEntry>),
    /// Link State Update packet (Type 4).
    Lsu(Vec<LsaV2>),
    /// Link State Acknowledgment packet (Type 5).
    LsAck(Vec<LsaHeaderV2>),
}

/// OSPFv2 Hello body (RFC 2328 §A.3.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelloV2 {
    /// Interface subnet mask.
    pub network_mask: Ipv4Addr,
    /// Hello interval in seconds.
    pub hello_interval: u16,
    /// OSPF options bitfield (e.g. `0x02` for E-bit).
    pub options: u8,
    /// Router priority (0 = ineligible for DR/BDR).
    pub router_priority: u8,
    /// Router dead interval in seconds.
    pub dead_interval: u32,
    /// Designated Router IPv4 address (`0.0.0.0` on P2P).
    pub designated_router: Ipv4Addr,
    /// Backup Designated Router IPv4 address (`0.0.0.0` on P2P).
    pub backup_designated_router: Ipv4Addr,
    /// Recently seen neighbor Router IDs.
    pub neighbors: Vec<Ipv4Addr>,
}

/// DBD flags (`I`, `M`, `MS` bits, RFC 2328 §A.3.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DbdFlags {
    /// Init bit (`0x04`).
    pub init: bool,
    /// More bit (`0x02`).
    pub more: bool,
    /// Master/Slave bit (`0x01`).
    pub master: bool,
}

impl DbdFlags {
    /// Encode flags into wire byte.
    #[must_use]
    pub const fn to_byte(self) -> u8 {
        ((self.init as u8) << 2) | ((self.more as u8) << 1) | (self.master as u8)
    }

    /// Decode flags from wire byte.
    #[must_use]
    pub const fn from_byte(b: u8) -> Self {
        Self {
            init: (b & 0x04) != 0,
            more: (b & 0x02) != 0,
            master: (b & 0x01) != 0,
        }
    }
}

/// OSPFv2 Database Description body (RFC 2328 §A.3.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbdV2 {
    /// Interface MTU in bytes.
    pub interface_mtu: u16,
    /// OSPF options bitfield.
    pub options: u8,
    /// `I`, `M`, `MS` flags.
    pub flags: DbdFlags,
    /// DD sequence number.
    pub dd_seq_number: u32,
    /// LSA headers summarized in this DBD packet.
    pub lsa_headers: Vec<LsaHeaderV2>,
}

/// Single entry in a Link State Request packet (RFC 2328 §A.3.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LsrEntry {
    /// LSA type (1..=5).
    pub ls_type: u32,
    /// Link State ID.
    pub link_state_id: Ipv4Addr,
    /// Advertising Router ID.
    pub advertising_router: Ipv4Addr,
}
