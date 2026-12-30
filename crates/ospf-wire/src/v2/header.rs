//! LSA identity, freshness and header serialization.
use super::{Ipv4Addr, WireError};
use crate::MAX_AGE;
use std::cmp::Ordering;
/// Unique key identifying an OSPFv2 LSA in the LSDB.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct LsaKeyV2 {
    /// LS Type.
    pub ls_type: u8,
    /// Link State ID.
    pub link_state_id: Ipv4Addr,
    /// Advertising Router ID.
    pub advertising_router: Ipv4Addr,
}

/// 20-byte OSPFv2 LSA header (RFC 2328 §A.4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LsaHeaderV2 {
    /// LSA age in seconds (`0..=3600`).
    pub ls_age: u16,
    /// OSPF options.
    pub options: u8,
    /// LS Type (1=Router, 2=Network, 3=Summary, 5=AS-External).
    pub ls_type: u8,
    /// Link State ID.
    pub link_state_id: Ipv4Addr,
    /// Advertising Router ID.
    pub advertising_router: Ipv4Addr,
    /// Signed 32-bit sequence number starting at `0x80000001`.
    pub ls_sequence_number: i32,
    /// Fletcher-16 checksum.
    pub ls_checksum: u16,
    /// Total LSA length including the 20-byte header.
    pub length: u16,
}

impl LsaHeaderV2 {
    /// Size of an OSPFv2 LSA header in bytes.
    pub const LEN: usize = 20;

    /// Return the LSDB lookup key for this header.
    #[must_use]
    pub const fn key(&self) -> LsaKeyV2 {
        LsaKeyV2 {
            ls_type: self.ls_type,
            link_state_id: self.link_state_id,
            advertising_router: self.advertising_router,
        }
    }

    /// True if this LSA has reached `MaxAge` (3600s).
    #[must_use]
    pub const fn is_max_age(&self) -> bool {
        self.ls_age >= MAX_AGE
    }

    /// Compare LSA freshness according to RFC 2328 §13.1.
    ///
    /// Returns `Ordering::Greater` if `self` is newer than `other`.
    #[must_use]
    pub fn cmp_freshness(&self, other: &Self) -> Ordering {
        match self.ls_sequence_number.cmp(&other.ls_sequence_number) {
            Ordering::Equal => {}
            ord => return ord,
        }
        match self.ls_checksum.cmp(&other.ls_checksum) {
            Ordering::Equal => {}
            ord => return ord,
        }
        match (self.is_max_age(), other.is_max_age()) {
            (true, false) => Ordering::Greater,
            (false, true) => Ordering::Less,
            _ => {
                let diff = self.ls_age.abs_diff(other.ls_age);
                if diff > 900 {
                    // Smaller age is newer (MaxAgeDiff = 900s).
                    other.ls_age.cmp(&self.ls_age)
                } else {
                    Ordering::Equal
                }
            }
        }
    }

    /// Encode this 20-byte LSA header into `out`.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.ls_age.to_be_bytes());
        out.push(self.options);
        out.push(self.ls_type);
        out.extend_from_slice(&self.link_state_id.octets());
        out.extend_from_slice(&self.advertising_router.octets());
        out.extend_from_slice(&self.ls_sequence_number.to_be_bytes());
        out.extend_from_slice(&self.ls_checksum.to_be_bytes());
        out.extend_from_slice(&self.length.to_be_bytes());
    }

    /// Decode a 20-byte LSA header from `buf`.
    ///
    /// # Errors
    ///
    /// Returns [`WireError::Truncated`] if `buf.len() < 20`.
    pub fn decode(buf: &[u8]) -> Result<Self, WireError> {
        if buf.len() < Self::LEN {
            return Err(WireError::Truncated {
                context: "OSPFv2 LSA header",
                needed: Self::LEN,
                actual: buf.len(),
            });
        }
        Ok(Self {
            ls_age: u16::from_be_bytes([buf[0], buf[1]]),
            options: buf[2],
            ls_type: buf[3],
            link_state_id: Ipv4Addr::new(buf[4], buf[5], buf[6], buf[7]),
            advertising_router: Ipv4Addr::new(buf[8], buf[9], buf[10], buf[11]),
            ls_sequence_number: i32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]]),
            ls_checksum: u16::from_be_bytes([buf[16], buf[17]]),
            length: u16::from_be_bytes([buf[18], buf[19]]),
        })
    }
}
