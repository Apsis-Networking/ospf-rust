//! LSA identity, freshness and header encoding.
use super::{Ipv4Addr, WireError};
use crate::MAX_AGE;
use std::cmp::Ordering;
/// Unique key identifying an OSPFv3 LSA in the LSDB.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct LsaKeyV3 {
    /// 16-bit LS Type.
    pub ls_type: u16,
    /// 32-bit Link State ID.
    pub link_state_id: u32,
    /// Advertising Router ID.
    pub advertising_router: Ipv4Addr,
}

/// 20-byte OSPFv3 LSA header (RFC 5340 §A.4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LsaHeaderV3 {
    /// LSA age in seconds.
    pub ls_age: u16,
    /// 16-bit LS Type.
    pub ls_type: u16,
    /// Link State ID.
    pub link_state_id: u32,
    /// Advertising Router ID.
    pub advertising_router: Ipv4Addr,
    /// Sequence number.
    pub ls_sequence_number: i32,
    /// Fletcher-16 checksum.
    pub ls_checksum: u16,
    /// Total length including 20-byte header.
    pub length: u16,
}

impl LsaHeaderV3 {
    /// Size of an OSPFv3 LSA header in bytes.
    pub const LEN: usize = 20;

    /// Return the LSDB key for this header.
    #[must_use]
    pub const fn key(&self) -> LsaKeyV3 {
        LsaKeyV3 {
            ls_type: self.ls_type,
            link_state_id: self.link_state_id,
            advertising_router: self.advertising_router,
        }
    }

    /// True if LSA reached `MaxAge`.
    #[must_use]
    pub const fn is_max_age(&self) -> bool {
        self.ls_age >= MAX_AGE
    }

    /// Compare LSA freshness (RFC 5340 / RFC 2328 §13.1).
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
                if self.ls_age.abs_diff(other.ls_age) > 900 {
                    other.ls_age.cmp(&self.ls_age)
                } else {
                    Ordering::Equal
                }
            }
        }
    }

    /// Encode this 20-byte header into `out`.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.ls_age.to_be_bytes());
        out.extend_from_slice(&self.ls_type.to_be_bytes());
        out.extend_from_slice(&self.link_state_id.to_be_bytes());
        out.extend_from_slice(&self.advertising_router.octets());
        out.extend_from_slice(&self.ls_sequence_number.to_be_bytes());
        out.extend_from_slice(&self.ls_checksum.to_be_bytes());
        out.extend_from_slice(&self.length.to_be_bytes());
    }

    /// Decode a 20-byte header from `buf`.
    ///
    /// # Errors
    ///
    /// Returns [`WireError::Truncated`] if fewer than 20 bytes remain.
    pub fn decode(buf: &[u8]) -> Result<Self, WireError> {
        if buf.len() < Self::LEN {
            return Err(WireError::Truncated {
                context: "OSPFv3 LSA header",
                needed: Self::LEN,
                actual: buf.len(),
            });
        }
        Ok(Self {
            ls_age: u16::from_be_bytes([buf[0], buf[1]]),
            ls_type: u16::from_be_bytes([buf[2], buf[3]]),
            link_state_id: u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]),
            advertising_router: Ipv4Addr::new(buf[8], buf[9], buf[10], buf[11]),
            ls_sequence_number: i32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]]),
            ls_checksum: u16::from_be_bytes([buf[16], buf[17]]),
            length: u16::from_be_bytes([buf[18], buf[19]]),
        })
    }
}
