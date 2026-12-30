//! Prefix encoding shared by link, intra-area, summary and external LSAs.
use super::{Ipv6Addr, WireError};
/// IPv6 prefix entry used in Link-LSA and Intra-Area-Prefix-LSA (RFC 5340 §A.4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OspfV3Prefix {
    /// Prefix length in bits (`0..=128`).
    pub prefix_len: u8,
    /// Prefix options byte.
    pub prefix_options: u8,
    /// Metric (0 in Link-LSA).
    pub metric: u16,
    /// Masked IPv6 prefix address.
    pub address: Ipv6Addr,
}

impl OspfV3Prefix {
    pub(super) fn encode_into(&self, out: &mut Vec<u8>) {
        out.push(self.prefix_len);
        out.push(self.prefix_options);
        out.extend_from_slice(&self.metric.to_be_bytes());
        let words = usize::from(self.prefix_len.min(128)).div_ceil(32);
        let octets = self.address.octets();
        out.extend_from_slice(&octets[..words * 4]);
    }

    pub(super) fn decode(buf: &[u8]) -> Result<(Self, usize), WireError> {
        if buf.len() < 4 {
            return Err(WireError::Truncated {
                context: "OSPFv3 prefix header",
                needed: 4,
                actual: buf.len(),
            });
        }
        let prefix_len = buf[0];
        if prefix_len > 128 {
            return Err(WireError::InvalidPrefixLength(prefix_len));
        }
        let prefix_options = buf[1];
        let metric = u16::from_be_bytes([buf[2], buf[3]]);
        let byte_len = usize::from(prefix_len).div_ceil(32) * 4;
        if buf.len() < 4 + byte_len {
            return Err(WireError::Truncated {
                context: "OSPFv3 prefix address",
                needed: 4 + byte_len,
                actual: buf.len(),
            });
        }
        let mut octets = [0u8; 16];
        octets[..byte_len].copy_from_slice(&buf[4..4 + byte_len]);
        Ok((
            Self {
                prefix_len,
                prefix_options,
                metric,
                address: Ipv6Addr::from(octets),
            },
            4 + byte_len,
        ))
    }
}
