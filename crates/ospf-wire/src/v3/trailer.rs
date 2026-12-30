//! RFC 7166 SHA-256 authentication trailer.

#[test]
fn trailer_authenticates_source_and_packet() -> Result<(), Box<dyn std::error::Error>> {
    let src = "fe80::1".parse()?;
    let dst = "ff02::5".parse()?;
    let mut packet = vec![3, 1, 0, 36];
    packet.resize(36, 0);
    let key = TrailerKey::new(44, b"test-key-only");
    assert!(key.sign(&mut packet, src, 42));
    assert_eq!(packet[22], 4);
    assert_eq!(packet.len(), 84);
    assert_eq!(key.verify(&packet, src, dst).map(|p| p.0), Some(42));
    assert!(key.verify(&packet, "fe80::2".parse()?, dst).is_none());
    for i in 0..packet.len() {
        assert!(key.verify(&packet[..i], src, dst).is_none());
        let mut bad = packet.clone();
        bad[i] ^= 1;
        assert!(key.verify(&bad, src, dst).is_none());
    }
    Ok(())
}

use crate::checksum::ospfv3_checksum;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::net::Ipv6Addr;

/// One HMAC-SHA-256 security association.
pub struct TrailerKey {
    id: u16,
    mac: Hmac<Sha256>,
}

fn options_index(ty: u8) -> Option<usize> {
    match ty {
        1 => Some(22),
        2 => Some(18),
        _ => None,
    }
}

impl TrailerKey {
    /// Read the untrusted fixed-length SHA-256 trailer ID for key selection.
    /// The selected key must still verify the complete packet.
    #[must_use]
    pub fn association_id(bytes: &[u8]) -> Option<u16> {
        let at = bytes.get(bytes.len().checked_sub(48)?..)?;
        Some(u16::from_be_bytes([at[6], at[7]]))
    }

    /// Prepare a protocol-specific key per RFC 7166 section 4.5.
    #[must_use]
    pub fn new(id: u16, key: &[u8]) -> Self {
        let mut ks = key.to_vec();
        ks.extend(1u16.to_be_bytes());
        let ko = if ks.len() > 32 {
            Sha256::digest(ks).to_vec()
        } else {
            ks
        };
        let mut padded = [0; 64];
        padded[..ko.len()].copy_from_slice(&ko);
        Self {
            id,
            mac: <Hmac<Sha256> as Mac>::new((&padded).into()),
        }
    }

    fn digest(&self, bytes: &[u8], src: Ipv6Addr) -> Hmac<Sha256> {
        let mut mac = self.mac.clone();
        mac.update(bytes);
        mac.update(&src.octets());
        for _ in 0..4 {
            mac.update(&0x878f_e1f3u32.to_be_bytes());
        }
        mac
    }

    /// Append the AT to an encoded OSPFv3 packet. Returns false on invalid framing.
    #[must_use]
    pub fn sign(&self, bytes: &mut Vec<u8>, src: Ipv6Addr, seq: u64) -> bool {
        if bytes.len() < 16 || usize::from(u16::from_be_bytes([bytes[2], bytes[3]])) != bytes.len()
        {
            return false;
        }
        if let Some(i) = options_index(bytes[1]) {
            let Some(flags) = bytes.get_mut(i) else {
                return false;
            };
            *flags |= 4;
        }
        bytes[12..14].fill(0);
        bytes.extend([0, 1, 0, 48, 0, 0]);
        bytes.extend(self.id.to_be_bytes());
        bytes.extend(seq.to_be_bytes());
        let tag = self.digest(bytes, src).finalize().into_bytes();
        bytes.extend(tag);
        true
    }

    /// Verify the trailer and return sequence number and plain packet for normal decoding.
    #[must_use]
    pub fn verify(&self, bytes: &[u8], src: Ipv6Addr, dst: Ipv6Addr) -> Option<(u64, Vec<u8>)> {
        if bytes.len() < 64 || bytes[0] != 3 || !(1..=5).contains(&bytes[1]) {
            return None;
        }
        let len = usize::from(u16::from_be_bytes([bytes[2], bytes[3]]));
        if len < 16 || len > bytes.len() - 48 {
            return None;
        }
        let mut offset = len;
        if let Some(i) = options_index(bytes[1]) {
            if i >= len || bytes[i] & 4 == 0 {
                return None;
            }
            if bytes[i] & 2 != 0 {
                let words = usize::from(u16::from_be_bytes([bytes[len + 2], bytes[len + 3]]));
                if words == 0 {
                    return None;
                }
                offset += 4 * words;
            }
        }
        let at = bytes.get(offset..)?;
        if at.len() != 48 || at[..4] != [0, 1, 0, 48] || at[6..8] != self.id.to_be_bytes() {
            return None;
        }
        self.digest(&bytes[..offset + 16], src)
            .verify_slice(&at[16..])
            .ok()?;
        let seq = u64::from_be_bytes(at[8..16].try_into().ok()?);
        let mut plain = bytes[..len].to_vec();
        let sum = ospfv3_checksum(src, dst, &plain);
        plain[12..14].copy_from_slice(&sum.to_be_bytes());
        Some((seq, plain))
    }
}
