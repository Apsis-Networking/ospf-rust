//! RFC 2328 Appendix D OSPFv2 packet authentication (`AuType` 0 Null, 1 Simple, 2 MD5).

use crate::error::WireError;
use crate::v2::OspfV2Packet;

/// OSPFv2 authentication type 0 (Null).
pub const AU_TYPE_NULL: u16 = 0;
/// OSPFv2 authentication type 1 (Simple password).
pub const AU_TYPE_SIMPLE: u16 = 1;
/// OSPFv2 authentication type 2 (Cryptographic MD5).
pub const AU_TYPE_CRYPTO: u16 = 2;

/// OSPFv2 authentication configuration (RFC 2328 Appendix D).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum AuthV2 {
    /// `AuType` 0: No authentication.
    #[default]
    Null,
    /// `AuType` 1: 8-byte simple password (zero-padded).
    Simple([u8; 8]),
    /// `AuType` 2: Keyed MD5 cryptographic authentication.
    CryptographicMd5 {
        /// Key ID (`0..=255`).
        key_id: u8,
        /// 16-byte secret key (zero-padded per RFC 2328 §D.3).
        key: [u8; 16],
    },
}

impl AuthV2 {
    /// Construct a simple-password authenticator from up to 8 bytes (zero-padded).
    #[must_use]
    pub fn simple(password: &[u8]) -> Self {
        let mut buf = [0u8; 8];
        let n = password.len().min(8);
        buf[..n].copy_from_slice(&password[..n]);
        Self::Simple(buf)
    }

    /// Construct a keyed-MD5 authenticator from a key ID and up to 16 bytes (zero-padded).
    #[must_use]
    pub fn md5(key_id: u8, key: &[u8]) -> Self {
        let mut buf = [0u8; 16];
        let n = key.len().min(16);
        buf[..n].copy_from_slice(&key[..n]);
        Self::CryptographicMd5 { key_id, key: buf }
    }

    /// Wire `AuType` numeric code for this authentication mode.
    #[must_use]
    pub const fn au_type(&self) -> u16 {
        match self {
            Self::Null => AU_TYPE_NULL,
            Self::Simple(_) => AU_TYPE_SIMPLE,
            Self::CryptographicMd5 { .. } => AU_TYPE_CRYPTO,
        }
    }
}

/// Encode an OSPFv2 packet with RFC 2328 Appendix D authentication.
#[must_use]
pub fn encode_authenticated(pkt: &OspfV2Packet, auth: &AuthV2, crypto_seq: u32) -> Vec<u8> {
    let mut cloned = pkt.clone();
    match auth {
        AuthV2::Null => {
            cloned.header.au_type = AU_TYPE_NULL;
            cloned.header.authentication = [0u8; 8];
            cloned.encode_inner(false)
        }
        AuthV2::Simple(pass) => {
            cloned.header.au_type = AU_TYPE_SIMPLE;
            cloned.header.authentication = *pass;
            cloned.encode_inner(false)
        }
        AuthV2::CryptographicMd5 { key_id, key } => {
            cloned.header.au_type = AU_TYPE_CRYPTO;
            let seq_bytes = crypto_seq.to_be_bytes();
            cloned.header.authentication = [
                0,
                0,
                *key_id,
                16, // MD5 digest length
                seq_bytes[0],
                seq_bytes[1],
                seq_bytes[2],
                seq_bytes[3],
            ];
            let mut out = cloned.encode_inner(true);
            let digest = md5_digest(&[&out, key]);
            out.extend_from_slice(&digest);
            out
        }
    }
}

/// Decode and authenticate an OSPFv2 packet according to `auth`.
///
/// For `AuthV2::CryptographicMd5`, returns `Some(crypto_seq_number)` so the caller
/// can enforce RFC 2328 §D.4.3 replay protection per neighbor.
///
/// # Errors
///
/// Returns [`WireError`] on malformed packet or authentication failure.
pub fn decode_authenticated(
    buf: &[u8],
    auth: &AuthV2,
) -> Result<(OspfV2Packet, Option<u32>), WireError> {
    if buf.len() < 24 {
        return Err(WireError::Truncated {
            context: "OSPFv2 header",
            needed: 24,
            actual: buf.len(),
        });
    }
    let au_type = u16::from_be_bytes([buf[14], buf[15]]);
    if au_type != auth.au_type() {
        return Err(WireError::AuthenticationFailed("AuType mismatch"));
    }

    match auth {
        AuthV2::Null => {
            let pkt = OspfV2Packet::decode_inner(buf, true)?;
            Ok((pkt, None))
        }
        AuthV2::Simple(expected) => {
            let pkt = OspfV2Packet::decode_inner(buf, true)?;
            if !constant_time_eq(&pkt.header.authentication, expected) {
                return Err(WireError::AuthenticationFailed("simple password mismatch"));
            }
            Ok((pkt, None))
        }
        AuthV2::CryptographicMd5 { key_id, key } => {
            let declared = usize::from(u16::from_be_bytes([buf[2], buf[3]]));
            if declared < 24 || buf.len() < declared.saturating_add(16) {
                return Err(WireError::AuthenticationFailed(
                    "missing MD5 authentication trailer",
                ));
            }
            let csum = u16::from_be_bytes([buf[12], buf[13]]);
            if csum != 0 {
                return Err(WireError::AuthenticationFailed(
                    "non-zero checksum with cryptographic auth",
                ));
            }
            let pkt_key_id = buf[18];
            let auth_len = buf[19];
            if pkt_key_id != *key_id || auth_len != 16 {
                return Err(WireError::AuthenticationFailed(
                    "MD5 key ID or digest length mismatch",
                ));
            }
            let crypto_seq = u32::from_be_bytes([buf[20], buf[21], buf[22], buf[23]]);
            let expected_digest = md5_digest(&[&buf[..declared], key]);
            let received_digest = &buf[declared..declared + 16];
            if !constant_time_eq(received_digest, &expected_digest) {
                return Err(WireError::AuthenticationFailed("MD5 digest mismatch"));
            }
            let pkt = OspfV2Packet::decode_inner(&buf[..declared], false)?;
            Ok((pkt, Some(crypto_seq)))
        }
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

const MD5_SHIFTS: [u32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9,
    14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15,
    21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

const MD5_K: [u32; 64] = [
    0xd76a_a478,
    0xe8c7_b756,
    0x2420_70db,
    0xc1bd_ceee,
    0xf57c_0faf,
    0x4787_c62a,
    0xa830_4613,
    0xfd46_9501,
    0x6980_98d8,
    0x8b44_f7af,
    0xffff_5bb1,
    0x895c_d7be,
    0x6b90_1122,
    0xfd98_7193,
    0xa679_438e,
    0x49b4_0821,
    0xf61e_2562,
    0xc040_b340,
    0x265e_5a51,
    0xe9b6_c7aa,
    0xd62f_105d,
    0x0244_1453,
    0xd8a1_e681,
    0xe7d3_fbc8,
    0x21e1_cde6,
    0xc337_07d6,
    0xf4d5_0d87,
    0x455a_14ed,
    0xa9e3_e905,
    0xfcef_a3f8,
    0x676f_02d9,
    0x8d2a_4c8a,
    0xfffa_3942,
    0x8771_f681,
    0x6d9d_6122,
    0xfde5_380c,
    0xa4be_ea44,
    0x4bde_cfa9,
    0xf6bb_4b60,
    0xbebf_bc70,
    0x289b_7ec6,
    0xeaa1_27fa,
    0xd4ef_3085,
    0x0488_1d05,
    0xd9d4_d039,
    0xe6db_99e5,
    0x1fa2_7cf8,
    0xc4ac_5665,
    0xf429_2244,
    0x432a_ff97,
    0xab94_23a7,
    0xfc93_a039,
    0x655b_59c3,
    0x8f0c_cc92,
    0xffef_f47d,
    0x8584_5dd1,
    0x6fa8_7e4f,
    0xfe2c_e6e0,
    0xa301_4314,
    0x4e08_11a1,
    0xf753_7e82,
    0xbd3a_f235,
    0x2ad7_d2bb,
    0xeb86_d391,
];

/// Pure-Rust RFC 1321 MD5 digest over concatenated byte slices.
#[must_use]
pub fn md5_digest(slices: &[&[u8]]) -> [u8; 16] {
    let total_len: usize = slices.iter().map(|s| s.len()).sum();
    let mut msg = Vec::with_capacity(total_len + 72);
    for slice in slices {
        msg.extend_from_slice(slice);
    }
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    let bit_len = (total_len as u64).wrapping_mul(8);
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let mut state = [0x6745_2301u32, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];
    for chunk in msg.chunks_exact(64) {
        md5_compress(&mut state, chunk);
    }

    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&state[0].to_le_bytes());
    out[4..8].copy_from_slice(&state[1].to_le_bytes());
    out[8..12].copy_from_slice(&state[2].to_le_bytes());
    out[12..16].copy_from_slice(&state[3].to_le_bytes());
    out
}

fn md5_compress(state: &mut [u32; 4], block: &[u8]) {
    let mut words = [0u32; 16];
    for (idx, word) in words.iter_mut().enumerate() {
        let off = idx * 4;
        *word = u32::from_le_bytes([block[off], block[off + 1], block[off + 2], block[off + 3]]);
    }
    let [mut aa, mut bb, mut cc, mut dd] = *state;
    for round in 0..64 {
        let (func, word_idx) = match round {
            0..=15 => ((bb & cc) | ((!bb) & dd), round),
            16..=31 => ((dd & bb) | ((!dd) & cc), (5 * round + 1) % 16),
            32..=47 => (bb ^ cc ^ dd, (3 * round + 5) % 16),
            _ => (cc ^ (bb | (!dd)), (7 * round) % 16),
        };
        let next_aa = dd;
        dd = cc;
        cc = bb;
        let sum = aa
            .wrapping_add(func)
            .wrapping_add(MD5_K[round])
            .wrapping_add(words[word_idx]);
        bb = bb.wrapping_add(sum.rotate_left(MD5_SHIFTS[round]));
        aa = next_aa;
    }
    state[0] = state[0].wrapping_add(aa);
    state[1] = state[1].wrapping_add(bb);
    state[2] = state[2].wrapping_add(cc);
    state[3] = state[3].wrapping_add(dd);
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;
    use crate::v2::{HelloV2, OspfV2Body, OspfV2Header};

    fn sample_hello() -> OspfV2Packet {
        OspfV2Packet {
            header: OspfV2Header {
                router_id: Ipv4Addr::new(10, 0, 0, 1),
                area_id: Ipv4Addr::UNSPECIFIED,
                au_type: 0,
                authentication: [0; 8],
            },
            body: OspfV2Body::Hello(HelloV2 {
                network_mask: Ipv4Addr::new(255, 255, 255, 0),
                hello_interval: 10,
                options: 0x02,
                router_priority: 1,
                dead_interval: 40,
                designated_router: Ipv4Addr::UNSPECIFIED,
                backup_designated_router: Ipv4Addr::UNSPECIFIED,
                neighbors: vec![],
            }),
        }
    }

    #[test]
    fn md5_matches_rfc1321_vectors() {
        let empty = md5_digest(&[b""]);
        assert_eq!(
            empty,
            [
                0xd4, 0x1d, 0x8c, 0xd9, 0x8f, 0x00, 0xb2, 0x04, 0xe9, 0x80, 0x09, 0x98, 0xec, 0xf8,
                0x42, 0x7e
            ]
        );
        let abc = md5_digest(&[b"abc"]);
        assert_eq!(
            abc,
            [
                0x90, 0x01, 0x50, 0x98, 0x3c, 0xd2, 0x4f, 0xb0, 0xd6, 0x96, 0x3f, 0x7d, 0x28, 0xe1,
                0x7f, 0x72
            ]
        );
    }

    #[test]
    fn simple_and_md5_auth_roundtrip_and_reject_tampering() {
        let pkt = sample_hello();

        // Simple password
        let simple = AuthV2::simple(b"secret12");
        let bytes = encode_authenticated(&pkt, &simple, 0);
        let decoded = decode_authenticated(&bytes, &simple);
        assert!(decoded.is_ok());
        let wrong = AuthV2::simple(b"wrongpwd");
        assert!(decode_authenticated(&bytes, &wrong).is_err());
        assert!(decode_authenticated(&bytes, &AuthV2::Null).is_err());

        // Cryptographic MD5
        let md5 = AuthV2::md5(7, b"ospf-md5-key");
        let mut md5_bytes = encode_authenticated(&pkt, &md5, 42);
        let res = decode_authenticated(&md5_bytes, &md5);
        assert!(res.is_ok());
        if let Ok((decoded_pkt, seq)) = res {
            assert_eq!(seq, Some(42));
            assert_eq!(decoded_pkt.body, pkt.body);
        }
        // Wrong key or key_id fails
        assert!(decode_authenticated(&md5_bytes, &AuthV2::md5(8, b"ospf-md5-key")).is_err());
        assert!(decode_authenticated(&md5_bytes, &AuthV2::md5(7, b"other-key")).is_err());
        // Tampered payload fails
        md5_bytes[25] ^= 0x01;
        assert!(decode_authenticated(&md5_bytes, &md5).is_err());
    }
}
