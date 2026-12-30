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

#[test]
fn auth_debug_omits_secrets() {
    let simple = AuthV2::simple(b"password");
    let md5 = AuthV2::md5(1, b"example-key");
    assert_eq!(format!("{simple:?}"), "Simple");
    assert_eq!(format!("{md5:?}"), "CryptographicMd5");
}
