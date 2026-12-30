//! RFC 5340 summary and external LSA fields.
use super::{Ipv4Addr, Ipv6Addr, LSA_V3_NETWORK, LsaBodyV3, OspfV3Prefix, WireError};
/// Inter-area prefix advertisement.
pub const LSA_V3_INTER_PREFIX: u16 = 0x2003;
/// Inter-area ASBR advertisement.
pub const LSA_V3_INTER_ROUTER: u16 = 0x2004;
/// NSSA external advertisement.
pub const LSA_V3_NSSA: u16 = 0x2007;
pub(super) const MASK: u32 = 0x00ff_ffff;

/// External prefix shared by AS-external and NSSA LSAs.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ExternalV3 {
    /// Destination.
    pub prefix: OspfV3Prefix,
    /// External cost.
    pub metric: u32,
    /// E-bit.
    pub type2: bool,
    /// Optional forwarding address.
    pub forwarding: Option<Ipv6Addr>,
    /// Optional route tag.
    pub tag: Option<u32>,
    /// Optional referenced LS type and ID.
    pub reference: Option<(u16, u32)>,
}

impl ExternalV3 {
    pub(super) fn encode(self, out: &mut Vec<u8>) {
        let flags = (u32::from(self.type2) << 26)
            | (u32::from(self.forwarding.is_some()) << 25)
            | (u32::from(self.tag.is_some()) << 24);
        out.extend((flags | (self.metric & MASK)).to_be_bytes());
        OspfV3Prefix {
            metric: self.reference.map_or(0, |r| r.0),
            ..self.prefix
        }
        .encode_into(out);
        if let Some(ip) = self.forwarding {
            out.extend(ip.octets());
        }
        if let Some(tag) = self.tag {
            out.extend(tag.to_be_bytes());
        }
        if let Some((_, id)) = self.reference {
            out.extend(id.to_be_bytes());
        }
    }
}

fn take<const N: usize>(data: &mut &[u8]) -> Result<[u8; N], WireError> {
    data.split_first_chunk::<N>()
        .map(|(value, rest)| {
            *data = rest;
            value
        })
        .copied()
        .ok_or(WireError::Truncated {
            context: "OSPFv3 routing LSA",
            needed: N,
            actual: data.len(),
        })
}

pub(super) fn routing_body(ty: u16, mut data: &[u8]) -> Result<LsaBodyV3, WireError> {
    let word = u32::from_be_bytes(take(&mut data)?);
    let metric = word & MASK;
    let body = match ty {
        LSA_V3_NETWORK => {
            let mut routers = vec![Ipv4Addr::from(take::<4>(&mut data)?)];
            while !data.is_empty() {
                routers.push(Ipv4Addr::from(take::<4>(&mut data)?));
            }
            LsaBodyV3::Network {
                options: metric,
                routers,
            }
        }
        LSA_V3_INTER_ROUTER => LsaBodyV3::InterRouter {
            options: metric,
            metric: u32::from_be_bytes(take(&mut data)?) & MASK,
            router: Ipv4Addr::from(take::<4>(&mut data)?),
        },
        _ => {
            let (mut prefix, n) = OspfV3Prefix::decode(data)?;
            data = &data[n..];
            let reference_type = prefix.metric;
            prefix.metric = 0;
            if ty == LSA_V3_INTER_PREFIX {
                LsaBodyV3::InterPrefix { prefix, metric }
            } else {
                let ext = ExternalV3 {
                    prefix,
                    metric,
                    type2: word & (1 << 26) != 0,
                    forwarding: if word & (1 << 25) != 0 {
                        Some(Ipv6Addr::from(take::<16>(&mut data)?))
                    } else {
                        None
                    },
                    tag: if word & (1 << 24) != 0 {
                        Some(u32::from_be_bytes(take(&mut data)?))
                    } else {
                        None
                    },
                    reference: if reference_type != 0 {
                        Some((reference_type, u32::from_be_bytes(take(&mut data)?)))
                    } else {
                        None
                    },
                };
                if ty == LSA_V3_NSSA {
                    LsaBodyV3::Nssa(ext)
                } else {
                    LsaBodyV3::External(ext)
                }
            }
        }
    };
    if !data.is_empty() {
        return Err(WireError::InvalidLsaLength {
            declared: 0,
            remaining: data.len(),
        });
    }
    Ok(body)
}

#[test]
fn routing_lsas_roundtrip() -> Result<(), Box<dyn std::error::Error>> {
    use super::LsaV3;
    let rid = Ipv4Addr::LOCALHOST;
    let prefix = OspfV3Prefix {
        address: "2001:db8::".parse()?,
        prefix_len: 48,
        prefix_options: 0,
        metric: 0,
    };
    let ext = ExternalV3 {
        prefix,
        metric: 65540,
        type2: true,
        forwarding: Some("2001:db8::1".parse()?),
        tag: Some(44),
        reference: Some((0x2001, 10)),
    };
    for (ty, body) in [
        (
            0x2002,
            LsaBodyV3::Network {
                options: 19,
                routers: vec![rid, Ipv4Addr::from(2)],
            },
        ),
        (
            0x2003,
            LsaBodyV3::InterPrefix {
                prefix,
                metric: 70000,
            },
        ),
        (
            0x2004,
            LsaBodyV3::InterRouter {
                router: rid,
                options: 19,
                metric: 3,
            },
        ),
        (0x4005, LsaBodyV3::External(ext)),
        (0x2007, LsaBodyV3::Nssa(ext)),
    ] {
        let lsa = LsaV3::new(0, 7, rid, 1, body);
        let mut bytes = Vec::new();
        lsa.encode_into(&mut bytes);
        assert_eq!(lsa.header.ls_type, ty);
        assert_eq!(LsaV3::decode(&bytes)?.0, lsa);
        for n in 0..bytes.len() {
            assert!(LsaV3::decode(&bytes[..n]).is_err());
        }
        if ty == 0x4005 {
            assert_eq!(bytes[20], 7);
            assert_eq!(&bytes[26..28], &[32, 1]);
        }
    }
    Ok(())
}
