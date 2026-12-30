//! LSA body types, checksums and serialization.
use super::{Ipv4Addr, LsaHeaderV2, WireError};
use crate::{
    INITIAL_SEQUENCE_NUMBER,
    checksum::{fletcher16, verify_fletcher16},
};
mod decode;
use decode::{
    decode_as_external_lsa_v2, decode_network_lsa_v2, decode_router_lsa_v2, decode_summary_lsa_v2,
};
/// Router-LSA link type (RFC 2328 §A.4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum RouterLinkType {
    /// 1: Point-to-point connection to another router.
    PointToPoint = 1,
    /// 2: Connection to a transit network.
    Transit = 2,
    /// 3: Connection to a stub network.
    Stub = 3,
    /// 4: Virtual link.
    Virtual = 4,
}

impl TryFrom<u8> for RouterLinkType {
    type Error = WireError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::PointToPoint),
            2 => Ok(Self::Transit),
            3 => Ok(Self::Stub),
            4 => Ok(Self::Virtual),
            other => Err(WireError::InvalidLinkType(other)),
        }
    }
}

/// Single link entry in an OSPFv2 Router-LSA (RFC 2328 §A.4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouterLinkV2 {
    /// Link ID (neighbor router ID for P2P, DR IP for transit, network IP for stub).
    pub link_id: Ipv4Addr,
    /// Link Data (interface IP for P2P/transit, subnet mask for stub).
    pub link_data: Ipv4Addr,
    /// Link type.
    pub link_type: RouterLinkType,
    /// Metric cost.
    pub metric: u16,
}

/// OSPFv2 Router-LSA body (Type 1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouterLsaV2 {
    /// Router-LSA flags (`V=0x04`, `E=0x02`, `B=0x01`).
    pub flags: u8,
    /// Links advertised by this router.
    pub links: Vec<RouterLinkV2>,
}

/// OSPFv2 Network-LSA body (Type 2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkLsaV2 {
    /// Network subnet mask.
    pub network_mask: Ipv4Addr,
    /// Attached router IDs.
    pub attached_routers: Vec<Ipv4Addr>,
}

/// OSPFv2 Summary-LSA body (Type 3 / Type 4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SummaryLsaV2 {
    /// Network subnet mask.
    pub network_mask: Ipv4Addr,
    /// 24-bit metric.
    pub metric: u32,
}

/// OSPFv2 AS-External-LSA body (Type 5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AsExternalLsaV2 {
    /// Network subnet mask.
    pub network_mask: Ipv4Addr,
    /// E-bit (`true` = Type 2 external metric, `false` = Type 1).
    pub external_type2: bool,
    /// 24-bit metric.
    pub metric: u32,
    /// Forwarding address (`0.0.0.0` = advertising router).
    pub forwarding_address: Ipv4Addr,
    /// External route tag.
    pub external_route_tag: u32,
}

/// OSPFv2 LSA body variants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LsaBodyV2 {
    /// Type 1: Router-LSA.
    Router(RouterLsaV2),
    /// Type 2: Network-LSA.
    Network(NetworkLsaV2),
    /// Type 3 / 4: Summary-LSA.
    Summary(SummaryLsaV2),
    /// Type 5: AS-External-LSA.
    AsExternal(AsExternalLsaV2),
    /// Any other / opaque LSA preserved verbatim.
    Unknown(Vec<u8>),
}

/// Complete OSPFv2 LSA (header + body).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LsaV2 {
    /// 20-byte LSA header.
    pub header: LsaHeaderV2,
    /// Typed LSA body.
    pub body: LsaBodyV2,
    // Legacy TOS records keyed by link index (zero for summaries and externals).
    tos: std::collections::BTreeMap<usize, Vec<u8>>,
}

impl LsaV2 {
    /// Construct a fresh LSA and compute its `length` and Fletcher-16 `ls_checksum`.
    #[must_use]
    pub fn new(
        ls_age: u16,
        options: u8,
        link_state_id: Ipv4Addr,
        advertising_router: Ipv4Addr,
        ls_sequence_number: i32,
        body: LsaBodyV2,
    ) -> Self {
        let ls_type = match &body {
            LsaBodyV2::Router(_) => 1,
            LsaBodyV2::Network(_) => 2,
            LsaBodyV2::Summary(_) => 3,
            LsaBodyV2::AsExternal(_) => 5,
            LsaBodyV2::Unknown(_) => 10,
        };
        let mut lsa = Self {
            tos: std::collections::BTreeMap::new(),
            header: LsaHeaderV2 {
                ls_age,
                options,
                ls_type,
                link_state_id,
                advertising_router,
                ls_sequence_number,
                ls_checksum: 0,
                length: 0,
            },
            body,
        };
        lsa.finalize();
        lsa
    }

    /// Construct a fresh Type-4 ASBR-Summary-LSA and compute its `length` and checksum.
    #[must_use]
    pub fn new_asbr_summary(
        ls_age: u16,
        options: u8,
        asbr_router_id: Ipv4Addr,
        advertising_router: Ipv4Addr,
        ls_sequence_number: i32,
        metric: u32,
    ) -> Self {
        let mut lsa = Self {
            tos: std::collections::BTreeMap::new(),
            header: LsaHeaderV2 {
                ls_age,
                options,
                ls_type: crate::LS_TYPE_SUMMARY_ASBR,
                link_state_id: asbr_router_id,
                advertising_router,
                ls_sequence_number,
                ls_checksum: 0,
                length: 0,
            },
            body: LsaBodyV2::Summary(SummaryLsaV2 {
                network_mask: Ipv4Addr::UNSPECIFIED,
                metric: metric.min(crate::LS_INFINITY),
            }),
        };
        lsa.finalize();
        lsa
    }

    /// Recompute `header.length` and `header.ls_checksum` from the current body.
    pub fn finalize(&mut self) {
        let mut buf = Vec::new();
        self.encode_raw(&mut buf);
        let len = u16::try_from(buf.len()).unwrap_or(u16::MAX);
        self.header.length = len;
        buf[18..20].copy_from_slice(&len.to_be_bytes());
        let csum = fletcher16(&buf[2..], 14);
        self.header.ls_checksum = csum;
    }

    /// Encode this LSA into `out`, ensuring length and Fletcher-16 checksum are populated.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        let start = out.len();
        self.encode_raw(out);
        let total = out.len() - start;
        let len = u16::try_from(total).unwrap_or(u16::MAX);
        out[start + 18..start + 20].copy_from_slice(&len.to_be_bytes());
        let csum = fletcher16(&out[start + 2..], 14);
        out[start + 16..start + 18].copy_from_slice(&csum.to_be_bytes());
    }

    fn encode_raw(&self, out: &mut Vec<u8>) {
        self.header.encode_into(out);
        match &self.body {
            LsaBodyV2::Router(r) => {
                out.push(r.flags);
                out.push(0);
                let count = u16::try_from(r.links.len()).unwrap_or(u16::MAX);
                out.extend_from_slice(&count.to_be_bytes());
                for (idx, link) in r.links.iter().enumerate() {
                    let tos = self.tos.get(&idx).map_or(&[][..], Vec::as_slice);
                    out.extend_from_slice(&link.link_id.octets());
                    out.extend_from_slice(&link.link_data.octets());
                    out.push(link.link_type as u8);
                    out.push(u8::try_from(tos.len() / 4).unwrap_or_default());
                    out.extend_from_slice(&link.metric.to_be_bytes());
                    out.extend_from_slice(tos);
                }
            }
            LsaBodyV2::Network(n) => {
                out.extend_from_slice(&n.network_mask.octets());
                for router in &n.attached_routers {
                    out.extend_from_slice(&router.octets());
                }
            }
            LsaBodyV2::Summary(s) => {
                out.extend_from_slice(&s.network_mask.octets());
                let m = s.metric.to_be_bytes();
                out.extend_from_slice(&[0, m[1], m[2], m[3]]);
            }
            LsaBodyV2::AsExternal(e) => {
                out.extend_from_slice(&e.network_mask.octets());
                let m = e.metric.to_be_bytes();
                let flag = if e.external_type2 { 0x80 } else { 0x00 };
                out.extend_from_slice(&[flag, m[1], m[2], m[3]]);
                out.extend_from_slice(&e.forwarding_address.octets());
                out.extend_from_slice(&e.external_route_tag.to_be_bytes());
            }
            LsaBodyV2::Unknown(bytes) => out.extend_from_slice(bytes),
        }
        if matches!(self.body, LsaBodyV2::Summary(_) | LsaBodyV2::AsExternal(_))
            && let Some(tos) = self.tos.get(&0)
        {
            out.extend_from_slice(tos);
        }
    }

    /// Decode an OSPFv2 LSA from `buf`, returning `(lsa, bytes_consumed)`.
    ///
    /// # Errors
    ///
    /// Returns [`WireError`] on truncation, invalid length, checksum failure, or malformed body.
    pub fn decode(buf: &[u8]) -> Result<(Self, usize), WireError> {
        let header = LsaHeaderV2::decode(buf)?;
        let len = usize::from(header.length);
        if len < LsaHeaderV2::LEN || len > buf.len() {
            return Err(WireError::InvalidLsaLength {
                declared: len,
                remaining: buf.len(),
            });
        }
        let lsa_slice = &buf[..len];
        if !verify_fletcher16(&lsa_slice[2..]) {
            let expected = fletcher16(&lsa_slice[2..], 14);
            return Err(WireError::InvalidChecksum {
                kind: "Fletcher-16 LSA",
                expected,
                actual: header.ls_checksum,
            });
        }
        let payload = &lsa_slice[LsaHeaderV2::LEN..];
        let mut tos = std::collections::BTreeMap::new();
        let body = match header.ls_type {
            1 => LsaBodyV2::Router(decode_router_lsa_v2(payload, &mut tos)?),
            2 => LsaBodyV2::Network(decode_network_lsa_v2(payload)?),
            3 | 4 => LsaBodyV2::Summary(decode_summary_lsa_v2(payload)?),
            5 | 7 => LsaBodyV2::AsExternal(decode_as_external_lsa_v2(payload)?),
            _ => LsaBodyV2::Unknown(payload.to_vec()),
        };
        let base = match header.ls_type {
            3 | 4 => 8,
            5 | 7 => 16,
            _ => payload.len(),
        };
        if payload.len() > base {
            tos.insert(0, payload[base..].to_vec());
        }
        Ok((Self { header, body, tos }, len))
    }

    /// Return the next valid LSA sequence number.
    #[must_use]
    pub const fn next_seq(current: i32) -> i32 {
        if current == i32::MAX {
            INITIAL_SEQUENCE_NUMBER
        } else {
            current.wrapping_add(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    type Result = std::result::Result<(), Box<dyn std::error::Error>>;
    #[test]
    fn tos_roundtrip() -> Result {
        let id = Ipv4Addr::from(2);
        let lsa = LsaV2::new(
            0,
            2,
            id,
            id,
            1,
            LsaBodyV2::Router(RouterLsaV2 {
                flags: 0,
                links: vec![RouterLinkV2 {
                    link_id: "10.0.0.0".parse()?,
                    link_type: RouterLinkType::Stub,
                    link_data: "255.255.255.0".parse()?,
                    metric: 10,
                }],
            }),
        );
        let mut bytes = vec![];
        lsa.encode_into(&mut bytes);
        bytes[33] = 1;
        bytes.extend([8, 0, 0, 23]);
        bytes[18..20].copy_from_slice(&40u16.to_be_bytes());
        let sum = crate::checksum::fletcher16(&bytes[2..], 14);
        bytes[16..18].copy_from_slice(&sum.to_be_bytes());
        let mut copy = vec![];
        LsaV2::decode(&bytes)?.0.encode_into(&mut copy);
        assert_eq!(copy, bytes);
        Ok(())
    }
}
