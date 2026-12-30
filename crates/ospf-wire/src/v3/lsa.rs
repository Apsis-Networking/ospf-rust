//! LSA bodies and Fletcher checksum framing.
use super::routing::{MASK, routing_body};
use super::{
    ExternalV3, Ipv4Addr, Ipv6Addr, LSA_V3_INTER_PREFIX, LSA_V3_INTER_ROUTER, LSA_V3_NSSA,
    LsaHeaderV3, OspfV3Prefix, WireError,
};
use crate::checksum::{fletcher16, verify_fletcher16};
use crate::v2::RouterLinkType;
/// OSPFv3 LSA type constants (RFC 5340 §A.4).
pub const LSA_V3_ROUTER: u16 = 0x2001;
/// OSPFv3 Network-LSA type.
pub const LSA_V3_NETWORK: u16 = 0x2002;
/// OSPFv3 Link-LSA type (link-local scope).
pub const LSA_V3_LINK: u16 = 0x0008;
/// OSPFv3 Intra-Area-Prefix-LSA type.
pub const LSA_V3_INTRA_AREA_PREFIX: u16 = 0x2009;
/// OSPFv3 AS-External-LSA type.
pub const LSA_V3_AS_EXTERNAL: u16 = 0x4005;

/// Interface entry inside an OSPFv3 Router-LSA (RFC 5340 §A.4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouterLinkV3 {
    /// Link type (1=P2P, 2=Transit, 4=Virtual).
    pub link_type: RouterLinkType,
    /// Interface metric.
    pub metric: u16,
    /// Local interface ID.
    pub interface_id: u32,
    /// Neighbor interface ID.
    pub neighbor_interface_id: u32,
    /// Neighbor Router ID.
    pub neighbor_router_id: Ipv4Addr,
}

/// OSPFv3 Router-LSA body (0x2001).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouterLsaV3 {
    /// Router-LSA flags.
    pub flags: u8,
    /// 24-bit options.
    pub options: u32,
    /// Interface descriptors.
    pub links: Vec<RouterLinkV3>,
}

/// OSPFv3 Link-LSA body (0x0008).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkLsaV3 {
    /// Router priority on this link.
    pub router_priority: u8,
    /// 24-bit options.
    pub options: u32,
    /// Router's link-local IPv6 address on this interface.
    pub link_local_address: Ipv6Addr,
    /// Prefixes configured on this link.
    pub prefixes: Vec<OspfV3Prefix>,
}

/// OSPFv3 Intra-Area-Prefix-LSA body (0x2009).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntraAreaPrefixLsaV3 {
    /// Referenced LS Type (e.g. `0x2001` Router-LSA).
    pub ref_ls_type: u16,
    /// Referenced Link State ID.
    pub ref_link_state_id: u32,
    /// Referenced Advertising Router.
    pub ref_advertising_router: Ipv4Addr,
    /// Advertised IPv6 prefixes.
    pub prefixes: Vec<OspfV3Prefix>,
}

/// OSPFv3 LSA body variants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LsaBodyV3 {
    /// Broadcast transit network.
    Network {
        /// Network options.
        options: u32,
        /// Attached router IDs.
        routers: Vec<Ipv4Addr>,
    },
    /// Network summary.
    InterPrefix {
        /// Destination.
        prefix: OspfV3Prefix,
        /// Cost to prefix.
        metric: u32,
    },
    /// ASBR summary.
    InterRouter {
        /// Destination router.
        router: Ipv4Addr,
        /// Destination options.
        options: u32,
        /// Internal cost.
        metric: u32,
    },
    /// AS-wide external.
    External(ExternalV3),
    /// NSSA-local external.
    Nssa(ExternalV3),
    /// Router-LSA (`0x2001`).
    Router(RouterLsaV3),
    /// Link-LSA (`0x0008`).
    Link(LinkLsaV3),
    /// Intra-Area-Prefix-LSA (`0x2009`).
    IntraAreaPrefix(IntraAreaPrefixLsaV3),
    /// Unparsed/other LSA preserved verbatim.
    Unknown(Vec<u8>),
}

/// Complete OSPFv3 LSA.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LsaV3 {
    /// 20-byte header.
    pub header: LsaHeaderV3,
    /// Typed body.
    pub body: LsaBodyV3,
}

impl LsaV3 {
    /// Create and finalize an OSPFv3 LSA with valid length and Fletcher-16 checksum.
    #[must_use]
    pub fn new(
        ls_age: u16,
        link_state_id: u32,
        advertising_router: Ipv4Addr,
        ls_sequence_number: i32,
        body: LsaBodyV3,
    ) -> Self {
        let ls_type = match &body {
            LsaBodyV3::Router(_) => LSA_V3_ROUTER,
            LsaBodyV3::Link(_) => LSA_V3_LINK,
            LsaBodyV3::IntraAreaPrefix(_) => LSA_V3_INTRA_AREA_PREFIX,
            LsaBodyV3::Network { .. } => LSA_V3_NETWORK,
            LsaBodyV3::InterPrefix { .. } => LSA_V3_INTER_PREFIX,
            LsaBodyV3::InterRouter { .. } => LSA_V3_INTER_ROUTER,
            LsaBodyV3::External(_) => LSA_V3_AS_EXTERNAL,
            LsaBodyV3::Nssa(_) => LSA_V3_NSSA,
            LsaBodyV3::Unknown(_) => 0,
        };
        let mut lsa = Self {
            header: LsaHeaderV3 {
                ls_age,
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

    /// Recompute `length` and Fletcher-16 checksum.
    pub fn finalize(&mut self) {
        let mut buf = Vec::new();
        self.encode_raw(&mut buf);
        let len = u16::try_from(buf.len()).unwrap_or(u16::MAX);
        self.header.length = len;
        buf[18..20].copy_from_slice(&len.to_be_bytes());
        self.header.ls_checksum = fletcher16(&buf[2..], 14);
    }

    /// Encode this LSA into `out`.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        let start = out.len();
        self.encode_raw(out);
        let len = u16::try_from(out.len() - start).unwrap_or(u16::MAX);
        out[start + 18..start + 20].copy_from_slice(&len.to_be_bytes());
        let csum = fletcher16(&out[start + 2..], 14);
        out[start + 16..start + 18].copy_from_slice(&csum.to_be_bytes());
    }

    fn encode_raw(&self, out: &mut Vec<u8>) {
        self.header.encode_into(out);
        match &self.body {
            LsaBodyV3::Router(r) => {
                let opt = r.options.to_be_bytes();
                out.extend_from_slice(&[r.flags, opt[1], opt[2], opt[3]]);
                for link in &r.links {
                    out.push(link.link_type as u8);
                    out.push(0);
                    out.extend_from_slice(&link.metric.to_be_bytes());
                    out.extend_from_slice(&link.interface_id.to_be_bytes());
                    out.extend_from_slice(&link.neighbor_interface_id.to_be_bytes());
                    out.extend_from_slice(&link.neighbor_router_id.octets());
                }
            }
            LsaBodyV3::Link(l) => {
                let opt = l.options.to_be_bytes();
                out.extend_from_slice(&[l.router_priority, opt[1], opt[2], opt[3]]);
                out.extend_from_slice(&l.link_local_address.octets());
                let count = u32::try_from(l.prefixes.len()).unwrap_or(u32::MAX);
                out.extend_from_slice(&count.to_be_bytes());
                for p in &l.prefixes {
                    p.encode_into(out);
                }
            }
            LsaBodyV3::IntraAreaPrefix(p) => {
                let count = u16::try_from(p.prefixes.len()).unwrap_or(u16::MAX);
                out.extend_from_slice(&count.to_be_bytes());
                out.extend_from_slice(&p.ref_ls_type.to_be_bytes());
                out.extend_from_slice(&p.ref_link_state_id.to_be_bytes());
                out.extend_from_slice(&p.ref_advertising_router.octets());
                for prefix in &p.prefixes {
                    prefix.encode_into(out);
                }
            }
            LsaBodyV3::Network { options, routers } => {
                out.extend((options & MASK).to_be_bytes());
                for r in routers {
                    out.extend(r.octets());
                }
            }
            LsaBodyV3::InterPrefix { prefix, metric } => {
                out.extend((metric & MASK).to_be_bytes());
                OspfV3Prefix {
                    metric: 0,
                    ..*prefix
                }
                .encode_into(out);
            }
            LsaBodyV3::InterRouter {
                options,
                router,
                metric,
            } => {
                out.extend((options & MASK).to_be_bytes());
                out.extend((metric & MASK).to_be_bytes());
                out.extend(router.octets());
            }
            LsaBodyV3::External(e) | LsaBodyV3::Nssa(e) => e.encode(out),
            LsaBodyV3::Unknown(bytes) => out.extend_from_slice(bytes),
        }
    }

    /// Decode an OSPFv3 LSA from `buf`.
    ///
    /// # Errors
    ///
    /// Returns [`WireError`] on truncation, invalid length, or checksum mismatch.
    pub fn decode(buf: &[u8]) -> Result<(Self, usize), WireError> {
        let header = LsaHeaderV3::decode(buf)?;
        let len = usize::from(header.length);
        if len < LsaHeaderV3::LEN || len > buf.len() {
            return Err(WireError::InvalidLsaLength {
                declared: len,
                remaining: buf.len(),
            });
        }
        let slice = &buf[..len];
        if !verify_fletcher16(&slice[2..]) {
            let expected = fletcher16(&slice[2..], 14);
            return Err(WireError::InvalidChecksum {
                kind: "Fletcher-16 LSA",
                expected,
                actual: header.ls_checksum,
            });
        }
        let payload = &slice[LsaHeaderV3::LEN..];
        let body = match header.ls_type {
            LSA_V3_ROUTER => LsaBodyV3::Router(decode_router_v3(payload)?),
            LSA_V3_LINK => LsaBodyV3::Link(decode_link_v3(payload)?),
            LSA_V3_INTRA_AREA_PREFIX => {
                LsaBodyV3::IntraAreaPrefix(decode_intra_area_prefix_v3(payload)?)
            }
            LSA_V3_NETWORK | LSA_V3_INTER_PREFIX | LSA_V3_INTER_ROUTER | LSA_V3_NSSA
            | LSA_V3_AS_EXTERNAL => routing_body(header.ls_type, payload)?,
            _ => LsaBodyV3::Unknown(payload.to_vec()),
        };
        Ok((Self { header, body }, len))
    }
}

fn decode_router_v3(buf: &[u8]) -> Result<RouterLsaV3, WireError> {
    if buf.len() < 4 {
        return Err(WireError::Truncated {
            context: "OSPFv3 Router-LSA",
            needed: 4,
            actual: buf.len(),
        });
    }
    let flags = buf[0];
    let options = u32::from_be_bytes([0, buf[1], buf[2], buf[3]]);
    let mut links = Vec::new();
    for chunk in buf[4..].chunks_exact(16) {
        links.push(RouterLinkV3 {
            link_type: RouterLinkType::try_from(chunk[0])?,
            metric: u16::from_be_bytes([chunk[2], chunk[3]]),
            interface_id: u32::from_be_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]),
            neighbor_interface_id: u32::from_be_bytes([chunk[8], chunk[9], chunk[10], chunk[11]]),
            neighbor_router_id: Ipv4Addr::new(chunk[12], chunk[13], chunk[14], chunk[15]),
        });
    }
    Ok(RouterLsaV3 {
        flags,
        options,
        links,
    })
}

fn decode_link_v3(buf: &[u8]) -> Result<LinkLsaV3, WireError> {
    if buf.len() < 24 {
        return Err(WireError::Truncated {
            context: "OSPFv3 Link-LSA",
            needed: 24,
            actual: buf.len(),
        });
    }
    let router_priority = buf[0];
    let options = u32::from_be_bytes([0, buf[1], buf[2], buf[3]]);
    let mut addr = [0u8; 16];
    addr.copy_from_slice(&buf[4..20]);
    let count =
        usize::try_from(u32::from_be_bytes([buf[20], buf[21], buf[22], buf[23]])).unwrap_or(0);
    let mut offset = 24;
    let mut prefixes = Vec::with_capacity(count.min(buf.len() / 4));
    for _ in 0..count {
        let (p, used) = OspfV3Prefix::decode(&buf[offset..])?;
        prefixes.push(p);
        offset += used;
    }
    Ok(LinkLsaV3 {
        router_priority,
        options,
        link_local_address: Ipv6Addr::from(addr),
        prefixes,
    })
}

fn decode_intra_area_prefix_v3(buf: &[u8]) -> Result<IntraAreaPrefixLsaV3, WireError> {
    if buf.len() < 12 {
        return Err(WireError::Truncated {
            context: "OSPFv3 Intra-Area-Prefix-LSA",
            needed: 12,
            actual: buf.len(),
        });
    }
    let count = usize::from(u16::from_be_bytes([buf[0], buf[1]]));
    let ref_ls_type = u16::from_be_bytes([buf[2], buf[3]]);
    let ref_link_state_id = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    let ref_advertising_router = Ipv4Addr::new(buf[8], buf[9], buf[10], buf[11]);
    let mut offset = 12;
    let mut prefixes = Vec::with_capacity(count.min(buf.len() / 4));
    for _ in 0..count {
        let (p, used) = OspfV3Prefix::decode(&buf[offset..])?;
        prefixes.push(p);
        offset += used;
    }
    Ok(IntraAreaPrefixLsaV3 {
        ref_ls_type,
        ref_link_state_id,
        ref_advertising_router,
        prefixes,
    })
}
