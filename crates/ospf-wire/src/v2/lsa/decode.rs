//! Type-specific LSA body decoders.
use super::{
    AsExternalLsaV2, Ipv4Addr, NetworkLsaV2, RouterLinkType, RouterLinkV2, RouterLsaV2,
    SummaryLsaV2, WireError,
};
pub(super) fn decode_router_lsa_v2(
    buf: &[u8],
    tos: &mut std::collections::BTreeMap<usize, Vec<u8>>,
) -> Result<RouterLsaV2, WireError> {
    if buf.len() < 4 {
        return Err(WireError::Truncated {
            context: "Router-LSA header",
            needed: 4,
            actual: buf.len(),
        });
    }
    let flags = buf[0];
    let num_links = usize::from(u16::from_be_bytes([buf[2], buf[3]]));
    let mut offset = 4;
    let mut links = Vec::with_capacity(num_links.min(buf.len() / 12));
    for idx in 0..num_links {
        if offset + 12 > buf.len() {
            return Err(WireError::Truncated {
                context: "Router-LSA link",
                needed: offset + 12,
                actual: buf.len(),
            });
        }
        let link_id = Ipv4Addr::new(
            buf[offset],
            buf[offset + 1],
            buf[offset + 2],
            buf[offset + 3],
        );
        let link_data = Ipv4Addr::new(
            buf[offset + 4],
            buf[offset + 5],
            buf[offset + 6],
            buf[offset + 7],
        );
        let link_type = RouterLinkType::try_from(buf[offset + 8])?;
        let tos_count = usize::from(buf[offset + 9]);
        let metric = u16::from_be_bytes([buf[offset + 10], buf[offset + 11]]);
        offset += 12;
        let tos_bytes = tos_count.saturating_mul(4);
        if offset + tos_bytes > buf.len() {
            return Err(WireError::Truncated {
                context: "Router-LSA TOS entries",
                needed: offset + tos_bytes,
                actual: buf.len(),
            });
        }
        if tos_bytes != 0 {
            tos.insert(idx, buf[offset..offset + tos_bytes].to_vec());
        }
        offset += tos_bytes;
        links.push(RouterLinkV2 {
            link_id,
            link_data,
            link_type,
            metric,
        });
    }
    Ok(RouterLsaV2 { flags, links })
}

pub(super) fn decode_network_lsa_v2(buf: &[u8]) -> Result<NetworkLsaV2, WireError> {
    if buf.len() < 4 {
        return Err(WireError::Truncated {
            context: "Network-LSA",
            needed: 4,
            actual: buf.len(),
        });
    }
    let network_mask = Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]);
    let mut attached_routers = Vec::new();
    for chunk in buf[4..].chunks_exact(4) {
        attached_routers.push(Ipv4Addr::new(chunk[0], chunk[1], chunk[2], chunk[3]));
    }
    Ok(NetworkLsaV2 {
        network_mask,
        attached_routers,
    })
}

pub(super) fn decode_summary_lsa_v2(buf: &[u8]) -> Result<SummaryLsaV2, WireError> {
    if buf.len() < 8 {
        return Err(WireError::Truncated {
            context: "Summary-LSA",
            needed: 8,
            actual: buf.len(),
        });
    }
    let network_mask = Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]);
    let metric = u32::from_be_bytes([0, buf[5], buf[6], buf[7]]);
    Ok(SummaryLsaV2 {
        network_mask,
        metric,
    })
}

pub(super) fn decode_as_external_lsa_v2(buf: &[u8]) -> Result<AsExternalLsaV2, WireError> {
    if buf.len() < 16 {
        return Err(WireError::Truncated {
            context: "AS-External-LSA",
            needed: 16,
            actual: buf.len(),
        });
    }
    let network_mask = Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]);
    let external_type2 = (buf[4] & 0x80) != 0;
    let metric = u32::from_be_bytes([0, buf[5], buf[6], buf[7]]);
    let forwarding_address = Ipv4Addr::new(buf[8], buf[9], buf[10], buf[11]);
    let external_route_tag = u32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]]);
    Ok(AsExternalLsaV2 {
        network_mask,
        external_type2,
        metric,
        forwarding_address,
        external_route_tag,
    })
}
