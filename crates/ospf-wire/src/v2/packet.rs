//! Packet framing and message codecs.
use super::{
    DbdFlags, DbdV2, HelloV2, Ipv4Addr, LsaHeaderV2, LsaV2, LsrEntry, OspfV2Body, OspfV2Header,
    OspfV2Packet, PacketType, WireError, ospfv2_checksum,
};
impl OspfV2Packet {
    /// Encode this OSPFv2 packet into wire bytes, populating length and checksum.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        self.encode_inner(false)
    }

    /// Encode this OSPFv2 packet, optionally leaving the header checksum zeroed
    /// (used for RFC 2328 Appendix D cryptographic authentication).
    #[must_use]
    pub(crate) fn encode_inner(&self, zero_checksum: bool) -> Vec<u8> {
        let mut out = Vec::with_capacity(64);
        let ptype = match &self.body {
            OspfV2Body::Hello(_) => PacketType::Hello,
            OspfV2Body::Dbd(_) => PacketType::DatabaseDescription,
            OspfV2Body::Lsr(_) => PacketType::LinkStateRequest,
            OspfV2Body::Lsu(_) => PacketType::LinkStateUpdate,
            OspfV2Body::LsAck(_) => PacketType::LinkStateAck,
        };
        out.push(2); // version
        out.push(ptype as u8);
        out.extend_from_slice(&0u16.to_be_bytes()); // length placeholder
        out.extend_from_slice(&self.header.router_id.octets());
        out.extend_from_slice(&self.header.area_id.octets());
        out.extend_from_slice(&0u16.to_be_bytes()); // checksum placeholder
        out.extend_from_slice(&self.header.au_type.to_be_bytes());
        out.extend_from_slice(&self.header.authentication);

        match &self.body {
            OspfV2Body::Hello(h) => {
                out.extend_from_slice(&h.network_mask.octets());
                out.extend_from_slice(&h.hello_interval.to_be_bytes());
                out.push(h.options);
                out.push(h.router_priority);
                out.extend_from_slice(&h.dead_interval.to_be_bytes());
                out.extend_from_slice(&h.designated_router.octets());
                out.extend_from_slice(&h.backup_designated_router.octets());
                for nbr in &h.neighbors {
                    out.extend_from_slice(&nbr.octets());
                }
            }
            OspfV2Body::Dbd(d) => {
                out.extend_from_slice(&d.interface_mtu.to_be_bytes());
                out.push(d.options);
                out.push(d.flags.to_byte());
                out.extend_from_slice(&d.dd_seq_number.to_be_bytes());
                for hdr in &d.lsa_headers {
                    hdr.encode_into(&mut out);
                }
            }
            OspfV2Body::Lsr(entries) => {
                for e in entries {
                    out.extend_from_slice(&e.ls_type.to_be_bytes());
                    out.extend_from_slice(&e.link_state_id.octets());
                    out.extend_from_slice(&e.advertising_router.octets());
                }
            }
            OspfV2Body::Lsu(lsas) => {
                let count = u32::try_from(lsas.len()).unwrap_or(u32::MAX);
                out.extend_from_slice(&count.to_be_bytes());
                for lsa in lsas {
                    lsa.encode_into(&mut out);
                }
            }
            OspfV2Body::LsAck(headers) => {
                for hdr in headers {
                    hdr.encode_into(&mut out);
                }
            }
        }

        let total_len = u16::try_from(out.len()).unwrap_or(u16::MAX);
        out[2..4].copy_from_slice(&total_len.to_be_bytes());
        if !zero_checksum {
            let csum = ospfv2_checksum(&out);
            out[12..14].copy_from_slice(&csum.to_be_bytes());
        }
        out
    }

    /// Decode and validate an OSPFv2 packet from raw bytes.
    ///
    /// # Errors
    ///
    /// Returns [`WireError`] on truncation, version mismatch, bad checksum, or malformed payload.
    pub fn decode(buf: &[u8]) -> Result<Self, WireError> {
        Self::decode_inner(buf, true)
    }

    /// Decode an OSPFv2 packet with optional header checksum verification.
    ///
    /// # Errors
    ///
    /// Returns [`WireError`] on truncation, version mismatch, bad checksum, or malformed payload.
    pub(crate) fn decode_inner(buf: &[u8], verify_checksum: bool) -> Result<Self, WireError> {
        if buf.len() < 24 {
            return Err(WireError::Truncated {
                context: "OSPFv2 header",
                needed: 24,
                actual: buf.len(),
            });
        }
        if buf[0] != 2 {
            return Err(WireError::InvalidVersion {
                expected: 2,
                actual: buf[0],
            });
        }
        let ptype = PacketType::try_from(buf[1])?;
        let declared = usize::from(u16::from_be_bytes([buf[2], buf[3]]));
        if declared < 24 || declared > buf.len() {
            return Err(WireError::InvalidLength {
                declared,
                actual: buf.len(),
            });
        }
        let pkt = &buf[..declared];
        if verify_checksum {
            let actual_csum = u16::from_be_bytes([pkt[12], pkt[13]]);
            let expected_csum = ospfv2_checksum(pkt);
            if actual_csum != expected_csum {
                return Err(WireError::InvalidChecksum {
                    kind: "OSPFv2",
                    expected: expected_csum,
                    actual: actual_csum,
                });
            }
        }

        let mut authentication = [0u8; 8];
        authentication.copy_from_slice(&pkt[16..24]);
        let header = OspfV2Header {
            router_id: Ipv4Addr::new(pkt[4], pkt[5], pkt[6], pkt[7]),
            area_id: Ipv4Addr::new(pkt[8], pkt[9], pkt[10], pkt[11]),
            au_type: u16::from_be_bytes([pkt[14], pkt[15]]),
            authentication,
        };
        let payload = &pkt[24..];
        let body = match ptype {
            PacketType::Hello => OspfV2Body::Hello(decode_hello_v2(payload)?),
            PacketType::DatabaseDescription => OspfV2Body::Dbd(decode_dbd_v2(payload)?),
            PacketType::LinkStateRequest => OspfV2Body::Lsr(decode_lsr_v2(payload)),
            PacketType::LinkStateUpdate => OspfV2Body::Lsu(decode_lsu_v2(payload)?),
            PacketType::LinkStateAck => OspfV2Body::LsAck(decode_lsack_v2(payload)?),
        };
        Ok(Self { header, body })
    }
}

fn decode_hello_v2(buf: &[u8]) -> Result<HelloV2, WireError> {
    if buf.len() < 20 {
        return Err(WireError::Truncated {
            context: "OSPFv2 Hello",
            needed: 20,
            actual: buf.len(),
        });
    }
    let mut neighbors = Vec::new();
    for chunk in buf[20..].chunks_exact(4) {
        neighbors.push(Ipv4Addr::new(chunk[0], chunk[1], chunk[2], chunk[3]));
    }
    Ok(HelloV2 {
        network_mask: Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]),
        hello_interval: u16::from_be_bytes([buf[4], buf[5]]),
        options: buf[6],
        router_priority: buf[7],
        dead_interval: u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]),
        designated_router: Ipv4Addr::new(buf[12], buf[13], buf[14], buf[15]),
        backup_designated_router: Ipv4Addr::new(buf[16], buf[17], buf[18], buf[19]),
        neighbors,
    })
}

fn decode_dbd_v2(buf: &[u8]) -> Result<DbdV2, WireError> {
    if buf.len() < 8 {
        return Err(WireError::Truncated {
            context: "OSPFv2 DBD",
            needed: 8,
            actual: buf.len(),
        });
    }
    let mut lsa_headers = Vec::new();
    let mut offset = 8;
    while offset + LsaHeaderV2::LEN <= buf.len() {
        lsa_headers.push(LsaHeaderV2::decode(&buf[offset..])?);
        offset += LsaHeaderV2::LEN;
    }
    Ok(DbdV2 {
        interface_mtu: u16::from_be_bytes([buf[0], buf[1]]),
        options: buf[2],
        flags: DbdFlags::from_byte(buf[3]),
        dd_seq_number: u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]),
        lsa_headers,
    })
}

fn decode_lsr_v2(buf: &[u8]) -> Vec<LsrEntry> {
    let mut entries = Vec::new();
    for chunk in buf.chunks_exact(12) {
        entries.push(LsrEntry {
            ls_type: u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]),
            link_state_id: Ipv4Addr::new(chunk[4], chunk[5], chunk[6], chunk[7]),
            advertising_router: Ipv4Addr::new(chunk[8], chunk[9], chunk[10], chunk[11]),
        });
    }
    entries
}

fn decode_lsu_v2(buf: &[u8]) -> Result<Vec<LsaV2>, WireError> {
    if buf.len() < 4 {
        return Err(WireError::Truncated {
            context: "OSPFv2 LSU count",
            needed: 4,
            actual: buf.len(),
        });
    }
    let count = usize::try_from(u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]])).unwrap_or(0);
    let mut offset = 4;
    let mut lsas = Vec::with_capacity(count.min(buf.len() / LsaHeaderV2::LEN));
    for _ in 0..count {
        let (lsa, consumed) = LsaV2::decode(&buf[offset..])?;
        lsas.push(lsa);
        offset += consumed;
    }
    Ok(lsas)
}

fn decode_lsack_v2(buf: &[u8]) -> Result<Vec<LsaHeaderV2>, WireError> {
    let mut headers = Vec::new();
    let mut offset = 0;
    while offset + LsaHeaderV2::LEN <= buf.len() {
        headers.push(LsaHeaderV2::decode(&buf[offset..])?);
        offset += LsaHeaderV2::LEN;
    }
    Ok(headers)
}
