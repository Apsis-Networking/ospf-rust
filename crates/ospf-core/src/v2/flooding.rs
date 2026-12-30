//! RFC 2328 §13 Reliable flooding, retransmission list management, and `LSAck` handling.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use ospf_wire::v2::{LsaHeaderV2, LsaV2, OspfV2Body, OspfV2Header, OspfV2Packet};
use ospf_wire::{ALL_DR_ROUTERS_V4, LS_TYPE_AS_EXTERNAL, MAX_AGE, encode_authenticated};

use crate::events::OspfAction;
use crate::types::{AreaType, EngineConfig, InterfaceState, NeighborState, NetworkType};
use crate::v2::interface::InterfaceRuntime;
use crate::v2::lsdb::LsdbV2;
use crate::v2::neighbor::NeighborV2;
use crate::v2::virtual_link::VirtualLinkRuntime;

/// Outcome of processing an incoming LSU packet (RFC 2328 §13).
#[derive(Debug, Default)]
pub struct LsuOutcome {
    /// LSAs newly installed into LSDB that must be flooded onward.
    pub to_flood: Vec<(Option<Ipv4Addr>, LsaV2)>,
    /// LSA headers to acknowledge immediately (direct `LSAck`).
    pub direct_acks: Vec<LsaHeaderV2>,
    /// Self-originated LSAs received with a newer sequence number that need re-origination/flush.
    pub self_conflicts: Vec<(Option<Ipv4Addr>, LsaV2)>,
    /// Current instances to return directly to the sender.
    pub newer_copies: Vec<LsaV2>,
    /// True if LSDB content changed (triggers SPF).
    pub lsdb_changed: bool,
}

/// Process a batch of received LSAs from `(iface, peer_rid)` according to RFC 2328 §13.
#[allow(clippy::too_many_arguments)]
pub fn process_received_lsas(
    self_router_id: Ipv4Addr,
    area_id: Ipv4Addr,
    is_stub: bool,
    iface_name: &str,
    peer_rid: Ipv4Addr,
    lsas: Vec<LsaV2>,
    now_ms: u64,
    lsdb: &mut LsdbV2,
    neighbors: &mut BTreeMap<(String, Ipv4Addr), NeighborV2>,
) -> LsuOutcome {
    let mut out = LsuOutcome::default();
    let nbr_key = (iface_name.to_string(), peer_rid);

    for lsa in lsas {
        // RFC 2328 §13 step 3: Ignore Type-5 LSAs received in a stub area.
        if lsa.header.ls_type == LS_TYPE_AS_EXTERNAL && is_stub {
            continue;
        }
        let key = lsa.header.key();
        if neighbors
            .get(&nbr_key)
            .and_then(|n| n.ls_request_list.get(&key))
            .is_some_and(|wanted| lsa.header.cmp_freshness(wanted) == Ordering::Less)
        {
            continue;
        }
        let scope_area = if key.ls_type == LS_TYPE_AS_EXTERNAL {
            None
        } else {
            Some(area_id)
        };

        let existing = lsdb.get(area_id, &key).map(|e| e.lsa.header);
        if existing.is_none()
            && lsdb.as_external.len() + lsdb.areas.values().map(BTreeMap::len).sum::<usize>()
                >= crate::limits::LSAS
        {
            continue;
        }

        // RFC 2328 §13 step 4: MaxAge LSA not in LSDB and no neighbor in Exchange/Loading -> direct ack & discard.
        if lsa.header.is_max_age() && existing.is_none() {
            let any_exch = neighbors
                .values()
                .any(|n| matches!(n.state, NeighborState::Exchange | NeighborState::Loading));
            if !any_exch {
                out.direct_acks.push(lsa.header);
                continue;
            }
        }

        let freshness = existing.map_or(Ordering::Greater, |ex| lsa.header.cmp_freshness(&ex));

        match freshness {
            Ordering::Greater => {
                // RFC 2328 §13 step 5: Check MinLSArrival (1s) for non-self LSAs.
                if existing.is_some()
                    && lsa.header.advertising_router != self_router_id
                    && lsdb.within_min_ls_arrival(area_id, &key, now_ms)
                {
                    continue;
                }

                // RFC 2328 §13.4: Received newer instance of a self-originated LSA.
                if lsa.header.advertising_router == self_router_id {
                    out.direct_acks.push(lsa.header);
                    out.self_conflicts.push((scope_area, lsa));
                    continue;
                }

                lsdb.install(area_id, lsa.clone(), now_ms);
                out.direct_acks.push(lsa.header);
                out.to_flood.push((scope_area, lsa));
                out.lsdb_changed = true;

                // Scoped flooding replaces pending copies for other eligible
                // neighbors. Only the sender is excluded from that pass.
                if let Some(nbr) = neighbors.get_mut(&nbr_key) {
                    nbr.ls_rxmt_list.remove(&key);
                    nbr.ls_request_list.remove(&key);
                }
            }
            Ordering::Equal => {
                // RFC 2328 §13 step 7: Implied acknowledgment if on sender's rxmt list.
                let implied_ack = neighbors.get_mut(&nbr_key).is_some_and(|nbr| {
                    nbr.ls_request_list.remove(&key);
                    nbr.ls_rxmt_list.remove(&key).is_some()
                });
                if !implied_ack {
                    out.direct_acks.push(lsa.header);
                }
            }
            Ordering::Less => {
                if let Some(current) = lsdb.get(area_id, &key)
                    && !(current.lsa.header.is_max_age()
                        && current.lsa.header.ls_sequence_number == i32::MAX)
                    && !lsdb.within_min_ls_arrival(area_id, &key, now_ms)
                {
                    out.newer_copies.push(current.lsa.clone());
                }
                if let Some(nbr) = neighbors.get_mut(&nbr_key) {
                    nbr.ls_request_list.remove(&key);
                }
            }
        }
    }

    out
}

/// Flood LSAs respecting area/AS scope, stub-area filtering, `InfTransDelay`, and
/// per-neighbor `ls_rxmt_list` tracking (RFC 2328 §13.3).
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub fn flood_scoped(
    config: &EngineConfig,
    scope_area: Option<Ipv4Addr>,
    lsas: &[LsaV2],
    exclude: Option<(&str, Ipv4Addr)>,
    now_ms: u64,
    ifaces: &mut BTreeMap<String, InterfaceRuntime>,
    vlinks: &mut [VirtualLinkRuntime],
    neighbors: &mut BTreeMap<(String, Ipv4Addr), NeighborV2>,
    actions: &mut Vec<OspfAction>,
) {
    if lsas.is_empty() {
        return;
    }

    // Group eligible neighbors by outgoing interface (physical or virtual).
    let mut per_iface: BTreeMap<String, Vec<Ipv4Addr>> = BTreeMap::new();
    for ((iface_name, rid), nbr) in neighbors.iter() {
        if nbr.state < NeighborState::Exchange {
            continue;
        }
        if exclude.is_some_and(|(ex_if, ex_rid)| ex_if == iface_name && ex_rid == *rid) {
            continue;
        }
        let area_id = if let Some(iface) = config.interfaces.iter().find(|i| &i.name == iface_name)
        {
            iface.area
        } else if vlinks.iter().any(|vl| &vl.iface_name == iface_name) {
            Ipv4Addr::UNSPECIFIED
        } else {
            continue;
        };
        match scope_area {
            Some(aid) if area_id != aid => continue,
            None if is_stub_area(config, area_id) => continue,
            _ => {}
        }
        per_iface.entry(iface_name.clone()).or_default().push(*rid);
    }

    for (iface_name, rids) in per_iface {
        if let Some(iface) = config.interfaces.iter().find(|i| i.name == iface_name) {
            let rxmt_ms = u64::from(iface.retransmit_interval).max(1) * 1000;
            let aged_lsas = age_for_transmit(lsas, iface.transmit_delay);

            let mut dsts = Vec::new();
            for rid in rids {
                if let Some(nbr) = neighbors.get_mut(&(iface_name.clone(), rid)) {
                    for lsa in &aged_lsas {
                        nbr.ls_rxmt_list.insert(
                            lsa.header.key(),
                            (lsa.clone(), now_ms.saturating_add(rxmt_ms)),
                        );
                    }
                    dsts.push(nbr.src_ip);
                }
            }

            let rt = ifaces.entry(iface_name.clone()).or_default();
            if iface.network_type == NetworkType::Broadcast && rt.state == InterfaceState::DrOther {
                dsts = vec![ALL_DR_ROUTERS_V4];
            }
            let auth = iface.auth.to_wire();
            for batch in super::transmit::batches(iface, &aged_lsas) {
                let pkt = OspfV2Packet {
                    header: super::v2_header(config.router_id, iface.area),
                    body: OspfV2Body::Lsu(batch.to_vec()),
                };
                for &dst in &dsts {
                    actions.push(OspfAction::SendV2 {
                        ttl: 1,
                        iface: iface_name.clone(),
                        dst,
                        bytes: encode_authenticated(&pkt, &auth, rt.next_crypto_seq()),
                    });
                }
            }
        } else if let Some(vl) = vlinks.iter_mut().find(|vl| vl.iface_name == iface_name)
            && let (Some(phys_iface), Some(dst)) = (vl.local_iface.clone(), vl.peer_ip)
        {
            let rxmt_ms = u64::from(vl.config.retransmit_interval).max(1) * 1000;
            let aged_lsas = age_for_transmit(lsas, vl.config.transmit_delay);
            for rid in rids {
                if let Some(nbr) = neighbors.get_mut(&(iface_name.clone(), rid)) {
                    for lsa in &aged_lsas {
                        nbr.ls_rxmt_list.insert(
                            lsa.header.key(),
                            (lsa.clone(), now_ms.saturating_add(rxmt_ms)),
                        );
                    }
                }
            }
            let mut iface = vl.as_interface_config();
            if let Some(physical) = config.interfaces.iter().find(|i| i.name == phys_iface) {
                iface.mtu = physical.mtu;
            }
            for batch in super::transmit::batches(&iface, &aged_lsas) {
                let pkt = OspfV2Packet {
                    header: OspfV2Header {
                        router_id: config.router_id,
                        area_id: Ipv4Addr::UNSPECIFIED,
                        au_type: 0,
                        authentication: [0; 8],
                    },
                    body: OspfV2Body::Lsu(batch.to_vec()),
                };
                let seq = vl.crypto_seq;
                vl.crypto_seq = vl.crypto_seq.wrapping_add(1);
                actions.push(OspfAction::SendV2 {
                    ttl: u8::MAX,
                    iface: phys_iface.clone(),
                    dst,
                    bytes: encode_authenticated(&pkt, &vl.config.auth.to_wire(), seq),
                });
            }
        }
    }
}

pub(super) fn age_for_transmit(lsas: &[LsaV2], transmit_delay: u16) -> Vec<LsaV2> {
    lsas.iter()
        .map(|l| {
            let mut cloned = l.clone();
            cloned.header.ls_age = cloned
                .header
                .ls_age
                .saturating_add(transmit_delay)
                .min(MAX_AGE);
            cloned
        })
        .collect()
}

/// Whether this area excludes AS-scoped LSAs.
#[must_use]
pub fn is_stub_area(config: &EngineConfig, area_id: Ipv4Addr) -> bool {
    config
        .areas
        .iter()
        .find(|a| a.id == area_id)
        .is_some_and(|a| a.area_type != AreaType::Normal)
}
