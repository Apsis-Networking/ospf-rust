//! Flooding to adjacent neighbors.
use super::{
    EngineConfig, Ipv4Addr, LsaV3, NeighborState, OspfAction, OspfV3Body, OspfV3Packet, V3Engine,
    v3_header,
};
impl V3Engine {
    pub(super) fn flood(
        &self,
        config: &EngineConfig,
        lsas: &[LsaV3],
        exclude: Option<(&str, Ipv4Addr)>,
        actions: &mut Vec<OspfAction>,
    ) {
        if lsas.is_empty() {
            return;
        }
        for ((iface_name, rid), nbr) in &self.neighbors {
            if nbr.state < NeighborState::Exchange {
                continue;
            }
            if exclude.is_some_and(|(ex_if, ex_rid)| ex_if == iface_name && ex_rid == *rid) {
                continue;
            }
            let Some(iface) = config.interfaces.iter().find(|i| i.name == *iface_name) else {
                continue;
            };
            let Some(local_ll) = iface.ipv6_link_local else {
                continue;
            };
            let pkt = OspfV3Packet {
                header: v3_header(config.router_id, iface),
                body: OspfV3Body::Lsu(lsas.to_vec()),
            };
            actions.push(OspfAction::SendV3 {
                iface: iface_name.clone(),
                src: local_ll,
                dst: nbr.src_ip,
                bytes: pkt.encode(local_ll, nbr.src_ip),
            });
        }
    }
}
