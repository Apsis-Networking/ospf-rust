//! Link-local Grace-LSAs and the local OSPFv3 database across a planned restart.
use super::{
    InterfaceConfig, Ipv4Addr, Ipv6Addr, LsaBodyV3, LsaV3, OspfAction, OspfV3Body, OspfV3Packet,
    V3Engine, lsdb::Scope, transmit::send, v3_header,
};
use crate::engine::restart::Grace;
use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct Local {
    lsas: Vec<(Scope, Vec<u8>)>,
    sequence: i32,
    lans: super::BTreeMap<String, crate::v2::interface::InterfaceRuntime>,
}

impl V3Engine {
    pub(crate) fn grace(
        &mut self,
        peer: Ipv4Addr,
        iface: &InterfaceConfig,
        dst: Ipv6Addr,
        grace: Grace,
        out: &mut Vec<OspfAction>,
    ) {
        let mut lsa = LsaV3::new(
            grace.age,
            iface.if_index,
            grace.router,
            grace.sequence,
            LsaBodyV3::Unknown(ospf_wire::grace::planned(grace.period, None)),
        );
        lsa.header.ls_type = 11;
        lsa.finalize();
        if grace.age == 0 {
            self.grace_acks
                .insert((iface.name.clone(), peer), lsa.header);
        }
        let packet = OspfV3Packet {
            header: v3_header(grace.router, iface),
            body: OspfV3Body::Lsu(vec![lsa]),
        };
        send(iface, dst, &packet, out);
    }
}

impl V3Engine {
    pub(crate) fn save(&self, router: Ipv4Addr) -> Local {
        let lsas = self
            .lsdb
            .iter()
            .filter(|(_, l)| l.header.advertising_router == router)
            .map(|((scope, _), l)| {
                let mut bytes = Vec::new();
                l.encode_into(&mut bytes);
                (*scope, bytes)
            })
            .collect();
        Local {
            lsas,
            sequence: self.self_seq,
            lans: self.lans.clone(),
        }
    }

    pub(crate) fn restore(&mut self, local: Local) -> Result<(), ospf_wire::WireError> {
        self.self_seq = local.sequence;
        self.lans = local.lans;
        for (scope, bytes) in local.lsas {
            let (lsa, _) = LsaV3::decode(&bytes)?;
            self.lsdb.insert((scope, lsa.header.key()), lsa);
        }
        self.recovering = true;
        Ok(())
    }
    pub(crate) fn full(&self, iface: &str, router: Ipv4Addr, src: Ipv6Addr) -> bool {
        self.neighbors
            .get(&(iface.to_owned(), router))
            .is_some_and(|n| n.state == crate::NeighborState::Full && n.src_ip == src)
    }
}
impl super::NeighborV3 {
    pub(super) fn restart_exchange(&mut self) {
        if self.state == crate::NeighborState::Full {
            self.requested.clear();
            self.exchange = super::exchange::Exchange::default();
            self.pending.clear();
            self.state = crate::NeighborState::Init;
        }
    }
}
