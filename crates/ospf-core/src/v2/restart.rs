//! Link-local Grace-LSAs and the local OSPFv2 database across a planned restart.
use super::{
    BTreeMap, InterfaceConfig, Ipv4Addr, LsaV2, OspfAction, OspfV2Body, OspfV2Packet, V2Engine,
    v2_header,
};
use crate::engine::restart::Grace;
use ospf_wire::v2::LsaBodyV2;
use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct Local {
    lsas: Vec<(Ipv4Addr, Vec<u8>)>,
    interfaces: BTreeMap<String, super::InterfaceRuntime>,
    virtual_links: BTreeMap<String, (super::spf::VlinkEndpointInfo, u32)>,
}

impl V2Engine {
    pub(crate) fn grace(
        &mut self,
        iface: &InterfaceConfig,
        peer: Ipv4Addr,
        dst: Ipv4Addr,
        grace: Grace,
        out: &mut Vec<OspfAction>,
    ) {
        let Some(ip) = iface.ipv4 else {
            return;
        };
        let address =
            (iface.network_type != crate::NetworkType::PointToPoint).then(|| ip.addr().octets());
        let mut lsa = LsaV2::new(
            grace.age,
            0,
            Ipv4Addr::new(3, 0, 0, 0),
            grace.router,
            grace.sequence,
            LsaBodyV2::Unknown(ospf_wire::grace::planned(grace.period, address)),
        );
        lsa.header.ls_type = 9;
        lsa.finalize();
        if grace.age == 0 {
            self.grace_acks
                .insert((iface.name.clone(), peer), lsa.header);
        }
        let packet = OspfV2Packet {
            header: v2_header(grace.router, iface.area),
            body: OspfV2Body::Lsu(vec![lsa]),
        };
        self.send_packet(iface, dst, &packet, out);
    }

    pub(crate) fn save(&self, router: Ipv4Addr) -> Local {
        let lsas = self
            .lsdb
            .areas
            .iter()
            .flat_map(|(a, db)| db.values().map(move |e| (*a, e)))
            .chain(
                self.lsdb
                    .as_external
                    .values()
                    .map(|e| (Ipv4Addr::UNSPECIFIED, e)),
            )
            .filter(|(_, e)| e.lsa.header.advertising_router == router)
            .map(|(a, e)| {
                let mut bytes = Vec::new();
                e.lsa.encode_into(&mut bytes);
                (a, bytes)
            })
            .collect();
        Local {
            lsas,
            virtual_links: self
                .vlinks
                .iter()
                .filter_map(|v| {
                    let info = super::spf::VlinkEndpointInfo {
                        local_iface: v.local_iface.clone()?,
                        local_ip: v.local_ip?,
                        peer_ip: v.peer_ip?,
                        gateway: v.gateway,
                        cost: v.cost,
                    };
                    Some((v.iface_name.clone(), (info, v.crypto_seq)))
                })
                .collect(),
            interfaces: self.ifaces.clone(),
        }
    }

    pub(crate) fn restore(&mut self, local: Local) -> Result<(), ospf_wire::WireError> {
        for v in &mut self.vlinks {
            if let Some((info, seq)) = local.virtual_links.get(&v.iface_name) {
                let key = (v.config.transit_area, v.config.neighbor_router_id);
                v.update_from_spf(&BTreeMap::from([(key, info.clone())]), 0);
                v.crypto_seq = *seq;
            }
        }
        for (name, old) in local.interfaces {
            if let Some(i) = self.ifaces.get_mut(&name) {
                i.crypto_seq = old.crypto_seq;
                if i.state != crate::InterfaceState::Down
                    && matches!(
                        old.state,
                        crate::InterfaceState::Dr
                            | crate::InterfaceState::Backup
                            | crate::InterfaceState::DrOther
                    )
                {
                    i.dr = old.dr;
                    i.bdr = old.bdr;
                    i.state = old.state;
                    i.wait_timer_ms = None;
                }
            }
        }
        for (area, bytes) in local.lsas {
            let (lsa, _) = LsaV2::decode(&bytes)?;
            self.lsdb.install(area, lsa, 0);
        }
        self.recovering = true;
        Ok(())
    }
}
