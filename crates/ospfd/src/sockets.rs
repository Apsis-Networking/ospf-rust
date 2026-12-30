//! One generation of sockets, readers and queued packets. Dropping it cancels all readers.
use super::{
    Arc, BTreeMap, Duration, EngineConfig, FibBackend, InboundPacket, OspfAction, OspfConfig,
    RawOspfV4Socket, RawOspfV6Socket, Result, error, mpsc, warn,
};
use tokio::task::JoinSet;

pub(super) struct Sockets {
    pub(super) v4: BTreeMap<String, Arc<RawOspfV4Socket>>,
    pub(super) v6: BTreeMap<String, Arc<RawOspfV6Socket>>,
    pub(super) rx: mpsc::Receiver<InboundPacket>,
    pub(super) budget: super::rate::Budget,
    readers: JoinSet<()>,
    pub(super) auth: BTreeMap<String, super::trailer::Association>,
}
impl Drop for Sockets {
    fn drop(&mut self) {
        self.readers.abort_all();
    }
}
impl Sockets {
    pub(super) fn open_associations(&mut self, file: &OspfConfig) -> Result<()> {
        for iface in &file.interfaces {
            if self.v6.contains_key(&iface.name)
                && let Some(at) = &iface.auth_v3
            {
                self.auth
                    .insert(iface.name.clone(), super::trailer::Association::open(at)?);
            }
        }
        Ok(())
    }
    pub(super) fn bind(cfg: &EngineConfig, file: &OspfConfig) -> Result<Self> {
        let mut readers = JoinSet::new();
        let (pkt_tx, rx) = mpsc::channel(1024);
        let mut v4_socks = BTreeMap::new();
        let mut v6_socks = BTreeMap::new();

        for iface in &cfg.interfaces {
            if iface.passive || !iface.up {
                continue;
            }
            if let Some(v4) = iface.ipv4 {
                let sock = RawOspfV4Socket::bind(&iface.name, v4.addr())?;
                let sock = Arc::new(sock);
                v4_socks.insert(iface.name.clone(), Arc::clone(&sock));
                let tx = pkt_tx.clone();
                let name = iface.name.clone();
                readers.spawn(async move {
                    loop {
                        match sock.recv_with_ttl().await {
                            Ok((src, dst, ttl, bytes)) => {
                                if tx
                                    .send(InboundPacket::V2 {
                                        iface: name.clone(),
                                        src,
                                        dst,
                                        ttl,
                                        bytes,
                                    })
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                            Err(err) => {
                                warn!(iface = %name, %err, "OSPFv2 recv error");
                                tokio::time::sleep(Duration::from_millis(250)).await;
                            }
                        }
                    }
                });
            }
            if cfg.ipv6_enabled && iface.if_index > 0 && iface.ipv6_link_local.is_some() {
                let policy = file
                    .interfaces
                    .iter()
                    .find(|f| f.name == iface.name)
                    .ok_or_else(|| anyhow::anyhow!("missing interface policy"))?;
                let sock = RawOspfV6Socket::bind_with_esp(
                    &iface.name,
                    iface.if_index,
                    policy.ipsec_reqid,
                )?;
                let sock = Arc::new(sock);
                v6_socks.insert(iface.name.clone(), Arc::clone(&sock));
                let tx = pkt_tx.clone();
                let name = iface.name.clone();
                readers.spawn(async move {
                    loop {
                        match sock.recv_with_destination().await {
                            Ok((src, dst, bytes)) => {
                                if tx
                                    .send(InboundPacket::V3 {
                                        iface: name.clone(),
                                        src,
                                        dst,
                                        bytes,
                                    })
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                            Err(err) => {
                                warn!(iface = %name, %err, "OSPFv3 recv error");
                                tokio::time::sleep(Duration::from_millis(250)).await;
                            }
                        }
                    }
                });
            }
        }
        Ok(Self {
            v4: v4_socks,
            v6: v6_socks,
            rx,
            readers,
            budget: super::rate::Budget::default(),
            auth: BTreeMap::new(),
        })
    }
}

pub(super) async fn apply_actions(
    actions: Vec<OspfAction>,
    cfg: &EngineConfig,
    sockets: &mut Sockets,
    fib: &dyn FibBackend,
) {
    for action in actions {
        match action {
            OspfAction::SendV2 {
                iface,
                dst,
                bytes,
                ttl,
            } => {
                if let Some(sock) = sockets.v4.get(&iface)
                    && let Err(err) = sock.send_with_ttl(dst, &bytes, ttl).await
                {
                    warn!(%iface, %dst, %err, "failed to send OSPFv2 packet");
                }
            }
            OspfAction::SendV3 {
                iface,
                src,
                dst,
                mut bytes,
            } => {
                if let Some(auth) = sockets.auth.get_mut(&iface)
                    && !auth.sign(&mut bytes, src)
                {
                    error!(%iface,"OSPFv3 signing failed");
                    continue;
                }
                if let Some(sock) = sockets.v6.get(&iface)
                    && let Err(err) = sock.send_to(dst, &bytes).await
                {
                    warn!(%iface, %dst, %err, "failed to send OSPFv3 packet");
                }
            }
            OspfAction::SetAllDRoutersV3 { iface, join } => {
                if let Some(sock) = sockets.v6.get(&iface)
                    && let Err(err) = sock.set_all_drouters(join)
                {
                    warn!(%iface,%err,"IPv6 membership update failed");
                }
            }
            OspfAction::SetAllDRoutersV2 { iface, join } => {
                if let Some(sock) = sockets.v4.get(&iface)
                    && let Some(local_ip) = cfg
                        .interfaces
                        .iter()
                        .find(|i| i.name == iface)
                        .and_then(|i| i.ipv4.map(|n| n.addr()))
                    && let Err(err) = sock.set_all_drouters(local_ip, join)
                {
                    warn!(%iface, join, %err, "failed to update AllDRouters membership");
                }
            }
            OspfAction::Fib(updates) => {
                if let Err(err) = fib.apply(&updates).await {
                    error!(%err, count = updates.len(), "failed to apply FIB updates");
                }
            }
        }
    }
}

#[tokio::test]
async fn retired_readers_stop() -> Result<()> {
    let cfg =
        OspfConfig::from_yaml_str("router_id: 1.1.1.1\ninterfaces: [{name: lo, passive: true}]")?;
    let mut sockets = Sockets::bind(&EngineConfig::default(), &cfg)?;
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    sockets.readers.spawn(async move {
        let _tx = tx;
        std::future::pending::<()>().await;
    });
    drop(sockets);
    assert!(
        tokio::time::timeout(Duration::from_secs(1), rx)
            .await?
            .is_err()
    );
    Ok(())
}
