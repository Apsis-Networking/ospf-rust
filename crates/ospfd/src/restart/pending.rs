//! Non-blocking grace request retries while the router remains online.
use super::{OspfEngine, Path, RtnetlinkFibBackend, Sockets, apply_actions, save, uptime};
use ospf_core::engine::RestartState;
use tracing::{error, warn};

pub(crate) struct Pending {
    protocol: RestartState,
    start: u64,
    expires: u64,
    retry: u64,
}

impl Pending {
    pub(crate) async fn begin(
        period: u32,
        engine: &mut OspfEngine,
        sockets: &mut Sockets,
        fib: &RtnetlinkFibBackend,
    ) -> Option<Self> {
        let Some((protocol, actions)) = engine.prepare_restart(period) else {
            warn!("no eligible stable adjacency for restart");
            return None;
        };
        let start = uptime();
        apply_actions(actions, engine.config(), sockets, fib).await;
        Some(Self {
            protocol,
            start,
            expires: start + u64::from(period) * 1000,
            retry: start + 1000,
        })
    }

    pub(crate) async fn poll(
        slot: &mut Option<Self>,
        socket: &Path,
        engine: &mut OspfEngine,
        sockets: &mut Sockets,
        fib: &RtnetlinkFibBackend,
    ) -> bool {
        let Some(mut pending) = slot.take() else {
            return false;
        };
        let now = uptime();
        if now >= pending.expires || now >= pending.start + 3000 {
            warn!("grace requests timed out, staying online");
        } else if engine.restart_acknowledged(&mut pending.protocol) {
            match save(
                socket,
                pending.expires,
                &pending.protocol,
                engine,
                sockets,
                fib,
            )
            .await
            {
                Ok(()) => return true,
                Err(err) => error!(%err,"planned restart declined"),
            }
        } else {
            if now >= pending.retry {
                let age = u16::try_from((now - pending.start) / 1000).unwrap_or(3);
                let actions = engine.retry_grace(&pending.protocol, age);
                apply_actions(actions, engine.config(), sockets, fib).await;
                pending.retry = now + 1000;
            }
            *slot = Some(pending);
            return false;
        }
        let flush = engine.retry_grace(&pending.protocol, ospf_wire::MAX_AGE);
        apply_actions(flush, engine.config(), sockets, fib).await;
        false
    }
}
