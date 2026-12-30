//! Transactional socket replacement shared by explicit reload and kernel notifications.
use super::{
    FibBackend, OspfConfig, OspfEngine, OspfEvent, Path, Result, Sockets, apply_actions,
    build_engine_config, discover_interfaces,
};

pub(super) struct Active {
    pub(super) file: OspfConfig,
    pub(super) handle: rtnetlink::Handle,
}

impl Active {
    pub(super) async fn refresh(
        &mut self,
        path: Option<&Path>,
        engine: &mut OspfEngine,
        sockets: &mut Sockets,
        fib: &dyn FibBackend,
        ts_ms: u64,
    ) -> Result<bool> {
        let loaded = path.map(OspfConfig::from_file).transpose()?;
        let file = loaded.as_ref().unwrap_or(&self.file);
        let cfg = build_engine_config(file, &discover_interfaces(&self.handle).await?);
        if path.is_none() && engine.config() == &cfg {
            fib.reconcile(engine.routes()).await?;
            return Ok(true);
        }
        let mut next = Sockets::bind(&cfg, file)?;
        next.open_associations(file)?;
        for (name, auth) in &mut next.auth {
            if let Some(old) = sockets.auth.get_mut(name) {
                auth.inherit(old);
            }
        }
        let security_changed = file.interfaces.iter().any(|i| {
            self.file.interfaces.iter().any(|old| {
                i.name == old.name
                    && (old.ipsec_reqid != i.ipsec_reqid
                        || old.auth_v3 != i.auth_v3
                        || old.auth != i.auth)
            })
        });
        *sockets = next;
        if let Some(f) = loaded {
            self.file = f;
        }
        let actions = if security_changed
            || engine.config().router_id != cfg.router_id
            || engine.config().areas != cfg.areas
        {
            let removed = engine.withdraw_all_routes();
            *engine = OspfEngine::new_at(cfg, ts_ms);
            vec![ospf_core::OspfAction::Fib(removed)]
        } else {
            engine.handle_event(OspfEvent::ConfigUpdated {
                config: cfg,
                now_ms: ts_ms,
            })
        };
        apply_actions(actions, engine.config(), sockets, fib).await;
        if let Err(err) = fib.reconcile(engine.routes()).await {
            tracing::warn!(%err,"configuration loaded but route reconciliation failed");
            return Ok(false);
        }
        Ok(true)
    }
}
