//! Thin sans-I/O facade coordinating OSPFv2 and OSPFv3 protocol engines.
pub(crate) mod restart;
pub use restart::RestartState;

use std::collections::{BTreeMap, BTreeSet};

use crate::events::{OspfAction, OspfEvent};
use crate::rib::diff_rib;
use crate::spf_delay::SpfDelay;
use crate::types::{EngineConfig, EngineSnapshot, FibUpdate, InterfaceConfig, RouteEntry};
use crate::v2::V2Engine;
use crate::v3::V3Engine;

/// Sans-I/O OSPFv2 + OSPFv3 protocol engine.
#[derive(Debug)]
pub struct OspfEngine {
    recovery: Option<restart::Recovery>,
    grace_sequence: i32,
    config: EngineConfig,
    v2: V2Engine,
    v3: V3Engine,
    /// Next Hello transmission timestamp per interface (ms).
    next_hello_ms: BTreeMap<String, u64>,
    /// Last LSDB aging timestamp (ms).
    last_age_ms: u64,
    /// RFC 8405 SPF delay scheduler.
    spf_delay: SpfDelay,
    /// Currently installed sorted RIB (IPv4 + IPv6).
    installed_rib: Vec<RouteEntry>,
}

impl OspfEngine {
    /// Construct a new [`OspfEngine`] from an initial [`EngineConfig`].
    #[must_use]
    pub fn new(config: EngineConfig) -> Self {
        Self::new_at(config, 0)
    }

    /// Construct a fresh engine at the current event time, e.g. on a daemon reload.
    #[must_use]
    pub fn new_at(config: EngineConfig, now_ms: u64) -> Self {
        let spf_delay = SpfDelay::new(config.spf_delay);
        let v2 = V2Engine::new(&config, now_ms);
        let v3 = V3Engine::new(&config);
        Self {
            config,
            v2,
            v3,
            next_hello_ms: BTreeMap::new(),
            last_age_ms: now_ms,
            spf_delay,
            installed_rib: Vec::new(),
            recovery: None,
            grace_sequence: ospf_wire::INITIAL_SEQUENCE_NUMBER,
        }
    }

    /// Return the current configuration.
    #[must_use]
    pub const fn config(&self) -> &EngineConfig {
        &self.config
    }

    /// Return the currently installed routes.
    #[must_use]
    pub fn routes(&self) -> &[RouteEntry] {
        &self.installed_rib
    }

    /// Return the current OSPFv2 interface FSM state for `iface_name`.
    #[must_use]
    pub fn interface_state_v2(&self, iface_name: &str) -> Option<crate::InterfaceState> {
        self.v2.interface_state(iface_name)
    }

    /// Return the elected `(DR, BDR)` IPv4 addresses on `iface_name`.
    #[must_use]
    pub fn interface_dr_bdr_v2(
        &self,
        iface_name: &str,
    ) -> Option<(std::net::Ipv4Addr, std::net::Ipv4Addr)> {
        self.v2.interface_dr_bdr(iface_name)
    }

    /// Produce a serializable status snapshot for `ospf-rpc` / `ospfctl`.
    #[must_use]
    pub fn snapshot(&self, now_ms: u64) -> EngineSnapshot {
        let mut neighbors = Vec::new();
        let mut lsdb = Vec::new();
        self.v2.collect_snapshots(now_ms, &mut neighbors, &mut lsdb);
        self.v3.collect_snapshots(now_ms, &mut neighbors, &mut lsdb);
        EngineSnapshot {
            router_id: self.config.router_id,
            neighbors,
            lsdb,
            routes: self.installed_rib.clone(),
        }
    }

    /// Withdraw all routes currently installed by this engine (used on graceful shutdown).
    pub fn withdraw_all_routes(&mut self) -> Vec<FibUpdate> {
        let updates = self
            .installed_rib
            .iter()
            .map(|r| FibUpdate::Remove(r.prefix))
            .collect();
        self.installed_rib.clear();
        updates
    }

    /// Process one [`OspfEvent`] and return all resulting [`OspfAction`]s.
    pub fn handle_event(&mut self, event: OspfEvent) -> Vec<OspfAction> {
        let mut actions = Vec::new();
        match event {
            OspfEvent::Tick { now_ms } => self.on_tick(now_ms, &mut actions),
            OspfEvent::PacketV2 {
                iface,
                src,
                dst,
                ttl,
                bytes,
                now_ms,
            } => {
                if let Some(cfg_iface) = self.iface(&iface).cloned()
                    && self.v2.on_packet(
                        &self.config,
                        &cfg_iface,
                        (src, dst, ttl),
                        &bytes,
                        now_ms,
                        &mut actions,
                    )
                {
                    self.spf_delay.trigger(now_ms);
                }
            }
            OspfEvent::PacketV3 {
                iface,
                src,
                dst,
                bytes,
                now_ms,
            } => {
                if let Some(cfg_iface) = self.iface(&iface).cloned()
                    && self.v3.on_packet(
                        &self.config,
                        &cfg_iface,
                        (src, dst),
                        &bytes,
                        now_ms,
                        &mut actions,
                    )
                {
                    self.spf_delay.trigger(now_ms);
                }
            }
            OspfEvent::LinkStateChanged { iface, up, now_ms } => {
                self.poll_restart(now_ms, true, &mut actions);
                self.on_link_state(&iface, up, now_ms, &mut actions);
            }
            OspfEvent::ConfigUpdated { config, now_ms } => {
                self.poll_restart(now_ms, true, &mut actions);
                self.on_config_updated(config, now_ms, &mut actions);
            }
        }
        actions
    }

    fn iface(&self, name: &str) -> Option<&InterfaceConfig> {
        self.config.interfaces.iter().find(|i| i.name == name)
    }

    fn on_tick(&mut self, now_ms: u64, actions: &mut Vec<OspfAction>) {
        if self
            .recovery
            .as_mut()
            .is_some_and(|r| std::mem::take(&mut r.rejoin))
        {
            self.rejoin_designated_groups(actions);
        }
        let changed_v2 = self.v2.on_tick(&self.config, now_ms, actions);

        let ifaces: Vec<InterfaceConfig> = self.config.interfaces.clone();
        for iface in &ifaces {
            if !iface.up || iface.passive || iface.network_type == crate::NetworkType::Loopback {
                continue;
            }
            let due = self.next_hello_ms.get(&iface.name).copied().unwrap_or(0);
            if now_ms >= due {
                if self.config.ipv6_enabled {
                    self.v3.emit_hello(&self.config, iface, actions);
                }
                let interval_ms = u64::from(iface.hello_interval).max(1) * 1000;
                self.next_hello_ms
                    .insert(iface.name.clone(), now_ms.saturating_add(interval_ms));
            }
        }

        let changed_v3 = self.v3.expire_neighbors(&self.config, now_ms, actions);

        let mut aged_out = false;
        let elapsed_ms = now_ms.saturating_sub(self.last_age_ms);
        if elapsed_ms >= 1000 {
            let elapsed_secs = u16::try_from(elapsed_ms / 1000).unwrap_or(u16::MAX);
            self.last_age_ms = now_ms - elapsed_ms % 1000;
            let aged_v2 = self
                .v2
                .age_lsdb(&self.config, elapsed_secs, now_ms, actions);
            let aged_v3 = self.v3.age_lsdb(&self.config, elapsed_secs, actions);
            aged_out = aged_v2 || aged_v3;
        }

        let expired = self.v2.translators.expire(now_ms) | self.v3.translators.expire(now_ms);
        if changed_v2 || changed_v3 || aged_out || expired {
            self.spf_delay.trigger(now_ms);
        }

        if self.recovering() {
            self.poll_restart(now_ms, false, actions);
            return;
        }
        if self.spf_delay.poll(now_ms) {
            self.run_spf(now_ms, actions);
        }
    }

    fn on_link_state(
        &mut self,
        iface_name: &str,
        up: bool,
        now_ms: u64,
        actions: &mut Vec<OspfAction>,
    ) {
        let mut changed = false;
        if let Some(iface) = self
            .config
            .interfaces
            .iter_mut()
            .find(|i| i.name == iface_name)
            && iface.up != up
        {
            iface.up = up;
            changed = true;
        }
        if !changed {
            return;
        }
        if up {
            self.next_hello_ms.insert(iface_name.to_string(), now_ms);
            if let Some(iface) = self.iface(iface_name).cloned() {
                self.v2.on_link_up(&iface, now_ms);
            }
        } else {
            self.v2.on_link_down(iface_name, actions);
            self.v3.on_link_down(iface_name);
        }
        self.v2.refresh_and_flood(&self.config, now_ms, actions);
        self.v3.refresh_and_flood(&self.config, actions);
        self.spf_delay.trigger(now_ms);
    }

    fn on_config_updated(
        &mut self,
        new_config: EngineConfig,
        now_ms: u64,
        actions: &mut Vec<OspfAction>,
    ) {
        let valid_ifaces: BTreeSet<String> = new_config
            .interfaces
            .iter()
            .filter(|i| i.up && !i.passive)
            .map(|i| i.name.clone())
            .collect();
        for old in &self.config.interfaces {
            let next = new_config.interfaces.iter().find(|i| i.name == old.name);
            if next.is_none_or(|i| {
                i.up != old.up
                    || i.passive != old.passive
                    || i.hello_interval != old.hello_interval
                    || i.dead_interval != old.dead_interval
                    || i.if_index != old.if_index
                    || i.network_type != old.network_type
                    || (i.priority != old.priority
                        && matches!(
                            i.network_type,
                            crate::NetworkType::Broadcast | crate::NetworkType::Nbma
                        ))
                    || i.area != old.area
                    || i.ipv4 != old.ipv4
                    || i.ipv6_link_local != old.ipv6_link_local
            }) {
                self.v2.on_link_down(&old.name, &mut Vec::new());
                self.v3.on_link_down(&old.name);
                self.next_hello_ms.remove(&old.name);
                if let Some(i) = next.filter(|i| i.up) {
                    self.v2.on_link_up(i, now_ms);
                }
            }
        }
        self.v2.on_config_updated(&new_config, now_ms);
        if self.config.router_id != new_config.router_id
            || self.config.ipv6_enabled != new_config.ipv6_enabled
            || self.config.interfaces.iter().any(|old| {
                new_config.interfaces.iter().any(|new| {
                    old.name == new.name
                        && (old.instance_id != new.instance_id || old.area != new.area)
                })
            })
        {
            self.v3 = V3Engine::new(&new_config);
            self.next_hello_ms.clear();
        }
        self.v3.retain_interfaces(&valid_ifaces);
        self.spf_delay.update_config(new_config.spf_delay);
        self.config = new_config;
        self.rejoin_designated_groups(actions);
        self.v2.refresh_and_flood(&self.config, now_ms, actions);
        self.v3.refresh_and_flood(&self.config, actions);
        self.spf_delay.trigger(now_ms);
    }

    fn rejoin_designated_groups(&self, actions: &mut Vec<OspfAction>) {
        for i in &self.config.interfaces {
            if self
                .v2
                .ifaces
                .get(&i.name)
                .is_some_and(crate::v2::interface::InterfaceRuntime::is_dr_or_bdr)
            {
                actions.push(OspfAction::SetAllDRoutersV2 {
                    iface: i.name.clone(),
                    join: true,
                });
            }
            if self.v3.is_designated(&i.name) {
                actions.push(OspfAction::SetAllDRoutersV3 {
                    iface: i.name.clone(),
                    join: true,
                });
            }
        }
    }

    fn run_spf(&mut self, now_ms: u64, actions: &mut Vec<OspfAction>) {
        let mut new_rib = self.v2.compute_spf(&self.config, now_ms, actions);
        if self.config.ipv6_enabled {
            new_rib.extend(self.v3.compute_spf(&self.config, now_ms, actions));
        }
        new_rib.sort_by(|a, b| a.prefix.cmp(&b.prefix));
        let updates = diff_rib(&self.installed_rib, &new_rib);
        self.installed_rib = new_rib;
        if !updates.is_empty() {
            actions.push(OspfAction::Fib(updates));
        }
    }
}
