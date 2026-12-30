//! Minimalist pure-Rust OSPFv2/OSPFv3 routing daemon (`ospfd`).

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use clap::Parser;
mod configuration;
mod sockets;
mod trailer;
use configuration::build_engine_config;
use ospf_config::OspfConfig;
use ospf_core::{EngineConfig, OspfAction, OspfEngine, OspfEvent};
use ospf_net::{
    FibBackend, KernelInterface, RawOspfV4Socket, RawOspfV6Socket, RtnetlinkFibBackend,
    discover_interfaces, enter_netns,
};
use ospf_rpc::{RpcRequest, RpcResponse, serve_connection};
#[cfg(test)]
use ospf_wire::ALL_SPF_ROUTERS_V6;
use sockets::{Sockets, apply_actions};
use tokio::net::UnixListener;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::mpsc;
use tracing::{error, info, warn};

/// Minimalist pure-Rust OSPFv2/OSPFv3 routing daemon.
#[derive(Debug, Parser)]
#[command(name = "ospfd", version, about)]
struct Cli {
    /// Path to YAML or JSON configuration file.
    #[arg(short, long)]
    config: PathBuf,
    /// Unix domain socket path for `ospfctl` control queries.
    #[arg(long, default_value = "/run/ospfd.sock")]
    control_socket: PathBuf,
    /// Optional Linux network namespace name or path to enter before starting.
    #[arg(long)]
    netns: Option<String>,
    /// Log output format (`text` or `json`).
    #[arg(long, default_value = "text")]
    log_format: String,
}

enum InboundPacket {
    V2 {
        iface: String,
        src: Ipv4Addr,
        dst: Ipv4Addr,
        ttl: u8,
        bytes: Vec<u8>,
    },
    V3 {
        iface: String,
        src: Ipv6Addr,
        dst: Ipv6Addr,
        bytes: Vec<u8>,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    init_tracing(&cli.log_format);

    if let Some(ns) = &cli.netns {
        enter_netns(ns).with_context(|| format!("failed to enter netns {ns}"))?;
        info!(netns = %ns, "entered network namespace");
    }

    daemon_runtime()?.block_on(run_daemon(cli))
}

fn daemon_runtime() -> Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("failed to build tokio runtime")
}

#[test]
fn one_event_loop_per_router() -> Result<()> {
    let runtime = daemon_runtime()?;
    assert_eq!(
        runtime.handle().runtime_flavor(),
        tokio::runtime::RuntimeFlavor::CurrentThread
    );
    Ok(())
}

fn init_tracing(format: &str) {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    if format.eq_ignore_ascii_case("json") {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(filter)
            .json()
            .try_init();
    } else {
        let _ = tracing_subscriber::fmt().with_env_filter(filter).try_init();
    }
}

fn prepare_socket_listener(path: &Path) -> Result<UnixListener> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if path.exists() {
        let _ = std::fs::remove_file(path);
    }
    UnixListener::bind(path).with_context(|| format!("bind control socket {}", path.display()))
}

#[allow(clippy::too_many_lines)]
async fn run_daemon(cli: Cli) -> Result<()> {
    let file_cfg = OspfConfig::from_file(&cli.config)
        .with_context(|| format!("load config {}", cli.config.display()))?;

    let (conn, handle, _) = rtnetlink::new_connection().context("open rtnetlink connection")?;
    tokio::spawn(conn);

    let kernel_ifaces = discover_interfaces(&handle).await?;
    let engine_cfg = build_engine_config(&file_cfg, &kernel_ifaces);
    let mut engine = OspfEngine::new(engine_cfg.clone());
    let fib = RtnetlinkFibBackend::new(handle.clone());

    let mut sockets = Sockets::bind(&engine_cfg, &file_cfg)?;

    let listener = prepare_socket_listener(&cli.control_socket)?;
    info!(
        router_id = %engine_cfg.router_id,
        socket = %cli.control_socket.display(),
        "ospfd started"
    );

    let start = Instant::now();
    let now_ms = || u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    let mut tick = tokio::time::interval(Duration::from_millis(100));
    let mut sighup = signal(SignalKind::hangup()).context("register SIGHUP")?;
    let mut sigterm = signal(SignalKind::terminate()).context("register SIGTERM")?;
    let mut sigint = signal(SignalKind::interrupt()).context("register SIGINT")?;

    loop {
        tokio::select! {
            _ = tick.tick() => {
                let actions = engine.handle_event(OspfEvent::Tick { now_ms: now_ms() });
                apply_actions(actions, engine.config(), &mut sockets, &fib).await;
            }
            Some(pkt) = sockets.rx.recv() => {
                let event = match pkt {
                    InboundPacket::V2 { iface, src, dst, ttl, bytes } => OspfEvent::PacketV2 {
                        iface, src, dst, ttl: Some(ttl), bytes, now_ms: now_ms(),
                    },
                    InboundPacket::V3 { iface, src, dst, mut bytes } => {
                        if let Some(auth)=sockets.auth.get_mut(&iface){
                            let Some(plain)=auth.accept(&bytes,src,dst) else {continue;};
                            bytes=plain;
                        }
                        OspfEvent::PacketV3 {iface, src, dst, bytes, now_ms: now_ms()}
                    },
                };
                let actions = engine.handle_event(event);
                apply_actions(actions, engine.config(), &mut sockets, &fib).await;
            }
            accept_res = listener.accept() => {
                if let Ok((stream, _)) = accept_res {
                    let ts = now_ms();
                    let snap = engine.snapshot(ts);
                    let mut should_reload = false;
                    let _ = serve_connection(stream, |req| {
                        let resp = match req {
                            RpcRequest::Health => RpcResponse::Ok {
                                data: serde_json::json!({
                                    "status": "ok",
                                    "router_id": snap.router_id,
                                    "neighbors": snap.neighbors.len(),
                                    "routes": snap.routes.len(),
                                }),
                            },
                            RpcRequest::Snapshot => to_rpc_ok(&snap),
                            RpcRequest::Neighbors => to_rpc_ok(&snap.neighbors),
                            RpcRequest::Lsdb => to_rpc_ok(&snap.lsdb),
                            RpcRequest::Routes => to_rpc_ok(&snap.routes),
                            RpcRequest::Reload => {
                                should_reload = true;
                                RpcResponse::Ok {
                                    data: serde_json::json!({ "reloaded": true }),
                                }
                            }
                        };
                        async move { resp }
                    }).await;
                    if should_reload && let Err(err)=reload_config(&cli.config, &handle, &mut engine, &mut sockets, &fib, now_ms()).await{error!(%err,"reload failed");}
                }
            }
            _ = sighup.recv() => {
                info!("received SIGHUP, reloading configuration");
                if let Err(err)=reload_config(&cli.config, &handle, &mut engine, &mut sockets, &fib, now_ms()).await{error!(%err,"reload failed");}
            }
            _ = sigterm.recv() => {
                info!("received SIGTERM, shutting down");
                break;
            }
            _ = sigint.recv() => {
                info!("received SIGINT, shutting down");
                break;
            }
        }
    }

    let withdraw = engine.withdraw_all_routes();
    if let Err(err) = fib.apply(&withdraw).await {
        warn!(%err, "failed to withdraw routes on shutdown");
    }
    let _ = std::fs::remove_file(&cli.control_socket);
    Ok(())
}

async fn reload_config(
    config_path: &Path,
    handle: &rtnetlink::Handle,
    engine: &mut OspfEngine,
    sockets: &mut Sockets,
    fib: &dyn FibBackend,
    ts_ms: u64,
) -> Result<()> {
    let file = OspfConfig::from_file(config_path)?;
    let cfg = build_engine_config(&file, &discover_interfaces(handle).await?);
    let mut next = Sockets::bind(&cfg, &file)?;
    for (name, auth) in &mut next.auth {
        if let Some(old) = sockets.auth.get_mut(name)
            && old.id == auth.id
        {
            auth.received = std::mem::take(&mut old.received);
        }
    }
    *sockets = next;
    let actions = engine.handle_event(OspfEvent::ConfigUpdated {
        config: cfg,
        now_ms: ts_ms,
    });
    apply_actions(actions, engine.config(), sockets, fib).await;
    info!("configuration reloaded");
    Ok(())
}

fn to_rpc_ok<T: serde::Serialize>(val: &T) -> RpcResponse {
    match serde_json::to_value(val) {
        Ok(data) => RpcResponse::Ok { data },
        Err(err) => RpcResponse::Error {
            message: err.to_string(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_engine_config_merges_kernel_interfaces() {
        let cfg = OspfConfig::from_yaml_str(
            "router_id: 10.255.0.1\nipv6: true\ninterfaces:\n  - name: lo\n    passive: true\n  - name: eth0\n    cost: 15\n",
        );
        assert!(cfg.is_ok());
        let Ok(cfg) = cfg else { return };
        let k_ifaces = vec![
            KernelInterface {
                name: "lo".to_string(),
                if_index: 1,
                mtu: 65535,
                up: true,
                ipv4: ipnet::Ipv4Net::new(Ipv4Addr::new(10, 255, 0, 1), 32).ok(),
                ipv6_link_local: None,
                ipv6_prefixes: vec![],
            },
            KernelInterface {
                name: "eth0".to_string(),
                if_index: 2,
                mtu: 1500,
                up: true,
                ipv4: ipnet::Ipv4Net::new(Ipv4Addr::new(10, 0, 1, 1), 30).ok(),
                ipv6_link_local: Some(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)),
                ipv6_prefixes: vec![],
            },
        ];
        let eng = build_engine_config(&cfg, &k_ifaces);
        assert_eq!(eng.interfaces.len(), 2);
        assert_eq!(eng.interfaces[1].if_index, 2);
        assert_eq!(eng.interfaces[1].cost, 15);
        assert!(matches!(to_rpc_ok(&eng.router_id), RpcResponse::Ok { .. }));
    }

    #[test]
    fn cli_parses_flags() {
        let cli = Cli::try_parse_from([
            "ospfd",
            "--config",
            "/tmp/ospf.yaml",
            "--control-socket",
            "/tmp/ospf.sock",
            "--netns",
            "sat-1",
            "--log-format",
            "json",
        ]);
        assert!(cli.is_ok());
    }

    #[tokio::test]
    async fn apply_actions_and_prepare_socket_listener_work() {
        let fib = ospf_net::FakeFibBackend::new();
        let Ok(cfg) = OspfConfig::from_yaml_str(
            "router_id: 1.1.1.1\ninterfaces: [{name: lo, passive: true}]",
        ) else {
            return;
        };
        let Ok(mut sockets) = Sockets::bind(&EngineConfig::default(), &cfg) else {
            return;
        };
        let p = ipnet::IpNet::V4(
            ipnet::Ipv4Net::new(Ipv4Addr::new(10, 9, 0, 0), 24).unwrap_or_default(),
        );
        let actions = vec![
            OspfAction::SendV2 {
                iface: "eth0".to_string(),
                dst: Ipv4Addr::new(224, 0, 0, 5),
                bytes: vec![],
            },
            OspfAction::SendV3 {
                iface: "eth0".to_string(),
                src: Ipv6Addr::LOCALHOST,
                dst: ALL_SPF_ROUTERS_V6,
                bytes: vec![],
            },
            OspfAction::Fib(vec![ospf_core::FibUpdate::Install(ospf_core::RouteEntry {
                prefix: p,
                nexthops: vec![],
                metric: 10,
            })]),
        ];
        apply_actions(actions, &EngineConfig::default(), &mut sockets, &fib).await;
        assert_eq!(fib.snapshot().len(), 1);

        let dir = tempfile::tempdir();
        assert!(dir.is_ok());
        if let Ok(d) = dir {
            let sock = d.path().join("sub").join("ospfd.sock");
            assert!(prepare_socket_listener(&sock).is_ok());
            assert!(prepare_socket_listener(&sock).is_ok());
        }
    }
}
