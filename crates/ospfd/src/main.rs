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
mod access;
mod control;
mod privilege;
mod rate;
mod reconfigure;
mod restart;
mod sandbox;
use access::prepare_socket_listener;
#[cfg(test)]
use control::to_rpc_ok;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::mpsc;
use tracing::{error, info, warn};

/// Minimalist pure-Rust OSPFv2/OSPFv3 routing daemon.
#[derive(Debug, Parser)]
#[command(name = "ospfd", version, about)]
struct Cli {
    /// Enable planned restart on SIGUSR2 with this grace period in seconds.
    #[arg(long,value_parser=clap::value_parser!(u32).range(1..=120))]
    restart_grace: Option<u32>,
    /// Switch to this non-root numeric UID:GID after network setup.
    #[arg(long)]
    run_as: Option<privilege::Identity>,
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

#[allow(clippy::too_many_lines)]
async fn run_daemon(cli: Cli) -> Result<()> {
    let file_cfg = OspfConfig::from_file(&cli.config)
        .with_context(|| format!("load config {}", cli.config.display()))?;

    let (handle, mut changes) =
        ospf_net::monitor::watch_interfaces().context("open rtnetlink connection")?;

    let kernel_ifaces = discover_interfaces(&handle).await?;
    let engine_cfg = build_engine_config(&file_cfg, &kernel_ifaces);
    let mut engine = OspfEngine::new(engine_cfg.clone());
    let fib = RtnetlinkFibBackend::new(handle.clone());

    let mut sockets = Sockets::bind(&engine_cfg, &file_cfg)?;
    privilege::drop_privileges(cli.run_as)?;
    sockets.open_associations(&file_cfg)?;

    let mut active = reconfigure::Active {
        file: file_cfg,
        handle,
    };
    let mut pending = false;
    let mut check = tokio::time::interval(Duration::from_secs(30));
    check.tick().await;
    let listener = prepare_socket_listener(&cli.control_socket)?;
    sandbox::install()?;
    let recovery = restart::resume(&cli.control_socket, &mut engine, &mut sockets, &fib).await?;
    info!(
        router_id = %engine_cfg.router_id,
        socket = %cli.control_socket.display(),
        "ospfd started"
    );

    let mut requests = control::listen(listener);
    let start = Instant::now();
    let now_ms = || u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    let mut tick = tokio::time::interval(Duration::from_millis(100));
    let mut retry = tokio::time::interval(Duration::from_secs(2));
    retry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut restart_request = None;
    let mut planned = signal(SignalKind::user_defined2())?;
    let mut sighup = signal(SignalKind::hangup()).context("register SIGHUP")?;
    let mut sigterm = signal(SignalKind::terminate()).context("register SIGTERM")?;
    let mut sigint = signal(SignalKind::interrupt()).context("register SIGINT")?;

    loop {
        tokio::select! {
            Some(())=changes.recv()=>{pending=true;}
            _=check.tick()=>{pending=true;}
            _=retry.tick()=>{
                if let Err(err)=fib.retry(engine.routes()).await{warn!(%err,"route updates still pending");}
            }
            _ = tick.tick() => {
                if std::mem::take(&mut pending) && let Err(err)=active.refresh(None,&mut engine,&mut sockets,&fib,now_ms()).await{warn!(%err,"interface refresh failed");}
                let recovering=engine.recovering();
                let now=now_ms();
                let actions = engine.handle_event(OspfEvent::Tick { now_ms: now });
                if recovering && !engine.recovering(){
                    if recovery.is_some_and(|end|now<end){info!("graceful restart completed");}
                    else{warn!("graceful restart timed out");}
                }
                apply_actions(actions, engine.config(), &mut sockets, &fib).await;
                if restart::Pending::poll(&mut restart_request,&cli.control_socket,&mut engine,&mut sockets,&fib).await{
                    info!("planned restart, retaining routes");
                    return Ok(());
                }
            }
            Some(pkt) = sockets.rx.recv() => {
                let (InboundPacket::V2{iface,..}|InboundPacket::V3{iface,..})=&pkt;
                if !sockets.budget.accept(iface,now_ms()){continue;}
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
            Some((req,reply))=requests.recv()=>{
                if reply.is_closed(){continue;}
                let response=if req==RpcRequest::Reload{
                    control::reload_response(active.refresh(Some(&cli.config),&mut engine,&mut sockets,&fib,now_ms()).await)
                }else{
                    control::query(&req,&engine,now_ms(),fib.snapshot().await)
                };
                let _=reply.send(response);
            }
            _ = sighup.recv() => {
                info!("received SIGHUP, reloading configuration");
                if let Err(err)=active.refresh(Some(&cli.config), &mut engine, &mut sockets, &fib, now_ms()).await{error!(%err,"reload failed");}
            }
            _ = planned.recv() => {
                if let Some(period)=cli.restart_grace{
                    if restart_request.is_none(){
                        restart_request=restart::Pending::begin(period,&mut engine,&mut sockets,&fib).await;
                    }
                }else{warn!("planned restart disabled");}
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

    if let Err(err) = fib.reconcile(&[]).await {
        warn!(%err, "failed to withdraw routes on shutdown");
    }

    Ok(())
}

#[cfg(test)]
mod tests;
