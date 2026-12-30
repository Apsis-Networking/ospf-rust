//! Exercise startup, privilege restrictions and live control without raw sockets.
use anyhow::{Context, Result, ensure};
use ospf_rpc::{RpcRequest, send_request};
use std::{
    fs,
    process::{Child, Command},
    time::Duration,
};

struct Running(Child);
impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn filters(status: &str) -> Result<u32> {
    Ok(status
        .lines()
        .find_map(|l| l.strip_prefix("Seccomp_filters:"))
        .context("missing seccomp filter count")?
        .trim()
        .parse()?)
}

#[tokio::test]
async fn restricted_daemon_serves_control_and_reload() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("control");
    let cfg = dir.path().join("config.yaml");
    let valid = "router_id: 1.1.1.1\ninterfaces: [{name: lo, passive: true}]";
    fs::write(&cfg, valid)?;
    let parent = fs::read_to_string("/proc/self/status")?;
    let mut child = Running(
        Command::new(env!("CARGO_BIN_EXE_ospfd"))
            .arg("--config")
            .arg(&cfg)
            .arg("--control-socket")
            .arg(&path)
            .spawn()?,
    );
    for _ in 0..200 {
        ensure!(child.0.try_wait()?.is_none(), "daemon stopped early");
        if path.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    send_request(&path, &RpcRequest::Health).await?;
    let status = fs::read_to_string(format!("/proc/{}/status", child.0.id()))?;
    assert!(filters(&status)? > filters(&parent)?);
    assert!(status.contains("NoNewPrivs:\t1"));
    for cmd in [
        RpcRequest::Health,
        RpcRequest::Snapshot,
        RpcRequest::Lsdb,
        RpcRequest::Routes,
        RpcRequest::Neighbors,
    ] {
        send_request(&path, &cmd).await?;
    }
    fs::write(&cfg, "invalid")?;
    assert!(send_request(&path, &RpcRequest::Reload).await.is_err());
    assert_eq!(
        send_request(&path, &RpcRequest::Health).await?["router_id"],
        "1.1.1.1"
    );
    fs::write(&cfg, valid.replace("1.1.1.1", "1.1.1.2"))?;
    send_request(&path, &RpcRequest::Reload).await?;
    assert_eq!(
        send_request(&path, &RpcRequest::Health).await?["router_id"],
        "1.1.1.2"
    );
    nix::sys::signal::kill(
        nix::unistd::Pid::from_raw(i32::try_from(child.0.id())?),
        nix::sys::signal::Signal::SIGTERM,
    )?;
    for _ in 0..200 {
        if let Some(exit) = child.0.try_wait()? {
            ensure!(exit.success());
            assert!(!path.exists());
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    anyhow::bail!("shutdown timed out")
}
