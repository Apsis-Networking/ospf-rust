//! Single-use planned-restart state in the validated control socket directory.
use super::{OspfEngine, RtnetlinkFibBackend, Sockets, apply_actions};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    io::{ErrorKind, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

const MAX_BYTES: u64 = 32 * 1024 * 1024;
type Replay = Vec<(([u8; 4], u8), u64)>;

#[derive(Serialize, Deserialize)]
struct Checkpoint {
    protocol: ospf_core::engine::RestartState,
    netns: u64,
    boot: String,
    expires: u64,
    replay: BTreeMap<String, Replay>,
}

fn uptime() -> u64 {
    let t = rustix::time::clock_gettime(rustix::time::ClockId::Boottime);
    u64::try_from(t.tv_sec).unwrap_or_default() * 1000
        + u64::try_from(t.tv_nsec).unwrap_or_default() / 1_000_000
}

fn identity() -> Result<(u64, String)> {
    Ok((
        fs::metadata("/proc/self/ns/net")?.ino(),
        fs::read_to_string("/proc/sys/kernel/random/boot_id")?,
    ))
}

fn path(socket: &Path) -> PathBuf {
    let mut name = socket.as_os_str().to_os_string();
    name.push(".restart");
    name.into()
}

fn store(path: &Path, state: &Checkpoint) -> Result<()> {
    let data = serde_json::to_vec(state)?;
    ensure!(data.len() as u64 <= MAX_BYTES, "restart state too large");
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    if let Err(e) = file.write_all(&data).and_then(|()| file.sync_all()) {
        fs::remove_file(path)?;
        return Err(e.into());
    }
    Ok(())
}

pub(super) async fn save(
    socket: &Path,
    period: u32,
    engine: &mut OspfEngine,
    sockets: &mut Sockets,
    fib: &RtnetlinkFibBackend,
) -> Result<()> {
    let (netns, boot) = identity()?;
    ensure!(
        fib.owns_routes(engine.routes()).await,
        "kernel updates incomplete"
    );
    let (protocol, actions) = engine
        .prepare_restart(period)
        .context("no eligible stable adjacency for restart")?;
    let replay = sockets
        .auth
        .iter()
        .map(|(name, auth)| {
            (
                name.clone(),
                auth.received.iter().map(|(k, v)| (*k, *v)).collect(),
            )
        })
        .collect();
    let state = Checkpoint {
        protocol,
        netns,
        boot,
        expires: uptime() + u64::from(period) * 1000,
        replay,
    };
    store(&path(socket), &state)?;
    apply_actions(actions, engine.config(), sockets, fib).await;
    Ok(())
}

fn read(path: &Path) -> Result<Option<Checkpoint>> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let m = file.metadata()?;
    ensure!(
        m.is_file()
            && m.nlink() == 1
            && m.mode().trailing_zeros() >= 6
            && m.uid() == nix::unistd::Uid::effective().as_raw()
            && m.len() <= MAX_BYTES,
        "untrusted restart checkpoint"
    );
    Ok(Some(serde_json::from_reader(std::io::BufReader::new(
        file,
    ))?))
}

pub(super) async fn resume(
    socket: &Path,
    engine: &mut OspfEngine,
    sockets: &mut Sockets,
    fib: &RtnetlinkFibBackend,
) -> Result<Option<u64>> {
    let path = path(socket);
    let Some(state) = read(&path)? else {
        return Ok(None);
    };
    let (netns, boot) = identity()?;
    ensure!(
        state.netns == netns
            && state.boot == boot
            && state.protocol.router_id() == engine.config().router_id,
        "restart checkpoint belongs to a different namespace, boot or router"
    );
    let remaining = state.expires.saturating_sub(uptime()).min(120_000);
    engine.resume(state.protocol, remaining)?;
    for (name, received) in state.replay {
        if let Some(auth) = sockets.auth.get_mut(&name) {
            auth.received = received.into_iter().collect();
        }
    }
    fib.resume_routes(engine.routes()).await;
    fs::remove_file(path)?;
    Ok(Some(remaining))
}

#[test]
fn rejects_symlinks_and_foreign_permissions() -> Result<()> {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let temp = tempfile::tempdir()?;
    let file = temp.path().join("control.restart");
    let link = temp.path().join("link");
    assert!(read(&file)?.is_none());
    fs::write(&file, b"{}")?;
    fs::set_permissions(&file, fs::Permissions::from_mode(0o644))?;
    assert!(read(&file).is_err_and(|e| e.to_string().contains("untrusted")));
    symlink(&file, &link)?;
    assert!(read(&link).is_err());
    Ok(())
}
