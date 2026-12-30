//! Control socket lifecycle and Linux peer authorization.
use anyhow::{Context, Result, ensure};
use nix::unistd::Uid;
use socket2::{Domain, SockAddr, Socket, Type};
use std::{
    fs,
    io::ErrorKind,
    os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
};
use tokio::net::{UnixListener, UnixStream};

pub(super) struct Control {
    listener: UnixListener,
    path: PathBuf,
    identity: (u64, u64),
}

impl Control {
    pub(super) async fn accept(&self) -> Result<UnixStream> {
        let (stream, _) = self.listener.accept().await?;
        let uid = stream.peer_cred()?.uid();
        ensure!(
            authorized(uid, Uid::effective().as_raw()),
            "unauthorized control peer"
        );
        Ok(stream)
    }
}

fn authorized(peer: u32, owner: u32) -> bool {
    peer == 0 || peer == owner
}

impl Drop for Control {
    fn drop(&mut self) {
        if let Ok(meta) = self.path.symlink_metadata()
            && (meta.dev(), meta.ino()) == self.identity
        {
            let _ = fs::remove_file(&self.path);
        }
    }
}

pub(super) fn prepare_socket_listener(path: &Path) -> Result<Control> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(parent)?;
    let dir = parent.metadata()?;
    ensure!(
        authorized(dir.uid(), Uid::effective().as_raw()) && dir.mode() & 0o022 == 0,
        "control directory must be owned by root or the daemon and not writable by group or others"
    );
    if let Ok(meta) = path.symlink_metadata() {
        ensure!(
            meta.file_type().is_socket() && meta.uid() == Uid::effective().as_raw(),
            "refusing to replace foreign or non-socket path"
        );
        let probe = Socket::new(Domain::UNIX, Type::STREAM, None)?;
        probe.set_nonblocking(true)?;
        match probe.connect(&SockAddr::unix(path)?) {
            Err(e) if e.kind() == ErrorKind::ConnectionRefused => fs::remove_file(path)?,
            _ => anyhow::bail!("control socket in use"),
        }
    }
    let listener = UnixListener::bind(path)
        .with_context(|| format!("bind control socket {}", path.display()))?;
    let meta = path.symlink_metadata()?;
    let control = Control {
        listener,
        path: path.to_owned(),
        identity: (meta.dev(), meta.ino()),
    };
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(control)
}

#[tokio::test]
async fn control_permissions_and_lifecycle() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let p = dir.path().join("control");
    let listener = prepare_socket_listener(&p)?;
    assert_eq!(p.metadata()?.mode() & 0o777, 0o600);
    let client = UnixStream::connect(&p).await?;
    let _peer = listener.accept().await?;
    assert!(prepare_socket_listener(&p).is_err());
    assert!(!authorized(42, 1));
    assert!(authorized(0, 1));
    drop(client);
    drop(listener);
    assert!(!p.exists());
    drop(UnixListener::bind(&p)?);
    let listener = prepare_socket_listener(&p)?;
    fs::remove_file(&p)?;
    fs::write(&p, "replacement")?;
    drop(listener);
    assert!(p.is_file());
    Ok(())
}
