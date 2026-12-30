//! Reserve a monotonically increasing, crash-safe transmit epoch.
use anyhow::{Context, Result, ensure};
use std::{
    fs::{File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};
pub(super) fn reserve(path: &Path) -> Result<u64> {
    const MAGIC: &[u8; 8] = b"OSPFv3AT";

    let mut file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .read(true)
        .append(true)
        .open(path)?;
    file.try_lock()?;
    let meta = file.metadata()?;
    ensure!(
        meta.is_file() && meta.nlink() == 1 && meta.mode().trailing_zeros() >= 6,
        "invalid epoch file"
    );
    // A crash cannot roll back an epoch by tearing an in-place counter write.

    let epoch = if meta.len() == 0 {
        file.write_all(MAGIC)?;
        1
    } else {
        let mut magic = [0; 8];
        file.read_exact(&mut magic)?;
        ensure!(&magic == MAGIC, "unknown sequence file format");
        u32::try_from(meta.len() - 7).context("epoch exhausted, rekey required")?
    };
    file.write_all(&[1])?;
    file.sync_all()?;
    File::open(path.parent().context("missing epoch directory")?)?.sync_all()?;
    Ok(u64::from(epoch) << 32)
}
