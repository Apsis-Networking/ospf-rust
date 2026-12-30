//! Durable transmit epochs and per-neighbor receive sequences.
use anyhow::{Context, Result, ensure};
use ospf_config::TrailerConfig;
use ospf_wire::v3::trailer::TrailerKey;
use std::{
    collections::BTreeMap,
    fs::{File, OpenOptions},
    io::{Read, Write},
    net::Ipv6Addr,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
};

pub(super) struct Association {
    key: TrailerKey,
    sequence: u64,
    pub(super) received: BTreeMap<([u8; 4], u8), u64>,
    pub(super) id: u16,
}
impl Association {
    pub(super) fn open(config: &TrailerConfig) -> Result<Self> {
        const MAGIC: &[u8; 8] = b"OSPFv3AT";
        let path = &config.epoch_file;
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
        Ok(Self {
            key: TrailerKey::new(config.sa_id, config.key.as_bytes()),
            sequence: u64::from(epoch) << 32,
            received: BTreeMap::new(),
            id: config.sa_id,
        })
    }

    pub(super) fn sign(&mut self, bytes: &mut Vec<u8>, src: Ipv6Addr) -> bool {
        if self.sequence & 0xffff_ffff == 0xffff_ffff {
            return false;
        }
        self.sequence += 1;
        self.key.sign(bytes, src, self.sequence)
    }

    pub(super) fn accept(&mut self, bytes: &[u8], src: Ipv6Addr, dst: Ipv6Addr) -> Option<Vec<u8>> {
        let (seq, plain) = self.key.verify(bytes, src, dst)?;
        let key = (plain[4..8].try_into().ok()?, plain[1]);
        if self.received.len() >= 5120 && !self.received.contains_key(&key) {
            return None;
        }
        let previous = self.received.entry(key).or_default();
        if seq <= *previous {
            return None;
        }
        *previous = seq;
        Some(plain)
    }
}

#[test]
fn rejects_replay_and_advances_epoch() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let config = TrailerConfig {
        sa_id: 1,
        key: "example".into(),
        epoch_file: dir.path().join("epoch"),
    };
    let mut assoc = Association::open(&config)?;
    let src = "fe80::1".parse()?;
    let dst = "ff02::5".parse()?;
    let mut bytes = vec![3, 1, 0, 36];
    bytes.resize(36, 0);
    assert!(assoc.sign(&mut bytes, src));
    assert!(assoc.accept(&bytes, src, dst).is_some());
    assert!(assoc.accept(&bytes, src, dst).is_none());
    assert!(Association::open(&config)?.sequence > assoc.sequence);
    Ok(())
}
