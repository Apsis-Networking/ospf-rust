//! Timed authentication associations with per-neighbor receive sequences.
mod epoch;
#[cfg(test)]
mod tests;
use anyhow::Result;
use ospf_config::{Lifetime, TrailerConfig};
use ospf_wire::v3::trailer::TrailerKey;
use std::{
    collections::BTreeMap,
    net::Ipv6Addr,
    time::{SystemTime, UNIX_EPOCH},
};

fn now() -> Option<u64> {
    Some(SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs())
}

pub(super) struct Association {
    keys: BTreeMap<u16, (Lifetime, TrailerKey)>,
    sequence: u64,
    pub(super) received: BTreeMap<([u8; 4], u8), u64>,
}
impl Association {
    pub(super) fn open(config: &TrailerConfig) -> Result<Self> {
        Ok(Self {
            keys: config
                .keys()
                .map(|(id, key, w)| (id, (w, TrailerKey::new(id, key.as_bytes()))))
                .collect(),
            sequence: epoch::reserve(&config.epoch_file)?,
            received: BTreeMap::new(),
        })
    }

    pub(super) fn inherit(&mut self, old: &mut Self) {
        self.received = std::mem::take(&mut old.received);
    }

    pub(super) fn sign(&mut self, bytes: &mut Vec<u8>, src: Ipv6Addr) -> bool {
        now().is_some_and(|t| self.sign_at(bytes, src, t))
    }

    fn sign_at(&mut self, bytes: &mut Vec<u8>, src: Ipv6Addr, t: u64) -> bool {
        let Some((_, key)) = self
            .keys
            .values()
            .filter(|(w, _)| (w.start_generate..w.stop_generate).contains(&t))
            .max_by_key(|(w, _)| w.start_generate)
        else {
            return false;
        };
        if self.sequence & 0xffff_ffff == 0xffff_ffff {
            return false;
        }
        self.sequence += 1;
        key.sign(bytes, src, self.sequence)
    }

    pub(super) fn accept(&mut self, bytes: &[u8], src: Ipv6Addr, dst: Ipv6Addr) -> Option<Vec<u8>> {
        self.accept_at(bytes, src, dst, now()?)
    }

    fn accept_at(&mut self, bytes: &[u8], src: Ipv6Addr, dst: Ipv6Addr, t: u64) -> Option<Vec<u8>> {
        let (w, key) = self.keys.get(&TrailerKey::association_id(bytes)?)?;
        if !(w.start_accept..w.stop_accept).contains(&t) {
            return None;
        }
        let (seq, plain) = key.verify(bytes, src, dst)?;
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
