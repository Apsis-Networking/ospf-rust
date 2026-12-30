//! Restrict the single routing thread after acquiring network handles.
use anyhow::{Context, Result, ensure};
use nix::{
    sys::prctl,
    unistd::{Gid, Uid, setgroups, setresgid, setresuid},
};
use rustix::thread::{CapabilitySet, CapabilitySets, capabilities, set_capabilities};
use std::{num::NonZeroU32, str::FromStr};

#[derive(Clone, Copy, Debug)]
pub(super) struct Identity {
    uid: NonZeroU32,
    gid: NonZeroU32,
}

impl FromStr for Identity {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self> {
        let (uid, gid) = s.split_once(':').context("expected numeric UID:GID")?;
        let identity = Self {
            uid: uid.parse()?,
            gid: gid.parse()?,
        };
        ensure!(
            identity.uid.get() != u32::MAX && identity.gid.get() != u32::MAX,
            "invalid UID or GID"
        );
        Ok(identity)
    }
}

fn restricted(current: CapabilitySet) -> CapabilitySets {
    let keep = current & (CapabilitySet::NET_ADMIN | CapabilitySet::NET_RAW);
    CapabilitySets {
        effective: keep,
        permitted: keep,
        inheritable: CapabilitySet::empty(),
    }
}

pub(super) fn drop_privileges(identity: Option<Identity>) -> Result<()> {
    let target = restricted(capabilities(None)?.effective);
    prctl::set_no_new_privs()?;
    if let Some(id) = identity {
        let user = Uid::from_raw(id.uid.get());
        let group = Gid::from_raw(id.gid.get());
        prctl::set_keepcaps(true)?;
        setgroups(&[])?;
        setresgid(group, group, group)?;
        setresuid(user, user, user)?;
        prctl::set_keepcaps(false)?;
    }
    set_capabilities(None, target)?;
    prctl::set_dumpable(false)?;
    ensure!(
        capabilities(None)? == target && prctl::get_no_new_privs()?,
        "failed to restrict daemon privileges"
    );
    Ok(())
}

#[test]
fn capability_policy_only_reduces_privileges() {
    let current = CapabilitySet::SYS_ADMIN | CapabilitySet::NET_ADMIN | CapabilitySet::SETUID;
    let sets = restricted(current);
    assert_eq!(sets.effective, CapabilitySet::NET_ADMIN);
    assert_eq!(sets.effective, sets.permitted);
    assert!(sets.inheritable.is_empty());
    assert!(restricted(CapabilitySet::empty()).effective.is_empty());
}
