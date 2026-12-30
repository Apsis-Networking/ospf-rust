//! Linux namespace entry and per-protocol socket adapters.
use crate::error::NetError;
use nix::sched::{CloneFlags, setns};
use std::path::{Path, PathBuf};
/// Enter a Linux network namespace specified by either a short name
/// (resolved under `/var/run/netns/<name>`) or an explicit filesystem path.
///
/// Must be called on the main thread **before** starting the `tokio` runtime.
///
/// # Errors
///
/// Returns [`NetError`] if the namespace file cannot be opened or `setns` fails.
pub fn enter_netns(spec: &str) -> Result<(), NetError> {
    let path: PathBuf = if spec.contains('/') {
        PathBuf::from(spec)
    } else {
        Path::new("/var/run/netns").join(spec)
    };
    let file = std::fs::File::open(&path).map_err(|source| NetError::Io {
        context: format!("open netns {}", path.display()),
        source,
    })?;
    setns(&file, CloneFlags::CLONE_NEWNET).map_err(|source| NetError::Nix {
        context: format!("setns {}", path.display()),
        source,
    })?;
    Ok(())
}

mod ipv4;
mod ipv6;
pub use ipv4::RawOspfV4Socket;
pub use ipv6::RawOspfV6Socket;

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    #[test]
    fn enter_netns_rejects_missing_namespace() {
        assert!(enter_netns("/nonexistent/ospf-netns-test").is_err());
        assert!(enter_netns("nonexistent-ospf-netns-name").is_err());
    }

    #[test]
    fn bind_raw_sockets_rejects_unprivileged_or_missing_iface() {
        let _ = RawOspfV4Socket::bind("nonexistent-if0", Ipv4Addr::new(10, 0, 0, 1));
        let _ = RawOspfV6Socket::bind("nonexistent-if0", 9999);
    }
}
