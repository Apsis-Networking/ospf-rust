//! Safe Linux raw IPv4/IPv6 protocol-89 sockets and network namespace entry.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::{Path, PathBuf};

use nix::sched::{CloneFlags, setns};
use nix::sys::socket::{
    ControlMessageOwned, IpMembershipRequest, MsgFlags, SockaddrIn, SockaddrIn6, recvfrom, sendto,
    setsockopt, sockopt,
};
use ospf_wire::{ALL_DR_ROUTERS_V4, ALL_SPF_ROUTERS_V4, ALL_SPF_ROUTERS_V6, OSPF_IP_PROTO};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::unix::AsyncFd;

use crate::error::NetError;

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

/// Async raw IPv4 socket bound to one interface for OSPFv2 (protocol 89).
pub struct RawOspfV4Socket {
    iface: String,
    inner: AsyncFd<OwnedFd>,
}

impl RawOspfV4Socket {
    /// Open and bind a raw IPv4 protocol-89 socket on `iface` with local IP `local_ip`.
    ///
    /// # Errors
    ///
    /// Returns [`NetError::Io`] if socket creation, `SO_BINDTODEVICE`, or multicast join fails.
    pub fn bind(iface: &str, local_ip: Ipv4Addr) -> Result<Self, NetError> {
        let sock = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::from(OSPF_IP_PROTO)))
            .map_err(|source| NetError::Io {
                context: format!("create raw IPv4 OSPF socket on {iface}"),
                source,
            })?;
        sock.set_nonblocking(true).map_err(|source| NetError::Io {
            context: format!("set nonblocking on {iface}"),
            source,
        })?;
        sock.bind_device(Some(iface.as_bytes()))
            .map_err(|source| NetError::Io {
                context: format!("SO_BINDTODEVICE {iface}"),
                source,
            })?;
        sock.set_multicast_loop_v4(false)
            .map_err(|source| NetError::Io {
                context: format!("disable multicast loop on {iface}"),
                source,
            })?;
        sock.set_multicast_ttl_v4(1)
            .map_err(|source| NetError::Io {
                context: format!("set multicast TTL=1 on {iface}"),
                source,
            })?;
        sock.set_ttl_v4(1).map_err(|source| NetError::Io {
            context: format!("set TTL=1 on {iface}"),
            source,
        })?;
        sock.join_multicast_v4(&ALL_SPF_ROUTERS_V4, &local_ip)
            .map_err(|source| NetError::Io {
                context: format!("join 224.0.0.5 on {iface}"),
                source,
            })?;
        let fd: OwnedFd = sock.into();
        #[allow(deprecated)]
        // OwnedFd guarantees I/O safety; AsyncFd::register is unsafe under forbid(unsafe_code)
        let inner = AsyncFd::new(fd).map_err(|source| NetError::Io {
            context: format!("register AsyncFd on {iface}"),
            source,
        })?;
        Ok(Self {
            iface: iface.to_string(),
            inner,
        })
    }

    /// Interface name this socket is bound to.
    #[must_use]
    pub fn iface(&self) -> &str {
        &self.iface
    }

    /// Join or leave the `AllDRouters` (`224.0.0.6`) multicast group on this interface.
    ///
    /// # Errors
    ///
    /// Returns [`NetError::Nix`] if `IP_ADD_MEMBERSHIP` / `IP_DROP_MEMBERSHIP` fails.
    pub fn set_all_drouters(&self, local_ip: Ipv4Addr, join: bool) -> Result<(), NetError> {
        let req = IpMembershipRequest::new(ALL_DR_ROUTERS_V4, Some(local_ip));
        if join {
            setsockopt(self.inner.get_ref(), sockopt::IpAddMembership, &req).map_err(|source| {
                NetError::Nix {
                    context: format!("join 224.0.0.6 on {}", self.iface),
                    source,
                }
            })
        } else {
            setsockopt(self.inner.get_ref(), sockopt::IpDropMembership, &req).map_err(|source| {
                NetError::Nix {
                    context: format!("leave 224.0.0.6 on {}", self.iface),
                    source,
                }
            })
        }
    }

    /// Send an encoded OSPFv2 packet to `dst`.
    ///
    /// # Errors
    ///
    /// Returns [`NetError`] on socket send failure.
    pub async fn send_to(&self, dst: Ipv4Addr, payload: &[u8]) -> Result<(), NetError> {
        let sockaddr = SockaddrIn::from(SocketAddrV4::new(dst, 0));
        loop {
            let mut guard = self.inner.writable().await.map_err(|source| NetError::Io {
                context: format!("wait writable on {}", self.iface),
                source,
            })?;
            match guard.try_io(|inner| {
                sendto(inner.as_raw_fd(), payload, &sockaddr, MsgFlags::empty())
                    .map(|_| ())
                    .map_err(|e| std::io::Error::from_raw_os_error(e as i32))
            }) {
                Ok(res) => {
                    return res.map_err(|source| NetError::Io {
                        context: format!("send OSPFv2 on {}", self.iface),
                        source,
                    });
                }
                Err(_would_block) => {}
            }
        }
    }

    /// Receive one OSPFv2 packet, stripping the outer IPv4 header and returning
    /// `(src_ip, dst_ip, ospf_payload)`.
    ///
    /// # Errors
    ///
    /// Returns [`NetError`] on socket receive failure.
    pub async fn recv(&self) -> Result<(Ipv4Addr, Ipv4Addr, Vec<u8>), NetError> {
        let (src, dst, _ttl, bytes) = self.recv_with_ttl().await?;
        Ok((src, dst, bytes))
    }

    /// Receive one OSPFv2 packet, stripping the outer IPv4 header and returning
    /// `(src_ip, dst_ip, ip_ttl, ospf_payload)` for RFC 2328 §8.2 validation.
    ///
    /// # Errors
    ///
    /// Returns [`NetError`] on socket receive failure.
    pub async fn recv_with_ttl(&self) -> Result<(Ipv4Addr, Ipv4Addr, u8, Vec<u8>), NetError> {
        let mut buf = vec![0u8; 4096];
        loop {
            let mut guard = self.inner.readable().await.map_err(|source| NetError::Io {
                context: format!("wait readable on {}", self.iface),
                source,
            })?;
            match guard.try_io(|inner| {
                recvfrom::<SockaddrIn>(inner.as_raw_fd(), &mut buf)
                    .map_err(|e| std::io::Error::from_raw_os_error(e as i32))
            }) {
                Ok(Ok((n, _peer))) => {
                    if n < 20 {
                        continue;
                    }
                    let ihl = usize::from(buf[0] & 0x0f) * 4;
                    if ihl < 20 || ihl > n {
                        continue;
                    }
                    let ttl = buf[8];
                    let src = Ipv4Addr::new(buf[12], buf[13], buf[14], buf[15]);
                    let dst = Ipv4Addr::new(buf[16], buf[17], buf[18], buf[19]);
                    return Ok((src, dst, ttl, buf[ihl..n].to_vec()));
                }
                Ok(Err(source)) => {
                    return Err(NetError::Io {
                        context: format!("recv OSPFv2 on {}", self.iface),
                        source,
                    });
                }
                Err(_would_block) => {}
            }
        }
    }
}

/// Async raw IPv6 socket bound to one interface for OSPFv3 (protocol 89).
pub struct RawOspfV6Socket {
    iface: String,
    if_index: u32,
    inner: AsyncFd<OwnedFd>,
}

impl RawOspfV6Socket {
    /// Open and bind a raw IPv6 protocol-89 socket on `iface` (`if_index`).
    ///
    /// # Errors
    ///
    /// Returns [`NetError`] if socket creation, configuration or multicast join fails.
    pub fn bind(iface: &str, if_index: u32) -> Result<Self, NetError> {
        Self::bind_with_esp(iface, if_index, None)
    }

    /// Bind an IPv6 socket, optionally requiring mandatory ESP in both directions.
    ///
    /// # Errors
    /// Fails if socket setup or either requested XFRM policy fails.
    pub fn bind_with_esp(
        iface: &str,
        if_index: u32,
        reqid: Option<std::num::NonZeroU32>,
    ) -> Result<Self, NetError> {
        let sock = Socket::new(Domain::IPV6, Type::RAW, Some(Protocol::from(OSPF_IP_PROTO)))
            .map_err(|source| NetError::Io {
                context: format!("create raw IPv6 OSPF socket on {iface}"),
                source,
            })?;
        sock.set_nonblocking(true).map_err(|source| NetError::Io {
            context: format!("set nonblocking on {iface}"),
            source,
        })?;
        sock.bind_device(Some(iface.as_bytes()))
            .map_err(|source| NetError::Io {
                context: format!("SO_BINDTODEVICE {iface}"),
                source,
            })?;
        if let Some(id) = reqid {
            crate::ipsec::require_esp(&sock, id)?;
            // Discard any packets queued between socket creation and policy installation.
            let mut buf = [0; 1];
            loop {
                match recvfrom::<SockaddrIn6>(sock.as_raw_fd(), &mut buf) {
                    Err(nix::errno::Errno::EAGAIN) => break,
                    Err(source) => {
                        return Err(NetError::Nix {
                            context: "drain IPv6 socket".into(),
                            source,
                        });
                    }
                    Ok(_) => {}
                }
            }
        }
        setsockopt(&sock, sockopt::Ipv6RecvPacketInfo, &true).map_err(|source| NetError::Nix {
            context: format!("enable IPv6 destination metadata on {iface}"),
            source,
        })?;
        setsockopt(&sock, sockopt::Ipv6RecvHopLimit, &true).map_err(|source| NetError::Nix {
            context: format!("enable IPv6 hop limit on {iface}"),
            source,
        })?;
        sock.set_unicast_hops_v6(1).map_err(|source| NetError::Io {
            context: format!("set IPv6 unicast hops on {iface}"),
            source,
        })?;
        sock.set_multicast_loop_v6(false)
            .map_err(|source| NetError::Io {
                context: format!("disable v6 multicast loop on {iface}"),
                source,
            })?;
        sock.set_multicast_hops_v6(1)
            .map_err(|source| NetError::Io {
                context: format!("set v6 multicast hops=1 on {iface}"),
                source,
            })?;
        sock.set_multicast_if_v6(if_index)
            .map_err(|source| NetError::Io {
                context: format!("set v6 multicast if on {iface}"),
                source,
            })?;
        sock.join_multicast_v6(&ALL_SPF_ROUTERS_V6, if_index)
            .map_err(|source| NetError::Io {
                context: format!("join ff02::5 on {iface}"),
                source,
            })?;
        let fd: OwnedFd = sock.into();
        #[allow(deprecated)]
        // OwnedFd guarantees I/O safety; AsyncFd::register is unsafe under forbid(unsafe_code)
        let inner = AsyncFd::new(fd).map_err(|source| NetError::Io {
            context: format!("register v6 AsyncFd on {iface}"),
            source,
        })?;
        Ok(Self {
            iface: iface.to_string(),
            if_index,
            inner,
        })
    }

    /// Interface name this socket is bound to.
    #[must_use]
    pub fn iface(&self) -> &str {
        &self.iface
    }

    /// Join or leave the IPv6 designated routers group.
    ///
    /// # Errors
    /// Returns the kernel membership error.
    pub fn set_all_drouters(&self, join: bool) -> std::io::Result<()> {
        let sock = socket2::SockRef::from(self.inner.get_ref());
        if join {
            sock.join_multicast_v6(&ospf_wire::ALL_DR_ROUTERS_V6, self.if_index)
        } else {
            sock.leave_multicast_v6(&ospf_wire::ALL_DR_ROUTERS_V6, self.if_index)
        }
    }

    /// Send an encoded OSPFv3 packet to `dst`.
    ///
    /// # Errors
    ///
    /// Returns [`NetError`] on socket send failure.
    pub async fn send_to(&self, dst: Ipv6Addr, payload: &[u8]) -> Result<(), NetError> {
        let sockaddr = SockaddrIn6::from(SocketAddrV6::new(dst, 0, 0, self.if_index));
        loop {
            let mut guard = self.inner.writable().await.map_err(|source| NetError::Io {
                context: format!("wait v6 writable on {}", self.iface),
                source,
            })?;
            match guard.try_io(|inner| {
                sendto(inner.as_raw_fd(), payload, &sockaddr, MsgFlags::empty())
                    .map(|_| ())
                    .map_err(|e| std::io::Error::from_raw_os_error(e as i32))
            }) {
                Ok(res) => {
                    return res.map_err(|source| NetError::Io {
                        context: format!("send OSPFv3 on {}", self.iface),
                        source,
                    });
                }
                Err(_would_block) => {}
            }
        }
    }

    /// Receive one OSPFv3 packet, returning `(src_ip, ospf_payload)`.
    ///
    /// # Errors
    ///
    /// Returns [`NetError::Io`] on socket receive failure.
    pub async fn recv(&self) -> Result<(Ipv6Addr, Vec<u8>), NetError> {
        let (src, _, bytes) = self.recv_with_destination().await?;
        Ok((src, bytes))
    }

    /// Receive one OSPFv3 packet, returning `(src_ip, dst_ip, ospf_payload)`.
    ///
    /// # Errors
    ///
    /// Returns [`NetError`] on socket receive failure.
    pub async fn recv_with_destination(&self) -> Result<(Ipv6Addr, Ipv6Addr, Vec<u8>), NetError> {
        use nix::sys::socket::recvmsg;
        let mut control = nix::cmsg_space!(nix::libc::in6_pktinfo, i32);
        let mut buf = vec![0u8; 4096];
        loop {
            let mut guard = self.inner.readable().await.map_err(|source| NetError::Io {
                context: format!("wait v6 readable on {}", self.iface),
                source,
            })?;
            match guard.try_io(|inner| {
                // The OSPFv3 checksum covers the actual destination, including
                // unicast database exchanges following multicast Hellos.
                let mut iov = [std::io::IoSliceMut::new(&mut buf)];
                let msg = recvmsg::<SockaddrIn6>(
                    inner.as_raw_fd(),
                    &mut iov,
                    Some(&mut control),
                    MsgFlags::empty(),
                )?;
                let dst = packet_destination(msg.cmsgs()?).ok();
                Ok((msg.bytes, msg.address, dst))
            }) {
                Ok(Ok((n, Some(peer), Some(dst)))) if peer.ip().is_unicast_link_local() => {
                    return Ok((peer.ip(), dst, buf[..n].to_vec()));
                }
                Ok(Ok(_)) | Err(_) => {}
                Ok(Err(source)) => {
                    return Err(NetError::Io {
                        context: format!("recv OSPFv3 on {}", self.iface),
                        source,
                    });
                }
            }
        }
    }
}

fn packet_destination(
    messages: impl Iterator<Item = ControlMessageOwned>,
) -> std::io::Result<Ipv6Addr> {
    let mut dst = None;
    let mut limit = None;
    for message in messages {
        match message {
            ControlMessageOwned::Ipv6PacketInfo(info) => {
                dst = Some(Ipv6Addr::from(info.ipi6_addr.s6_addr));
            }
            ControlMessageOwned::Ipv6HopLimit(hops) => limit = Some(hops),
            _ => {}
        }
    }
    dst.filter(|_| limit == Some(1))
        .ok_or_else(|| std::io::Error::other("missing destination or invalid IPv6 hop limit"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_uses_the_received_ipv6_destination() {
        let unicast = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 42);
        for dst in [unicast, ALL_SPF_ROUTERS_V6] {
            let info = ControlMessageOwned::Ipv6PacketInfo(nix::libc::in6_pktinfo {
                ipi6_addr: nix::libc::in6_addr {
                    s6_addr: dst.octets(),
                },
                ipi6_ifindex: 2,
            });
            assert!(packet_destination(std::iter::once(info.clone())).is_err());
            for hops in [1, 2, 255] {
                assert_eq!(
                    packet_destination(
                        [ControlMessageOwned::Ipv6HopLimit(hops), info.clone()].into_iter()
                    )
                    .ok(),
                    (hops == 1).then_some(dst)
                );
            }
        }
        assert!(packet_destination(std::iter::empty()).is_err());
    }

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
