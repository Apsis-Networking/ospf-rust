//! Raw IPv4 transport.
use crate::error::NetError;
use nix::sys::socket::{
    IpMembershipRequest, MsgFlags, SockaddrIn, recvfrom, sendto, setsockopt, sockopt,
};
use ospf_wire::{ALL_DR_ROUTERS_V4, ALL_SPF_ROUTERS_V4, OSPF_IP_PROTO};
use socket2::{Domain, Protocol, Socket, Type};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::fd::{AsRawFd, OwnedFd};
use tokio::io::unix::AsyncFd;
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
        self.send_with_ttl(dst, payload, 1).await
    }

    /// Send with an explicit unicast TTL for multi-hop virtual links.
    ///
    /// # Errors
    ///
    /// Returns an error if setting the TTL or sending fails.
    pub async fn send_with_ttl(
        &self,
        dst: Ipv4Addr,
        payload: &[u8],
        ttl: u8,
    ) -> Result<(), NetError> {
        let sockaddr = SockaddrIn::from(SocketAddrV4::new(dst, 0));
        loop {
            let mut guard = self.inner.writable().await.map_err(|source| NetError::Io {
                context: format!("wait writable on {}", self.iface),
                source,
            })?;
            match guard.try_io(|inner| {
                if !dst.is_multicast() {
                    socket2::SockRef::from(inner.get_ref()).set_ttl_v4(u32::from(ttl))?;
                }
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
        let mut buf = vec![0u8; usize::from(u16::MAX)];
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
