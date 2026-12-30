//! Linux XFRM transport policies for RFC 4552. SAs are provisioned by the operator.
use crate::NetError;
use nix::{
    libc,
    sys::socket::{setsockopt, sockopt::SetStruct},
};
use std::{num::NonZeroU32, os::fd::AsFd};

// Linux UAPI linux/xfrm.h, xfrm_userpolicy_info followed by xfrm_user_tmpl.
// The final policy padding follows the ABI alignment of xfrm_lifetime_cfg.
const POLICY: usize = 164usize.next_multiple_of(std::mem::align_of::<u64>());
type Policy = [u8; POLICY + 64];

#[derive(Copy, Clone)]
struct Ipv6Policy;
nix::setsockopt_impl!(
    Ipv6Policy,
    libc::IPPROTO_IPV6,
    libc::IPV6_XFRM_POLICY,
    Policy,
    SetStruct<'_, Policy>
);

fn transport_policy(id: NonZeroU32, direction: u8) -> Policy {
    let mut bytes = [0; POLICY + 64];
    let family = 10u16.to_ne_bytes(); // AF_INET6
    bytes[40..42].copy_from_slice(&family);
    bytes[44] = 89;
    bytes[56..88].fill(0xff); // XFRM_INF packet and byte limits
    bytes[160] = direction;
    let template = &mut bytes[POLICY..];
    template[20] = 50; // IPPROTO_ESP
    template[24..26].copy_from_slice(&family);
    template[44..48].copy_from_slice(&id.get().to_ne_bytes());
    // mode = transport, optional = false. Algorithms are fixed by the SA.
    template[52..64].fill(0xff);
    bytes
}

pub(super) fn require_esp(sock: &impl AsFd, id: NonZeroU32) -> Result<(), NetError> {
    for direction in [0, 1] {
        setsockopt(sock, Ipv6Policy, &transport_policy(id, direction)).map_err(|source| {
            NetError::Nix {
                context: format!("set IPv6 XFRM policy direction {direction} reqid {id}"),
                source,
            }
        })?;
    }
    Ok(())
}

#[test]
fn both_directions_require_matching_esp() {
    for d in [0, 1] {
        let p = transport_policy(NonZeroU32::MIN, d);
        assert_eq!(p[160], d);
        assert_eq!(p[44], 89);
        assert_eq!(p[POLICY + 20], 50);
        assert_eq!(&p[POLICY + 44..POLICY + 48], &1u32.to_ne_bytes());
        assert_eq!(p[POLICY + 50], 0);
    }
}
