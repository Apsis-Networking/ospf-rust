//! Sorted-vector RIB diffing and shared Dijkstra/route-table helper utilities.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};
use std::net::Ipv4Addr;

use ipnet::{IpNet, Ipv4Net};

use crate::types::{FibUpdate, Nexthop, RouteEntry};

/// Relax a vertex in Dijkstra's algorithm with ECMP next-hop aggregation.
pub(crate) fn relax_vertex<V: Ord + Copy>(
    target: V,
    next_cost: u32,
    hops: BTreeSet<Nexthop>,
    dist: &mut BTreeMap<V, u32>,
    first_hops: &mut BTreeMap<V, BTreeSet<Nexthop>>,
    heap: &mut BinaryHeap<Reverse<(u32, V)>>,
) {
    match dist.get(&target).copied() {
        None => {
            dist.insert(target, next_cost);
            first_hops.insert(target, hops);
            heap.push(Reverse((next_cost, target)));
        }
        Some(best) if next_cost < best => {
            dist.insert(target, next_cost);
            first_hops.insert(target, hops);
            heap.push(Reverse((next_cost, target)));
        }
        Some(best) if next_cost == best => {
            first_hops.entry(target).or_default().extend(hops);
        }
        Some(_) => {}
    }
}

/// Insert or merge an ECMP route candidate into a prefix map.
pub(crate) fn insert_route<K: Ord>(
    routes: &mut BTreeMap<K, (u32, BTreeSet<Nexthop>)>,
    prefix: K,
    cost: u32,
    hops: &BTreeSet<Nexthop>,
) {
    routes
        .entry(prefix)
        .and_modify(|p| merge_path(p, cost, hops))
        .or_insert_with(|| (cost, hops.clone()));
}

pub(crate) fn merge_path(
    (best, existing): &mut (u32, BTreeSet<Nexthop>),
    cost: u32,
    hops: &BTreeSet<Nexthop>,
) {
    if cost < *best {
        *best = cost;
        existing.clone_from(hops);
    } else if cost == *best {
        existing.extend(hops.iter().cloned());
    }
}

/// Convert a prefix map into a sorted `Vec<RouteEntry>`.
pub(crate) fn finalize_routes(
    routes: BTreeMap<IpNet, (u32, BTreeSet<Nexthop>)>,
) -> Vec<RouteEntry> {
    routes
        .into_iter()
        .map(|(prefix, (metric, hops))| RouteEntry {
            prefix,
            nexthops: hops.into_iter().collect(),
            metric,
        })
        .collect()
}

/// Construct a truncated [`Ipv4Net`] from an IPv4 address and contiguous subnet mask.
pub(crate) fn ipv4_net_from_mask(addr: Ipv4Addr, mask: Ipv4Addr) -> Option<Ipv4Net> {
    let mask_u32 = u32::from(mask);
    let prefix_len = u8::try_from(mask_u32.leading_ones()).ok()?;
    Ipv4Net::new(addr, prefix_len).ok().map(|n| n.trunc())
}

/// Compute minimal incremental [`FibUpdate`] operations between two sorted RIBs.
#[must_use]
pub fn diff_rib(old: &[RouteEntry], new: &[RouteEntry]) -> Vec<FibUpdate> {
    let mut updates = Vec::new();
    let mut i = 0;
    let mut j = 0;
    while i < old.len() && j < new.len() {
        match old[i].prefix.cmp(&new[j].prefix) {
            std::cmp::Ordering::Less => {
                updates.push(FibUpdate::Remove(old[i].prefix));
                i += 1;
            }
            std::cmp::Ordering::Greater => {
                updates.push(FibUpdate::Install(new[j].clone()));
                j += 1;
            }
            std::cmp::Ordering::Equal => {
                if old[i] != new[j] {
                    updates.push(FibUpdate::Install(new[j].clone()));
                }
                i += 1;
                j += 1;
            }
        }
    }
    while i < old.len() {
        updates.push(FibUpdate::Remove(old[i].prefix));
        i += 1;
    }
    while j < new.len() {
        updates.push(FibUpdate::Install(new[j].clone()));
        j += 1;
    }
    updates
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::*;

    #[test]
    fn diff_rib_emits_only_changes() {
        let p1 = IpNet::V4(Ipv4Net::new(Ipv4Addr::new(10, 0, 1, 0), 24).unwrap_or_default());
        let p2 = IpNet::V4(Ipv4Net::new(Ipv4Addr::new(10, 0, 2, 0), 24).unwrap_or_default());
        let p3 = IpNet::V4(Ipv4Net::new(Ipv4Addr::new(10, 0, 3, 0), 24).unwrap_or_default());
        let nh = vec![Nexthop {
            interface: "eth0".to_string(),
            gateway: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
        }];
        let old = vec![
            RouteEntry {
                prefix: p1,
                nexthops: nh.clone(),
                metric: 10,
            },
            RouteEntry {
                prefix: p2,
                nexthops: nh.clone(),
                metric: 10,
            },
        ];
        let new = vec![
            RouteEntry {
                prefix: p2,
                nexthops: nh.clone(),
                metric: 20,
            },
            RouteEntry {
                prefix: p3,
                nexthops: nh,
                metric: 30,
            },
        ];
        let diff = diff_rib(&old, &new);
        assert_eq!(diff.len(), 3);
        assert_eq!(diff[0], FibUpdate::Remove(p1));
        assert_eq!(diff[1], FibUpdate::Install(new[0].clone()));
        assert_eq!(diff[2], FibUpdate::Install(new[1].clone()));
    }
}
