//! Hard bounds on remotely supplied protocol state.

#[test]
fn existing_entries_remain_replaceable_at_capacity() {
    assert!(admit(LSAS, true, LSAS));
    assert!(!admit(LSAS, false, LSAS));
    assert!(admit(NEIGHBORS - 1, false, NEIGHBORS));
}

pub(crate) const NEIGHBORS: usize = 1024;
pub(crate) const LSAS: usize = 16_384;
pub(crate) const fn admit(count: usize, existing: bool, limit: usize) -> bool {
    existing || count < limit
}
