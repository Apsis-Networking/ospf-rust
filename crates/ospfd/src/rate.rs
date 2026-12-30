//! Per-interface token buckets before packet authentication.
#[test]
fn bounds_bursts_without_starving_other_links() {
    let mut budget = Budget::default();
    for _ in 0..256 {
        assert!(budget.accept("lan", 0));
    }
    assert!(!budget.accept("lan", 0));
    assert!(budget.accept("other", 0));
    assert!(budget.accept("lan", 1));
    assert!(!budget.accept("lan", 1));
}

#[derive(Default)]
pub(super) struct Budget(std::collections::BTreeMap<String, (u64, u64)>);

impl Budget {
    pub(super) fn accept(&mut self, iface: &str, now_ms: u64) -> bool {
        let (last, tokens) = self.0.entry(iface.to_owned()).or_insert((now_ms, 256));
        *tokens = tokens.saturating_add(now_ms.saturating_sub(*last)).min(256);
        *last = now_ms.max(*last);
        if *tokens == 0 {
            return false;
        }
        *tokens -= 1;
        true
    }
}
