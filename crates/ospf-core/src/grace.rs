//! Bounded helper lifetime for one existing full adjacency.
#[derive(Clone, Debug, Default)]
pub(crate) struct Helper {
    last: Option<i32>,
    deadline: u64,
    preserving: bool,
}

impl Helper {
    pub(crate) fn update(&mut self, seq: i32, remaining: u32, now: u64) {
        if self.last.is_some_and(|s| seq < s) {
            return;
        }
        if remaining == 0 {
            self.cancel();
        } else if self.last != Some(seq) {
            self.preserving = true;
            self.deadline = now.saturating_add(u64::from(remaining.min(120)) * 1000);
        }
        self.last = Some(seq);
    }
    // A one-way Hello can move a restarting peer to Init without removing
    // its old topology. Reconcile that topology once when assistance ends.
    pub(crate) fn release(&mut self, now: u64, enabled: bool) -> bool {
        if enabled && self.active(now) {
            return false;
        }
        self.cancel();
        std::mem::take(&mut self.preserving)
    }
    pub(crate) fn cancel(&mut self) {
        self.deadline = 0;
    }
    pub(crate) fn active(&self, now: u64) -> bool {
        now < self.deadline
    }
}

#[test]
fn helper_has_a_fixed_deadline_and_honors_flush() {
    let mut h = Helper::default();
    h.update(2, 30, 10);
    h.update(2, 30, 5000);
    h.update(1, 0, 5001);
    assert!(h.active(30009));
    assert!(!h.active(30010));
    h.update(3, 240, 40000);
    assert!(!h.active(160_000));
    h.update(3, 0, 40001);
    assert!(!h.active(40002));
}
