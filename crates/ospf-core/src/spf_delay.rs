//! IETF RFC 8405 deterministic SPF delay backoff scheduler.

use crate::types::SpfDelayConfig;

/// IETF RFC 8405 SPF backoff state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BackoffState {
    Quiet,
    ShortWait,
    LongWait,
}

/// Deterministic RFC 8405 SPF delay scheduler.
#[derive(Debug, Clone)]
pub struct SpfDelay {
    cfg: SpfDelayConfig,
    state: BackoffState,
    earliest_run: u64,
    spf_due_ms: Option<u64>,
    holddown_until_ms: Option<u64>,
    time_to_learn_until_ms: Option<u64>,
}

impl SpfDelay {
    /// Create a new SPF delay scheduler in `Quiet` state.
    #[must_use]
    pub const fn new(cfg: SpfDelayConfig) -> Self {
        Self {
            cfg,
            state: BackoffState::Quiet,
            earliest_run: 0,
            spf_due_ms: None,
            holddown_until_ms: None,
            time_to_learn_until_ms: None,
        }
    }

    /// Update configuration parameters without resetting an already scheduled run.
    pub const fn update_config(&mut self, cfg: SpfDelayConfig) {
        self.cfg = cfg;
    }

    /// Notify the scheduler of an IGP topology event at `now_ms`.
    pub fn trigger(&mut self, now_ms: u64) {
        self.expire(now_ms);
        self.holddown_until_ms = Some(now_ms.saturating_add(self.cfg.holddown_ms));
        match self.state {
            BackoffState::Quiet => {
                self.state = BackoffState::ShortWait;
                self.time_to_learn_until_ms =
                    Some(now_ms.saturating_add(self.cfg.time_to_learn_ms));
                self.schedule(now_ms.saturating_add(self.cfg.init_delay_ms));
            }
            BackoffState::ShortWait => {
                self.schedule(now_ms.saturating_add(self.cfg.short_delay_ms));
            }
            BackoffState::LongWait => {
                self.schedule(now_ms.saturating_add(self.cfg.long_delay_ms));
            }
        }
    }

    fn schedule(&mut self, due_ms: u64) {
        if self.spf_due_ms.is_none() {
            self.spf_due_ms = Some(due_ms.max(self.earliest_run));
        }
    }

    fn expire(&mut self, now_ms: u64) {
        if let Some(ttl) = self.time_to_learn_until_ms
            && now_ms >= ttl
        {
            self.time_to_learn_until_ms = None;
            if self.state == BackoffState::ShortWait {
                self.state = BackoffState::LongWait;
            }
        }
        if let Some(hd) = self.holddown_until_ms
            && now_ms >= hd
        {
            self.holddown_until_ms = None;
            self.time_to_learn_until_ms = None;
            self.state = BackoffState::Quiet;
        }
    }

    /// Advance timers to `now_ms`; returns `true` if an SPF calculation should run now.
    pub fn poll(&mut self, now_ms: u64) -> bool {
        self.expire(now_ms);
        if let Some(due) = self.spf_due_ms
            && now_ms >= due
        {
            self.earliest_run = now_ms.saturating_add(50);
            self.spf_due_ms = None;
            return true;
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_delay_coalesces_churn() {
        let mut d = SpfDelay::new(SpfDelayConfig {
            init_delay_ms: 0,
            short_delay_ms: 0,
            long_delay_ms: 0,
            ..Default::default()
        });
        d.trigger(0);
        assert!(d.poll(0));
        for n in 1..50 {
            d.trigger(n);
            assert!(!d.poll(n));
        }
        assert!(d.poll(50));
    }

    #[test]
    fn spf_delay_transitions_quiet_short_long_quiet() {
        let mut delay = SpfDelay::new(SpfDelayConfig {
            init_delay_ms: 50,
            short_delay_ms: 100,
            long_delay_ms: 500,
            holddown_ms: 1000,
            time_to_learn_ms: 200,
        });
        delay.trigger(0);
        assert!(!delay.poll(49));
        assert!(delay.poll(50));
        // Still within time_to_learn (200ms) -> ShortWait
        delay.trigger(60);
        assert!(!delay.poll(159));
        assert!(delay.poll(160));
        // Past time_to_learn -> LongWait
        assert!(!delay.poll(210));
        delay.trigger(220);
        assert!(!delay.poll(719));
        assert!(delay.poll(720));
        // Holddown expires at 220 + 1000 = 1220 -> Quiet
        assert!(!delay.poll(1250));
        delay.trigger(1300);
        assert!(delay.poll(1350));
    }
}
