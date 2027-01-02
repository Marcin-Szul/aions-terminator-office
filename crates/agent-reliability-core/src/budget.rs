//! Bounded retries and execution budgets.
//!
//! Retry backoff is deterministic (seeded pseudo-jitter), so a run can be
//! replayed from its checkpoint with identical decisions. Budgets are hard
//! ceilings: exceeding one returns [`CoreError::BudgetExhausted`] and emits a
//! strategy signal — it never silently resets.

#[derive(Debug, Clone)]
pub struct RetryPolicy {
    pub max_attempts: u32,
    pub base_delay_ms: u64,
    pub max_delay_ms: u64,
    pub seed: u64,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 3,
            base_delay_ms: 100,
            max_delay_ms: 5_000,
            seed: 0x5EED_0001,
        }
    }
}

impl RetryPolicy {
    pub fn can_retry(&self, attempt: u32) -> bool {
        attempt < self.max_attempts
    }

    /// Exponential backoff with deterministic jitter: `base << attempt` capped,
    /// plus jitter derived from (seed, attempt) via FNV-1a — no wall-clock
    /// involvement, reproducible across restores.
    pub fn delay_ms(&self, attempt: u32) -> u64 {
        let shift = attempt.min(20);
        let exp = self.base_delay_ms.saturating_mul(1u64 << shift);
        let capped = exp.min(self.max_delay_ms);
        let j = crate::hash::fnv1a64(&self.seed.to_le_bytes())
            ^ crate::hash::fnv1a64(&attempt.to_le_bytes())
            ^ crate::hash::fnv1a64(&capped.to_le_bytes());
        let jitter = j % (capped / 4 + 1);
        capped.saturating_add(jitter).min(self.max_delay_ms)
    }
}

/// Hard execution ceilings for a run. Values are absolute (deadline in clock
/// milliseconds) and cumulative (counts/bytes).
#[derive(Debug, Clone, Default)]
pub struct BudgetLimits {
    pub max_tool_calls: Option<u64>,
    pub max_bytes_written: Option<u64>,
    /// Absolute wall-clock deadline in the injected clock's milliseconds.
    pub deadline_ms: Option<u64>,
    pub max_escalations: Option<u32>,
}

#[derive(Debug, Clone, Default)]
pub struct ExecutionBudget {
    pub limits: BudgetLimits,
    used_tool_calls: u64,
    used_bytes: u64,
    used_escalations: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BudgetCheck {
    Allowed,
    Exhausted(&'static str),
}

impl ExecutionBudget {
    pub fn new(limits: BudgetLimits) -> Self {
        Self { limits, used_tool_calls: 0, used_bytes: 0, used_escalations: 0 }
    }

    pub fn consume_tool_call(&mut self, now_ms: u64) -> Result<(), &'static str> {
        if let Some(d) = self.limits.deadline_ms {
            if now_ms >= d {
                return Err("deadline");
            }
        }
        if let Some(m) = self.limits.max_tool_calls {
            if self.used_tool_calls >= m {
                return Err("tool_calls");
            }
            self.used_tool_calls += 1;
        } else {
            self.used_tool_calls += 1;
        }
        Ok(())
    }

    pub fn consume_bytes(&mut self, n: usize) -> Result<(), &'static str> {
        let next = self
            .used_bytes
            .checked_add(n as u64)
            .ok_or("bytes_written")?;
        if let Some(m) = self.limits.max_bytes_written {
            if next > m {
                return Err("bytes_written");
            }
        }
        self.used_bytes = next;
        Ok(())
    }

    pub fn consume_escalation(&mut self) -> Result<(), &'static str> {
        if let Some(m) = self.limits.max_escalations {
            if self.used_escalations >= m {
                return Err("escalations");
            }
        }
        self.used_escalations += 1;
        Ok(())
    }

    pub fn used_tool_calls(&self) -> u64 {
        self.used_tool_calls
    }
    pub fn used_bytes(&self) -> u64 {
        self.used_bytes
    }
    pub fn used_escalations(&self) -> u32 {
        self.used_escalations
    }

    pub fn set_used(&mut self, tool_calls: u64, bytes: u64, escalations: u32) {
        self.used_tool_calls = tool_calls;
        self.used_bytes = bytes;
        self.used_escalations = escalations;
    }

    pub fn reset_progress(&mut self) {
        // Budgets never reset; kept for API symmetry with governor.
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_bounds() {
        let p = RetryPolicy::default();
        assert!(p.can_retry(0) && p.can_retry(2));
        assert!(!p.can_retry(3));
        for a in 0..10u32 {
            let d = p.delay_ms(a);
            assert!(d >= p.base_delay_ms.min(p.max_delay_ms));
            assert!(d <= p.max_delay_ms);
        }
        // Deterministic
        assert_eq!(p.delay_ms(2), p.delay_ms(2));
    }

    #[test]
    fn budget_tool_calls_hard_stop() {
        let mut b = ExecutionBudget::new(BudgetLimits { max_tool_calls: Some(3), ..Default::default() });
        for _ in 0..3 {
            assert!(b.consume_tool_call(0).is_ok());
        }
        assert_eq!(b.consume_tool_call(0), Err("tool_calls"));
    }

    #[test]
    fn budget_bytes_never_exceed() {
        let mut b = ExecutionBudget::new(BudgetLimits { max_bytes_written: Some(10), ..Default::default() });
        assert!(b.consume_bytes(6).is_ok());
        assert_eq!(b.consume_bytes(5), Err("bytes_written"));
        assert!(b.consume_bytes(4).is_ok());
    }

    #[test]
    fn budget_deadline() {
        let mut b = ExecutionBudget::new(BudgetLimits { deadline_ms: Some(100), ..Default::default() });
        assert!(b.consume_tool_call(99).is_ok());
        assert_eq!(b.consume_tool_call(100), Err("deadline"));
    }

    #[test]
    fn budget_bytes_overflow_near_u64_max_fails_safely() {
        // With explicit limit = u64::MAX
        let mut b = ExecutionBudget::new(BudgetLimits {
            max_bytes_written: Some(u64::MAX),
            ..Default::default()
        });
        b.set_used(0, u64::MAX - 5, 0);
        assert_eq!(b.consume_bytes(6), Err("bytes_written"));
        assert_eq!(b.used_bytes(), u64::MAX - 5);
        assert!(b.consume_bytes(5).is_ok());
        assert_eq!(b.used_bytes(), u64::MAX);
        assert_eq!(b.consume_bytes(1), Err("bytes_written"));
        assert_eq!(b.used_bytes(), u64::MAX);

        // Without explicit limit (max_bytes_written = None)
        let mut b_unbounded = ExecutionBudget::new(BudgetLimits::default());
        b_unbounded.set_used(0, u64::MAX - 2, 0);
        assert_eq!(b_unbounded.consume_bytes(3), Err("bytes_written"));
        assert_eq!(b_unbounded.used_bytes(), u64::MAX - 2);
    }

    #[test]
    fn retry_delay_ms_never_panics_with_extreme_values() {
        for (base, max) in [
            (u64::MAX, u64::MAX),
            (u64::MAX / 2, u64::MAX),
            (1, u64::MAX),
            (0, 0),
            (100, 0),
            (u64::MAX, u64::MAX - 1),
        ] {
            let p = RetryPolicy {
                max_attempts: 10,
                base_delay_ms: base,
                max_delay_ms: max,
                seed: u64::MAX,
            };
            for attempt in [0, 1, 10, 20, 64, u32::MAX] {
                let d = p.delay_ms(attempt);
                assert!(d <= max);
            }
        }
    }
}
