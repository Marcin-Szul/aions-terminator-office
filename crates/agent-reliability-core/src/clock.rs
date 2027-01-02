//! Injected time source. Deterministic runs and tests use `FakeClock`.

use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

pub trait Clock: Send + Sync {
    /// Milliseconds since an arbitrary epoch (monotonic enough for budgets).
    fn now_ms(&self) -> u64;
}

#[derive(Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }
}

#[derive(Debug)]
pub struct FakeClock {
    current: Mutex<u64>,
}

impl FakeClock {
    pub fn new(start_ms: u64) -> Self {
        Self { current: Mutex::new(start_ms) }
    }
    pub fn advance(&self, ms: u64) {
        let mut g = self.current.lock().unwrap_or_else(|p| p.into_inner());
        *g += ms;
    }
    pub fn set(&self, ms: u64) {
        let mut g = self.current.lock().unwrap_or_else(|p| p.into_inner());
        *g = ms;
    }
}

impl Clock for FakeClock {
    fn now_ms(&self) -> u64 {
        *self.current.lock().unwrap_or_else(|p| p.into_inner())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fake_clock_advances() {
        let c = FakeClock::new(1000);
        assert_eq!(c.now_ms(), 1000);
        c.advance(250);
        assert_eq!(c.now_ms(), 1250);
        c.set(10);
        assert_eq!(c.now_ms(), 10);
    }
}
