//! Cooperative cancellation.
//!
//! Semantics (conservative, race-safe):
//!
//! * Once cancelled, every engine entry point that would start a new external
//!   effect refuses with [`CoreError::Cancelled`].
//! * An effect already in flight records its *true* outcome — cancellation
//!   never fabricates an "it failed" claim about an external write that
//!   actually completed, and never records success for an effect that was
//!   aborted. The only source of ambiguity is a *crash*, which is handled by
//!   reconciliation, not by cancellation.
//! * Commit points (state transitions, completion) re-check the token before
//!   the checkpoint is persisted, so a cancel that wins the race prevents the
//!   commit and the run settles in a consistent, durably recorded state.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

#[derive(Debug, Default)]
pub struct CancelToken {
    cancelled: AtomicBool,
    version: AtomicU64,
}

impl CancelToken {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    pub fn version(&self) -> u64 {
        self.version.load(Ordering::SeqCst)
    }

    /// Set the cancel flag. Returns the new version counter (monotonic).
    pub fn cancel(&self) -> u64 {
        self.cancelled.store(true, Ordering::SeqCst);
        self.version.fetch_add(1, Ordering::SeqCst) + 1
    }

    /// Checkpoint-style guard: error if cancelled.
    pub fn check(&self) -> Result<(), crate::error::CoreError> {
        if self.is_cancelled() {
            Err(crate::error::CoreError::Cancelled)
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basic_semantics() {
        let t = CancelToken::new();
        assert!(!t.is_cancelled());
        assert!(t.check().is_ok());
        let v1 = t.cancel();
        assert_eq!(t.version(), v1);
        assert!(t.is_cancelled());
        let v2 = t.cancel();
        assert!(v2 > v1);
        assert!(t.check().is_err());
    }
}
