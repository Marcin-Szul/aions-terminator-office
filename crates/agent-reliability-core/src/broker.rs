//! Typed interface to the *existing trusted broker*.
//!
//! This crate deliberately does NOT implement an authorization broker, receipt
//! authority, or a competing WAL. It consumes [`TrustedBroker`]; the production
//! harness wires its own trusted implementation here. [`MemoryJournalBroker`]
//! and [`FlakyBroker`] are reference/test fixtures only.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;

use crate::error::CoreResult;
use crate::obligation::{Obligation, Outcome};

/// Opaque, broker-assigned intent token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntentReceipt {
    pub id: String,
}

/// The trusted broker records intents *before* external effects and outcomes
/// *after* them, providing the durable ground truth the core never fabricates.
pub trait TrustedBroker: Send + Sync {
    fn record_intent(&self, obligation: &Obligation) -> CoreResult<IntentReceipt>;
    fn record_outcome(&self, receipt: &IntentReceipt, outcome: &Outcome) -> CoreResult<()>;
    fn lookup_outcome(&self, receipt: &IntentReceipt) -> CoreResult<Option<Outcome>>;
}

/// Reference fixture: in-memory broker with a durable-style record shape.
/// NOT for production persistence — production wires the trusted broker.
#[derive(Default)]
pub struct MemoryJournalBroker {
    next_id: AtomicU64,
    entries: Mutex<HashMap<String, Option<Outcome>>>,
}

impl MemoryJournalBroker {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn recorded_intents(&self) -> usize {
        self.entries.lock().unwrap_or_else(|p| p.into_inner()).len()
    }
    pub fn unresolved_intents(&self) -> usize {
        self.entries
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .values()
            .filter(|o| o.is_none())
            .count()
    }
}

impl TrustedBroker for MemoryJournalBroker {
    fn record_intent(&self, _obligation: &Obligation) -> CoreResult<IntentReceipt> {
        let id = format!(
            "intent-{}-{}",
            std::process::id(),
            self.next_id.fetch_add(1, Ordering::SeqCst)
        );
        self.entries
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(id.clone(), None);
        Ok(IntentReceipt { id })
    }

    fn record_outcome(&self, receipt: &IntentReceipt, outcome: &Outcome) -> CoreResult<()> {
        let mut g = self.entries.lock().unwrap_or_else(|p| p.into_inner());
        match g.get_mut(&receipt.id) {
            Some(slot) => {
                *slot = Some(*outcome);
                Ok(())
            }
            None => Err(crate::error::CoreError::BrokerError(format!(
                "unknown receipt {}",
                receipt.id
            ))),
        }
    }

    fn lookup_outcome(&self, receipt: &IntentReceipt) -> CoreResult<Option<Outcome>> {
        Ok(self
            .entries
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&receipt.id)
            .copied()
            .flatten())
    }
}

/// Test fixture: broker that can be made to fail intent or outcome recording
/// (simulating broker outage), to exercise ambiguity handling.
pub struct FlakyBroker {
    inner: MemoryJournalBroker,
    pub fail_intent: AtomicBool,
    pub fail_outcome: AtomicBool,
}

impl FlakyBroker {
    pub fn new() -> Self {
        Self {
            inner: MemoryJournalBroker::new(),
            fail_intent: AtomicBool::new(false),
            fail_outcome: AtomicBool::new(false),
        }
    }
}

impl Default for FlakyBroker {
    fn default() -> Self {
        Self::new()
    }
}

impl TrustedBroker for FlakyBroker {
    fn record_intent(&self, obligation: &Obligation) -> CoreResult<IntentReceipt> {
        if self.fail_intent.load(Ordering::SeqCst) {
            return Err(crate::error::CoreError::BrokerError("injected intent failure".into()));
        }
        self.inner.record_intent(obligation)
    }

    fn record_outcome(&self, receipt: &IntentReceipt, outcome: &Outcome) -> CoreResult<()> {
        if self.fail_outcome.load(Ordering::SeqCst) {
            return Err(crate::error::CoreError::BrokerError("injected outcome failure".into()));
        }
        self.inner.record_outcome(receipt, outcome)
    }

    fn lookup_outcome(&self, receipt: &IntentReceipt) -> CoreResult<Option<Outcome>> {
        self.inner.lookup_outcome(receipt)
    }
}

/// Crash-test fixture: file-backed broker whose intents/outcomes survive
/// process death, playing the role of the harness's durable trusted broker in
/// the SIGKILL recovery tests. This is NOT a production component and not a
/// second authority inside the core — production wires the harness's real
/// broker into [`TrustedBroker`].
pub struct FileJournalBroker {
    dir: crate::fsops::SafeDir,
    next: AtomicU64,
}

impl FileJournalBroker {
    /// Open (and if needed create) a broker journal directory inside `base`.
    pub fn open(base: &std::sync::Arc<crate::fsops::SafeDir>, subdir: &str) -> CoreResult<Self> {
        let marker = format!("{subdir}/.keep");
        if base.read_file_hash(&marker)?.is_none() {
            base.write_replace(&marker, b"", None, false)?;
        }
        // 2026-12-01 Klaudia (T2000 P4-QC-003): descriptor-relative, never re-resolved by path.
        Ok(Self {
            dir: base.open_subdir(subdir, crate::fsops::FsyncMode::Auto)?,
            next: AtomicU64::new(0),
        })
    }
}

impl TrustedBroker for FileJournalBroker {
    fn record_intent(&self, obligation: &Obligation) -> CoreResult<IntentReceipt> {
        let id = format!(
            "i-{}-{}-{}",
            std::process::id(),
            self.next.fetch_add(1, Ordering::SeqCst),
            crate::hash::hex(&crate::sys::random_bytes(8)?)
        );
        let mut w = crate::codec::BufWriter::new();
        obligation.encode(&mut w);
        self.dir
            .write_create_exclusive(&format!("{id}.intent"), &w.into_vec())?;
        Ok(IntentReceipt { id })
    }

    fn record_outcome(&self, receipt: &IntentReceipt, outcome: &Outcome) -> CoreResult<()> {
        let mut w = crate::codec::BufWriter::new();
        w.put_u8(outcome.to_u8());
        self.dir.write_replace(&format!("{}.outcome", receipt.id), &w.into_vec(), None, false)?;
        Ok(())
    }

    fn lookup_outcome(&self, receipt: &IntentReceipt) -> CoreResult<Option<Outcome>> {
        match self.dir.read_file(&format!("{}.outcome", receipt.id)) {
            Ok(bytes) => {
                let tag = bytes.first().copied().unwrap_or(255);
                Ok(Some(Outcome::from_u8(tag)?))
            }
            Err(crate::error::CoreError::NotFound { .. }) => Ok(None),
            Err(e) => Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::CoreError;

    #[test]
    fn memory_broker_flow() {
        let b = MemoryJournalBroker::new();
        let ob = Obligation {
            id: 1,
            kind: crate::obligation::ObligationKind::ExternalFileWrite { path: "x".into(), intended_sha256: None, prior_sha256: None },
            state: crate::obligation::ObligationState::IntentRecorded,
            receipt: None,
            updated_seq: 0,
        };
        let r = b.record_intent(&ob).unwrap();
        assert!(b.lookup_outcome(&r).unwrap().is_none());
        b.record_outcome(&r, &Outcome::Done).unwrap();
        assert_eq!(b.lookup_outcome(&r).unwrap(), Some(Outcome::Done));
        let bad = IntentReceipt { id: "nope".into() };
        assert!(matches!(
            b.record_outcome(&bad, &Outcome::Done),
            Err(CoreError::BrokerError(_))
        ));
    }
}
