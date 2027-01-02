//! Unknown-outcome reconciliation.
//!
//! After a crash, obligations whose broker intent was recorded but whose
//! outcome was not are restored as **Ambiguous**. The engine refuses further
//! identical external effects until a [`Reconciler`] probe resolves them.
//! Probes are harness-supplied; the built-in [`FileExistsReconciler`] probes
//! file writes through the descriptor-relative `SafeDir` (symlink-safe).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use crate::error::CoreResult;
use crate::fsops::SafeDir;
use crate::obligation::{Obligation, ObligationKind};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reconciliation {
    /// The external effect verifiably happened (detail carries evidence).
    ConfirmedDone(String),
    /// The external effect verifiably did not happen.
    ConfirmedNotDone(String),
    /// The probe cannot determine the outcome; escalation required.
    Unresolvable(String),
}

/// Integration point: harness-supplied probe for ambiguous obligations.
pub trait Reconciler: Send + Sync {
    fn probe(&self, obligation: &Obligation) -> CoreResult<Reconciliation>;
}

/// Built-in probe for [`ObligationKind::ExternalFileWrite`]: checks existence
/// through the held dirfd with `O_NOFOLLOW`. Present → `ConfirmedDone` with
/// the content hash; absent → `ConfirmedNotDone`; anything else (symlink,
/// I/O error) → `Unresolvable`. Other obligation kinds are unresolvable by
/// default and require a custom probe.
pub struct FileExistsReconciler {
    base: Arc<SafeDir>,
}

impl FileExistsReconciler {
    pub fn new(base: Arc<SafeDir>) -> Self {
        Self { base }
    }
}

impl Reconciler for FileExistsReconciler {
    fn probe(&self, obligation: &Obligation) -> CoreResult<Reconciliation> {
        let (path, intended, prior) = match &obligation.kind {
            ObligationKind::ExternalFileWrite { path, intended_sha256, prior_sha256 } => (path.clone(), *intended_sha256, *prior_sha256),
            _ => {
                return Ok(Reconciliation::Unresolvable(format!(
                    "no automatic probe for obligation kind of {}",
                    obligation.kind.label()
                )))
            }
        };
        // 2026-12-01 Klaudia (review G3): decide by content, never by mere existence.
        let Some(intended) = intended else {
            return Ok(Reconciliation::Unresolvable("obligation carries no intended content hash".to_string()));
        };
        match self.base.read_file_hash(&path) {
            Ok(current) if current == Some(intended) => Ok(Reconciliation::ConfirmedDone(format!(
                "file holds the intended content, sha256 {}",
                crate::hash::hex(&intended)
            ))),
            Ok(current) if current == prior => Ok(Reconciliation::ConfirmedNotDone(match current {
                Some(h) => format!("file still holds the prior content, sha256 {}", crate::hash::hex(&h)),
                None => "file absent, as before the write".to_string(),
            })),
            Ok(current) => Ok(Reconciliation::Unresolvable(format!(
                "file holds neither the intended nor the prior content (now {})",
                current.map(|h| crate::hash::hex(&h)).unwrap_or_else(|| "absent".into())
            ))),
            Err(e) => Ok(Reconciliation::Unresolvable(format!("probe failed: {e}"))),
        }
    }
}

/// Routes probes by obligation label; unknown labels fall back to `default`.
pub struct RegistryReconciler {
    default: Arc<dyn Reconciler>,
    custom: Mutex<HashMap<String, Arc<dyn Reconciler>>>,
}

impl RegistryReconciler {
    pub fn new(default: Arc<dyn Reconciler>) -> Self {
        Self { default, custom: Mutex::new(HashMap::new()) }
    }

    pub fn register(&self, label: &str, probe: Arc<dyn Reconciler>) {
        self.custom
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(label.to_string(), probe);
    }
}

impl Reconciler for RegistryReconciler {
    fn probe(&self, obligation: &Obligation) -> CoreResult<Reconciliation> {
        let guard = self.custom.lock().unwrap_or_else(|p| p.into_inner());
        match guard.get(&obligation.kind.label()) {
            Some(p) => p.probe(obligation),
            None => self.default.probe(obligation),
        }
    }
}

/// Reconciliation outcome for one obligation (engine-level bookkeeping).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Resolution {
    Done(String),
    Failed(String),
    Unresolvable(String),
}

pub fn apply(recon: &Reconciliation) -> Resolution {
    match recon {
        Reconciliation::ConfirmedDone(d) => Resolution::Done(d.clone()),
        Reconciliation::ConfirmedNotDone(d) => Resolution::Failed(d.clone()),
        Reconciliation::Unresolvable(d) => Resolution::Unresolvable(d.clone()),
    }
}

/// Probes are expected not to have side effects; a probe that errors out is
/// reported as unresolvable rather than propagated (fail-closed).
pub fn safe_probe(reconciler: &dyn Reconciler, obligation: &Obligation) -> Reconciliation {
    match reconciler.probe(obligation) {
        Ok(r) => r,
        Err(e) => Reconciliation::Unresolvable(format!("probe error: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsops::FsyncMode;
    use crate::obligation::ObligationState;

    #[test]
    fn file_probe_resolves() {
        let d = std::env::temp_dir().join(format!("arc-reconcile-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let base = Arc::new(SafeDir::open(&d, FsyncMode::Auto).unwrap());
        let r = FileExistsReconciler::new(base.clone());

        let ob = Obligation {
            id: 1,
            kind: ObligationKind::ExternalFileWrite { path: "data/x.bin".into(), intended_sha256: Some(crate::hash::sha256(b"payload")), prior_sha256: None },
            state: ObligationState::Ambiguous,
            receipt: Some("r".into()),
            updated_seq: 0,
        };
        // Absent → not done
        assert_eq!(safe_probe(&r, &ob), Reconciliation::ConfirmedNotDone("file absent, as before the write".into()));
        // Present → done with hash
        base.write_replace("data/x.bin", b"payload", None, false).unwrap();
        match safe_probe(&r, &ob) {
            Reconciliation::ConfirmedDone(detail) => assert!(detail.contains("sha256")),
            other => panic!("expected ConfirmedDone, got {other:?}"),
        }
        // Symlink at path → unresolvable (fail-closed)
        base.remove("data/x.bin").unwrap();
        std::os::unix::fs::symlink("/etc/passwd", d.join("data").join("x.bin")).unwrap();
        assert!(matches!(safe_probe(&r, &ob), Reconciliation::Unresolvable(_)));
        std::fs::remove_dir_all(&d).unwrap();
    }
}
