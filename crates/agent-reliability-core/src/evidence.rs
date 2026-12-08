//! Evidence-based completion with explicit acceptance criteria.
//!
//! Structural invariant of the whole crate: **no API accepts an agent-generated
//! success claim.** The agent may only *reference* registered criteria; every
//! criterion is re-verified here against ground truth the core can observe
//! itself — file content through the descriptor-relative `SafeDir` (symlinks
//! refused), and outcomes recorded by the trusted broker. A missing, corrupted,
//! symlinked or hash-mismatched artifact fails closed.

use std::collections::BTreeMap;
use std::sync::Arc;

#[cfg(feature = "legacy-broker-fixtures")]
use crate::broker::{IntentReceipt, TrustedBroker};
use crate::effect::EffectExecutor;
use crate::error::CoreResult;
use crate::fsops::SafeDir;
use crate::hash::sha256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AcceptanceCriterion {
    /// File (relative to the guarded work dir) must exist, be a regular file
    /// (symlinks refused) and hash to `expected`.
    FileSha256 { rel: String, expected: [u8; 32] },
    /// File must exist (regular entry, symlinks refused).
    FileExists { rel: String },
    /// File content must contain `needle` (bytes).
    FileContains { rel: String, needle: String },
    /// The trusted broker must hold a recorded `Done` outcome for this receipt.
    #[cfg(feature = "legacy-broker-fixtures")]
    BrokerOutcomeDone { receipt: String },
    /// G5: live `EffectExecutor::verify_effect` against the trusted broker.
    BrokerEffectVerified {
        call_id: String,
        tool_id: String,
        arg_sha256: [u8; 32],
    },
}

impl AcceptanceCriterion {
    pub fn describe(&self) -> String {
        match self {
            AcceptanceCriterion::FileSha256 { rel, .. } => {
                format!("FileSha256({rel})")
            }
            AcceptanceCriterion::FileExists { rel } => format!("FileExists({rel})"),
            AcceptanceCriterion::FileContains { rel, needle } => {
                format!("FileContains({rel}, {:?})", if needle.len() > 24 { &needle[..24] } else { needle })
            }
            #[cfg(feature = "legacy-broker-fixtures")]
            AcceptanceCriterion::BrokerOutcomeDone { receipt } => {
                format!("BrokerOutcomeDone({receipt})")
            }
            AcceptanceCriterion::BrokerEffectVerified { call_id, tool_id, .. } => {
                format!("BrokerEffectVerified({tool_id}:{call_id})")
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct CriterionSpec {
    pub id: String,
    pub criterion: AcceptanceCriterion,
}

/// What the agent submits: references to registered criteria only. There is no
/// success flag, no assertion the core could mistake for ground truth.
#[derive(Debug, Clone, Default)]
pub struct CompletionClaim {
    pub criteria: Vec<String>,
    pub note: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CriterionResult {
    Met(String),
    NotMet(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompletionDecision {
    pub accepted: bool,
    pub results: Vec<(String, CriterionResult)>,
}

pub struct EvidenceVerifier {
    criteria: BTreeMap<String, AcceptanceCriterion>,
    base: Arc<SafeDir>,
    #[cfg(feature = "legacy-broker-fixtures")]
    broker: Option<Arc<dyn TrustedBroker>>,
    executor: Option<Arc<dyn EffectExecutor>>,
}

impl EvidenceVerifier {
    #[cfg(feature = "legacy-broker-fixtures")]
    pub fn new(base: Arc<SafeDir>, broker: Arc<dyn TrustedBroker>) -> Self {
        Self { criteria: BTreeMap::new(), base, broker: Some(broker), executor: None }
    }

    pub fn new_with_executor(base: Arc<SafeDir>, executor: Arc<dyn EffectExecutor>) -> Self {
        Self {
            criteria: BTreeMap::new(),
            base,
            #[cfg(feature = "legacy-broker-fixtures")]
            broker: None,
            executor: Some(executor),
        }
    }

    pub fn register(&mut self, spec: CriterionSpec) -> CoreResult<()> {
        if self.criteria.contains_key(&spec.id) {
            return Err(crate::error::CoreError::PreconditionFailed {
                requirement: format!("criterion {} already registered", spec.id),
            });
        }
        self.criteria.insert(spec.id, spec.criterion);
        Ok(())
    }

    pub fn registered_ids(&self) -> Vec<String> {
        self.criteria.keys().cloned().collect()
    }

    /// Verify the claim; all referenced criteria must pass. Fail-closed.
    pub fn verify(&self, claim: &CompletionClaim) -> CompletionDecision {
        let mut results: Vec<(String, CriterionResult)> = Vec::new();
        if claim.criteria.is_empty() {
            results.push((
                "(none)".to_string(),
                CriterionResult::NotMet("no criteria referenced".to_string()),
            ));
        }
        for id in &claim.criteria {
            let r = match self.criteria.get(id) {
                None => CriterionResult::NotMet(format!("unregistered criterion {id:?} referenced")),
                Some(c) => self.evaluate(c),
            };
            results.push((id.clone(), r));
        }
        let accepted = results.iter().all(|(_, r)| matches!(r, CriterionResult::Met(_)));
        CompletionDecision { accepted, results }
    }

    fn evaluate(&self, c: &AcceptanceCriterion) -> CriterionResult {
        match c {
            AcceptanceCriterion::FileSha256 { rel, expected } => match self.base.read_file(rel) {
                Ok(data) => {
                    let found = sha256(&data);
                    if found == *expected {
                        CriterionResult::Met(format!("{} bytes, sha256 match", data.len()))
                    } else {
                        CriterionResult::NotMet(format!(
                            "sha256 mismatch: found {}",
                            crate::hash::hex(&found)
                        ))
                    }
                }
                Err(e) => CriterionResult::NotMet(format!("file unreadable: {e}")),
            },
            AcceptanceCriterion::FileExists { rel } => match self.base.exists(rel) {
                Ok(true) => CriterionResult::Met("present".to_string()),
                Ok(false) => CriterionResult::NotMet("file absent".to_string()),
                Err(e) => CriterionResult::NotMet(format!("existence check failed: {e}")),
            },
            AcceptanceCriterion::FileContains { rel, needle } => match self.base.read_file(rel) {
                Ok(data) => {
                    if find_sub(&data, needle.as_bytes()) {
                        CriterionResult::Met("content found".to_string())
                    } else {
                        CriterionResult::NotMet("content not found".to_string())
                    }
                }
                Err(e) => CriterionResult::NotMet(format!("file unreadable: {e}")),
            },
            #[cfg(feature = "legacy-broker-fixtures")]
            AcceptanceCriterion::BrokerOutcomeDone { receipt } => {
                let r = IntentReceipt { id: receipt.clone() };
                let Some(broker) = &self.broker else {
                    return CriterionResult::NotMet("no legacy broker configured".to_string());
                };
                match broker.lookup_outcome(&r) {
                    Ok(Some(crate::obligation::Outcome::Done)) => {
                        CriterionResult::Met("broker recorded Done".to_string())
                    }
                    Ok(Some(o)) => {
                        CriterionResult::NotMet(format!("broker recorded {}", o.describe()))
                    }
                    Ok(None) => {
                        CriterionResult::NotMet("broker has no outcome for this receipt".to_string())
                    }
                    Err(e) => CriterionResult::NotMet(format!("broker lookup failed: {e}")),
                }
            }
            AcceptanceCriterion::BrokerEffectVerified { call_id, tool_id, arg_sha256 } => {
                let Some(exec) = &self.executor else {
                    return CriterionResult::NotMet("no EffectExecutor configured".to_string());
                };
                match exec.verify_effect(call_id, tool_id, arg_sha256) {
                    Ok(true) => CriterionResult::Met("broker verified effect".to_string()),
                    Ok(false) => CriterionResult::NotMet("broker did not confirm effect".to_string()),
                    Err(e) => CriterionResult::NotMet(format!("effect verification failed: {e}")),
                }
            }
        }
    }
}

fn find_sub(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if needle.len() > haystack.len() {
        return false;
    }
    for i in 0..=haystack.len() - needle.len() {
        if &haystack[i..i + needle.len()] == needle {
            return true;
        }
    }
    false
}

#[cfg(all(test, feature = "legacy-broker-fixtures"))]
mod tests {
    use super::*;
    use crate::broker::MemoryJournalBroker;
    use crate::fsops::FsyncMode;
    use crate::obligation::Outcome;

    fn setup(tag: &str) -> (std::path::PathBuf, EvidenceVerifier, Arc<MemoryJournalBroker>) {
        let d = std::env::temp_dir().join(format!("arc-evidence-{}-{}", tag, std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let base = Arc::new(SafeDir::open(&d, FsyncMode::Auto).unwrap());
        let broker = Arc::new(MemoryJournalBroker::new());
        (d, EvidenceVerifier::new(base.clone(), broker.clone()), broker)
    }

    #[test]
    fn file_sha_criterion() {
        let (dir, mut v, _b) = setup("sha");
        let want = sha256(b"REAL CONTENT");
        v.register(CriterionSpec { id: "artifact".into(), criterion: AcceptanceCriterion::FileSha256 { rel: "out/final.txt".into(), expected: want } }).unwrap();

        // Absent → NotMet
        let d = v.verify(&CompletionClaim { criteria: vec!["artifact".into()], note: String::new() });
        assert!(!d.accepted);

        // Wrong content → NotMet
        v.base.write_replace("out/final.txt", b"WRONG", None, false).unwrap();
        let d = v.verify(&CompletionClaim { criteria: vec!["artifact".into()], note: String::new() });
        assert!(!d.accepted);

        // Correct → Met
        v.base.write_replace("out/final.txt", b"REAL CONTENT", None, false).unwrap();
        let d = v.verify(&CompletionClaim { criteria: vec!["artifact".into()], note: String::new() });
        assert!(d.accepted);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn symlinked_artifact_never_passes() {
        let (dir, mut v, _b) = setup("symlink");
        let real_dir = std::env::temp_dir().join(format!("arc-evidence-real-{}", std::process::id()));
        std::fs::create_dir_all(&real_dir).unwrap();
        std::fs::write(real_dir.join("secret.txt"), b"attacker content").unwrap();
        std::os::unix::fs::symlink(
            real_dir.join("secret.txt"),
            dir.join("link.txt"),
        )
        .unwrap();
        v.register(CriterionSpec {
            id: "c".into(),
            criterion: AcceptanceCriterion::FileSha256 { rel: "link.txt".into(), expected: sha256(b"attacker content") },
        })
        .unwrap();
        let d = v.verify(&CompletionClaim { criteria: vec!["c".into()], note: String::new() });
        assert!(!d.accepted);
        std::fs::remove_dir_all(&dir).unwrap();
        std::fs::remove_dir_all(&real_dir).unwrap();
    }

    #[test]
    fn broker_outcome_fail_closed() {
        let (dir, mut v, b) = setup("broker");
        // Register a real intent with the broker to obtain a receipt.
        let ob = crate::obligation::Obligation {
            id: 1,
            kind: crate::obligation::ObligationKind::Custom { label: "tests-run".into() },
            state: crate::obligation::ObligationState::IntentRecorded,
            receipt: None,
            updated_seq: 0,
        };
        let receipt = crate::broker::TrustedBroker::record_intent(&*b, &ob).unwrap();
        v.register(CriterionSpec { id: "tests".into(), criterion: AcceptanceCriterion::BrokerOutcomeDone { receipt: receipt.id.clone() } }).unwrap();
        // No outcome → NotMet
        let d = v.verify(&CompletionClaim { criteria: vec!["tests".into()], note: String::new() });
        assert!(!d.accepted);
        // Failed outcome → NotMet
        b.record_outcome(&receipt, &Outcome::Failed).unwrap();
        let d = v.verify(&CompletionClaim { criteria: vec!["tests".into()], note: String::new() });
        assert!(!d.accepted);
        // Done → Met
        b.record_outcome(&receipt, &Outcome::Done).unwrap();
        let d = v.verify(&CompletionClaim { criteria: vec!["tests".into()], note: String::new() });
        assert!(d.accepted);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn empty_and_unknown_claims_rejected() {
        let (dir, mut v, _b) = setup("empty");
        v.register(CriterionSpec { id: "c".into(), criterion: AcceptanceCriterion::FileExists { rel: "x".into() } }).unwrap();
        let d = v.verify(&CompletionClaim::default());
        assert!(!d.accepted);
        let d = v.verify(&CompletionClaim { criteria: vec!["ghost".into()], note: String::new() });
        assert!(!d.accepted);
        assert!(matches!(d.results[0].1, CriterionResult::NotMet(_)));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn all_criteria_must_pass() {
        let (dir, mut v, _b) = setup("and");
        v.base.write_replace("ok.txt", b"hello world", None, false).unwrap();
        v.register(CriterionSpec { id: "a".into(), criterion: AcceptanceCriterion::FileContains { rel: "ok.txt".into(), needle: "world".into() } }).unwrap();
        v.register(CriterionSpec { id: "b".into(), criterion: AcceptanceCriterion::FileExists { rel: "missing.txt".into() } }).unwrap();
        let d = v.verify(&CompletionClaim { criteria: vec!["a".into(), "b".into()], note: String::new() });
        assert!(!d.accepted);
        v.base.write_replace("missing.txt", b"x", None, false).unwrap();
        let d = v.verify(&CompletionClaim { criteria: vec!["a".into(), "b".into()], note: String::new() });
        assert!(d.accepted);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
