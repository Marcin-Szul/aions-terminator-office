//! Obligations, broker interface and unknown-outcome reconciliation:
//! unresolved intents are never trusted, blind retries are refused, broker
//! outages create (never fabricate) ambiguity, and reconciliation resolves it.

mod common;

use std::sync::Arc;

use agent_reliability_core::broker::{FlakyBroker, TrustedBroker};
use agent_reliability_core::clock::SystemClock;
use agent_reliability_core::engine::{AgentRunSupervisor, EngineConfig};
use agent_reliability_core::error::CoreError;
use agent_reliability_core::fsops::SafeDir;
use agent_reliability_core::hash::fnv1a64;
use agent_reliability_core::obligation::ObligationState;
use agent_reliability_core::reconcile::{FileExistsReconciler, Reconciler, Reconciliation, RegistryReconciler};
use agent_reliability_core::state::TaskStatus;
use agent_reliability_core::strategy::VecSink;

use common::{open_base, tmp_dir};

fn start(dir: &std::path::Path, task: &str, broker: Arc<FlakyBroker>) -> AgentRunSupervisor {
    let base = open_base(dir);
    let sink = Arc::new(VecSink::new());
    let reconciler = Arc::new(RegistryReconciler::new(Arc::new(FileExistsReconciler::new(base.clone()))));
    let cfg = EngineConfig { task_id: task.into(), checkpoint_auth: Some(common::auth_for(base.base_path())), ..Default::default() };
    let mut eng = AgentRunSupervisor::start_new(
        cfg,
        base.clone(),
        broker,
        sink,
        Arc::new(SystemClock),
        reconciler,
    )
    .unwrap();
    eng.begin().unwrap();
    eng
}

fn restore(dir: &std::path::Path, task: &str, broker: Arc<FlakyBroker>) -> (AgentRunSupervisor, Vec<u64>) {
    let base = open_base(dir);
    let sink = Arc::new(VecSink::new());
    let reconciler = Arc::new(RegistryReconciler::new(Arc::new(FileExistsReconciler::new(base.clone()))));
    let cfg = EngineConfig { task_id: task.into(), checkpoint_auth: Some(common::auth_for(base.base_path())), ..Default::default() };
    let (eng, report) = AgentRunSupervisor::restore(cfg, base, broker, sink, Arc::new(SystemClock), reconciler).unwrap();
    (eng, report.ambiguous_obligations)
}

#[test]
fn crash_window_intent_is_restored_as_ambiguous_and_resolved() {
    let dir = tmp_dir("obl1");
    let broker = Arc::new(FlakyBroker::new());
    let ob_id = {
        let mut eng = start(&dir, "obl1", broker.clone());
        // Simulate the crash window: intent recorded + checkpointed, but the
        // write never happened and no outcome was recorded.
        eng.fixture_leave_intent_unresolved("data/out.bin", b"payload").unwrap()
    };

    let (mut eng, ambiguous) = restore(&dir, "obl1", broker.clone());
    assert_eq!(ambiguous, vec![ob_id], "intent-without-outcome must be ambiguous");
    assert_eq!(eng.status(), TaskStatus::InProgress, "status itself is durable");

    // Blind retry must be refused while ambiguous.
    let e = eng
        .attempt_guarded_write("data/out.bin", b"payload", None)
        .unwrap_err();
    assert_eq!(e.kind(), "reconciliation_required");

    // File is absent → ConfirmedNotDone → resolved as failed.
    let summary = eng.reconcile_pending().unwrap();
    assert_eq!(summary.resolved_failed, 1);
    assert!(summary.unresolvable.is_empty());

    // Now the retry is permitted and succeeds.
    eng.attempt_guarded_write("data/out.bin", b"payload", None).unwrap();
    assert_eq!(eng.base().read_file("data/out.bin").unwrap(), b"payload");
}

#[test]
fn crash_window_with_file_present_resolves_as_done() {
    let dir = tmp_dir("obl2");
    let broker = Arc::new(FlakyBroker::new());
    let ob_id = {
        let mut eng = start(&dir, "obl2", broker.clone());
        let id = eng.fixture_leave_intent_unresolved("data/out.bin", b"written").unwrap();
        // The write actually made it to disk before the "crash".
        eng.base().write_replace("data/out.bin", b"written", None, false).unwrap();
        id
    };
    let (mut eng, ambiguous) = restore(&dir, "obl2", broker.clone());
    assert_eq!(ambiguous, vec![ob_id]);
    let summary = eng.reconcile_pending().unwrap();
    assert_eq!(summary.resolved_done, 1, "probe finds the file → Done");
    assert!(eng.obligations().iter().all(|o| !o.unresolved()));
}

#[test]
fn broker_outage_creates_ambiguity_and_blocks_blind_retry() {
    let dir = tmp_dir("obl3");
    let broker = Arc::new(FlakyBroker::new());
    let mut eng = start(&dir, "obl3", broker.clone());

    // The outcome recording fails AFTER the write physically succeeded.
    broker.fail_outcome.store(true, std::sync::atomic::Ordering::SeqCst);
    let e = eng
        .attempt_guarded_write("data/report.txt", b"content", None)
        .unwrap_err();
    assert_eq!(e.kind(), "broker_error");
    // The file exists (write happened) but the authority is unknown.
    assert_eq!(eng.base().read_file("data/report.txt").unwrap(), b"content");
    let ob = eng
        .obligations()
        .iter()
        .find(|o| o.kind.label() == "data/report.txt")
        .unwrap()
        .clone();
    assert_eq!(ob.state, ObligationState::Ambiguous);

    // No blind retry: second write to the same path is refused.
    let e = eng
        .attempt_guarded_write("data/report.txt", b"again", None)
        .unwrap_err();
    assert_eq!(e.kind(), "reconciliation_required");

    // Broker recovers; reconciliation closes the loop with the authority.
    broker.fail_outcome.store(false, std::sync::atomic::Ordering::SeqCst);
    let summary = eng.reconcile_pending().unwrap();
    assert_eq!(summary.resolved_done, 1);
    let ob = eng
        .obligations()
        .iter()
        .find(|o| o.kind.label() == "data/report.txt")
        .unwrap()
        .clone();
    assert_eq!(ob.state, ObligationState::ResolvedDone);
    // Outcome is now recorded with the broker.
    let receipt = ob.receipt.unwrap();
    assert_eq!(broker.lookup_outcome(&agent_reliability_core::broker::IntentReceipt { id: receipt }).unwrap(), Some(agent_reliability_core::obligation::Outcome::Done));
}

#[test]
fn broker_intent_refusal_prevents_the_effect() {
    let dir = tmp_dir("obl4");
    let broker = Arc::new(FlakyBroker::new());
    let mut eng = start(&dir, "obl4", broker.clone());
    broker.fail_intent.store(true, std::sync::atomic::Ordering::SeqCst);
    let e = eng
        .attempt_guarded_write("data/nope.txt", b"x", None)
        .unwrap_err();
    assert_eq!(e.kind(), "broker_error");
    assert_eq!(eng.base().read_file_hash("data/nope.txt").unwrap(), None, "no intent, no effect");
    assert!(eng.obligations().iter().all(|o| o.kind.label() != "data/nope.txt"), "books stay clean");
}

#[test]
fn tool_intents_ambiguity_requires_custom_probe_then_escalates() {
    let dir = tmp_dir("obl5");
    let broker = Arc::new(FlakyBroker::new());
    let mut eng = start(&dir, "obl5", broker.clone());

    let call = agent_reliability_core::dedup::ToolCall {
        tool: "deploy".into(),
        args: vec![("env".into(), "prod".into())],
    };
    let inv = eng.guard_tool_call(&call).unwrap();
    // The tool ran, but the broker outcome recording failed → ambiguous.
    broker.fail_outcome.store(true, std::sync::atomic::Ordering::SeqCst);
    let e = eng.observe_tool_result(&inv, true, "").unwrap_err();
    assert_eq!(e.kind(), "broker_error");
    assert_eq!(inv_ob_state(&eng, inv.obligation_id), ObligationState::Ambiguous);

    // Duplicate detection holds the line while unresolved.
    broker.fail_outcome.store(false, std::sync::atomic::Ordering::SeqCst);
    let e = eng.guard_tool_call(&call).unwrap_err();
    assert_eq!(e.kind(), "duplicate_call_blocked");

    // Default file probe cannot resolve a tool invocation → escalation.
    let summary = eng.reconcile_pending().unwrap();
    assert_eq!(summary.unresolvable, vec![inv.obligation_id]);
    assert_eq!(eng.strategy(), agent_reliability_core::strategy::Strategy::HumanEscalation);
    assert_eq!(eng.status(), TaskStatus::Suspended);

    // Register a custom probe for this exact obligation label, resume, resolve.
    let fp = call.fingerprint();
    let label = format!("tool:{fp:016x}");
    struct YesProbe;
    impl Reconciler for YesProbe {
        fn probe(&self, _o: &agent_reliability_core::obligation::Obligation) -> Result<Reconciliation, CoreError> {
            Ok(Reconciliation::ConfirmedDone("tool verified by custom probe".into()))
        }
    }
    let reconciler: Arc<RegistryReconciler> = Arc::new(RegistryReconciler::new(Arc::new(FileExistsReconciler::new(open_base(&dir)))));
    reconciler.register(&label, Arc::new(YesProbe));
    // Swap the engine's reconciler by rebuilding from the durable state.
    let base = open_base(&dir);
    let sink = Arc::new(VecSink::new());
    let cfg = EngineConfig { task_id: "obl5".into(), checkpoint_auth: Some(common::auth_for(base.base_path())), ..Default::default() };
    let (mut eng2, _rep) = AgentRunSupervisor::restore(cfg, base, broker.clone(), sink, Arc::new(SystemClock), reconciler).unwrap();
    assert_eq!(eng2.status(), TaskStatus::Suspended);
    eng2.resume().unwrap();
    let summary = eng2.reconcile_pending().unwrap();
    assert_eq!(summary.resolved_done, 1);
    assert!(eng2.obligations().iter().all(|o| !o.unresolved()));
    // Resolved fingerprint no longer blocks.
    eng2.guard_tool_call(&call).unwrap();
}

fn inv_ob_state(eng: &AgentRunSupervisor, id: u64) -> ObligationState {
    eng.obligations().iter().find(|o| o.id == id).unwrap().state.clone()
}

#[test]
fn never_trusts_agent_success_claims_structurally() {
    // The engine API has no success-claim input anywhere: completion requires
    // registered criteria verified by the EvidenceVerifier; outcomes come from
    // the broker. This test pins the observable behavior.
    let dir = tmp_dir("obl6");
    let broker = Arc::new(FlakyBroker::new());
    let mut eng = start(&dir, "obl6", broker.clone());
    eng.begin_verification().unwrap();
    // An "agent" claiming success with zero evidence cannot complete.
    let d = eng
        .request_completion(&agent_reliability_core::evidence::CompletionClaim {
            criteria: vec![],
            note: "I promise it is done".into(),
        })
        .unwrap();
    assert!(!d.accepted);
    assert_ne!(eng.status(), TaskStatus::Completed);
    let _ = fnv1a64(b"unused");
}

#[test]
fn safe_dir_operations_survive_symlinked_workdir_components() {
    // Work-dir reads/writes go through the held descriptor: a symlink swapped
    // into a parent path cannot redirect them.
    let dir = tmp_dir("obl7");
    let base = open_base(&dir);
    base.write_replace("real/file.txt", b"hi", None, false).unwrap();
    let alias = tmp_dir("obl7-alias");
    let _ = std::fs::remove_file(alias.join("real"));
    std::fs::create_dir_all(&alias).unwrap();
    std::os::unix::fs::symlink(dir.join("real"), alias.join("real")).unwrap();
    // Operations through the ORIGINAL base are unaffected by the alias.
    assert_eq!(base.read_file("real/file.txt").unwrap(), b"hi");
    base.write_replace("real/file.txt", b"updated", None, false).unwrap();
    assert_eq!(base.read_file("real/file.txt").unwrap(), b"updated");
    // Reading through the alias's path with a FRESH SafeDir is refused
    // (O_NOFOLLOW on the interior component).
    let alias_base = Arc::new(SafeDir::open(&alias, agent_reliability_core::fsops::FsyncMode::Auto).unwrap());
    assert_eq!(
        alias_base.read_file("real/file.txt").unwrap_err().kind(),
        "symlink_detected"
    );
}
