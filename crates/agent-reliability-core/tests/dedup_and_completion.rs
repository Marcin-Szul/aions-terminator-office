//! Duplicate tool-call detection and evidence-based completion (including
//! false-completion rejection).

mod common;

use std::sync::Arc;

use agent_reliability_core::broker::{MemoryJournalBroker, TrustedBroker};
use agent_reliability_core::clock::SystemClock;
use agent_reliability_core::dedup::ToolCall;
use agent_reliability_core::engine::{AgentRunSupervisor, EngineConfig, RetryDecision};
use agent_reliability_core::evidence::{AcceptanceCriterion, CompletionClaim, CriterionSpec};
use agent_reliability_core::hash::sha256;
use agent_reliability_core::obligation::{Obligation, ObligationKind, ObligationState, Outcome};
use agent_reliability_core::reconcile::FileExistsReconciler;
use agent_reliability_core::state::TaskStatus;
use agent_reliability_core::strategy::{ReliabilityEvent, VecSink};

use common::{open_base, tmp_dir};

fn tool(name: &str, args: &[(&str, &str)]) -> ToolCall {
    ToolCall {
        tool: name.into(),
        args: args.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
    }
}

fn engine(dir: &std::path::Path, allow_repeats: bool) -> (AgentRunSupervisor, Arc<MemoryJournalBroker>, Arc<VecSink>) {
    let base = open_base(dir);
    let broker = Arc::new(MemoryJournalBroker::new());
    let sink = Arc::new(VecSink::new());
    let reconciler = Arc::new(FileExistsReconciler::new(base.clone()));
    let cfg = EngineConfig {
        task_id: "dedup-completion".into(),
        allow_resolved_tool_repeats: allow_repeats,
        checkpoint_auth: Some(common::auth_for(base.base_path())), ..Default::default()
    };
    let mut eng = AgentRunSupervisor::start_new(
        cfg, base.clone(), broker.clone(), sink.clone(), Arc::new(SystemClock), reconciler,
    )
    .unwrap();
    eng.begin().unwrap();
    (eng, broker, sink)
}

#[test]
fn duplicate_calls_blocked_then_allowed_after_resolution() {
    let dir = tmp_dir("dup");
    let (mut eng, _b, sink) = engine(&dir, true);
    let c = tool("cargo", &[("cmd", "test"), ("profile", "ci")]);

    let inv = eng.guard_tool_call(&c).expect("first call allowed");
    // Identical call while the first is unresolved → blocked.
    let e = eng.guard_tool_call(&c).unwrap_err();
    assert_eq!(e.kind(), "duplicate_call_blocked");
    assert!(e.to_string().contains("unresolved=true"));

    // Argument order must not change identity: still blocked.
    let reordered = tool("cargo", &[("profile", "ci"), ("cmd", "test")]);
    assert_eq!(reordered.fingerprint(), c.fingerprint());
    assert_eq!(eng.guard_tool_call(&reordered).unwrap_err().kind(), "duplicate_call_blocked");

    // A different call is fine meanwhile.
    let other = eng.guard_tool_call(&tool("rustc", &[("--edition", "2021")])).unwrap();
    eng.observe_tool_result(&other, true, "").unwrap();

    eng.observe_tool_result(&inv, true, "").expect("record result");
    // Resolved repeat: allowed under allow_resolved_tool_repeats=true.
    eng.guard_tool_call(&c).expect("resolved repeat allowed");

    let events = sink.snapshot();
    assert!(events
        .iter()
        .any(|e| matches!(e, ReliabilityEvent::DuplicateBlocked { unresolved: true, .. })));
}

#[test]
fn resolved_repeats_can_be_disabled() {
    let dir = tmp_dir("dup2");
    let (mut eng, _b, _s) = engine(&dir, false);
    let c = tool("deploy", &[("env", "staging")]);
    let inv = eng.guard_tool_call(&c).unwrap();
    eng.observe_tool_result(&inv, true, "").unwrap();
    let e = eng.guard_tool_call(&c).unwrap_err();
    assert!(e.to_string().contains("unresolved=false"));
}

#[test]
fn failures_produce_bounded_retries_then_exhaustion() {
    let dir = tmp_dir("retry");
    let (mut eng, _b, sink) = engine(&dir, true);
    let c = tool("flaky", &[("step", "1")]);
    let mut attempt = 0;
    loop {
        let inv = eng.guard_tool_call(&c).unwrap();
        attempt += 1;
        match eng.observe_tool_result(&inv, false, "exit 1").unwrap() {
            RetryDecision::Retry { attempt: a, .. } => assert_eq!(a, attempt),
            RetryDecision::Exhausted => break,
            RetryDecision::Proceed => panic!("failure must not proceed"),
        }
    }
    assert_eq!(attempt, 3, "default max_attempts=3 → exhausted on the 3rd failure");
    assert!(sink.snapshot().iter().any(|e| matches!(e, ReliabilityEvent::BudgetExhausted { resource: "retries", .. })));
    assert_eq!(eng.strategy(), agent_reliability_core::strategy::Strategy::Cautious);
}

#[test]
fn false_completion_rejected_then_evidence_accepted() {
    let dir = tmp_dir("evidence");
    let (mut eng, broker, sink) = engine(&dir, true);
    let report = b"# report\nbuild: PASS\n";
    eng.register_criterion(CriterionSpec {
        id: "report".into(),
        criterion: AcceptanceCriterion::FileSha256 { rel: "out/report.md".into(), expected: sha256(report) },
    })
    .unwrap();
    eng.register_criterion(CriterionSpec {
        id: "summary".into(),
        criterion: AcceptanceCriterion::FileExists { rel: "out/summary.txt".into() },
    })
    .unwrap();
    // Trusted test-runner receipt, recorded by the harness itself.
    let receipt = broker
        .record_intent(&Obligation {
            id: 0,
            kind: ObligationKind::Custom { label: "unit-tests".into() },
            state: ObligationState::IntentRecorded,
            receipt: None,
            updated_seq: 0,
        })
        .unwrap();
    eng.register_criterion(CriterionSpec {
        id: "tests".into(),
        criterion: AcceptanceCriterion::BrokerOutcomeDone { receipt: receipt.id.clone() },
    })
    .unwrap();

    eng.begin_verification().unwrap();

    // Completion cannot be requested before verification.
    let mut eng2 = {
        let dir2 = tmp_dir("evidence-precond");
        let (e, _b, _s) = engine(&dir2, true);
        e
    };
    let pre = eng2.request_completion(&CompletionClaim::default()).unwrap_err();
    assert_eq!(pre.kind(), "precondition_failed");
    drop(eng2);

    // Attempt 1: nothing produced yet — agent "claims" done anyway.
    let claim = CompletionClaim {
        criteria: vec!["report".into(), "summary".into(), "tests".into()],
        note: "agent asserts completion".into(),
    };
    let d = eng.request_completion(&claim).unwrap();
    assert!(!d.accepted);
    assert_eq!(d.results.len(), 3);
    assert!(d.results.iter().all(|(_, r)| matches!(r, agent_reliability_core::evidence::CriterionResult::NotMet(_))));

    // Attempt 2: report exists but with WRONG content (agent trying to pass).
    eng.attempt_guarded_write("out/report.md", b"# report\nbuild: FAIL\n", None).unwrap();
    let d = eng.request_completion(&claim).unwrap();
    assert!(!d.accepted);
    let report_fail = d.results.iter().find(|(id, _)| id == "report").unwrap();
    assert!(
        matches!(&report_fail.1, agent_reliability_core::evidence::CriterionResult::NotMet(m) if m.contains("mismatch")),
        "got {report_fail:?}"
    );

    // Attempt 3: correct report and summary, but test receipt unresolved.
    eng.attempt_guarded_write("out/report.md", report, None).unwrap();
    eng.attempt_guarded_write("out/summary.txt", b"all green\n", None).unwrap();
    let d = eng.request_completion(&claim).unwrap();
    assert!(!d.accepted, "still missing broker outcome");

    // The trusted runner records Done; now completion is honest.
    broker.record_outcome(&receipt, &Outcome::Done).unwrap();
    let d = eng.request_completion(&claim).unwrap();
    assert!(d.accepted);
    assert_eq!(eng.status(), TaskStatus::Completed);
    assert!(sink.snapshot().iter().any(|e| matches!(e, ReliabilityEvent::CompletionRejected { .. })));
    assert!(sink.snapshot().iter().any(|e| matches!(e, ReliabilityEvent::CompletionAccepted { .. })));
}

#[test]
fn empty_and_unregistered_claims_fail_closed() {
    let dir = tmp_dir("claims");
    let (mut eng, _b, _s) = engine(&dir, true);
    eng.begin_verification().unwrap();
    let d = eng.request_completion(&CompletionClaim::default()).unwrap();
    assert!(!d.accepted);
    let d = eng.request_completion(&CompletionClaim {
        criteria: vec!["nonexistent".into()],
        note: String::new(),
    })
    .unwrap();
    assert!(!d.accepted);
    assert!(matches!(
        &d.results[0].1,
        agent_reliability_core::evidence::CriterionResult::NotMet(m) if m.contains("unregistered")
    ));
}
