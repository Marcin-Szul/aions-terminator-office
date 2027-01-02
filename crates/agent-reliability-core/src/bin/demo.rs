//! End-to-end demo of agent-reliability-core on a synthetic agent run:
//! duplicate tool calls blocked, compiler loop detected, false completion
//! rejected, evidence-verified completion accepted, ambiguous obligation
//! reconciled after a simulated crash window.
//!
//! Run with: cargo run --bin demo

use std::sync::Arc;

use agent_reliability_core::broker::{MemoryJournalBroker, TrustedBroker};
use agent_reliability_core::clock::SystemClock;
use agent_reliability_core::dedup::ToolCall;
use agent_reliability_core::engine::{AgentRunSupervisor, EngineConfig, RetryDecision};
use agent_reliability_core::evidence::{AcceptanceCriterion, CompletionClaim, CriterionSpec};
use agent_reliability_core::fsops::{FsyncMode, SafeDir};
use agent_reliability_core::hash::{hex, sha256};
use agent_reliability_core::loopdetect::CompileFeedback;
use agent_reliability_core::obligation::Outcome;
use agent_reliability_core::reconcile::FileExistsReconciler;
use agent_reliability_core::strategy::VecSink;

fn main() {
    let dir = std::env::temp_dir().join(format!(
        "arc-demo-{}-{}",
        std::process::id(),
        &hex(&sha256(&std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
            .to_le_bytes()))[..10]
    ));
    std::fs::create_dir_all(&dir).unwrap();
    println!("== agent-reliability-core demo ==\nworkdir: {}", dir.display());

    let base = Arc::new(SafeDir::open(&dir, FsyncMode::Auto).unwrap());
    let broker = Arc::new(MemoryJournalBroker::new());
    let sink = Arc::new(VecSink::new());
    let clock = Arc::new(SystemClock);
    let reconciler = Arc::new(FileExistsReconciler::new(base.clone()));
    let cfg = EngineConfig {
        task_id: "demo-task".into(),
        loop_same_src_limit: 3,
        loop_churn_limit: 8,
        checkpoint_auth: Some(fixture_auth(base.base_path())), ..Default::default()
    };

    let mut eng = AgentRunSupervisor::start_new(
        cfg,
        base.clone(),
        broker.clone(),
        sink.clone(),
        clock.clone(),
        reconciler.clone(),
    )
    .unwrap();
    eng.begin().unwrap();
    println!("[1] run started (status={:?})", eng.status());

    // --- acceptance criteria (registered by the HARNESS, not the agent) ---
    let report = b"# Final Report\nbuild: PASS\ntests: 42/42\n";
    let report_sha = sha256(report);
    eng.register_criterion(CriterionSpec {
        id: "report".into(),
        criterion: AcceptanceCriterion::FileSha256 { rel: "out/report.md".into(), expected: report_sha },
    })
    .unwrap();
    eng.register_criterion(CriterionSpec {
        id: "summary".into(),
        criterion: AcceptanceCriterion::FileExists { rel: "out/summary.txt".into() },
    })
    .unwrap();
    // Trusted test-runner receipt (simulated: the harness itself records it).
    let test_receipt = broker
        .record_intent(&agent_reliability_core::obligation::Obligation {
            id: 0,
            kind: agent_reliability_core::obligation::ObligationKind::Custom { label: "test-suite".into() },
            state: agent_reliability_core::obligation::ObligationState::IntentRecorded,
            receipt: None,
            updated_seq: 0,
        })
        .unwrap();
    eng.register_criterion(CriterionSpec {
        id: "tests".into(),
        criterion: AcceptanceCriterion::BrokerOutcomeDone { receipt: test_receipt.id.clone() },
    })
    .unwrap();

    // --- guarded tool calls + duplicate detection ---
    eng.begin_verification().unwrap();
    let call = ToolCall {
        tool: "cargo".into(),
        args: vec![("cmd".into(), "test".into()), ("profile".into(), "ci".into())],
    };
    let inv = eng.guard_tool_call(&call).unwrap();
    println!("[2] tool call authorized: obligation={}", inv.obligation_id);
    match eng.guard_tool_call(&call) {
        Err(e) => println!("[3] duplicate while unresolved blocked: {e}"),
        Ok(_) => panic!("duplicate should be blocked"),
    }
    match eng.observe_tool_result(&inv, true, "") {
        Ok(RetryDecision::Proceed) => println!("[4] tool result recorded (Done)"),
        other => panic!("unexpected {other:?}"),
    }
    // Same call again after resolution: allowed (repeat of a read-only probe).
    let inv2 = eng.guard_tool_call(&call).unwrap();
    let _ = eng.observe_tool_result(&inv2, true, "");
    println!("[5] resolved repeat allowed and resolved");

    // --- guarded writes with broker-recorded intents ---
    let w1 = eng
        .attempt_guarded_write("out/report.md", report, None)
        .unwrap();
    println!("[6] report written, sha256={}", hex(&w1.sha256));
    eng.attempt_guarded_write("out/summary.txt", b"42/42 passing\n", None)
        .unwrap();

    // --- compiler-error loop detection ---
    let err_fp = agent_reliability_core::hash::fnv1a64(b"E0432 unresolved import `crate::util`");
    let src_fp = |v: u64| agent_reliability_core::hash::fnv1a64(&v.to_le_bytes());
    for v in [1u64, 1, 1, 2, 3, 4] {
        let v = eng
            .note_compile_feedback(&CompileFeedback { error_fp: err_fp, source_fp: src_fp(v) })
            .unwrap();
        if v.is_loop() {
            println!("[7] loop verdict: {v:?} at strategy={:?}", eng.strategy());
        }
    }
    // Budget pressure: exhaust the tool-call budget on purpose.
    let cfg2 = EngineConfig {
        task_id: "demo-budget".into(),
        max_tool_calls: Some(2),
        checkpoint_subdir: "arc-checkpoints-budget".into(),
        checkpoint_auth: Some(fixture_auth(&dir.join("budget"))), ..Default::default()
    };
    let eng2_dir = dir.join("budget");
    std::fs::create_dir_all(&eng2_dir).unwrap();
    let base2 = Arc::new(SafeDir::open(&eng2_dir, FsyncMode::Auto).unwrap());
    let broker2 = Arc::new(MemoryJournalBroker::new());
    let sink2 = Arc::new(VecSink::new());
    let mut eng2 = AgentRunSupervisor::start_new(
        cfg2,
        base2.clone(),
        broker2.clone(),
        sink2.clone(),
        clock.clone(),
        Arc::new(FileExistsReconciler::new(base2.clone())),
    )
    .unwrap();
    eng2.begin().unwrap();
    for i in 0..3 {
        let r = eng2.guard_tool_call(&ToolCall { tool: format!("t{i}"), args: vec![] });
        println!("[8] budget call {i}: {}", match &r {
            Ok(_) => "allowed".to_string(),
            Err(e) => format!("refused ({e})"),
        });
    }

    // --- false completion rejected, evidence-based completion accepted ---
    let claim = CompletionClaim {
        criteria: vec!["report".into(), "summary".into(), "tests".into()],
        note: "agent asserts done".into(),
    };
    let d = eng.request_completion(&claim).unwrap();
    println!("[9] completion attempt #1 accepted={} (tests receipt still open)", d.accepted);
    for (id, r) in &d.results {
        println!("      criterion {id}: {r:?}");
    }
    // The trusted runner finishes and records Done with the broker.
    broker.record_outcome(&test_receipt, &Outcome::Done).unwrap();
    let d = eng.request_completion(&claim).unwrap();
    println!("[10] completion attempt #2 accepted={} status={:?}", d.accepted, eng.status());

    // --- unknown-outcome reconciliation (simulated crash window) ---
    let demo2_dir = dir.join("reconcile");
    std::fs::create_dir_all(&demo2_dir).unwrap();
    let base3 = Arc::new(SafeDir::open(&demo2_dir, FsyncMode::Auto).unwrap());
    let broker3 = Arc::new(MemoryJournalBroker::new());
    let sink3 = Arc::new(VecSink::new());
    let rec3 = Arc::new(FileExistsReconciler::new(base3.clone()));
    let cfg3 = EngineConfig {
        task_id: "demo-reconcile".into(),
        checkpoint_subdir: "arc-checkpoints-rec".into(),
        checkpoint_auth: Some(fixture_auth(base3.base_path())), ..Default::default()
    };
    let mut eng3 = AgentRunSupervisor::start_new(
        cfg3,
        base3.clone(),
        broker3.clone(),
        sink3.clone(),
        clock.clone(),
        rec3.clone(),
    )
    .unwrap();
    eng3.begin().unwrap();
    let ob = eng3.fixture_leave_intent_unresolved("data/out.bin", b"demo payload").unwrap();
    println!("[11] simulated crash window: obligation {ob} left IntentRecorded");
    drop(eng3);
    let (mut eng3, report) = AgentRunSupervisor::restore(
        EngineConfig {
            task_id: "demo-reconcile".into(),
            checkpoint_subdir: "arc-checkpoints-rec".into(),
            checkpoint_auth: Some(fixture_auth(base3.base_path())), ..Default::default()
        },
        base3.clone(),
        broker3.clone(),
        sink3.clone(),
        clock.clone(),
        rec3.clone(),
    )
    .unwrap();
    println!(
        "[12] restored: seq={} ambiguous={:?}",
        report.seq, report.ambiguous_obligations
    );
    let summary = eng3.reconcile_pending().unwrap();
    println!(
        "[13] reconciled: done={} failed={} unresolvable={:?}",
        summary.resolved_done, summary.resolved_failed, summary.unresolvable
    );
    let w = eng3.attempt_guarded_write("data/out.bin", b"real payload", None).unwrap();
    println!("[14] retried write now permitted, sha256={}", hex(&w.sha256));

    // --- event log ---
    println!("\n== reliability event log (main run) ==");
    for e in sink.snapshot() {
        println!("  {}", e.describe());
    }
    println!("\nfinal status: {:?} seq={} strategy={:?}", eng.status(), eng.seq(), eng.strategy());
    println!("engine2 status: {:?} (budget demo)", eng2.status());

    let _ = std::fs::remove_dir_all(&dir);
    println!("demo complete (workdir removed)");
}

/// Demo/test worker only: fixed non-secret key + file anchor beside the work dir (production wires the P2 boundary).
fn fixture_auth(dir: &std::path::Path) -> agent_reliability_core::checkpoint::CheckpointAuth {
    agent_reliability_core::checkpoint::CheckpointAuth {
        key: vec![0x5a; 32],
        anchor: std::sync::Arc::new(agent_reliability_core::checkpoint::FileAnchor::new(dir.with_extension("anchor")).expect("anchor dir")),
    }
}
