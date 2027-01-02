//! Crash worker: loops guarded writes against a directory until killed.
//!
//! Used by tests/crash_recovery.rs, which SIGKILLs this process mid-run and
//! then verifies that checkpoint restore + reconciliation produce a consistent
//! final state (no torn writes, no lost obligations, no false completions).

use std::process::exit;
use std::sync::Arc;
use std::time::Duration;

use agent_reliability_core::broker::FileJournalBroker;
use agent_reliability_core::clock::SystemClock;
use agent_reliability_core::engine::{AgentRunSupervisor, EngineConfig};
use agent_reliability_core::evidence::{AcceptanceCriterion, CompletionClaim, CriterionSpec};
use agent_reliability_core::fsops::{FsyncMode, SafeDir};
use agent_reliability_core::hash::sha256;
use agent_reliability_core::reconcile::FileExistsReconciler;
use agent_reliability_core::strategy::VecSink;
use agent_reliability_core::state::TaskStatus;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let workdir = args.get(1).cloned().unwrap_or_else(|| {
        eprintln!("usage: crash_worker <workdir> [iterations]");
        exit(2);
    });
    let iterations: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(200);

    let base = Arc::new(
        SafeDir::open(std::path::Path::new(&workdir), FsyncMode::Auto)
            .unwrap_or_else(|e| panic!("open workdir: {e}")),
    );
    let broker = Arc::new(
        FileJournalBroker::open(&base, "arc-broker").unwrap_or_else(|e| panic!("open broker: {e}")),
    );
    let sink = Arc::new(VecSink::new());
    let clock = Arc::new(SystemClock);
    let reconciler = Arc::new(FileExistsReconciler::new(base.clone()));
    let cfg = EngineConfig {
        task_id: "crash-worker-run".into(),
        lock_writes: true,
        checkpoint_auth: Some(fixture_auth(base.base_path())), ..Default::default()
    };

    let mut eng = match AgentRunSupervisor::restore(
        cfg.clone(),
        base.clone(),
        broker.clone(),
        sink.clone(),
        clock.clone(),
        reconciler.clone(),
    ) {
        Ok((e, _report)) => e,
        Err(_) => AgentRunSupervisor::start_new(
            cfg, base, broker, sink, clock, reconciler,
        )
        .unwrap_or_else(|e| panic!("start engine: {e}")),
    };
    if eng.status() == TaskStatus::Planned {
        eng.begin().unwrap_or_else(|e| panic!("begin: {e}"));
    }

    for i in 0..iterations {
        let rel = format!("work/file_{i:04}.txt");
        let payload = format!("payload-{i}-{}", i.wrapping_mul(31));
        let _ = eng.attempt_guarded_write(&rel, payload.as_bytes(), None);
        std::thread::sleep(Duration::from_millis(4));
    }

    // If we were never killed, settle the run properly.
    let _ = eng.reconcile_pending();
    if eng.status() == TaskStatus::InProgress {
        eng.begin_verification().unwrap_or_else(|e| panic!("verify: {e}"));
    }
    for i in 0..iterations {
        let rel = format!("work/file_{i:04}.txt");
        let payload = format!("payload-{i}-{}", i.wrapping_mul(31));
        eng.register_criterion(CriterionSpec {
            id: format!("f{i}"),
            criterion: AcceptanceCriterion::FileSha256 {
                rel,
                expected: sha256(payload.as_bytes()),
            },
        })
        .unwrap_or_else(|e| panic!("register: {e}"));
    }
    let claim = CompletionClaim {
        criteria: (0..iterations).map(|i| format!("f{i}")).collect(),
        note: "all files written".into(),
    };
    match eng.request_completion(&claim) {
        Ok(d) => println!("WORKER_DONE accepted={} seq={}", d.accepted, eng.seq()),
        Err(e) => println!("WORKER_ERR {e}"),
    }
}

/// Demo/test worker only: fixed non-secret key + file anchor beside the work dir (production wires the P2 boundary).
fn fixture_auth(dir: &std::path::Path) -> agent_reliability_core::checkpoint::CheckpointAuth {
    agent_reliability_core::checkpoint::CheckpointAuth {
        key: vec![0x5a; 32],
        anchor: std::sync::Arc::new(agent_reliability_core::checkpoint::FileAnchor::new(dir.with_extension("anchor")).expect("anchor dir")),
    }
}
