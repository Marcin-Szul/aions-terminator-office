//! Process-crash recovery: spawn the crash worker, SIGKILL it mid-run at
//! varying points, restore from the checkpoint, reconcile ambiguous
//! obligations, finish the run, and assert full consistency (no torn writes,
//! no lost obligations, no false completions).

mod common;

use std::io::Read;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use agent_reliability_core::broker::FileJournalBroker;
use agent_reliability_core::clock::SystemClock;
use agent_reliability_core::engine::{AgentRunSupervisor, EngineConfig};
use agent_reliability_core::evidence::{AcceptanceCriterion, CompletionClaim, CriterionSpec};
use agent_reliability_core::fsops::{FsyncMode, SafeDir};
use agent_reliability_core::hash::sha256;
use agent_reliability_core::obligation::ObligationState;
use agent_reliability_core::reconcile::FileExistsReconciler;
use agent_reliability_core::state::TaskStatus;
use agent_reliability_core::strategy::VecSink;

use common::{open_base, tmp_dir};

const ITERATIONS: usize = 90;

fn expected_payload(i: usize) -> String {
    format!("payload-{i}-{}", i.wrapping_mul(31))
}

/// 2026-12-01 Klaudia (T2000 recheck): the kill point is progress-based, not time-based. The worker is killed as
/// soon as it has (re)written `work/file_{target}` in THIS round (mtime after spawn), so it is always mid-run
/// regardless of host fsync speed (fixed delays let a fast host finish the whole run before the kill, observed on
/// b102d07: 4/4 failures). Bounded wait; panics if the worker makes no progress.
fn kill_round(dir: &PathBuf, target: usize) -> bool {
    let spawned = std::time::SystemTime::now() - Duration::from_millis(5);
    let mut child = Command::new(env!("CARGO_BIN_EXE_crash_worker"))
        .arg(dir)
        .arg(ITERATIONS.to_string())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn crash worker");
    let marker = dir.join(format!("work/file_{target:04}.txt"));
    let deadline = std::time::Instant::now() + Duration::from_secs(120);
    loop {
        let fresh = std::fs::metadata(&marker).and_then(|m| m.modified()).map(|t| t >= spawned).unwrap_or(false);
        if fresh {
            break;
        }
        if let Ok(Some(st)) = child.try_wait() {
            panic!("crash worker exited ({st}) before reaching file {target}");
        }
        assert!(std::time::Instant::now() < deadline, "crash worker made no progress to file {target}");
        std::thread::sleep(Duration::from_millis(1));
    }
    let killed = child.kill().is_ok();
    let mut out = String::new();
    if let Some(mut io) = child.stdout.take() {
        let _ = io.read_to_string(&mut out);
    }
    let _ = child.wait().unwrap();
    // If the worker finished before the kill, it prints WORKER_DONE.
    killed && !out.contains("WORKER_DONE")
}

fn restore_engine(dir: &std::path::Path) -> (AgentRunSupervisor, usize, u64) {
    let base = open_base(dir);
    let broker = Arc::new(FileJournalBroker::open(&base, "arc-broker").unwrap());
    let sink = Arc::new(VecSink::new());
    let clock = Arc::new(SystemClock);
    let reconciler = Arc::new(FileExistsReconciler::new(base.clone()));
    let cfg = EngineConfig {
        task_id: "crash-worker-run".into(),
        checkpoint_auth: Some(common::auth_for(base.base_path())), ..Default::default()
    };
    let (eng, report) = AgentRunSupervisor::restore(
        cfg, base, broker, sink, clock, reconciler,
    )
    .expect("restore after crash");
    (eng, report.ambiguous_obligations.len(), report.seq)
}

fn finish_run(eng: &mut AgentRunSupervisor) -> bool {
    let _ = eng.reconcile_pending();
    // Complete any writes the killed worker never got to.
    for i in 0..ITERATIONS {
        let rel = format!("work/file_{i:04}.txt");
        if !eng.base().exists(&rel).unwrap_or(true) {
            eng.attempt_guarded_write(&rel, expected_payload(i).as_bytes(), None)
                .expect("continue writes after recovery");
        }
    }
    let _ = eng.reconcile_pending();
    if eng.status() == TaskStatus::InProgress {
        eng.begin_verification().expect("begin verification");
    }
    for i in 0..ITERATIONS {
        eng.register_criterion(CriterionSpec {
            id: format!("f{i}"),
            criterion: AcceptanceCriterion::FileSha256 {
                rel: format!("work/file_{i:04}.txt"),
                expected: sha256(expected_payload(i).as_bytes()),
            },
        })
        .expect("register criteria");
    }
    let claim = CompletionClaim {
        criteria: (0..ITERATIONS).map(|i| format!("f{i}")).collect(),
        note: "recovered run".into(),
    };
    let decision = eng.request_completion(&claim).expect("completion");
    decision.accepted
}

#[test]
fn crash_and_recover_consistency() {
    let dir = tmp_dir("crash");
    // 2026-12-01 Klaudia (review G7): the original used a clock-derived seed and delays from 60 ms, so whether the
    // killed worker had made any progress (asserted below) depended on host speed (first run here: failed). The
    // kill points are now fixed and long enough for the first transitions on a real-fsync host.
    for round in 0..3usize {
        let target = 15 + round * 25;
        assert!(kill_round(&dir, target), "worker must be killed mid-run, not finish");
        let (mut eng, ambiguous, seq) = restore_engine(&dir);
        println!(
            "round {round}: killed after file {target}; restored seq={seq} ambiguous={ambiguous}"
        );
        assert_eq!(eng.status(), TaskStatus::InProgress, "killed mid-run, never completed");
        assert!(seq >= 1, "checkpoint must have recorded progress");

        // Every persisted obligation must be in a well-defined state; nothing
        // may be silently trusted as done.
        for ob in eng.obligations() {
            assert!(
                !matches!(ob.state, ObligationState::Registered | ObligationState::IntentRecorded),
                "restore must map unresolved states: obligation {} is {:?}",
                ob.id,
                ob.state
            );
        }
        // Reconciliation must clear every ambiguity (file probe).
        let summary = eng.reconcile_pending().expect("reconcile");
        assert!(
            summary.unresolvable.is_empty(),
            "file obligations must always be resolvable: {summary:?}"
        );

        // Any file that exists must contain exactly the expected payload —
        // a torn or attacker-truncated write would fail here.
        for i in 0..ITERATIONS {
            let rel = format!("work/file_{i:04}.txt");
            if let Ok(true) = eng.base().exists(&rel) {
                let data = eng.base().read_file(&rel).expect("read published file");
                assert_eq!(data, expected_payload(i).as_bytes(), "torn write at {rel}");
            }
        }
    }

    // Final round: let the run finish and verify evidence-based completion.
    let (mut eng, _amb, _seq) = restore_engine(&dir);
    assert_ne!(eng.status(), TaskStatus::Failed);
    let accepted = finish_run(&mut eng);
    assert!(accepted, "recovered run must complete with verified evidence");
    assert_eq!(eng.status(), TaskStatus::Completed);

    for i in 0..ITERATIONS {
        let rel = format!("work/file_{i:04}.txt");
        let data = eng.base().read_file(&rel).expect("all files present");
        assert_eq!(data, expected_payload(i).as_bytes());
    }
    assert_eq!(
        eng.obligations().iter().filter(|o| o.unresolved()).count(),
        0,
        "no unresolved obligations may remain"
    );
    let _ = SafeDir::open(&dir, FsyncMode::Auto); // keep type in scope
}
