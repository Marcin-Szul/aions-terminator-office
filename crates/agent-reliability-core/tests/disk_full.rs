//! Disk-full: storage exhaustion must surface as typed errors, never truncate
//! silently, never leave temp files behind, and never let engine memory
//! diverge from the last durable checkpoint.

mod common;

use std::io::Read;
use std::process::{Command, Stdio};
use std::sync::Arc;

use agent_reliability_core::broker::FileJournalBroker;
use agent_reliability_core::clock::SystemClock;
use agent_reliability_core::engine::{AgentRunSupervisor, EngineConfig};
use agent_reliability_core::obligation::ObligationState;
use agent_reliability_core::reconcile::FileExistsReconciler;
use agent_reliability_core::strategy::VecSink;

use common::{open_base, tmp_dir};

#[test]
fn disk_full_is_typed_rolled_back_and_clean() {
    let dir = tmp_dir("diskfull");

    let mut child = Command::new(env!("CARGO_BIN_EXE_diskfull_worker"))
        .arg(&dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn diskfull worker");
    let mut out = String::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut out)
        .unwrap();
    let status = child.wait().unwrap();
    println!("worker output:\n{out}");
    assert!(status.success(), "worker panicked: {out}");

    assert!(out.contains("WRITE_FULL_OK"), "write beyond limit must surface StorageFull");
    assert!(out.contains("TEMP_LEFTOVERS=0"), "temp files must be cleaned up");
    assert!(out.contains("HIT_AT_ITERATION="), "checkpoint growth must hit the limit");
    assert!(out.contains("ROLLBACK_OK"), "engine must roll back cleanly");

    let ob_count: usize = out
        .lines()
        .find(|l| l.starts_with("OB_COUNT="))
        .unwrap()
        .trim_start_matches("OB_COUNT=")
        .parse()
        .unwrap();

    // Cross-process consistency: the checkpoint on disk still loads, all
    // recorded obligations are well-formed, and the engine is usable.
    let base = open_base(&dir);
    let broker = Arc::new(FileJournalBroker::open(&base, "arc-broker").unwrap());
    let sink = Arc::new(VecSink::new());
    let clock = Arc::new(SystemClock);
    let reconciler = Arc::new(FileExistsReconciler::new(base.clone()));
    let (mut eng, report) = AgentRunSupervisor::restore(
        EngineConfig { task_id: "diskfull".into(), checkpoint_auth: Some(common::auth_for(base.base_path())), ..Default::default() },
        base,
        broker,
        sink,
        clock,
        reconciler,
    )
    .expect("checkpoint must still load after a persist failure");
    assert_eq!(report.seq, 1, "only begin() persisted");
    assert_eq!(eng.obligations().len(), ob_count);
    for ob in eng.obligations() {
        assert!(
            matches!(ob.state, ObligationState::Ambiguous),
            "restore maps IntentRecorded to Ambiguous, got {:?}",
            ob.state
        );
    }

    // Engine remains fully operational in the unconstrained parent process.
    let summary = eng.reconcile_pending().expect("reconcile");
    assert!(summary.unresolvable.is_empty());
    assert_eq!(summary.resolved_failed, ob_count, "files were never written");
    let w = eng
        .attempt_guarded_write("final.txt", b"done", None)
        .expect("engine usable after recovery");
    assert_eq!(hex_of(w.sha256).len(), 64);
}

fn hex_of(h: [u8; 32]) -> String {
    agent_reliability_core::hash::hex(&h)
}
