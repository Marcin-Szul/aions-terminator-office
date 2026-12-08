// darkstar-header-v1 | AUTHOR: Klaudia (Freelancer seat ai-left-1), Claude Opus 5.5 | 2026-12-01 | Independent review
// reproductions for agent-reliability-core (GLM, sha256 ee711450…). Review copy only. Each test asserts the DEFECT.

mod common;

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;

use agent_reliability_core::broker::MemoryJournalBroker;
use agent_reliability_core::clock::FakeClock;
use agent_reliability_core::engine::{AgentRunSupervisor, EngineConfig};
use agent_reliability_core::hash::crc32;
use agent_reliability_core::obligation::ObligationState;
use agent_reliability_core::reconcile::FileExistsReconciler;
use agent_reliability_core::strategy::VecSink;

use common::{open_base, tmp_dir};

fn start(dir: &std::path::Path, task: &str, broker: Arc<MemoryJournalBroker>) -> AgentRunSupervisor {
    let base = open_base(dir);
    let cfg = EngineConfig { task_id: task.into(), ..Default::default() };
    let mut e = AgentRunSupervisor::start_new(cfg, base.clone(), broker, Arc::new(VecSink::new()), Arc::new(FakeClock::new(1000)), Arc::new(FileExistsReconciler::new(base))).unwrap();
    e.begin().unwrap();
    e
}

fn restore(dir: &std::path::Path, task: &str, broker: Arc<MemoryJournalBroker>) -> agent_reliability_core::error::CoreResult<(AgentRunSupervisor, agent_reliability_core::engine::RestoreReport)> {
    let base = open_base(dir);
    let cfg = EngineConfig { task_id: task.into(), ..Default::default() };
    AgentRunSupervisor::restore(cfg, base.clone(), broker, Arc::new(VecSink::new()), Arc::new(FakeClock::new(2000)), Arc::new(FileExistsReconciler::new(base)))
}

/// G1 (HIGH): the checkpoint is protected by CRC-32 only. Anyone who can write the checkpoint file can rewrite an
/// in-flight (IntentRecorded) obligation as ResolvedDone and fix the CRC: restore then reports no ambiguity and the
/// reconcile-first rule no longer blocks a blind retry of the same effect.
#[test]
fn g1_crc_only_checkpoint_forgery_erases_ambiguity() {
    let dir = tmp_dir("g1");
    let broker = Arc::new(MemoryJournalBroker::new());
    let mut e = start(&dir, "task-g1", broker.clone());
    e.fixture_leave_intent_unresolved("victim-intent.txt").unwrap();
    drop(e);
    let path = dir.join("arc-checkpoints/checkpoint.bin");
    let mut frame = std::fs::read(&path).unwrap();
    let needle = b"victim-intent.txt";
    let pos = frame.windows(needle.len()).position(|w| w == needle).unwrap() + needle.len();
    assert_eq!(frame[pos], 1, "state tag IntentRecorded");
    frame[pos] = 2; // ResolvedDone
    let crc = crc32(&frame[16..]);
    frame[12..16].copy_from_slice(&crc.to_le_bytes());
    std::fs::write(&path, &frame).unwrap();
    let (mut e2, report) = restore(&dir, "task-g1", broker).unwrap();
    assert!(report.ambiguous_obligations.is_empty(), "forged checkpoint accepted, ambiguity gone");
    assert!(e2.obligations().iter().any(|o| o.state == ObligationState::ResolvedDone));
    assert!(e2.attempt_guarded_write("victim-intent.txt", b"second effect", None).is_ok(), "blind retry allowed");
}

/// G2 (HIGH): restore does not bind the checkpoint to the configured task: a checkpoint of task A restores into a
/// supervisor configured for task B, which silently becomes task A (obligations, budgets, dedup state included).
#[test]
fn g2_checkpoint_of_another_task_is_adopted() {
    let a = tmp_dir("g2a");
    let b = tmp_dir("g2b");
    let broker = Arc::new(MemoryJournalBroker::new());
    let mut ea = start(&a, "task-A", broker.clone());
    ea.fixture_leave_intent_unresolved("a-file.txt").unwrap();
    drop(ea);
    std::fs::create_dir_all(b.join("arc-checkpoints")).unwrap();
    std::fs::copy(a.join("arc-checkpoints/checkpoint.bin"), b.join("arc-checkpoints/checkpoint.bin")).unwrap();
    let (eb, report) = restore(&b, "task-B", broker).unwrap();
    assert_eq!(report.task_id, "task-A");
    assert_eq!(eb.task_id(), "task-A", "supervisor configured for task-B now runs task-A");
}

/// G3 (HIGH): the existence-only reconciler cannot tell "my write happened" from "the file already existed".
/// An in-flight overwrite whose effect never happened is reconciled as ResolvedDone (false success).
#[test]
fn g3_file_exists_reconciler_confirms_a_write_that_never_happened() {
    let dir = tmp_dir("g3");
    let broker = Arc::new(MemoryJournalBroker::new());
    let mut e = start(&dir, "task-g3", broker.clone());
    e.attempt_guarded_write("report.txt", b"OLD CONTENT", None).unwrap();
    e.fixture_leave_intent_unresolved("report.txt").unwrap(); // crash after intent, before the new write
    drop(e);
    let (mut e2, report) = restore(&dir, "task-g3", broker).unwrap();
    assert_eq!(report.ambiguous_obligations.len(), 1);
    e2.reconcile_pending().unwrap();
    let last = e2.obligations().last().unwrap();
    assert_eq!(last.state, ObligationState::ResolvedDone, "reconciled as done");
    assert_eq!(std::fs::read(dir.join("report.txt")).unwrap(), b"OLD CONTENT", "the intended write never happened");
}

/// G4 (HIGH): any error after renameat (directory fsync, post-publish verification) is returned as a plain failure
/// and recorded to the broker as Outcome::Failed / ResolvedFailed although the new content WAS published (the
/// previous content is gone). A racing writer that touches the target right after publication reproduces it.
#[test]
fn g4_failure_after_publish_is_recorded_as_failed() {
    let dir = tmp_dir("g4");
    let broker = Arc::new(MemoryJournalBroker::new());
    let mut e = start(&dir, "task-g4", broker);
    let stop = Arc::new(AtomicBool::new(false));
    let seen = Arc::new(AtomicU32::new(u32::MAX));
    let (stop2, seen2, d2) = (stop.clone(), seen.clone(), dir.clone());
    let racer = std::thread::spawn(move || {
        while !stop2.load(Ordering::SeqCst) {
            if let Ok(s) = std::fs::read_to_string(d2.join("target.txt")) {
                if let Some(n) = s.strip_prefix("PUBLISHED-") {
                    if let Ok(i) = n.parse::<u32>() {
                        let _ = std::fs::write(d2.join("target.txt"), b"RACER");
                        seen2.store(i, Ordering::SeqCst);
                    }
                }
            }
        }
    });
    let mut hits = 0;
    for i in 0..400u32 {
        let r = e.attempt_guarded_write("target.txt", format!("PUBLISHED-{i}").as_bytes(), None);
        if r.is_err() && seen.load(Ordering::SeqCst) == i {
            let ob = e.obligations().last().unwrap();
            if matches!(ob.state, ObligationState::ResolvedFailed { .. }) {
                hits += 1;
                if hits >= 3 {
                    break;
                }
            }
        }
        std::thread::sleep(Duration::from_micros(200));
    }
    stop.store(true, Ordering::SeqCst);
    racer.join().unwrap();
    println!("g4 hits (published but recorded as failed): {hits}");
    assert!(hits > 0, "race not hit in 400 attempts (inconclusive, not a pass)");
}
