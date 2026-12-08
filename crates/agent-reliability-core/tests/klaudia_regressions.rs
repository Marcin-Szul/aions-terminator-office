// darkstar-header-v1 | AUTHOR: Klaudia (Freelancer seat ai-left-1), Claude Opus 5.5 | 2026-12-01
// Regressions for the independent review findings G1–G4, G8 (REVIEW-P4-KLAUDIA.md). The original reproductions,
// which asserted the defects, are kept in review/klaudia_glm_review_original_defects.rs. Each test below asserts the
// CORRECT behaviour on the same scenario. Requires `--features test-fixtures`.

mod common;

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;

use agent_reliability_core::broker::MemoryJournalBroker;
use agent_reliability_core::checkpoint::{CheckpointAuth, MemoryAnchor};
use agent_reliability_core::clock::FakeClock;
use agent_reliability_core::engine::{AgentRunSupervisor, EngineConfig};
use agent_reliability_core::error::{CoreError, CoreResult};
use agent_reliability_core::hash::crc32;
use agent_reliability_core::obligation::ObligationState;
use agent_reliability_core::reconcile::FileExistsReconciler;
use agent_reliability_core::strategy::VecSink;

use common::{open_base, tmp_dir};

fn cfg(task: &str, auth: CheckpointAuth) -> EngineConfig {
    EngineConfig { task_id: task.into(), checkpoint_auth: Some(auth), ..Default::default() }
}

fn start_with(dir: &std::path::Path, task: &str, broker: Arc<MemoryJournalBroker>, auth: CheckpointAuth) -> AgentRunSupervisor {
    let base = open_base(dir);
    let mut e = AgentRunSupervisor::start_new(cfg(task, auth), base.clone(), broker, Arc::new(VecSink::new()), Arc::new(FakeClock::new(1000)), Arc::new(FileExistsReconciler::new(base))).unwrap();
    e.begin().unwrap();
    e
}

fn start(dir: &std::path::Path, task: &str, broker: Arc<MemoryJournalBroker>) -> AgentRunSupervisor {
    start_with(dir, task, broker, common::auth_for(dir))
}

fn restore_with(dir: &std::path::Path, task: &str, broker: Arc<MemoryJournalBroker>, auth: CheckpointAuth) -> CoreResult<(AgentRunSupervisor, agent_reliability_core::engine::RestoreReport)> {
    let base = open_base(dir);
    AgentRunSupervisor::restore(cfg(task, auth), base.clone(), broker, Arc::new(VecSink::new()), Arc::new(FakeClock::new(2000)), Arc::new(FileExistsReconciler::new(base)))
}

fn restore(dir: &std::path::Path, task: &str, broker: Arc<MemoryJournalBroker>) -> CoreResult<(AgentRunSupervisor, agent_reliability_core::engine::RestoreReport)> {
    restore_with(dir, task, broker, common::auth_for(dir))
}

#[test]
fn g1_forged_checkpoint_is_refused() {
    let dir = tmp_dir("rg1");
    let broker = Arc::new(MemoryJournalBroker::new());
    let mut e = start(&dir, "task-g1", broker.clone());
    e.fixture_leave_intent_unresolved("victim-intent.txt", b"new").unwrap();
    drop(e);
    let path = dir.join("arc-checkpoints/checkpoint.bin");
    let mut frame = std::fs::read(&path).unwrap();
    let needle = b"victim-intent.txt";
    let pos = frame.windows(needle.len()).position(|w| w == needle).unwrap() + needle.len();
    // after the path come the two optional hashes (flag + 32 bytes each), then the state tag
    let mut p = pos;
    for _ in 0..2 {
        if frame[p] == 1 { p += 1 + 4 + 32; } else { p += 1; }
    }
    assert_eq!(frame[p], 1, "state tag IntentRecorded");
    frame[p] = 2; // ResolvedDone
    let crc = crc32(&frame[20..]);
    let _ = crc; // CRC no longer exists in the frame; a forger cannot recompute the HMAC without the key
    std::fs::write(&path, &frame).unwrap();
    let err = restore(&dir, "task-g1", broker).err().expect("forged checkpoint must be refused");
    assert_eq!(err.kind(), "checkpoint_corrupted");
}

#[test]
fn g2_checkpoint_of_another_task_is_refused() {
    let a = tmp_dir("rg2a");
    let b = tmp_dir("rg2b");
    let broker = Arc::new(MemoryJournalBroker::new());
    let anchor = Arc::new(MemoryAnchor::new());
    let auth = CheckpointAuth { key: vec![0x5a; 32], anchor };
    let mut ea = start_with(&a, "task-A", broker.clone(), auth.clone());
    ea.fixture_leave_intent_unresolved("a-file.txt", b"x").unwrap();
    drop(ea);
    std::fs::create_dir_all(b.join("arc-checkpoints")).unwrap();
    std::fs::copy(a.join("arc-checkpoints/checkpoint.bin"), b.join("arc-checkpoints/checkpoint.bin")).unwrap();
    let err = restore_with(&b, "task-B", broker, auth).err().expect("foreign task must be refused");
    assert_eq!(err.kind(), "checkpoint_corrupted");
}

#[test]
fn g3_reconcile_by_content_never_by_existence() {
    // overwrite intent that never happened: prior content still there -> not done (retry allowed after)
    let dir = tmp_dir("rg3");
    let broker = Arc::new(MemoryJournalBroker::new());
    let mut e = start(&dir, "task-g3", broker.clone());
    e.attempt_guarded_write("report.txt", b"OLD CONTENT", None).unwrap();
    e.fixture_leave_intent_unresolved("report.txt", b"NEW CONTENT").unwrap();
    drop(e);
    let (mut e2, report) = restore(&dir, "task-g3", broker.clone()).unwrap();
    assert_eq!(report.ambiguous_obligations.len(), 1);
    let s = e2.reconcile_pending().unwrap();
    assert_eq!((s.resolved_done, s.resolved_failed), (0, 1), "prior content -> confirmed NOT done");
    assert!(matches!(e2.obligations().last().unwrap().state, ObligationState::ResolvedFailed { .. }));

    // intended content present -> done
    let dir = tmp_dir("rg3b");
    let mut e = start(&dir, "task-g3b", broker.clone());
    e.fixture_leave_intent_unresolved("out.txt", b"INTENDED").unwrap();
    e.base().write_replace("out.txt", b"INTENDED", None, false).unwrap();
    drop(e);
    let (mut e2, _) = restore(&dir, "task-g3b", broker.clone()).unwrap();
    assert_eq!(e2.reconcile_pending().unwrap().resolved_done, 1);

    // neither prior nor intended -> unresolvable (escalation), never a guess
    let dir = tmp_dir("rg3c");
    let mut e = start(&dir, "task-g3c", broker.clone());
    e.fixture_leave_intent_unresolved("odd.txt", b"INTENDED").unwrap();
    e.base().write_replace("odd.txt", b"SOMETHING ELSE", None, false).unwrap();
    drop(e);
    let (mut e2, _) = restore(&dir, "task-g3c", broker).unwrap();
    let s = e2.reconcile_pending().unwrap();
    assert_eq!(s.unresolvable.len(), 1);
}

#[test]
fn g4_failure_after_publish_is_ambiguous_not_failed() {
    let dir = tmp_dir("rg4");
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
    let (mut hits, mut wrong) = (0, 0);
    for i in 0..400u32 {
        let r = e.attempt_guarded_write("target.txt", format!("PUBLISHED-{i}").as_bytes(), None);
        if let Err(err) = &r {
            if seen.load(Ordering::SeqCst) == i {
                let st = e.obligations().last().unwrap().state.clone();
                match (err, st) {
                    (CoreError::PublishedUnverified { .. }, ObligationState::Ambiguous) => hits += 1,
                    (_, ObligationState::ResolvedFailed { .. }) => wrong += 1,
                    _ => {}
                }
                // resolve the ambiguity so the next write to the same path is allowed
                let _ = e.reconcile_pending();
                if hits >= 3 {
                    break;
                }
            }
        }
        std::thread::sleep(Duration::from_micros(200));
    }
    stop.store(true, Ordering::SeqCst);
    racer.join().unwrap();
    println!("g4: published-unverified handled as ambiguous: {hits}, recorded as failed: {wrong}");
    assert_eq!(wrong, 0, "a published write must never be recorded as failed");
    assert!(hits > 0, "race not hit in 400 attempts (inconclusive, not a pass)");
}

#[test]
fn unacknowledged_checkpoint_halts_the_supervisor_and_restore_recovers() {
    let dir = tmp_dir("rhalt");
    let broker = Arc::new(MemoryJournalBroker::new());
    let anchor = Arc::new(MemoryAnchor::new());
    let auth = CheckpointAuth { key: vec![0x5a; 32], anchor: anchor.clone() };
    let mut e = start_with(&dir, "task-h", broker.clone(), auth.clone());
    e.attempt_guarded_write("a.txt", b"a", None).unwrap();
    anchor.fail_commits.store(true, Ordering::SeqCst);
    let err = e.attempt_guarded_write("b.txt", b"b", None).unwrap_err();
    assert_eq!(err.kind(), "published_unverified");
    let again = e.attempt_guarded_write("c.txt", b"c", None).unwrap_err();
    assert_eq!(again.kind(), "precondition_failed", "halted: no further transitions");
    drop(e);
    anchor.fail_commits.store(false, Ordering::SeqCst);
    let (e2, _) = restore_with(&dir, "task-h", broker, auth).expect("lag of one unacknowledged generation is accepted");
    assert!(!e2.obligations().is_empty());
}

#[test]
fn rollback_to_an_older_checkpoint_is_refused() {
    let dir = tmp_dir("rroll");
    let broker = Arc::new(MemoryJournalBroker::new());
    let mut e = start(&dir, "task-r", broker.clone());
    e.attempt_guarded_write("a.txt", b"a", None).unwrap();
    let old = std::fs::read(dir.join("arc-checkpoints/checkpoint.bin")).unwrap();
    e.attempt_guarded_write("b.txt", b"b", None).unwrap();
    drop(e);
    std::fs::write(dir.join("arc-checkpoints/checkpoint.bin"), old).unwrap();
    assert_eq!(restore(&dir, "task-r", broker).err().unwrap().kind(), "checkpoint_corrupted");
}

#[test]
fn legacy_crc_checkpoint_and_missing_auth_are_refused() {
    let dir = tmp_dir("rlegacy");
    std::fs::create_dir_all(dir.join("arc-checkpoints")).unwrap();
    let payload = b"anything";
    let mut frame = b"ARCC".to_vec();
    frame.extend_from_slice(&1u32.to_le_bytes());
    frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    frame.extend_from_slice(&crc32(payload).to_le_bytes());
    frame.extend_from_slice(payload);
    std::fs::write(dir.join("arc-checkpoints/checkpoint.bin"), frame).unwrap();
    let broker = Arc::new(MemoryJournalBroker::new());
    assert_eq!(restore(&dir, "t", broker.clone()).err().unwrap().kind(), "checkpoint_corrupted");
    // start_new refuses to overwrite ANY existing checkpoint file (valid or not)
    let base = open_base(&dir);
    let r = AgentRunSupervisor::start_new(cfg("t", common::auth_for(&dir)), base.clone(), broker.clone(), Arc::new(VecSink::new()), Arc::new(FakeClock::new(1)), Arc::new(FileExistsReconciler::new(base.clone())));
    assert_eq!(r.err().unwrap().kind(), "precondition_failed");
    // no auth configured: refused
    let d2 = tmp_dir("rnoauth");
    let base2 = open_base(&d2);
    let r = AgentRunSupervisor::start_new(EngineConfig { task_id: "t".into(), ..Default::default() }, base2.clone(), broker, Arc::new(VecSink::new()), Arc::new(FakeClock::new(1)), Arc::new(FileExistsReconciler::new(base2)));
    assert_eq!(r.err().unwrap().kind(), "precondition_failed");
}


/// 2026-12-01 T2000/ChatGPT independent QC GLM-QC-001, copied verbatim by Klaudia from
/// adversarial/tests/klaudia_regressions.rs.
#[test]
fn t2000_restore_during_anchor_outage_must_not_destroy_recoverability() {
    use std::sync::atomic::Ordering;
    use agent_reliability_core::checkpoint::MemoryAnchor;
    let dir = tmp_dir("t2000-anchor-outage");
    let broker = Arc::new(MemoryJournalBroker::new());
    let anchor = Arc::new(MemoryAnchor::new());
    let auth = CheckpointAuth { key: vec![0x5a; 32], anchor: anchor.clone() };
    let mut e = start_with(&dir, "task-t2000", broker.clone(), auth.clone());
    e.attempt_guarded_write("a.txt", b"a", None).unwrap();
    anchor.fail_commits.store(true, Ordering::SeqCst);
    assert_eq!(e.attempt_guarded_write("b.txt", b"b", None).unwrap_err().kind(), "published_unverified");
    drop(e);
    let attempt = restore_with(&dir, "task-t2000", broker.clone(), auth.clone());
    assert!(attempt.is_err(), "restore cannot succeed while anchor is unavailable");
    anchor.fail_commits.store(false, Ordering::SeqCst);
    let recovered = restore_with(&dir, "task-t2000", broker, auth);
    assert!(recovered.is_ok(), "failed restore must not advance disk beyond recoverable anchor lag: {:?}", recovered.err());
}

/// 2026-12-01 Klaudia (GLM-QC-001): many failed restores during an outage never move the file; lag stays <= 1.
#[test]
fn qc001_repeated_failed_restores_keep_lag_bounded_then_recover() {
    use std::sync::atomic::Ordering;
    use agent_reliability_core::checkpoint::{CheckpointAnchor, MemoryAnchor};
    let dir = tmp_dir("qc001-repeat");
    let broker = Arc::new(MemoryJournalBroker::new());
    let anchor = Arc::new(MemoryAnchor::new());
    let auth = CheckpointAuth { key: vec![0x5a; 32], anchor: anchor.clone() };
    let mut e = start_with(&dir, "task-r", broker.clone(), auth.clone());
    e.attempt_guarded_write("a.txt", b"a", None).unwrap();
    anchor.fail_commits.store(true, Ordering::SeqCst);
    assert!(e.attempt_guarded_write("b.txt", b"b", None).is_err());
    drop(e);
    let floor_before = anchor.floor("task-r").unwrap().unwrap().0;
    let ckpt = std::fs::read_dir(&dir).unwrap().filter_map(|d| d.ok()).map(|d| d.path())
        .find(|p| p.is_dir() && p.join("checkpoint.bin").exists()).expect("checkpoint dir").join("checkpoint.bin");
    let gen = |p: &std::path::Path| { let r = std::fs::read(p).unwrap(); u64::from_le_bytes(r[8..16].try_into().unwrap()) };
    let on_disk = gen(&ckpt);
    assert_eq!(on_disk, floor_before + 1);
    for _ in 0..5 {
        assert!(restore_with(&dir, "task-r", broker.clone(), auth.clone()).is_err());
        assert_eq!(gen(&ckpt), on_disk, "a failed restore must not publish a new generation");
        assert_eq!(anchor.floor("task-r").unwrap().unwrap().0, floor_before);
    }
    anchor.fail_commits.store(false, Ordering::SeqCst);
    let (mut e, _report) = restore_with(&dir, "task-r", broker.clone(), auth.clone()).expect("recovers after outage");
    assert!(gen(&ckpt) <= anchor.floor("task-r").unwrap().unwrap().0 + 1);
    e.attempt_guarded_write("c.txt", b"c", None).unwrap();
    assert_eq!(gen(&ckpt), anchor.floor("task-r").unwrap().unwrap().0, "steady state: disk == anchor");
}

/// 2026-12-01 Klaudia (GLM-QC-001): the commit landed but its ACK was lost; reconciliation sees the anchor already
/// holds exactly this (generation, digest) and does not commit again.
#[test]
fn qc001_lost_ack_is_reconciled_idempotently() {
    use agent_reliability_core::checkpoint::{CheckpointAnchor, MemoryAnchor};
    use agent_reliability_core::error::CoreResult;
    struct LoseFirstAck { inner: MemoryAnchor, lose: std::sync::atomic::AtomicBool, commits: std::sync::atomic::AtomicUsize }
    impl CheckpointAnchor for LoseFirstAck {
        fn commit(&self, b: &str, g: u64, d: [u8; 32]) -> CoreResult<()> {
            self.commits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.inner.commit(b, g, d)?;
            if self.lose.swap(false, std::sync::atomic::Ordering::SeqCst) {
                return Err(agent_reliability_core::error::CoreError::BrokerError("ack lost".into()));
            }
            Ok(())
        }
        fn floor(&self, b: &str) -> CoreResult<Option<(u64, [u8; 32])>> { self.inner.floor(b) }
    }
    let dir = tmp_dir("qc001-lost-ack");
    let broker = Arc::new(MemoryJournalBroker::new());
    let anchor = Arc::new(LoseFirstAck { inner: MemoryAnchor::new(), lose: std::sync::atomic::AtomicBool::new(false), commits: Default::default() });
    let auth = CheckpointAuth { key: vec![0x5a; 32], anchor: anchor.clone() };
    let mut e = start_with(&dir, "task-l", broker.clone(), auth.clone());
    e.attempt_guarded_write("a.txt", b"a", None).unwrap();
    anchor.lose.store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(e.attempt_guarded_write("b.txt", b"b", None).is_err());
    drop(e);
    let n = anchor.commits.load(std::sync::atomic::Ordering::SeqCst);
    let (_e, _r) = restore_with(&dir, "task-l", broker, auth).expect("restore after a lost ACK");
    // restore: no re-commit of the already-anchored generation, exactly one commit for restore's own persist.
    assert_eq!(anchor.commits.load(std::sync::atomic::Ordering::SeqCst), n + 1);
}
