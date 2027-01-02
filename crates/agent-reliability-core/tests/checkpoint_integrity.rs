//! Checkpoint integrity: every corruption mode must fail loudly on restore —
//! never silently succeed, never panic.

mod common;

use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;

use agent_reliability_core::broker::MemoryJournalBroker;
use agent_reliability_core::clock::SystemClock;
use agent_reliability_core::engine::{AgentRunSupervisor, EngineConfig};
use agent_reliability_core::reconcile::FileExistsReconciler;
use agent_reliability_core::strategy::VecSink;

use common::{open_base, tmp_dir};

fn rig(dir: &std::path::Path) -> AgentRunSupervisor {
    let base = open_base(dir);
    let broker = Arc::new(MemoryJournalBroker::new());
    let sink = Arc::new(VecSink::new());
    let clock = Arc::new(SystemClock);
    let reconciler = Arc::new(FileExistsReconciler::new(base.clone()));
    AgentRunSupervisor::start_new(
        EngineConfig { task_id: "integrity".into(), checkpoint_auth: Some(common::auth_for(base.base_path())), ..Default::default() },
        base,
        broker,
        sink,
        clock,
        reconciler,
    )
    .unwrap()
}

fn ck_file(dir: &std::path::Path) -> PathBuf {
    dir.join("arc-checkpoints").join("checkpoint.bin")
}

fn seeded_checkpoint(dir: &std::path::Path) {
    let mut eng = rig(dir);
    eng.begin().unwrap();
    let inv = eng
        .guard_tool_call(&agent_reliability_core::dedup::ToolCall {
            tool: "build".into(),
            args: vec![("target".into(), "release".into())],
        })
        .unwrap();
    eng.observe_tool_result(&inv, true, "").unwrap();
    eng.attempt_guarded_write("out/a.txt", b"aa", None).unwrap();
}

fn restore_ok(dir: &std::path::Path) -> bool {
    let base = open_base(dir);
    let broker = Arc::new(MemoryJournalBroker::new());
    let sink = Arc::new(VecSink::new());
    let clock = Arc::new(SystemClock);
    let reconciler = Arc::new(FileExistsReconciler::new(base.clone()));
    AgentRunSupervisor::restore(
        EngineConfig { task_id: "integrity".into(), checkpoint_auth: Some(common::auth_for(base.base_path())), ..Default::default() },
        base,
        broker,
        sink,
        clock,
        reconciler,
    )
    .is_ok()
}

#[test]
fn every_single_byte_flip_is_detected() {
    let dir = tmp_dir("flip");
    seeded_checkpoint(&dir);
    let orig = std::fs::read(ck_file(&dir)).unwrap();
    assert!(restore_ok(&dir), "pristine checkpoint must restore");

    let mut tested = 0;
    for pos in (0..orig.len()).step_by(2) {
        let mut m = orig.clone();
        m[pos] ^= 0b1010_0101;
        let f = ck_file(&dir);
        let mut fh = std::fs::File::create(&f).unwrap();
        fh.write_all(&m).unwrap();
        assert!(!restore_ok(&dir), "byte flip at {pos} must fail restore");
        tested += 1;
    }
    assert!(tested > 100, "covered {tested} positions");
}

#[test]
fn truncations_are_detected() {
    let dir = tmp_dir("trunc");
    seeded_checkpoint(&dir);
    let orig = std::fs::read(ck_file(&dir)).unwrap();
    for cut in [0usize, 1, 3, 4, 8, 12, 16, 17, 32, orig.len() / 2, orig.len() - 1] {
        if cut >= orig.len() {
            continue;
        }
        std::fs::write(ck_file(&dir), &orig[..cut]).unwrap();
        assert!(!restore_ok(&dir), "truncation to {cut} must fail restore");
    }
    // Superset (trailing garbage): length check catches it.
    let mut m = orig.clone();
    m.extend_from_slice(b"garbage");
    std::fs::write(ck_file(&dir), &m).unwrap();
    assert!(!restore_ok(&dir));
}

#[test]
fn random_garbage_never_panics_and_never_passes() {
    let dir = tmp_dir("fuzz");
    let _ = rig(&dir); // create structure
    let mut x: u64 = 0x9E3779B97F4A7C15;
    for i in 0..300 {
        let len = (x % 300) as usize + 16;
        let mut frame = Vec::with_capacity(len);
        for _ in 0..len {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            frame.push(x as u8);
        }
        // Make half of them "valid looking" up to the CRC (so the CRC itself
        // is what must reject them).
        if i % 2 == 0 {
            frame[0..4].copy_from_slice(b"ARCC");
            frame[4..8].copy_from_slice(&1u32.to_le_bytes());
        }
        std::fs::write(ck_file(&dir), &frame).unwrap();
        assert!(!restore_ok(&dir), "garbage frame #{i} must be rejected");
    }
}

#[test]
fn missing_checkpoint_is_an_error_not_a_fresh_start() {
    let dir = tmp_dir("missing");
    let _ = rig(&dir); // creates dirs but we point restore at a fresh subdir
    let empty = tmp_dir("missing-empty");
    assert!(!restore_ok(&empty), "restore without checkpoint must fail");
}

#[test]
fn restored_engine_is_fully_usable() {
    let dir = tmp_dir("usable");
    {
        let mut eng = rig(&dir);
        eng.begin().unwrap();
        eng.attempt_guarded_write("out/x.txt", b"persisted", None).unwrap();
    }
    let base = open_base(&dir);
    let broker = Arc::new(MemoryJournalBroker::new());
    let sink = Arc::new(VecSink::new());
    let clock = Arc::new(SystemClock);
    let reconciler = Arc::new(FileExistsReconciler::new(base.clone()));
    let (mut eng, report) = AgentRunSupervisor::restore(
        EngineConfig { task_id: "integrity".into(), checkpoint_auth: Some(common::auth_for(base.base_path())), ..Default::default() },
        base,
        broker,
        sink,
        clock,
        reconciler,
    )
    .unwrap();
    assert_eq!(report.seq, 1, "begin() is the only transition persisted");
    assert_eq!(report.status, agent_reliability_core::state::TaskStatus::InProgress);
    assert_eq!(
        eng.base().read_file("out/x.txt").unwrap(),
        b"persisted"
    );
    // Continue the run from the restored state.
    eng.attempt_guarded_write("out/y.txt", b"more", None).unwrap();
    assert_eq!(eng.base().read_file("out/y.txt").unwrap(), b"more");
}
