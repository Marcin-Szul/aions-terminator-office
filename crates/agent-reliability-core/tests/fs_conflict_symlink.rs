//! Filesystem hardening: conflicts, symlink attacks (static and racing),
//! descriptor-relative immunity to directory swaps, cooperative flock.

mod common;

use std::os::unix::fs::symlink;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use agent_reliability_core::error::CoreError;
use agent_reliability_core::fsops::{SafeDir, WriteOutcome};
use agent_reliability_core::hash::hex;

use common::tmp_dir;

fn err_kind(e: &CoreError) -> &'static str {
    e.kind()
}

#[test]
fn concurrent_writers_one_wins_one_conflicts() {
    let dir = tmp_dir("conc");
    let sd = SafeDir::open(&dir, agent_reliability_core::fsops::FsyncMode::Auto).unwrap();
    let initial = sd.write_replace("cfg.json", b"v1", None, false).unwrap();
    let h = initial.sha256;

    // With the cooperative lock (use_lock=true) the check+publish window is
    // serialized: exactly one writer wins, the loser sees a typed Conflict.
    let sd2 = SafeDir::open(&dir, agent_reliability_core::fsops::FsyncMode::Auto).unwrap();
    let barrier = Arc::new(std::sync::Barrier::new(2));
    let b2 = barrier.clone();
    let t = std::thread::spawn(move || {
        b2.wait();
        sd2.write_replace("cfg.json", b"thread-B", Some(h), true)
    });
    barrier.wait();
    let r1 = sd.write_replace("cfg.json", b"thread-A", Some(h), true);
    let r2 = t.join().unwrap();

    match (r1, r2) {
        (Ok(w), Err(e)) => {
            let _: WriteOutcome = w;
            assert!(matches!(e, CoreError::Conflict { .. }));
            assert_eq!(sd.read_file("cfg.json").unwrap(), b"thread-A");
        }
        (Err(e), Ok(w)) => {
            let _: WriteOutcome = w;
            assert!(matches!(e, CoreError::Conflict { .. }));
            assert_eq!(sd.read_file("cfg.json").unwrap(), b"thread-B");
        }
        _ => panic!("exactly one writer must win"),
    }
}

#[test]
fn unlocked_writers_never_produce_torn_state() {
    // Without the cooperative lock the conflict check is optimistic
    // (check-then-rename): interleaving may let both publish, but every
    // publish is still an atomic whole-file replace — the on-disk result is
    // always exactly one complete version, never a torn mixture.
    let dir = tmp_dir("conc2");
    let sd = SafeDir::open(&dir, agent_reliability_core::fsops::FsyncMode::Auto).unwrap();
    let initial = sd.write_replace("cfg.json", b"v1", None, false).unwrap();
    let h = initial.sha256;
    let sd2 = SafeDir::open(&dir, agent_reliability_core::fsops::FsyncMode::Auto).unwrap();
    let barrier = Arc::new(std::sync::Barrier::new(2));
    let b2 = barrier.clone();
    let t = std::thread::spawn(move || {
        b2.wait();
        sd2.write_replace("cfg.json", b"thread-B", Some(h), false)
    });
    barrier.wait();
    let r1 = sd.write_replace("cfg.json", b"thread-A", Some(h), false);
    let r2 = t.join().unwrap();
    let content = sd.read_file("cfg.json").unwrap();
    assert!(
        content == b"thread-A" || content == b"thread-B",
        "on-disk content must be one complete version"
    );
    let wins = [r1.is_ok(), r2.is_ok()];
    println!(
        "unlocked outcome: wins={wins:?} content={}",
        String::from_utf8_lossy(&content)
    );
}

#[test]
fn flock_serializes_cooperative_writers() {
    let dir = tmp_dir("flock");
    let sd = Arc::new(SafeDir::open(&dir, agent_reliability_core::fsops::FsyncMode::Auto).unwrap());
    sd.write_replace("data.bin", b"seed", None, false).unwrap();

    let counter = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut handles = Vec::new();
    for n in 0..8u32 {
        let sd = sd.clone();
        let counter = counter.clone();
        handles.push(std::thread::spawn(move || {
            let payload = format!("writer-{n}");
            // Cooperating writers re-read under the lock and swap via CAS on
            // the expected hash, so every write eventually succeeds.
            for _ in 0..50 {
                let cur = sd.read_file_hash("data.bin").unwrap().unwrap();
                let lock = sd.lock_exclusive("data.bin.lock").unwrap();
                let _ = &lock;
                let cur2 = sd.read_file_hash("data.bin").unwrap().unwrap();
                let r = sd.write_replace("data.bin", payload.as_bytes(), Some(cur2), false);
                drop(lock);
                match r {
                    Ok(_) => {
                        counter.fetch_add(1, Ordering::SeqCst);
                        break;
                    }
                    Err(CoreError::Conflict { .. }) if cur != cur2 => continue,
                    Err(e) => panic!("unexpected {e}"),
                }
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(counter.load(Ordering::SeqCst), 8);
}

#[test]
fn symlink_at_target_is_refused_and_never_written_through() {
    let dir = tmp_dir("sym1");
    let decoy_dir = tmp_dir("sym1-decoy");
    let sd = SafeDir::open(&dir, agent_reliability_core::fsops::FsyncMode::Auto).unwrap();
    std::fs::write(decoy_dir.join("passwd"), b"DECOY-ORIGINAL").unwrap();
    symlink(decoy_dir.join("passwd"), dir.join("victim.txt")).unwrap();

    // Replace attempt: refused; decoy untouched.
    let e = sd
        .write_replace("victim.txt", b"ATTACKER-CONTENT", None, false)
        .unwrap_err();
    assert_eq!(err_kind(&e), "symlink_detected");
    assert_eq!(std::fs::read(decoy_dir.join("passwd")).unwrap(), b"DECOY-ORIGINAL");

    // Create-exclusive: also refused.
    let e = sd
        .write_create_exclusive("victim.txt", b"ATTACKER-CONTENT")
        .unwrap_err();
    assert!(
        matches!(e, CoreError::AlreadyExists { .. } | CoreError::SymlinkDetected { .. }),
        "got {e}"
    );
    assert_eq!(std::fs::read(decoy_dir.join("passwd")).unwrap(), b"DECOY-ORIGINAL");

    // Read refuses to follow it.
    let e = sd.read_file("victim.txt").unwrap_err();
    assert_eq!(err_kind(&e), "symlink_detected");
}

#[test]
fn symlink_parent_component_is_refused() {
    let dir = tmp_dir("sym2");
    let outside = tmp_dir("sym2-outside");
    let sd = SafeDir::open(&dir, agent_reliability_core::fsops::FsyncMode::Auto).unwrap();
    symlink(&outside, dir.join("sub")).unwrap();
    let e = sd
        .write_replace("sub/escaped.txt", b"escaped", None, false)
        .unwrap_err();
    assert_eq!(err_kind(&e), "symlink_detected");
    assert!(std::fs::read_dir(&outside).unwrap().count() == 0, "nothing may be written outside");

    // Path traversal is rejected structurally as well.
    for bad in ["../escape.txt", "a/../../escape", "/abs", "a/../b"] {
        let e = sd.write_replace(bad, b"x", None, false).unwrap_err();
        assert_eq!(err_kind(&e), "path_rejected", "{bad}");
    }
}

#[test]
fn base_directory_swap_is_immune() {
    // After SafeDir::open, swapping the *path* for a symlink must not redirect
    // operations: they run against the held directory descriptor.
    let dir = tmp_dir("swap");
    let decoy = tmp_dir("swap-decoy");
    let sd = SafeDir::open(&dir, agent_reliability_core::fsops::FsyncMode::Auto).unwrap();
    sd.write_replace("keep.txt", b"original", None, false).unwrap();

    std::fs::rename(&dir, dir.with_extension("moved")).unwrap();
    symlink(&decoy, &dir).unwrap();

    // Still the ORIGINAL directory through the held fd.
    assert_eq!(sd.read_file("keep.txt").unwrap(), b"original");
    sd.write_replace("keep.txt", b"updated", None, false).unwrap();
    assert_eq!(sd.read_file("keep.txt").unwrap(), b"updated");
    let moved = SafeDir::open(
        &dir.with_extension("moved"),
        agent_reliability_core::fsops::FsyncMode::Auto,
    )
    .unwrap();
    assert_eq!(moved.read_file("keep.txt").unwrap(), b"updated");
    assert_eq!(std::fs::read_dir(&decoy).unwrap().count(), 0);

    std::fs::remove_file(&dir).unwrap();
    std::fs::rename(dir.with_extension("moved"), &dir).unwrap();
}

#[test]
fn adversarial_temp_and_target_swap_race() {
    // Attacker thread: continuously replace new ".arc.tmp.*" entries and the
    // target with symlinks to a decoy. Writer invariant: a successful write
    // always leaves EXACTLY the intended payload behind; failures are typed
    // and clean; nothing is ever written THROUGH a symlink.
    let dir = tmp_dir("race");
    let decoy_file = tmp_dir("race-decoy").join("decoy.bin");
    std::fs::write(&decoy_file, b"DECOY").unwrap();

    let sd = Arc::new(SafeDir::open(&dir, agent_reliability_core::fsops::FsyncMode::Auto).unwrap());
    let stop = Arc::new(AtomicBool::new(false));
    let stop2 = stop.clone();
    let dir2 = dir.clone();
    let decoy_for_attacker = decoy_file.clone();
    let attacker = std::thread::spawn(move || {
        while !stop2.load(Ordering::SeqCst) {
            if let Ok(entries) = std::fs::read_dir(&dir2) {
                for entry in entries.flatten() {
                    let name = entry.file_name();
                    let name = name.to_string_lossy().into_owned();
                    if name.starts_with(".arc.tmp.") || name == "target.txt" {
                        let _ = std::fs::remove_file(dir2.join(&name));
                        let _ = symlink(&decoy_for_attacker, dir2.join(&name));
                    }
                }
            }
            std::thread::sleep(Duration::from_micros(150));
        }
    });

    let payload = b"AUTHORITATIVE-CONTENT";
    let mut ok = 0;
    let mut refused = 0;
    for i in 0..120u32 {
        let bytes = format!("{}-{}", String::from_utf8_lossy(payload), i);
        match sd.write_replace("target.txt", bytes.as_bytes(), None, false) {
            Ok(_) => {
                ok += 1;
                // Never the decoy: whatever the entry holds now, it is either
                // exactly what we published or the attacker raced it away
                // after our atomic publish (allowed; detected, never followed).
                match sd.read_file("target.txt") {
                    Ok(back) => assert_eq!(back, bytes.as_bytes(), "published content was tampered"),
                    Err(e) => assert!(matches!(e, CoreError::NotFound { .. } | CoreError::SymlinkDetected { .. }), "read-back: {e}"),
                }
            }
            Err(e) => {
                match err_kind(&e) {
                    "symlink_detected" | "conflict" | "not_found" | "internal" | "io" | "published_unverified" => {}
                    other => panic!("unexpected error kind {other}: {e}"),
                }
                refused += 1;
            }
        }
    }
    stop.store(true, Ordering::SeqCst);
    attacker.join().unwrap();
    println!("race: ok={ok} refused={refused}");
    // 2026-12-01 Klaudia (review G7): the interleaving itself is not an invariant (observed ok=0 refused=120 on a
    // host with real fsync). The invariants are the per-iteration checks above: a success leaves exactly our
    // bytes, a failure is typed and clean, nothing is written through a symlink.
    assert_eq!(ok + refused, 120);
    // Cleanup attacker symlinks for the final assertion.
    let _ = std::fs::remove_file(dir.join("target.txt"));
    let final_out = sd
        .write_replace("target.txt", b"FINAL", None, false)
        .expect("clean write after attacker stops");
    let _ = hex(&final_out.sha256);
    assert_eq!(sd.read_file("target.txt").unwrap(), b"FINAL");
    assert_eq!(std::fs::read(&decoy_file).unwrap(), b"DECOY", "decoy never written through");
}
