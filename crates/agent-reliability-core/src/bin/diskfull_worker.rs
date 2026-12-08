//! Disk-full worker: runs inside an RLIMIT_FSIZE constraint so the limit is
//! isolated to this process. Verifies that ENOSPC/EFBIG surfaces as a typed
//! error, that no partial temp files survive, and that the engine's
//! transactional checkpointing rolls back in-memory state when persistence
//! fails (no silent divergence).

use std::os::raw::c_int;
use std::path::Path;
use std::sync::Arc;

use agent_reliability_core::broker::FileJournalBroker;
use agent_reliability_core::clock::SystemClock;
use agent_reliability_core::engine::{AgentRunSupervisor, EngineConfig};
use agent_reliability_core::error::CoreError;
use agent_reliability_core::fsops::{FsyncMode, SafeDir};
use agent_reliability_core::reconcile::FileExistsReconciler;
use agent_reliability_core::strategy::VecSink;

#[repr(C)]
struct RLimit {
    cur: u64,
    max: u64,
}

extern "C" {
    fn setrlimit(resource: c_int, rlim: *const RLimit) -> c_int;
    fn signal(sig: c_int, handler: usize) -> usize;
}

const RLIMIT_FSIZE: c_int = 1;
const SIGXFSZ: c_int = 25;
const SIG_IGN: usize = 1;
const LIMIT_BYTES: u64 = 48 * 1024;

fn main() {
    let workdir = std::env::args()
        .nth(1)
        .unwrap_or_else(|| std::env::temp_dir().to_string_lossy().into_owned());
    unsafe {
        signal(SIGXFSZ, SIG_IGN);
        let r = RLimit { cur: LIMIT_BYTES, max: LIMIT_BYTES };
        assert_eq!(setrlimit(RLIMIT_FSIZE, &r), 0, "setrlimit failed");
    }

    let base = Arc::new(SafeDir::open(Path::new(&workdir), FsyncMode::Auto).unwrap());

    // 1. Direct write beyond the limit → typed StorageFull, no leftovers.
    match base.write_replace("big.bin", &[0u8; 200 * 1024], None, false) {
        Err(CoreError::StorageFull { .. }) => println!("WRITE_FULL_OK"),
        Err(e) => println!("WRITE_FULL_UNEXPECTED {e}"),
        Ok(_) => println!("WRITE_FULL_NOT_DETECTED"),
    }
    let leftovers = std::fs::read_dir(Path::new(&workdir))
        .map(|rd| {
            rd.flatten()
                .filter(|e| e.file_name().to_string_lossy().starts_with(".arc.tmp."))
                .count()
        })
        .unwrap_or(999);
    println!("TEMP_LEFTOVERS={leftovers}");

    // 2. Engine checkpoint persistence failure → typed error + in-memory
    //    rollback (state identical to last durable checkpoint).
    let broker = Arc::new(FileJournalBroker::open(&base, "arc-broker").unwrap());
    let sink = Arc::new(VecSink::new());
    let clock = Arc::new(SystemClock);
    let reconciler = Arc::new(FileExistsReconciler::new(base.clone()));
    let cfg = EngineConfig { task_id: "diskfull".into(), checkpoint_auth: Some(fixture_auth(base.base_path())), ..Default::default() };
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
    let seq_before = eng.seq();
    let status_before = eng.status();

    let mut hit_limit = false;
    for i in 0..4000usize {
        match eng.fixture_leave_intent_unresolved(&format!("d/f{i}.bin"), b"diskfull") {
            Ok(_) => {}
            Err(CoreError::StorageFull { .. }) => {
                hit_limit = true;
                println!("HIT_AT_ITERATION={i}");
                break;
            }
            Err(e) => {
                println!("UNEXPECTED_ERROR {e}");
                break;
            }
        }
    }
    if hit_limit {
        // Transactional rollback: memory == last durable checkpoint.
        assert_eq!(eng.seq(), seq_before, "seq must be unchanged by the failed transaction");
        assert_eq!(eng.status(), status_before, "status must be unchanged");
        println!("ROLLBACK_OK OB={}", eng.obligations().len());
    } else {
        println!("ROLLBACK_NO_LIMIT_HIT");
    }
    println!("ENGINE_STATUS={:?}", eng.status());
    println!("OB_COUNT={}", eng.obligations().len());
}

/// Demo/test worker only: fixed non-secret key + file anchor beside the work dir (production wires the P2 boundary).
fn fixture_auth(dir: &std::path::Path) -> agent_reliability_core::checkpoint::CheckpointAuth {
    agent_reliability_core::checkpoint::CheckpointAuth {
        key: vec![0x5a; 32],
        anchor: std::sync::Arc::new(agent_reliability_core::checkpoint::FileAnchor::new(dir.with_extension("anchor")).expect("anchor dir")),
    }
}
