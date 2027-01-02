#![allow(dead_code)]
//! Shared helpers for integration tests.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use agent_reliability_core::fsops::{FsyncMode, SafeDir};
use agent_reliability_core::hash::{hex, sha256};

pub fn tmp_dir(tag: &str) -> PathBuf {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let d = std::env::temp_dir().join(format!(
        "arc-it-{}-{}-{}",
        tag,
        std::process::id(),
        &hex(&sha256(format!("{tag}-{nonce}").as_bytes()))[..12]
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

pub fn open_base(dir: &Path) -> Arc<SafeDir> {
    Arc::new(SafeDir::open(dir, FsyncMode::Auto).unwrap())
}

/// 2026-12-01 Klaudia (review G1/G2): test-only checkpoint auth. Fixed, non-secret test key; the anchor is a
/// FileAnchor in a sibling directory (outside the checkpoint dir) so it survives crash-worker processes.
pub fn auth_for(dir: &Path) -> agent_reliability_core::checkpoint::CheckpointAuth {
    agent_reliability_core::checkpoint::CheckpointAuth {
        key: vec![0x5a; 32],
        anchor: Arc::new(agent_reliability_core::checkpoint::FileAnchor::new(dir.with_extension("anchor")).unwrap()),
    }
}
