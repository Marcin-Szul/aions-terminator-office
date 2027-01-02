//! Crash-safe, authenticated, anchored checkpoint store.
//!
//! 2026-12-01 Klaudia (Freelancer seat ai-left-1), repair of review findings G1/G2:
//! the original frame (`magic | version | len | crc32 | payload`) was protected by CRC-32 only, so anyone able to
//! write the file could rewrite an in-flight obligation as done and fix the CRC; and restore accepted a checkpoint
//! of a different task. Version 2:
//!
//! `"ARC2" | version=2 (u32 LE) | generation (u64 LE) | payload_len (u32 LE) | payload | tag (32 B)`
//!
//! * `tag = HMAC-SHA256(key, "agent-reliability-core/checkpoint/v2\0" || len(binding) || binding || generation ||
//!   payload_len || payload)`; the key (>= 32 bytes) comes from the trusted boundary and is never stored here.
//!   `binding` is the task id, so a checkpoint cannot be replayed into another task.
//! * Rollback/deletion protection reuses the existing P2 trust boundary: after every save the store hands
//!   `(binding, generation, sha256(frame))` to a [`CheckpointAnchor`] (implemented by the TERMINATOR
//!   launcher's durable-ACK channel) and treats the save as durable only after that ACK. On load the frame must be
//!   at the anchor floor or exactly one generation ahead of it (the save whose ACK was in flight); anything else
//!   fails closed. This crate owns no anchor, WAL or authority of its own — the fixtures below are for tests.
//!
//! Saving still goes through [`SafeDir::write_replace`] (temp + fsync + renameat + dir fsync).
//!
//! 2026-12-01 Klaudia (T2000 GLM-QC-001): a generation on disk that the anchor has not acknowledged (floor + 1)
//! is *pending*. No higher generation is ever published while a pending one exists: `load` and `save` first
//! reconcile it with the anchor (already anchored with the same digest = done, otherwise commit it again) and fail
//! closed without touching the disk if the anchor still refuses. So failed restores during an anchor outage cannot
//! push the file more than one generation ahead of the anchor.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex};

use crate::error::{CoreError, CoreResult};
use crate::fsops::{FsyncMode, SafeDir};
use crate::hash::{ct_eq, hmac_sha256, sha256};

pub const MAGIC: &[u8; 4] = b"ARC2";
pub const VERSION: u32 = 2;
const HEADER_LEN: usize = 4 + 4 + 8 + 4;
const TAG_LEN: usize = 32;
const MAC_DOMAIN: &[u8] = b"agent-reliability-core/checkpoint/v2\0";

/// Independent durable anchor for checkpoint generations (the P2 launcher ACK channel in TERMINATOR).
pub trait CheckpointAnchor: Send + Sync {
    /// Make `(generation, digest)` durable for `binding`; Ok only after a positive acknowledgment.
    fn commit(&self, binding: &str, generation: u64, digest: [u8; 32]) -> CoreResult<()>;
    /// Last acknowledged `(generation, digest)` for `binding`, or None if nothing was ever acknowledged.
    fn floor(&self, binding: &str) -> CoreResult<Option<(u64, [u8; 32])>>;
}

/// Authentication + binding + anchor for one checkpoint store.
#[derive(Clone)]
pub struct CheckpointAuth {
    pub key: Vec<u8>,
    pub anchor: Arc<dyn CheckpointAnchor>,
}

impl fmt::Debug for CheckpointAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CheckpointAuth {{ key: [REDACTED; {}], anchor: <dyn CheckpointAnchor> }}", self.key.len())
    }
}

pub struct CheckpointStore {
    dir: SafeDir,
    name: String,
    auth: CheckpointAuth,
    binding: String,
    generation: Mutex<GenState>,
}

/// Last generation on disk and, if the anchor has not acknowledged it, its digest.
#[derive(Default)]
struct GenState {
    generation: u64,
    pending: Option<[u8; 32]>,
}

impl CheckpointStore {
    /// Open (and if needed create) a checkpoint directory inside `base`, bound to `binding` (the task id).
    pub fn open(
        base: &Arc<SafeDir>,
        subdir: &str,
        mode: FsyncMode,
        auth: CheckpointAuth,
        binding: &str,
    ) -> CoreResult<CheckpointStore> {
        if auth.key.len() < 32 {
            return Err(CoreError::PreconditionFailed { requirement: "checkpoint key must be at least 32 bytes".into() });
        }
        if binding.is_empty() {
            return Err(CoreError::PreconditionFailed { requirement: "checkpoint binding (task id) must not be empty".into() });
        }
        let marker = format!("{subdir}/.keep");
        if base.read_file_hash(&marker)?.is_none() {
            base.write_replace(&marker, b"", None, false)?;
        }
        // 2026-12-01 Klaudia (T2000 P4-QC-003): descriptor-relative, never re-resolved by path.
        let dir = base.open_subdir(subdir, mode)?;
        Ok(CheckpointStore { dir, name: "checkpoint.bin".to_string(), auth, binding: binding.to_string(), generation: Mutex::new(GenState::default()) })
    }

    /// True if a checkpoint file exists (valid or not). `start_new` refuses to overwrite one.
    pub fn exists(&self) -> CoreResult<bool> {
        Ok(self.dir.read_file_hash(&self.name)?.is_some())
    }

    fn tag(&self, generation: u64, payload: &[u8]) -> [u8; 32] {
        let mut msg = Vec::with_capacity(MAC_DOMAIN.len() + 8 + self.binding.len() + 12 + payload.len());
        msg.extend_from_slice(MAC_DOMAIN);
        msg.extend_from_slice(&(self.binding.len() as u64).to_le_bytes());
        msg.extend_from_slice(self.binding.as_bytes());
        msg.extend_from_slice(&generation.to_le_bytes());
        msg.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        msg.extend_from_slice(payload);
        hmac_sha256(&self.auth.key, &msg)
    }

    /// Make sure the anchor holds `(generation, digest)`: if its floor already is exactly that, the earlier commit
    /// did land (only the ACK was lost); otherwise commit it now. Idempotent; fails closed.
    fn ack_pending(&self, generation: u64, digest: [u8; 32]) -> CoreResult<()> {
        if let Some((g, d)) = self.auth.anchor.floor(&self.binding)? {
            if g == generation && ct_eq(&d, &digest) {
                return Ok(());
            }
        }
        self.auth.anchor.commit(&self.binding, generation, digest).map_err(|e| CoreError::PublishedUnverified {
            path: self.name.clone(),
            reason: format!("checkpoint anchor did not acknowledge pending generation {generation}: {e}"),
        })
    }

    /// Persist the next generation and obtain the anchor's ACK. Returns an error (and the caller rolls back) if
    /// the write or the ACK fails; the on-disk frame may then be one generation ahead of the anchor, which load
    /// accepts (bounded lag 1). If the generation on disk is still pending, it is acknowledged first and nothing
    /// is written unless that succeeds (GLM-QC-001).
    pub fn save(&self, payload: &[u8]) -> CoreResult<()> {
        if payload.len() > crate::fsops::MAX_FILE_SIZE - HEADER_LEN - TAG_LEN {
            return Err(CoreError::Internal("checkpoint payload too large".into()));
        }
        let mut st = self.generation.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(d) = st.pending {
            self.ack_pending(st.generation, d)?;
            st.pending = None;
        }
        let next = st.generation + 1;
        let mut frame = Vec::with_capacity(payload.len() + HEADER_LEN + TAG_LEN);
        frame.extend_from_slice(MAGIC);
        frame.extend_from_slice(&VERSION.to_le_bytes());
        frame.extend_from_slice(&next.to_le_bytes());
        frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        frame.extend_from_slice(payload);
        frame.extend_from_slice(&self.tag(next, payload));
        let digest = sha256(&frame);
        if let Err(e) = self.dir.write_replace(&self.name, &frame, None, true) {
            if let CoreError::PublishedUnverified { .. } = &e {
                // The rename may have published `next`: treat it as pending so nothing higher is written blindly.
                st.generation = next;
                st.pending = Some(digest);
            }
            return Err(e);
        }
        st.generation = next; // the file now holds `next`, acknowledged or not
        st.pending = Some(digest);
        self.auth
            .anchor
            .commit(&self.binding, next, digest)
            .map_err(|e| CoreError::PublishedUnverified {
                path: self.name.clone(),
                reason: format!("checkpoint anchor did not acknowledge generation {next}: {e}"),
            })?;
        st.pending = None;
        Ok(())
    }

    /// Load and fully verify: framing, MAC (binding + generation + payload) and the anchor floor.
    pub fn load(&self) -> CoreResult<Vec<u8>> {
        let frame = self.dir.read_file(&self.name)?;
        if frame.len() < HEADER_LEN + TAG_LEN {
            return Err(corrupt(format!("frame too short: {} bytes", frame.len())));
        }
        if &frame[0..4] != MAGIC {
            return Err(corrupt("bad magic (legacy unauthenticated ARCC checkpoints are refused)"));
        }
        let version = u32::from_le_bytes(frame[4..8].try_into().unwrap());
        if version != VERSION {
            return Err(corrupt(format!("unsupported version {version}")));
        }
        let generation = u64::from_le_bytes(frame[8..16].try_into().unwrap());
        let len = u32::from_le_bytes(frame[16..20].try_into().unwrap()) as usize;
        if len != frame.len() - HEADER_LEN - TAG_LEN {
            return Err(corrupt(format!("payload length mismatch: header says {len}, frame has {}", frame.len() - HEADER_LEN - TAG_LEN)));
        }
        let payload = &frame[HEADER_LEN..HEADER_LEN + len];
        let tag = &frame[HEADER_LEN + len..];
        if !ct_eq(&self.tag(generation, payload), tag) {
            return Err(corrupt("authentication failed (tampered, wrong key, or checkpoint of another task)"));
        }
        let floor = self.auth.anchor.floor(&self.binding)?;
        let digest = sha256(&frame);
        let pending = match floor {
            None if generation == 1 => true,
            None => return Err(corrupt(format!("anchor has no record but checkpoint is at generation {generation}"))),
            Some((g, d)) if g == generation && ct_eq(&d, &digest) => false,
            Some((g, _)) if g == generation => return Err(corrupt("checkpoint differs from the anchored one at the same generation")),
            Some((g, _)) if generation == g + 1 => true,
            Some((g, _)) if generation < g => return Err(corrupt(format!("rollback: checkpoint generation {generation} < anchored {g}"))),
            Some((g, _)) => return Err(corrupt(format!("checkpoint generation {generation} is more than one ahead of anchored {g}"))),
        };
        // 2026-12-01 Klaudia (GLM-QC-001): the authenticated pending generation must be acknowledged before the
        // caller may build on it (restore persists the next generation immediately). If the anchor refuses, fail
        // closed with the disk untouched; the file stays at most one generation ahead, so a later load recovers.
        if pending {
            self.ack_pending(generation, digest)?;
        }
        let mut st = self.generation.lock().unwrap_or_else(|p| p.into_inner());
        st.generation = generation;
        st.pending = None;
        Ok(payload.to_vec())
    }

    pub fn file_path(&self) -> std::path::PathBuf {
        self.dir.base_path().join(&self.name)
    }

    pub fn checkpoint_dir(&self) -> &SafeDir {
        &self.dir
    }
}

fn corrupt(reason: impl Into<String>) -> CoreError {
    CoreError::CheckpointCorrupted { reason: reason.into() }
}

/// Test/demo fixture: in-memory anchor. NOT an authority; production wires the P2 launcher ACK channel.
#[derive(Default)]
pub struct MemoryAnchor {
    heads: Mutex<HashMap<String, (u64, [u8; 32])>>,
    pub fail_commits: std::sync::atomic::AtomicBool,
}

impl MemoryAnchor {
    pub fn new() -> Self {
        Self::default()
    }
}

impl CheckpointAnchor for MemoryAnchor {
    fn commit(&self, binding: &str, generation: u64, digest: [u8; 32]) -> CoreResult<()> {
        if self.fail_commits.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(CoreError::BrokerError("injected anchor NACK".into()));
        }
        let mut h = self.heads.lock().unwrap_or_else(|p| p.into_inner());
        if let Some((g, _)) = h.get(binding) {
            if generation <= *g {
                return Err(CoreError::BrokerError(format!("anchor regression {generation} <= {g}")));
            }
        }
        h.insert(binding.to_string(), (generation, digest));
        Ok(())
    }
    fn floor(&self, binding: &str) -> CoreResult<Option<(u64, [u8; 32])>> {
        Ok(self.heads.lock().unwrap_or_else(|p| p.into_inner()).get(binding).copied())
    }
}

/// Test/demo fixture: file-backed anchor living OUTSIDE the checkpoint directory (survives process crashes in the
/// crash tests). NOT an authority; production wires the P2 launcher ACK channel.
pub struct FileAnchor {
    dir: std::path::PathBuf,
}

impl FileAnchor {
    pub fn new(dir: impl Into<std::path::PathBuf>) -> CoreResult<Self> {
        let dir = dir.into();
        std::fs::create_dir_all(&dir)?;
        Ok(Self { dir })
    }
    fn path(&self, binding: &str) -> std::path::PathBuf {
        self.dir.join(format!("{}.anchor", crate::hash::hex(&sha256(binding.as_bytes()))))
    }
}

impl CheckpointAnchor for FileAnchor {
    fn commit(&self, binding: &str, generation: u64, digest: [u8; 32]) -> CoreResult<()> {
        if let Some((g, _)) = self.floor(binding)? {
            if generation <= g {
                return Err(CoreError::BrokerError(format!("anchor regression {generation} <= {g}")));
            }
        }
        let p = self.path(binding);
        let tmp = p.with_extension(format!("tmp{}", std::process::id()));
        let line = format!("{generation} {}\n", crate::hash::hex(&digest));
        {
            use std::io::Write;
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(line.as_bytes())?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, &p)?;
        std::fs::File::open(&self.dir)?.sync_all()?;
        Ok(())
    }
    fn floor(&self, binding: &str) -> CoreResult<Option<(u64, [u8; 32])>> {
        let s = match std::fs::read_to_string(self.path(binding)) {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let mut it = s.split_whitespace();
        let g = it.next().and_then(|x| x.parse::<u64>().ok()).ok_or_else(|| corrupt("anchor file malformed"))?;
        let d = it.next().and_then(crate::hash::unhex).filter(|v| v.len() == 32).ok_or_else(|| corrupt("anchor file malformed"))?;
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&d);
        Ok(Some((g, digest)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_base(tag: &str) -> (std::path::PathBuf, Arc<SafeDir>) {
        let d = std::env::temp_dir().join(format!("arc-ckpt-{}-{}-{:p}", tag, std::process::id(), &tag));
        std::fs::create_dir_all(&d).unwrap();
        (d.clone(), Arc::new(SafeDir::open(&d, FsyncMode::Auto).unwrap()))
    }
    fn auth(anchor: Arc<dyn CheckpointAnchor>) -> CheckpointAuth {
        CheckpointAuth { key: vec![7u8; 32], anchor }
    }

    #[test]
    fn save_load_roundtrip() {
        let (dir, base) = tmp_base("rt");
        let store = CheckpointStore::open(&base, "cp", FsyncMode::Auto, auth(Arc::new(MemoryAnchor::new())), "task-1").unwrap();
        store.save(b"hello checkpoint").unwrap();
        assert_eq!(store.load().unwrap(), b"hello checkpoint");
        store.save(b"second version").unwrap();
        assert_eq!(store.load().unwrap(), b"second version");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn corrupted_forged_foreign_and_rolled_back_frames_fail_closed() {
        let (dir, base) = tmp_base("corrupt");
        let anchor: Arc<dyn CheckpointAnchor> = Arc::new(MemoryAnchor::new());
        let store = CheckpointStore::open(&base, "cp", FsyncMode::Auto, auth(anchor.clone()), "task-1").unwrap();
        store.save(b"payload-payload-v1").unwrap();
        let v1 = std::fs::read(store.file_path()).unwrap();
        store.save(b"payload-payload-v2").unwrap();
        let path = store.file_path();
        let orig = std::fs::read(&path).unwrap();
        for i in [0usize, 9, HEADER_LEN + 3, orig.len() - 1] {
            let mut m = orig.clone();
            m[i] ^= 0x01;
            std::fs::write(&path, &m).unwrap();
            assert!(store.load().is_err(), "flip at {i}");
        }
        std::fs::write(&path, &orig[..orig.len() - 4]).unwrap();
        assert!(store.load().is_err(), "truncated");
        // rollback to the previous valid generation: refused by the anchor floor
        std::fs::write(&path, &v1).unwrap();
        assert!(store.load().is_err(), "rollback");
        // same frame, store bound to another task: MAC fails
        std::fs::write(&path, &orig).unwrap();
        let other = CheckpointStore::open(&base, "cp", FsyncMode::Auto, auth(anchor.clone()), "task-2").unwrap();
        assert!(other.load().is_err(), "foreign task");
        // wrong key
        let wrong = CheckpointStore::open(&base, "cp", FsyncMode::Auto, CheckpointAuth { key: vec![8u8; 32], anchor }, "task-1").unwrap();
        assert!(wrong.load().is_err(), "wrong key");
        assert!(store.load().is_ok(), "intact frame still loads");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn unacknowledged_save_is_reported_and_lag_is_bounded() {
        let (dir, base) = tmp_base("ack");
        let anchor = Arc::new(MemoryAnchor::new());
        let store = CheckpointStore::open(&base, "cp", FsyncMode::Auto, auth(anchor.clone()), "t").unwrap();
        store.save(b"g1").unwrap();
        anchor.fail_commits.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(store.save(b"g2").is_err(), "no ACK -> save not durable");
        // 2026-12-01 Klaudia (GLM-QC-001): the pending g2 must be acknowledged before anything builds on it.
        assert!(store.load().is_err(), "pending generation cannot be acknowledged during the outage");
        assert!(store.save(b"g3").is_err());
        let raw = std::fs::read(store.file_path()).unwrap();
        assert_eq!(u64::from_le_bytes(raw[8..16].try_into().unwrap()), 2, "g3 never published while g2 is pending");
        anchor.fail_commits.store(false, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(store.load().unwrap(), b"g2", "after recovery the pending generation is acknowledged and loads");
        assert_eq!(anchor.floor("t").unwrap().unwrap().0, 2);
        store.save(b"g3").unwrap();
        assert_eq!(store.load().unwrap(), b"g3");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn short_key_refused() {
        let (dir, base) = tmp_base("key");
        assert!(CheckpointStore::open(&base, "cp", FsyncMode::Auto, CheckpointAuth { key: vec![1; 8], anchor: Arc::new(MemoryAnchor::new()) }, "t").is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
