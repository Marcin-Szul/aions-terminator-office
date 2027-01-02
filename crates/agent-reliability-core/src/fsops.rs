//! Conflict-aware atomic file writes and descriptor-relative safe path handling.
//!
//! Guarantees:
//!
//! * **No final-component symlink traversal** — every open uses `O_NOFOLLOW`; a
//!   symlink at the target path is reported as [`CoreError::SymlinkDetected`].
//! * **No parent-component symlink traversal** — parent directories are resolved
//!   once into fds via `openat(..., O_DIRECTORY|O_NOFOLLOW)`; operations then run
//!   against the held descriptors, immune to later path-component swaps.
//! * **Atomic visibility** — readers only ever see absent or complete files
//!   (temp + fsync + `renameat`/`linkat` publish + directory fsync).
//! * **Conflict awareness** — `write_replace` takes an optional
//!   `expected_prev: Option<[u8;32]>` SHA-256 precondition; a mismatching
//!   on-disk content aborts with [`CoreError::Conflict`] instead of a blind
//!   overwrite. An optional cooperative `flock` serializes check+publish across
//!   processes using a never-removed `.lock` sidecar (flock releases on process
//!   death, so crashes cannot leave stale locks).
//! * **No unsafe temp names** — temp names embed 16 bytes from `/dev/urandom`,
//!   are created `O_CREAT|O_EXCL|O_NOFOLLOW` with mode 0600 in the destination
//!   directory, and are unlinked on every failure path.
//! * **No silent persistence failure** — ENOSPC/EFBIG/EDQUOT, fsync failures and
//!   rename failures propagate as typed errors after the temp file is cleaned up;
//!   the on-disk target is never left half-written.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::error::{CoreError, CoreResult};
use crate::hash::{hex, sha256};
use crate::sys::{self, FdGuard};

/// Hard cap for any file this crate reads or writes (16 MiB).
pub const MAX_FILE_SIZE: usize = 16 * 1024 * 1024;
const MAX_TEMP_ATTEMPTS: u32 = 8;
const MAX_PATH_DEPTH: usize = 64;
const NAME_MAX: usize = 255;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsyncMode {
    /// Fail closed if the filesystem does not support directory fsync.
    Required,
    /// Probe once; if directory fsync is unsupported (some overlay filesystems
    /// return EINVAL), degrade explicitly and report via [`SafeDir::dir_fsync_ok`].
    Auto,
}

/// Structural validation of relative paths used inside a `SafeDir`.
pub struct PathGuard;

impl PathGuard {
    /// Validate a relative path and split it into components.
    pub fn validate(rel: &str) -> CoreResult<Vec<String>> {
        let reject = |reason: &str| CoreError::PathRejected { path: rel.to_string(), reason: reason.to_string() };
        if rel.is_empty() {
            return Err(reject("empty path"));
        }
        if rel.starts_with('/') {
            return Err(reject("absolute path"));
        }
        if rel.ends_with('/') {
            return Err(reject("trailing slash"));
        }
        if rel.as_bytes().contains(&0) {
            return Err(reject("NUL byte"));
        }
        let comps: Vec<String> = rel.split('/').map(|s| s.to_string()).collect();
        if comps.len() > MAX_PATH_DEPTH {
            return Err(reject("too deep"));
        }
        for c in &comps {
            if c.is_empty() {
                return Err(reject("empty component"));
            }
            if c == "." || c == ".." {
                return Err(reject("dot component"));
            }
            if c.len() > NAME_MAX {
                return Err(reject("component exceeds NAME_MAX"));
            }
        }
        Ok(comps)
    }
}

#[derive(Debug)]
pub struct WriteOutcome {
    /// SHA-256 of the content that was published.
    pub sha256: [u8; 32],
    /// true when an entry was replaced, false when a new file was created.
    pub replaced: bool,
}

/// Map an error from a *component* open (`O_DIRECTORY|O_NOFOLLOW`): ELOOP is
/// the canonical symlink refusal; some kernels (gVisor) additionally surface
/// ENOTDIR for the same condition. Both are fail-closed refusals.
fn map_component_error(e: std::io::Error, context: &str) -> CoreError {
    match e.raw_os_error() {
        Some(sys::ELOOP) | Some(sys::ENOTDIR) => {
            CoreError::SymlinkDetected { path: context.to_string() }
        }
        _ => CoreError::map_errno(e, context),
    }
}

pub struct SafeDir {
    dirfd: FdGuard,
    /// Original path (trusted configuration; used for diagnostics and
    /// best-effort temp cleanup only — never for interior operations).
    path: PathBuf,
    fsync_mode: FsyncMode,
    dir_fsync_ok: bool,
    temp_counter: AtomicU64,
}

impl SafeDir {
    /// Open the base directory. The base path itself is trusted configuration
    /// (it may legitimately be reached through a symlink); everything *inside*
    /// is protected by descriptor-relative, O_NOFOLLOW operations.
    pub fn open(path: &std::path::Path, mode: FsyncMode) -> CoreResult<SafeDir> {
        let dirfd = sys::open_dir(path)
            .map_err(|e| CoreError::map_errno(e, &path.to_string_lossy()))?;
        Self::from_dirfd(dirfd, path, mode)
    }

    /// 2026-12-01 Klaudia (T2000 P4-QC-003): adopt an already validated directory descriptor instead of re-resolving
    /// a path (no swap window between validation and use). `path` is diagnostics only.
    pub fn from_dirfd(dirfd: FdGuard, path: &std::path::Path, mode: FsyncMode) -> CoreResult<SafeDir> {
        // Probe directory fsync capability once (harmless flush).
        let dir_fsync_ok = match sys::fsync_fd(dirfd.raw()) {
            Ok(()) => true,
            Err(e) if e.raw_os_error() == Some(sys::EINVAL) => {
                if mode == FsyncMode::Required {
                    return Err(CoreError::FsyncUnsupported {
                        context: path.to_string_lossy().into_owned(),
                    });
                }
                false
            }
            Err(e) => return Err(CoreError::map_errno(e, &path.to_string_lossy())),
        };
        Ok(SafeDir {
            dirfd,
            path: path.to_path_buf(),
            fsync_mode: mode,
            dir_fsync_ok,
            temp_counter: AtomicU64::new(0),
        })
    }

    pub fn dir_fsync_ok(&self) -> bool {
        self.dir_fsync_ok
    }
    pub fn fsync_mode(&self) -> FsyncMode {
        self.fsync_mode
    }
    pub fn base_path(&self) -> &std::path::Path {
        &self.path
    }

    /// 2026-12-01 Klaudia (T2000 P4-QC-003): open a base directory whose final component must not be a symlink.
    pub fn open_nofollow(path: &std::path::Path, mode: FsyncMode) -> CoreResult<SafeDir> {
        let dirfd = sys::open_dir_nofollow(path).map_err(|e| map_component_error(e, &path.to_string_lossy()))?;
        Self::from_dirfd(dirfd, path, mode)
    }

    /// Raw base descriptor, borrowed: valid only while this `SafeDir` lives; callers must not close it.
    pub fn raw_dirfd(&self) -> std::os::raw::c_int {
        self.dirfd.raw()
    }

    /// (device, inode) of the held base directory descriptor.
    pub fn identity(&self) -> CoreResult<(u64, u64)> {
        sys::identity_fd(self.dirfd.raw()).map_err(|e| CoreError::map_errno(e, &self.path.to_string_lossy()))
    }

    /// 2026-12-01 Klaudia (T2000 P4-QC-003): open (creating if needed) a sub-directory strictly relative to the held
    /// descriptor, every component O_NOFOLLOW|O_DIRECTORY. Never re-resolves `base_path()`, so renaming or swapping
    /// the base path after open cannot redirect the sub-store.
    pub fn open_subdir(&self, rel: &str, mode: FsyncMode) -> CoreResult<SafeDir> {
        let comps = PathGuard::validate(rel)?;
        let mut keep: Vec<FdGuard> = Vec::new();
        let mut cur = self.dirfd.raw();
        for comp in &comps {
            let fd = match sys::openat_nofollow(cur, comp, sys::O_RDONLY | sys::O_DIRECTORY, 0) {
                Ok(fd) => fd,
                Err(e) if e.raw_os_error() == Some(sys::ENOENT) => {
                    match sys::mkdirat_wrap(cur, comp, 0o700) {
                        Ok(()) => {}
                        Err(e2) if e2.raw_os_error() == Some(sys::EEXIST) => {}
                        Err(e2) => return Err(CoreError::map_errno(e2, rel)),
                    }
                    sys::openat_nofollow(cur, comp, sys::O_RDONLY | sys::O_DIRECTORY, 0)
                        .map_err(|e2| map_component_error(e2, rel))?
                }
                Err(e) => return Err(map_component_error(e, rel)),
            };
            cur = fd.raw();
            keep.push(fd);
        }
        let last = keep.pop().expect("validated path has at least one component");
        Self::from_dirfd(last, &self.path.join(rel), mode)
    }

    fn fsync_dir(&self, parent_raw: std::os::raw::c_int, context: &str) -> CoreResult<()> {
        if !self.dir_fsync_ok {
            if self.fsync_mode == FsyncMode::Required {
                return Err(CoreError::FsyncUnsupported { context: context.to_string() });
            }
            return Ok(()); // Auto mode, probed unsupported: degrade explicitly.
        }
        sys::fsync_fd(parent_raw).map_err(|e| CoreError::map_errno(e, context))
    }

    /// Resolve all but the last component into directory fds. Returns the raw
    /// parent fd plus keep-alive guards (must be held while the raw fd is used).
    fn resolve_parent(
        &self,
        comps: &[String],
        create_parents: bool,
        context: &str,
    ) -> CoreResult<(std::os::raw::c_int, Vec<FdGuard>)> {
        let mut keep: Vec<FdGuard> = Vec::new();
        let mut cur = self.dirfd.raw();
        for (i, comp) in comps[..comps.len() - 1].iter().enumerate() {
            match sys::openat_nofollow(cur, comp, sys::O_RDONLY | sys::O_DIRECTORY, 0) {
                Ok(fd) => {
                    cur = fd.raw();
                    keep.push(fd);
                }
                Err(e) if e.raw_os_error() == Some(sys::ENOENT) && create_parents => {
                    sys::mkdirat_wrap(cur, comp, 0o700)
                        .map_err(|e2| CoreError::map_errno(e2, context))?;
                    // Reopen; if a concurrent actor removed it again, the error
                    // surfaces on the next iteration or at the final open.
                    let fd = sys::openat_nofollow(cur, comp, sys::O_RDONLY | sys::O_DIRECTORY, 0)
                        .map_err(|e2| CoreError::map_errno(e2, context))?;
                    cur = fd.raw();
                    keep.push(fd);
                    let _ = i;
                }
                Err(e) => return Err(map_component_error(e, context)),
            }
        }
        Ok((cur, keep))
    }

    fn temp_name(&self) -> CoreResult<String> {
        let rand = sys::random_bytes(16).map_err(|e| CoreError::Io { source: e, context: "urandom".into() })?;
        let n = self.temp_counter.fetch_add(1, Ordering::Relaxed);
        Ok(format!(
            ".arc.tmp.{}.{:04x}.{}",
            std::process::id(),
            n,
            hex(&rand)
        ))
    }

    /// Read a file through the held descriptors; refuses symlinks.
    pub fn read_file(&self, rel: &str) -> CoreResult<Vec<u8>> {
        let comps = PathGuard::validate(rel)?;
        let (parent, _keep) = self.resolve_parent(&comps, false, rel)?;
        let name = comps.last().unwrap();
        let fd = sys::openat_nofollow(parent, name, sys::O_RDONLY, 0)
            .map_err(|e| CoreError::map_errno(e, rel))?;
        sys::read_all(fd.raw(), MAX_FILE_SIZE).map_err(|e| CoreError::map_errno(e, rel))
    }

    /// SHA-256 of the current content, or `None` when absent.
    /// A symlink at the target yields [`CoreError::SymlinkDetected`].
    pub fn read_file_hash(&self, rel: &str) -> CoreResult<Option<[u8; 32]>> {
        match self.read_file(rel) {
            Ok(data) => Ok(Some(sha256(&data))),
            Err(CoreError::NotFound { .. }) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Existence check that still refuses to follow symlinks.
    pub fn exists(&self, rel: &str) -> CoreResult<bool> {
        let comps = PathGuard::validate(rel)?;
        let (parent, _keep) = self.resolve_parent(&comps, false, rel)?;
        let name = comps.last().unwrap();
        match sys::openat_nofollow(parent, name, sys::O_RDONLY, 0) {
            Ok(_fd) => Ok(true),
            Err(e) if e.raw_os_error() == Some(sys::ENOENT) => Ok(false),
            Err(e) => Err(CoreError::map_errno(e, rel)),
        }
    }

    /// Remove a file or symlink. A symlink is removed itself, never its target.
    /// Returns true when something was removed.
    pub fn remove(&self, rel: &str) -> CoreResult<bool> {
        let comps = PathGuard::validate(rel)?;
        let (parent, _keep) = self.resolve_parent(&comps, false, rel)?;
        let name = comps.last().unwrap();
        match sys::unlinkat_nofollow(parent, name) {
            Ok(()) => Ok(true),
            Err(e) if e.raw_os_error() == Some(sys::ENOENT) => Ok(false),
            Err(e) => Err(CoreError::map_errno(e, rel)),
        }
    }

    /// Exclusive cooperative lock via a never-removed `<rel>.lock` sidecar file.
    /// The lock is advisory: it serializes writers that cooperate through this
    /// API. It releases automatically when the process dies.
    pub fn lock_exclusive(&self, lock_rel: &str) -> CoreResult<LockGuard> {
        let comps = PathGuard::validate(lock_rel)?;
        let (parent, _keep) = self.resolve_parent(&comps, true, lock_rel)?;
        let name = comps.last().unwrap();
        let fd = sys::openat_nofollow(parent, name, sys::O_RDWR | sys::O_CREAT, 0o600)
            .map_err(|e| CoreError::map_errno(e, lock_rel))?;
        sys::flock_exclusive(fd.raw()).map_err(|e| CoreError::map_errno(e, lock_rel))?;
        Ok(LockGuard { _fd: fd })
    }

    /// Create a new file exclusively with atomic publish semantics: content is
    /// fully written and fsynced in a temp file, its directory-entry identity is
    /// re-verified against the held fd, then hardlinked into place.
    /// If the destination exists (including as a symlink) →
    /// [`CoreError::AlreadyExists`]; nothing is replaced.
    pub fn write_create_exclusive(&self, rel: &str, bytes: &[u8]) -> CoreResult<WriteOutcome> {
        let comps = PathGuard::validate(rel)?;
        let (parent, _keep) = self.resolve_parent(&comps, true, rel)?;
        let name = comps.last().unwrap().clone();

        let temp = self.write_temp_and_sync(parent, rel, bytes)?;
        let publish = sys::linkat_wrap(parent, &temp, parent, &name);
        let _ = sys::unlinkat_nofollow(parent, &temp);
        match publish {
            Ok(()) => {
                self.fsync_dir(parent, rel)?;
                self.verify_publish(rel, bytes)?;
                Ok(WriteOutcome { sha256: sha256(bytes), replaced: false })
            }
            Err(e) => {
                let e = CoreError::map_errno(e, rel);
                match e {
                    CoreError::AlreadyExists { .. } => Err(CoreError::AlreadyExists { path: rel.to_string() }),
                    other => Err(other),
                }
            }
        }
    }

    /// Replace `rel` with `bytes` atomically, with optimistic-concurrency
    /// conflict detection.
    ///
    /// * `expected_prev = Some(h)` — fail with [`CoreError::Conflict`] unless the
    ///   current on-disk content hashes to `h` (absent target also conflicts).
    /// * `expected_prev = None` — unconditional replace (single-writer mode).
    ///
    /// When `use_lock` is set, a cooperative flock serializes the
    /// check-publish window against other users of this API.
    pub fn write_replace(
        &self,
        rel: &str,
        bytes: &[u8],
        expected_prev: Option<[u8; 32]>,
        use_lock: bool,
    ) -> CoreResult<WriteOutcome> {
        let comps = PathGuard::validate(rel)?;
        let (parent, _keep) = self.resolve_parent(&comps, true, rel)?;
        let name = comps.last().unwrap().clone();

        let _lock = if use_lock {
            Some(self.lock_exclusive(&format!("{name}.lock"))?)
        } else {
            None
        };

        // Conflict check (descriptor-relative, O_NOFOLLOW).
        let found: Option<[u8; 32]> = match self.read_file_hash(rel) {
            Ok(h) => h,
            Err(CoreError::SymlinkDetected { .. }) => {
                return Err(CoreError::SymlinkDetected { path: rel.to_string() });
            }
            Err(e) => return Err(e),
        };
        if let Some(expected) = expected_prev {
            match &found {
                None => {
                    return Err(CoreError::Conflict {
                        path: rel.to_string(),
                        expected: hex(&expected),
                        found: "absent".to_string(),
                    });
                }
                Some(h) if *h != expected => {
                    return Err(CoreError::Conflict {
                        path: rel.to_string(),
                        expected: hex(&expected),
                        found: hex(h),
                    });
                }
                Some(_) => {}
            }
        }

        let temp = self.write_temp_and_sync(parent, rel, bytes)?;
        let publish = sys::renameat_wrap(parent, &temp, parent, &name);
        if publish.is_err() {
            let _ = sys::unlinkat_nofollow(parent, &temp);
        }
        publish.map_err(|e| CoreError::map_errno(e, rel))?;
        // 2026-12-01 Klaudia (review G4): from here on the rename HAS happened. Any failure is "published, not
        // confirmed" (PublishedUnverified), never a plain failure: the previous content is already replaced.
        if let Err(e) = self.fsync_dir(parent, rel) {
            return Err(CoreError::PublishedUnverified { path: rel.to_string(), reason: format!("directory fsync failed: {e}") });
        }
        if let Err(e) = self.verify_publish(rel, bytes) {
            return Err(CoreError::PublishedUnverified { path: rel.to_string(), reason: format!("post-publish verification failed: {e}") });
        }
        Ok(WriteOutcome { sha256: sha256(bytes), replaced: found.is_some() })
    }

    /// Post-publish integrity check: the target must now hash to exactly the
    /// bytes we wrote. Catches a swap of the final entry in the window between
    /// the temp-identity check and the atomic publish.
    fn verify_publish(&self, rel: &str, bytes: &[u8]) -> CoreResult<()> {
        if self.read_file_hash(rel)? != Some(sha256(bytes)) {
            return Err(CoreError::Internal(format!(
                "publish integrity check failed for {rel}"
            )));
        }
        Ok(())
    }

    /// Create temp file (unpredictable name, O_EXCL, O_NOFOLLOW, 0600), write,
    /// fsync. Cleans up on any failure.
    fn write_temp_and_sync(
        &self,
        parent: std::os::raw::c_int,
        context: &str,
        bytes: &[u8],
    ) -> CoreResult<String> {
        for _ in 0..MAX_TEMP_ATTEMPTS {
            let name = self.temp_name()?;
            match sys::openat_nofollow(
                parent,
                &name,
                sys::O_WRONLY | sys::O_CREAT | sys::O_EXCL,
                0o600,
            ) {
                Ok(fd) => {
                    let result = (|| -> CoreResult<()> {
                        sys::write_full(fd.raw(), bytes)
                            .map_err(|e| CoreError::map_errno(e, context))?;
                        sys::fsync_fd(fd.raw()).map_err(|e| CoreError::map_errno(e, context))?;
                        Ok(())
                    })();
                    if let Err(e) = result {
                        let _ = sys::unlinkat_nofollow(parent, &name);
                        return Err(e);
                    }
                    // Identity check against the entry as it exists *now*:
                    // a racing attacker that swaps the temp name for a symlink
                    // is detected here; we never publish an entry we did not
                    // create ourselves.
                    match (
                        sys::identity_fd(fd.raw()),
                        sys::identity_at_nofollow(parent, &name),
                    ) {
                        (Ok(a), Ok(b)) if a == b => return Ok(name),
                        (Ok(_), Ok(_)) => {
                            let _ = sys::unlinkat_nofollow(parent, &name);
                            return Err(CoreError::SymlinkDetected { path: context.to_string() });
                        }
                        (_, Err(e)) => {
                            let _ = sys::unlinkat_nofollow(parent, &name);
                            return Err(CoreError::map_errno(e, context));
                        }
                        (Err(_), Ok(_)) => {
                            let _ = sys::unlinkat_nofollow(parent, &name);
                            return Err(CoreError::Internal("fstat on temp fd failed".to_string()));
                        }
                    }
                }
                // Pre-planted or racing entry at the guessed name: pick a new
                // unpredictable name; we never truncate or follow it.
                Err(e) if e.raw_os_error() == Some(sys::EEXIST) => continue,
                Err(e) => return Err(CoreError::map_errno(e, context)),
            }
        }
        Err(CoreError::Internal("temp name collision loop".to_string()))
    }

    /// Best-effort removal of leftover temp files (crash hygiene; not needed
    /// for correctness — temp names never collide with real targets).
    pub fn cleanup_temp_files(&self) -> usize {
        let mut removed = 0;
        // 2026-12-01 Klaudia (T2000 P4-QC-003): enumerate through the held descriptor, not the (swappable) path.
        if let Ok(entries) = std::fs::read_dir(format!("/proc/self/fd/{}", self.dirfd.raw())) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let name = name.to_string_lossy();
                if name.starts_with(".arc.tmp.") && sys::unlinkat_nofollow(self.dirfd.raw(), &name).is_ok() {
                    removed += 1;
                }
            }
        }
        removed
    }
}

pub struct LockGuard {
    _fd: FdGuard,
}

impl Drop for LockGuard {
    fn drop(&mut self) {
        let _ = sys::flock_unlock(self._fd.raw());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn tmp_dir(tag: &str) -> PathBuf {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let d = std::env::temp_dir().join(format!(
            "arc-fsops-{}-{}-{}",
            tag,
            std::process::id(),
            &hex(&sha256(format!("{tag}-{nonce}").as_bytes()))[..12]
        ));
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn path_guard_rejects() {
        for bad in ["", "/abs", "a/../b", "./x", "a/", "a\0b"] {
            assert!(PathGuard::validate(bad).is_err(), "should reject {bad:?}");
        }
        assert!(PathGuard::validate("a/b/c.txt").is_ok());
    }

    #[test]
    fn write_read_roundtrip() {
        let dir = tmp_dir("roundtrip");
        let sd = SafeDir::open(&dir, FsyncMode::Auto).unwrap();
        let out = sd.write_replace("sub/a.txt", b"hello", None, false).unwrap();
        assert!(!out.replaced);
        assert_eq!(sd.read_file("sub/a.txt").unwrap(), b"hello");
        let out2 = sd.write_replace("sub/a.txt", b"world", Some(out.sha256), false).unwrap();
        assert!(out2.replaced);
        assert_eq!(sd.read_file("sub/a.txt").unwrap(), b"world");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn conflict_detected() {
        let dir = tmp_dir("conflict");
        let sd = SafeDir::open(&dir, FsyncMode::Auto).unwrap();
        sd.write_replace("f", b"v1", None, false).unwrap();
        let e = sd.write_replace("f", b"v2", Some(sha256(b"other")), false).unwrap_err();
        assert!(matches!(e, CoreError::Conflict { .. }));
        let e = sd.write_replace("missing", b"v2", Some(sha256(b"other")), false).unwrap_err();
        assert!(matches!(e, CoreError::Conflict { found, .. } if found == "absent"));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn create_exclusive_never_replaces() {
        let dir = tmp_dir("excl");
        let sd = SafeDir::open(&dir, FsyncMode::Auto).unwrap();
        sd.write_create_exclusive("n.txt", b"one").unwrap();
        let e = sd.write_create_exclusive("n.txt", b"two").unwrap_err();
        assert!(matches!(e, CoreError::AlreadyExists { .. }));
        assert_eq!(sd.read_file("n.txt").unwrap(), b"one");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn temp_names_unique_and_prefixed() {
        let dir = tmp_dir("temps");
        let sd = SafeDir::open(&dir, FsyncMode::Auto).unwrap();
        let mut seen = std::collections::HashSet::new();
        for _ in 0..64 {
            let n = sd.temp_name().unwrap();
            assert!(n.starts_with(".arc.tmp."));
            assert!(seen.insert(n));
        }
        fs::remove_dir_all(&dir).unwrap();
    }
}
