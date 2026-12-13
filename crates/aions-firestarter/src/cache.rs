// SPDX-License-Identifier: MIT

use crate::ir::{valid_id, ExecutionPlan};
use crate::symbols::CbmsRuleSymbol;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

const MAX_RULE_FILES: usize = 256;
const MAX_DIR_ENTRIES: usize = 1024;
const MAX_TOTAL_RULE_BYTES: u64 = 4 * 1024 * 1024;
const SEAL_GRACE: Duration = Duration::from_millis(100);

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileMetaStamp {
    dev: u64,
    ino: u64,
    size: u64,
    mtime_sec: i64,
    mtime_nsec: i64,
    ctime_sec: i64,
    ctime_nsec: i64,
}

impl FileMetaStamp {
    fn from_meta(m: &fs::Metadata) -> Self {
        Self {
            dev: m.dev(),
            ino: m.ino(),
            size: m.size(),
            mtime_sec: m.mtime(),
            mtime_nsec: m.mtime_nsec(),
            ctime_sec: m.ctime(),
            ctime_nsec: m.ctime_nsec(),
        }
    }
}

#[derive(Debug, Clone)]
struct CachedRules {
    dir_stamp: FileMetaStamp,
    file_stamps: BTreeMap<String, FileMetaStamp>,
    content_sha256: [u8; 32],
    sealed: bool,
    last_verified_at: Instant,
    rules: Vec<CbmsRuleSymbol>,
}

static RULE_CACHE: OnceLock<Mutex<BTreeMap<PathBuf, CachedRules>>> = OnceLock::new();

fn cache_map() -> &'static Mutex<BTreeMap<PathBuf, CachedRules>> {
    RULE_CACHE.get_or_init(|| Mutex::new(BTreeMap::new()))
}

#[cfg(test)]
static DISK_READ_COUNT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

#[cfg(test)]
pub(crate) fn test_disk_reads() -> usize {
    DISK_READ_COUNT.load(std::sync::atomic::Ordering::Relaxed)
}

fn check_deadline(deadline: Option<Instant>) -> Result<(), String> {
    if let Some(dl) = deadline {
        if Instant::now() >= dl {
            return Err("ERR_FIRESTARTER_DEADLINE_EXCEEDED".to_string());
        }
    }
    Ok(())
}

pub fn load_rules_cached_until(dir: &Path, deadline: Option<Instant>) -> Result<Vec<CbmsRuleSymbol>, String> {
    check_deadline(deadline)?;
    let rules_dir = dir.join("rules");
    let dmeta = match fs::symlink_metadata(&rules_dir) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("ERR_FIRESTARTER_RULES_STAT: {}: {e}", rules_dir.display())),
    };
    if dmeta.file_type().is_symlink() {
        return Err(format!("ERR_FIRESTARTER_RULES_SYMLINK: {}", rules_dir.display()));
    }
    let dir_stamp = FileMetaStamp::from_meta(&dmeta);

    if let Ok(guard) = cache_map().lock() {
        if let Some(entry) = guard.get(&rules_dir) {
            if entry.sealed && entry.dir_stamp == dir_stamp {
                let mut all_match = true;
                for (name, old_st) in &entry.file_stamps {
                    check_deadline(deadline)?;
                    match fs::symlink_metadata(rules_dir.join(name)) {
                        Ok(m) if !m.file_type().is_symlink() && FileMetaStamp::from_meta(&m) == *old_st => {}
                        _ => {
                            all_match = false;
                            break;
                        }
                    }
                }
                if all_match {
                    return Ok(entry.rules.clone());
                }
            }
        }
    }

    let mut names = Vec::new();
    let mut total_entries = 0usize;
    for ent in fs::read_dir(&rules_dir)
        .map_err(|e| format!("ERR_FIRESTARTER_RULES_READDIR: {}: {e}", rules_dir.display()))?
    {
        check_deadline(deadline)?;
        total_entries += 1;
        if total_entries > MAX_DIR_ENTRIES {
            return Err("ERR_FIRESTARTER_TOO_MANY_DIR_ENTRIES".to_string());
        }
        let ent = ent.map_err(|e| format!("ERR_FIRESTARTER_RULES_ENT: {e}"))?;
        let fname = ent.file_name().to_string_lossy().to_string();
        if fname.ends_with(".rule.json") {
            names.push(fname);
            if names.len() > MAX_RULE_FILES {
                return Err("ERR_FIRESTARTER_TOO_MANY_RULES".to_string());
            }
        }
    }
    names.sort();

    let mut file_stamps = BTreeMap::new();
    let mut hasher = Sha256::new();
    let mut total_bytes = 0u64;
    let mut raw_files: Vec<(String, Vec<u8>)> = Vec::with_capacity(names.len());

    for fname in &names {
        check_deadline(deadline)?;
        let p = rules_dir.join(fname);
        let m = fs::symlink_metadata(&p)
            .map_err(|e| format!("ERR_FIRESTARTER_RULE_STAT: {}: {e}", p.display()))?;
        if m.file_type().is_symlink() {
            return Err(format!("ERR_FIRESTARTER_RULE_SYMLINK: {}", p.display()));
        }
        total_bytes = total_bytes.saturating_add(m.len());
        if total_bytes > MAX_TOTAL_RULE_BYTES {
            return Err("ERR_FIRESTARTER_RULES_TOTAL_TOO_LARGE".to_string());
        }
        file_stamps.insert(fname.clone(), FileMetaStamp::from_meta(&m));
        #[cfg(test)]
        DISK_READ_COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut f = fs::File::open(&p)
            .map_err(|e| format!("ERR_FIRESTARTER_RULE_OPEN: {}: {e}", p.display()))?;
        let mut buf = Vec::new();
        std::io::Read::by_ref(&mut f)
            .take(MAX_TOTAL_RULE_BYTES + 1)
            .read_to_end(&mut buf)
            .map_err(|e| format!("ERR_FIRESTARTER_RULE_READ: {e}"))?;
        hasher.update(fname.as_bytes());
        hasher.update([0u8]);
        hasher.update(&buf);
        raw_files.push((fname.clone(), buf));
    }

    let content_sha256: [u8; 32] = hasher.finalize().into();
    let now = Instant::now();

    if let Ok(mut guard) = cache_map().lock() {
        if let Some(prev) = guard.get_mut(&rules_dir) {
            if prev.content_sha256 == content_sha256 && prev.dir_stamp == dir_stamp && prev.file_stamps == file_stamps {
                if now.duration_since(prev.last_verified_at) >= SEAL_GRACE {
                    prev.sealed = true;
                }
                return Ok(prev.rules.clone());
            }
        }
    }

    let mut rules = Vec::with_capacity(raw_files.len());
    for (fname, bytes) in raw_files {
        let sym: CbmsRuleSymbol = serde_json::from_slice(&bytes)
            .map_err(|e| format!("ERR_FIRESTARTER_RULE_PARSE ({fname}): {e}"))?;
        sym.validate()?;
        rules.push(sym);
    }

    if let Ok(mut guard) = cache_map().lock() {
        guard.insert(
            rules_dir,
            CachedRules {
                dir_stamp,
                file_stamps,
                content_sha256,
                sealed: false,
                last_verified_at: now,
                rules: rules.clone(),
            },
        );
    }

    Ok(rules)
}

pub fn write_atomic_0600(path: &Path, bytes: &[u8]) -> Result<(), String> {
    static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("ERR_FIRESTARTER_MKDIR: {e}"))?;
    }
    let pid = std::process::id();
    let base = path.file_name().and_then(|n| n.to_str()).unwrap_or("plan");
    let mut tmp = path.to_path_buf();
    let mut file = None;
    for _ in 0..8 {
        let seq = TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        tmp.set_file_name(format!(".{base}.tmp.{pid}.{seq}"));
        match OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp) {
            Ok(f) => {
                file = Some(f);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("ERR_FIRESTARTER_TMP_CREATE: {e}")),
        }
    }
    let mut f = file.ok_or_else(|| "ERR_FIRESTARTER_TMP_CREATE: exhausted retries".to_string())?;
    if let Err(e) = f.write_all(bytes).and_then(|_| f.sync_all()) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("ERR_FIRESTARTER_TMP_WRITE: {e}"));
    }
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("ERR_FIRESTARTER_RENAME: {e}")
    })?;
    if let Some(parent) = path.parent() {
        if let Ok(d) = fs::File::open(parent) {
            let _ = d.sync_all();
        }
    }
    Ok(())
}

pub fn persist_plan(dir: &Path, plan: &ExecutionPlan) -> Result<PathBuf, String> {
    valid_id(&plan.plan_id)?;
    let out_path = dir.join("plans").join(format!("{}.plan.json", plan.plan_id));
    let bytes = serde_json::to_vec_pretty(plan).map_err(|e| format!("ERR_FIRESTARTER_PLAN_SER: {e}"))?;
    write_atomic_0600(&out_path, &bytes)?;
    Ok(out_path)
}

fn read_bounded_plan(path: &Path) -> Result<Vec<u8>, String> {
    let m = fs::symlink_metadata(path)
        .map_err(|e| format!("ERR_FIRESTARTER_PLAN_STAT: {e}"))?;
    if m.file_type().is_symlink() {
        return Err(format!("ERR_FIRESTARTER_PLAN_SYMLINK: {}", path.display()));
    }
    if m.len() > 256 * 1024 {
        return Err("ERR_FIRESTARTER_PLAN_TOO_LARGE".to_string());
    }
    let mut f = fs::File::open(path).map_err(|e| format!("ERR_FIRESTARTER_PLAN_OPEN: {e}"))?;
    let mut buf = Vec::new();
    std::io::Read::by_ref(&mut f)
        .take(256 * 1024 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("ERR_FIRESTARTER_PLAN_READ: {e}"))?;
    if buf.len() > 256 * 1024 {
        return Err("ERR_FIRESTARTER_PLAN_TOO_LARGE".to_string());
    }
    Ok(buf)
}

pub fn list_plans(dir: &Path) -> Result<Vec<ExecutionPlan>, String> {
    let plans_dir = dir.join("plans");
    let mut out = Vec::new();
    let rd = match fs::read_dir(&plans_dir) {
        Ok(r) => r,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
        Err(e) => return Err(format!("ERR_FIRESTARTER_PLANS_READDIR: {e}")),
    };
    for ent in rd {
        let ent = ent.map_err(|e| format!("ERR_FIRESTARTER_PLANS_ENT: {e}"))?;
        let name = ent.file_name().to_string_lossy().to_string();
        if !name.ends_with(".plan.json") {
            continue;
        }
        let Ok(bytes) = read_bounded_plan(&ent.path()) else { continue };
        if let Ok(p) = serde_json::from_slice::<ExecutionPlan>(&bytes) {
            out.push(p);
        }
    }
    out.sort_by(|a, b| b.created_ts_unix.cmp(&a.created_ts_unix).then_with(|| a.plan_id.cmp(&b.plan_id)));
    Ok(out)
}

pub fn show_plan(dir: &Path, plan_id: &str) -> Result<ExecutionPlan, String> {
    valid_id(plan_id)?;
    let p = dir.join("plans").join(format!("{plan_id}.plan.json"));
    let bytes = read_bounded_plan(&p)?;
    serde_json::from_slice(&bytes).map_err(|e| format!("ERR_FIRESTARTER_PLAN_PARSE: {e}"))
}
