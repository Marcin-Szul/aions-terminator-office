
use sha2::{Digest, Sha256};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    format!("{:x}", h.finalize())
}

pub fn valid_id(s: &str) -> Result<(), String> {
    if s.len() < 2 || s.len() > 64 {
        return Err(format!("ERR_SMACK_INVALID_ID_LEN: '{s}'"));
    }
    if s.contains("..") || s.contains('/') || s.contains('\\') {
        return Err(format!("ERR_SMACK_INVALID_ID_PATH: '{s}'"));
    }
    let mut chars = s.chars();
    let first = chars
        .next()
        .ok_or_else(|| "ERR_SMACK_EMPTY_ID".to_string())?;
    if !first.is_ascii_lowercase() && !first.is_ascii_digit() {
        return Err(format!("ERR_SMACK_INVALID_ID_START: '{s}'"));
    }
    if !chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-') {
        return Err(format!("ERR_SMACK_INVALID_ID_CHAR: '{s}'"));
    }
    Ok(())
}

pub fn normalize_id(raw: &str) -> Result<String, String> {
    let norm = raw.trim().to_ascii_lowercase().replace(' ', "_");
    valid_id(&norm)?;
    Ok(norm)
}

pub fn ensure_private_dir(path: &Path) -> Result<PathBuf, String> {
    let mut cur = PathBuf::new();
    for comp in path.components() {
        cur.push(comp);
        if cur == Path::new("/") {
            continue;
        }
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(format!("ERR_SMACK_SYMLINK_DIR: {}", cur.display()));
                }
                if !meta.is_dir() {
                    return Err(format!("ERR_SMACK_NOT_A_DIR: {}", cur.display()));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let mut b = DirBuilder::new();
                b.mode(0o700);
                if let Err(ce) = b.create(&cur) {
                    if ce.kind() != std::io::ErrorKind::AlreadyExists {
                        return Err(format!("ERR_SMACK_MKDIR: {}: {ce}", cur.display()));
                    }
                }
                let meta = fs::symlink_metadata(&cur)
                    .map_err(|se| format!("ERR_SMACK_STAT: {}: {se}", cur.display()))?;
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(format!("ERR_SMACK_SYMLINK_DIR: {}", cur.display()));
                }
            }
            Err(e) => return Err(format!("ERR_SMACK_STAT: {}: {e}", cur.display())),
        }
    }
    fs::canonicalize(path).map_err(|e| format!("ERR_SMACK_CANON: {}: {e}", path.display()))
}

pub fn contained_file_no_symlink(root: &Path, candidate: &Path) -> Result<PathBuf, String> {
    let canon_root =
        fs::canonicalize(root).map_err(|e| format!("ERR_SMACK_ROOT_CANON: {}: {e}", root.display()))?;
    if let Some(parent) = candidate.parent() {
        let pmeta = fs::symlink_metadata(parent)
            .map_err(|e| format!("ERR_SMACK_PARENT_STAT: {}: {e}", parent.display()))?;
        if pmeta.file_type().is_symlink() {
            return Err(format!("ERR_SMACK_SYMLINK_PARENT: {}", parent.display()));
        }
    }
    let meta = fs::symlink_metadata(candidate)
        .map_err(|e| format!("ERR_SMACK_FILE_STAT: {}: {e}", candidate.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!("ERR_SMACK_SYMLINK_FILE: {}", candidate.display()));
    }
    if !meta.is_file() {
        return Err(format!("ERR_SMACK_NOT_A_FILE: {}", candidate.display()));
    }
    let canon_file = fs::canonicalize(candidate)
        .map_err(|e| format!("ERR_SMACK_FILE_CANON: {}: {e}", candidate.display()))?;
    if !canon_file.starts_with(&canon_root) {
        return Err(format!(
            "ERR_SMACK_PATH_ESCAPE: {} outside {}",
            canon_file.display(),
            canon_root.display()
        ));
    }
    Ok(canon_file)
}

pub fn atomic_write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("ERR_SMACK_NO_PARENT: {}", path.display()))?;
    ensure_private_dir(parent)?;
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!("ERR_SMACK_SYMLINK_TARGET: {}", path.display()));
        }
    }
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("smack");
    let tmp = parent.join(format!(".{name}.tmp.{pid}.{seq}"));
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| format!("ERR_SMACK_TMP_OPEN: {}: {e}", tmp.display()))?;
    if let Err(e) = f.write_all(bytes).and_then(|_| f.sync_all()) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("ERR_SMACK_TMP_WRITE: {}: {e}", tmp.display()));
    }
    drop(f);
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("ERR_SMACK_RENAME: {}: {e}", path.display()));
    }
    if let Ok(df) = File::open(parent) {
        let _ = df.sync_all();
    }
    Ok(())
}

pub fn read_os_random_32() -> Result<[u8; 32], String> {
    let mut f = File::open("/dev/urandom")
        .map_err(|e| format!("ERR_SMACK_URANDOM_OPEN: {e}"))?;
    let mut buf = [0u8; 32];
    f.read_exact(&mut buf)
        .map_err(|e| format!("ERR_SMACK_URANDOM_READ: {e}"))?;
    Ok(buf)
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub struct DirLock {
    _file: File,
}

impl DirLock {
    pub fn acquire(dir: &Path, timeout: Duration) -> Result<Self, String> {
        ensure_private_dir(dir)?;
        let lock_path = dir.join(".smack.lock");
        if let Ok(meta) = fs::symlink_metadata(&lock_path) {
            if meta.file_type().is_symlink() {
                return Err(format!("ERR_SMACK_LOCK_SYMLINK: {}", lock_path.display()));
            }
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .open(&lock_path)
            .map_err(|e| format!("ERR_SMACK_LOCK_OPEN: {}: {e}", lock_path.display()))?;
        let deadline = Instant::now() + timeout;

        loop {
            match file.try_lock() {
                Ok(()) => return Ok(Self { _file: file }),
                Err(std::fs::TryLockError::WouldBlock) => {
                    if Instant::now() >= deadline {
                        return Err(format!(
                            "ERR_SMACK_LOCK_TIMEOUT: {}",
                            lock_path.display()
                        ));
                    }
                    thread::sleep(Duration::from_millis(10));
                }
                Err(std::fs::TryLockError::Error(e)) => {
                    return Err(format!(
                        "ERR_SMACK_LOCK_FLOCK: {}: {e}",
                        lock_path.display()
                    ));
                }
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct CmdOut {
    pub status_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

pub fn run_cmd_bounded(
    prog: &Path,
    args: &[String],
    deadline: Instant,
    max_bytes: usize,
) -> Result<CmdOut, String> {
    if Instant::now() >= deadline {
        return Err("ERR_SMACK_CMD_TIMEOUT_BEFORE_START".to_string());
    }
    let mut child = Command::new(prog)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("ERR_SMACK_CMD_SPAWN: {}: {e}", prog.display()))?;

    let stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| "ERR_SMACK_CMD_NO_STDOUT".to_string())?;
    let stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| "ERR_SMACK_CMD_NO_STDERR".to_string())?;

    let (tx_out, rx_out) = mpsc::channel();
    let (tx_err, rx_err) = mpsc::channel();

    thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout_pipe.take(max_bytes as u64).read_to_end(&mut buf);
        let _ = tx_out.send(buf);
    });
    thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stderr_pipe.take(max_bytes as u64).read_to_end(&mut buf);
        let _ = tx_err.send(buf);
    });

    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("ERR_SMACK_CMD_TIMEOUT: {}", prog.display()));
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("ERR_SMACK_CMD_WAIT: {e}"));
            }
        }
    };

    let rem_out = deadline
        .checked_duration_since(Instant::now())
        .unwrap_or(Duration::from_millis(1));
    let stdout = rx_out
        .recv_timeout(rem_out)
        .map_err(|_| format!("ERR_SMACK_CMD_STDOUT_PIPE_TIMEOUT: {}", prog.display()))?;

    let rem_err = deadline
        .checked_duration_since(Instant::now())
        .unwrap_or(Duration::from_millis(1));
    let stderr = rx_err
        .recv_timeout(rem_err)
        .map_err(|_| format!("ERR_SMACK_CMD_STDERR_PIPE_TIMEOUT: {}", prog.display()))?;

    Ok(CmdOut {
        status_code: status.code().unwrap_or(-1),
        stdout,
        stderr,
    })
}
