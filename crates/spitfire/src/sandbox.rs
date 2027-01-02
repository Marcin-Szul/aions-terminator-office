// SPDX-License-Identifier: MIT

use crate::{sha256_hex, unix_now, valid_id, ChamberKind, GeneratedArtifact};
use serde::{Deserialize, Serialize};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const SANDBOX_TIMEOUT: Duration = Duration::from_secs(30);
const OUTPUT_CAP: usize = 64 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SpitfireManifest {
    pub id: String,
    pub chamber: ChamberKind,
    pub status: String,
    pub created_ts_unix: u64,
    pub source_sha256: String,
    pub artifact_sha256: String,
    pub spec_sha256: String,
    pub has_main: bool,
    pub tests_passed: usize,
    pub compile_exit_code: i32,
    pub test_exit_code: i32,
    pub duration_ms: u128,
    pub approval_token: String,
    #[serde(default)]
    pub extra_artifact_name: Option<String>,
    #[serde(default)]
    pub extra_artifact_sha256: Option<String>,
    #[serde(default)]
    pub reject_reason: Option<String>,
}

pub struct StateLock(#[allow(dead_code)] File);

pub fn lock_state(state_dir: &Path) -> Result<StateLock, String> {
    fs::create_dir_all(state_dir).map_err(|e| format!("ERR_MKDIR_STATE:{e}"))?;
    let f = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(state_dir.join(".spitfire.lock"))
        .map_err(|e| format!("ERR_OPEN_LOCK:{e}"))?;
    f.lock().map_err(|e| format!("ERR_FLOCK:{e}"))?;
    Ok(StateLock(f))
}

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

pub fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| "ERR_ATOMIC_NO_PARENT".to_string())?;
    fs::create_dir_all(parent).map_err(|e| format!("ERR_ATOMIC_MKDIR:{e}"))?;
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| "ERR_ATOMIC_BAD_NAME".to_string())?;

    let mut opened = None;
    for _ in 0..16 {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let candidate = parent.join(format!(".{fname}.tmp.{}.{seq}.{nanos}", std::process::id()));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&candidate)
        {
            Ok(f) => {
                opened = Some((candidate, f));
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("ERR_ATOMIC_OPEN:{e}")),
        }
    }
    let (tmp, mut f) = opened.ok_or_else(|| "ERR_ATOMIC_TMP_EXHAUSTED".to_string())?;

    let res = (|| -> Result<(), String> {
        f.set_permissions(fs::Permissions::from_mode(mode))
            .map_err(|e| format!("ERR_ATOMIC_CHMOD:{e}"))?;
        f.write_all(bytes).map_err(|e| format!("ERR_ATOMIC_WRITE:{e}"))?;
        f.sync_all().map_err(|e| format!("ERR_ATOMIC_SYNC:{e}"))?;
        drop(f);
        fs::rename(&tmp, path).map_err(|e| format!("ERR_ATOMIC_RENAME:{e}"))?;
        if let Ok(d) = File::open(parent) {
            let _ = d.sync_all();
        }
        Ok(())
    })();

    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

pub(crate) fn scan_code_boundary(rust_source: &str) -> Result<(), String> {
    let lower = rust_source.to_ascii_lowercase();
    let forbidden = [
        "unsafe {",
        "unsafe{",
        "std::process::command",
        "tokio::process",
        "std::net::",
        "tokio::net::",
        "std::fs::remove_",
        "asm!",
        "include_bytes!",
        "include_str!",
    ];
    for pat in forbidden {
        if lower.contains(pat) {
            return Err(format!("ERR_CODE_BOUNDARY:{pat}"));
        }
    }
    for tok in lower.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
        if tok == "unsafe" {
            return Err("ERR_CODE_BOUNDARY:unsafe".to_string());
        }
    }
    let compact: String = lower.chars().filter(|c| !c.is_whitespace()).collect();
    for pat in ["include!(", "option_env!(", "#[path"] {
        if compact.contains(pat) {
            return Err(format!("ERR_CODE_BOUNDARY:{pat}"));
        }
    }
    Ok(())
}

pub fn scan_anvil_purity(code: &str) -> Result<(), String> {
    if code.len() > 65_536 {
        return Err("ERR_ANVIL_SOURCE_TOO_LARGE".to_string());
    }
    let after_comment = if code.starts_with("// Generated via SPITFIRE (RUST_ANVIL)") {
        code.split_once('\n').map(|(_, rest)| rest).unwrap_or(code)
    } else {
        code
    };
    let body = after_comment
        .strip_prefix("#![forbid(unsafe_code)]\n")
        .unwrap_or(after_comment);
    if body.contains("#![") {
        return Err("ERR_ANVIL_INNER_ATTR_FORBIDDEN".to_string());
    }
    for tok in body.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
        if tok == "unsafe" || tok == "extern" {
            return Err(format!("ERR_ANVIL_TOKEN_FORBIDDEN:{tok}"));
        }
    }
    let compact: String = body
        .to_ascii_lowercase()
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    for pat in [
        "std::fs",
        "tokio::fs",
        "core::arch",
        "std::arch",
        "std::net",
        "tokio::net",
        "std::process",
        "tokio::process",
        "std::env",
        "std::os::",
        "openoptions",
        "command::new",
        "include!(",
        "include_str!(",
        "include_bytes!(",
        "option_env!(",
        "asm!(",
        "global_asm!(",
        "#[path",
        "#[link",
        "#[no_mangle",
        "#[export_name",
    ] {
        if compact.contains(pat) {
            return Err(format!("ERR_ANVIL_PURITY:{pat}"));
        }
    }
    if compact.contains("env!(") {
        for (idx, _) in compact.match_indices("env!(") {
            let prev = idx.checked_sub(1).and_then(|i| compact.as_bytes().get(i).copied());
            if !prev.is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_') {
                return Err("ERR_ANVIL_PURITY:env!(".to_string());
            }
        }
    }
    Ok(())
}

fn summarize_test_failure(t_out: &str, t_err: &str) -> String {
    let body = if let Some(pos) = t_out.find("failures:") {
        &t_out[pos..]
    } else if t_out.len() > 1600 {
        &t_out[t_out.len() - 1600..]
    } else {
        t_out
    };
    let mut combined = body.chars().take(1800).collect::<String>();
    if !t_err.trim().is_empty() {
        combined.push_str("\nSTDERR:\n");
        combined.push_str(&t_err.chars().take(600).collect::<String>());
    }
    combined.chars().take(2400).collect()
}

fn check_trusted_bwrap() -> Result<PathBuf, String> {
    let raw = Path::new("/usr/bin/bwrap");
    let real = fs::canonicalize(raw).map_err(|e| format!("ERR_BWRAP_MISSING:{e}"))?;
    let canon_usr_bin = fs::canonicalize("/usr/bin").unwrap_or_else(|_| PathBuf::from("/usr/bin"));
    let canon_bin = fs::canonicalize("/bin").unwrap_or_else(|_| PathBuf::from("/bin"));
    let in_trusted = real
        .parent()
        .is_some_and(|p| p == canon_usr_bin || p == canon_bin);
    if !in_trusted {
        return Err("ERR_BWRAP_UNTRUSTED_DIR".to_string());
    }
    let meta = fs::metadata(&real).map_err(|e| format!("ERR_BWRAP_META:{e}"))?;
    if !meta.is_file() || meta.uid() != 0 || (meta.mode() & 0o022) != 0 {
        return Err("ERR_BWRAP_UNTRUSTED_PERMS".to_string());
    }
    Ok(real)
}

fn discover_rustc_and_sysroot() -> Result<(PathBuf, PathBuf), String> {
    let candidate = if let Ok(p) = std::env::var("SPITFIRE_RUSTC")
        .or_else(|_| std::env::var("AIONS_SPITFIRE_RUSTC"))
    {
        let p = p.trim();
        if p.is_empty() {
            return Err("ERR_EMPTY_SPITFIRE_RUSTC".to_string());
        }
        PathBuf::from(p)
    } else if Path::new("/usr/bin/rustc").exists() {
        PathBuf::from("/usr/bin/rustc")
    } else if let Ok(cargo_home) = std::env::var("CARGO_HOME") {
        let p = PathBuf::from(cargo_home).join("bin/rustc");
        if p.exists() {
            p
        } else {
            return Err("ERR_RUSTC_NOT_FOUND".to_string());
        }
    } else if let Ok(home) = std::env::var("HOME") {
        let p = PathBuf::from(home).join(".cargo/bin/rustc");
        if p.exists() {
            p
        } else {
            return Err("ERR_RUSTC_NOT_FOUND".to_string());
        }
    } else {
        return Err("ERR_RUSTC_NOT_FOUND".to_string());
    };

    let real = fs::canonicalize(&candidate).map_err(|e| format!("ERR_RUSTC_CANON:{e}"))?;
    let meta = fs::metadata(&real).map_err(|e| format!("ERR_RUSTC_META:{e}"))?;
    if !meta.is_file() || (meta.mode() & 0o022) != 0 {
        return Err("ERR_RUSTC_UNTRUSTED_PERMS".to_string());
    }

    // Invoke `candidate` (not `real`) so rustup proxy symlinks preserve argv[0]="rustc".
    let (code, stdout, stderr) =
        run_with_timeout(&candidate, &["--print", "sysroot"], SANDBOX_TIMEOUT)?;
    if code != 0 {
        return Err(format!("ERR_RUSTC_SYSROOT:{stderr}"));
    }
    let sysroot = PathBuf::from(stdout.trim());
    let rustc_bin = sysroot.join("bin").join("rustc");
    if !rustc_bin.exists() {
        return Err(format!("ERR_SYSROOT_RUSTC_MISSING:{}", rustc_bin.display()));
    }
    Ok((sysroot, rustc_bin))
}

fn drain_pipe_capped<R: Read>(mut r: R) -> String {
    let mut kept = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match r.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if kept.len() < OUTPUT_CAP {
                    let take = (OUTPUT_CAP - kept.len()).min(n);
                    kept.extend_from_slice(&chunk[..take]);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    String::from_utf8_lossy(&kept).into_owned()
}

fn kill_process_group(pgid: u32) {
    if pgid == 0 {
        return;
    }
    let kill_bin = Path::new("/usr/bin/kill");
    let Ok(real) = fs::canonicalize(kill_bin) else {
        return;
    };
    let Ok(meta) = fs::metadata(&real) else {
        return;
    };
    if !meta.is_file() || meta.uid() != 0 || (meta.mode() & 0o022) != 0 {
        return;
    }
    let target = format!("-{pgid}");
    let _ = Command::new(&real)
        .args(["-s", "KILL", "--", &target])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

fn run_with_timeout(
    prog: &Path,
    args: &[&str],
    timeout: Duration,
) -> Result<(i32, String, String), String> {
    let mut cmd = Command::new(prog);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    let mut child = cmd.spawn().map_err(|e| format!("ERR_SPAWN:{e}"))?;
    let pgid = child.id();

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let (out_tx, out_rx) = mpsc::sync_channel::<String>(1);
    let (err_tx, err_rx) = mpsc::sync_channel::<String>(1);
    std::thread::spawn(move || {
        let s = stdout_pipe.map(drain_pipe_capped).unwrap_or_default();
        let _ = out_tx.send(s);
    });
    std::thread::spawn(move || {
        let s = stderr_pipe.map(drain_pipe_capped).unwrap_or_default();
        let _ = err_tx.send(s);
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    let _ = child.kill();
                    kill_process_group(pgid);
                    let _ = child.wait();
                    return Err("ERR_SANDBOX_TIMEOUT".to_string());
                }
                std::thread::sleep(Duration::from_millis(10).min(deadline - now));
            }
            Err(e) => {
                let _ = child.kill();
                kill_process_group(pgid);
                let _ = child.wait();
                return Err(format!("ERR_WAIT:{e}"));
            }
        }
    };

    let rem_out = deadline.saturating_duration_since(Instant::now());
    let out = match out_rx.recv_timeout(rem_out) {
        Ok(s) => s,
        Err(_) => {
            kill_process_group(pgid);
            return Err("ERR_SANDBOX_TIMEOUT".to_string());
        }
    };
    let rem_err = deadline.saturating_duration_since(Instant::now());
    let err = match err_rx.recv_timeout(rem_err) {
        Ok(s) => s,
        Err(_) => {
            kill_process_group(pgid);
            return Err("ERR_SANDBOX_TIMEOUT".to_string());
        }
    };
    Ok((status.code().unwrap_or(-1), out, err))
}

fn parse_test_counts(stdout: &str) -> (usize, usize) {
    let mut passed = 0usize;
    let mut failed = 0usize;
    for line in stdout.lines() {
        if line.contains("test result:") {
            let parts: Vec<&str> = line.split_whitespace().collect();
            for (i, w) in parts.iter().enumerate() {
                if *w == "passed;" && i > 0 {
                    passed += parts[i - 1].parse::<usize>().unwrap_or(0);
                }
                if *w == "failed;" && i > 0 {
                    failed += parts[i - 1].parse::<usize>().unwrap_or(0);
                }
            }
        }
    }
    (passed, failed)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxVerdict {
    pub tests_passed: usize,
    pub compile_exit_code: i32,
    pub test_exit_code: i32,
    pub duration_ms: u128,
    pub artifact_sha256: String,
    pub bin_bytes: Option<Vec<u8>>,
}

fn create_temp_work_dir(id: &str) -> Result<PathBuf, String> {
    let base = std::env::temp_dir();
    let mut builder = DirBuilder::new();
    builder.recursive(false).mode(0o700);
    for _ in 0..16 {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let candidate = base.join(format!(
            "spitfire-{id}-{}-{seq}-{nanos}",
            std::process::id()
        ));
        match builder.create(&candidate) {
            Ok(()) => return Ok(candidate),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("ERR_WORKDIR:{e}")),
        }
    }
    Err("ERR_WORKDIR_EXHAUSTED".to_string())
}

pub fn verify_artifact_in_bwrap(art: &GeneratedArtifact) -> Result<SandboxVerdict, String> {
    let start = Instant::now();
    valid_id(&art.id)?;
    scan_code_boundary(&art.rust_source)?;
    if let Some((crate_ident, ext_tests)) = &art.integration_tests {
        crate::valid_ident(crate_ident)?;
        scan_anvil_purity(&art.rust_source)?;
        scan_anvil_purity(ext_tests)?;
        scan_code_boundary(ext_tests)?;
    }
    let bwrap = check_trusted_bwrap()?;
    let (sysroot, rustc_bin) = discover_rustc_and_sysroot()?;

    let work_dir = create_temp_work_dir(&art.id)?;
    let src_file = work_dir.join("skill.rs");
    if let Err(e) = fs::write(&src_file, &art.rust_source) {
        let _ = fs::remove_dir_all(&work_dir);
        return Err(format!("ERR_WRITE_SRC:{e}"));
    }
    if let Some((_, ext_tests)) = &art.integration_tests {
        if let Err(e) = fs::write(work_dir.join("anvil_tests.rs"), ext_tests) {
            let _ = fs::remove_dir_all(&work_dir);
            return Err(format!("ERR_WRITE_TESTS:{e}"));
        }
    }

    let sysroot_str = sysroot.to_string_lossy().into_owned();
    let work_str = work_dir.to_string_lossy().into_owned();
    let rustc_str = rustc_bin.to_string_lossy().into_owned();

    let (compile_code, mut bin_bytes_opt, mut artifact_sha_opt) =
        if let Some((crate_ident, _)) = &art.integration_tests {
            let lib_args = [
                "--unshare-net",
                "--unshare-pid",
                "--new-session",
                "--die-with-parent",
                "--ro-bind",
                "/usr",
                "/usr",
                "--symlink",
                "usr/lib",
                "/lib",
                "--symlink",
                "usr/lib64",
                "/lib64",
                "--symlink",
                "usr/bin",
                "/bin",
                "--ro-bind",
                "/etc/ld.so.cache",
                "/etc/ld.so.cache",
                "--ro-bind-try",
                "/etc/alternatives",
                "/etc/alternatives",
                "--ro-bind",
                &sysroot_str,
                &sysroot_str,
                "--bind",
                &work_str,
                "/work",
                "--tmpfs",
                "/tmp",
                "--proc",
                "/proc",
                "--dev",
                "/dev",
                "--setenv",
                "PATH",
                "/usr/bin:/bin",
                "--setenv",
                "TMPDIR",
                "/tmp",
                &rustc_str,
                "--edition=2021",
                "--crate-type=rlib",
                "--crate-name",
                crate_ident.as_str(),
                "/work/skill.rs",
                "-o",
                "/work/libskill.rlib",
            ];
            let (lc, _lo, l_err) = match run_with_timeout(&bwrap, &lib_args, SANDBOX_TIMEOUT) {
                Ok(v) => v,
                Err(e) => {
                    let _ = fs::remove_dir_all(&work_dir);
                    return Err(e);
                }
            };
            if lc != 0 {
                let _ = fs::remove_dir_all(&work_dir);
                return Err(format!(
                    "ERR_RUSTC_LIB_COMPILE_FAILED:{}",
                    l_err.chars().take(2400).collect::<String>()
                ));
            }
            let extern_arg = format!("{crate_ident}=/work/libskill.rlib");
            let test_compile_args = [
                "--unshare-net",
                "--unshare-pid",
                "--new-session",
                "--die-with-parent",
                "--ro-bind",
                "/usr",
                "/usr",
                "--symlink",
                "usr/lib",
                "/lib",
                "--symlink",
                "usr/lib64",
                "/lib64",
                "--symlink",
                "usr/bin",
                "/bin",
                "--ro-bind",
                "/etc/ld.so.cache",
                "/etc/ld.so.cache",
                "--ro-bind-try",
                "/etc/alternatives",
                "/etc/alternatives",
                "--ro-bind",
                &sysroot_str,
                &sysroot_str,
                "--bind",
                &work_str,
                "/work",
                "--tmpfs",
                "/tmp",
                "--proc",
                "/proc",
                "--dev",
                "/dev",
                "--setenv",
                "PATH",
                "/usr/bin:/bin",
                "--setenv",
                "TMPDIR",
                "/tmp",
                &rustc_str,
                "--edition=2021",
                "--test",
                "/work/anvil_tests.rs",
                "--extern",
                extern_arg.as_str(),
                "-o",
                "/work/skill_test",
            ];
            let (tc, _to, t_err) = match run_with_timeout(&bwrap, &test_compile_args, SANDBOX_TIMEOUT) {
                Ok(v) => v,
                Err(e) => {
                    let _ = fs::remove_dir_all(&work_dir);
                    return Err(e);
                }
            };
            if tc != 0 {
                let _ = fs::remove_dir_all(&work_dir);
                return Err(format!(
                    "ERR_RUSTC_TEST_COMPILE_FAILED:{}",
                    t_err.chars().take(2400).collect::<String>()
                ));
            }
            let rlib_bytes = fs::read(work_dir.join("libskill.rlib"))
                .map_err(|e| format!("ERR_READ_RLIB:{e}"))?;
            (tc, None, Some(sha256_hex(&rlib_bytes)))
        } else {
            let compile_args = [
                "--unshare-net",
                "--unshare-pid",
                "--new-session",
                "--die-with-parent",
                "--ro-bind",
                "/usr",
                "/usr",
                "--symlink",
                "usr/lib",
                "/lib",
                "--symlink",
                "usr/lib64",
                "/lib64",
                "--symlink",
                "usr/bin",
                "/bin",
                "--ro-bind",
                "/etc/ld.so.cache",
                "/etc/ld.so.cache",
                "--ro-bind-try",
                "/etc/alternatives",
                "/etc/alternatives",
                "--ro-bind",
                &sysroot_str,
                &sysroot_str,
                "--bind",
                &work_str,
                "/work",
                "--tmpfs",
                "/tmp",
                "--proc",
                "/proc",
                "--dev",
                "/dev",
                "--setenv",
                "PATH",
                "/usr/bin:/bin",
                "--setenv",
                "TMPDIR",
                "/tmp",
                &rustc_str,
                "--edition=2021",
                "--test",
                "/work/skill.rs",
                "-o",
                "/work/skill_test",
            ];
            let (cc, _c_out, c_err) = match run_with_timeout(&bwrap, &compile_args, SANDBOX_TIMEOUT) {
                Ok(v) => v,
                Err(e) => {
                    let _ = fs::remove_dir_all(&work_dir);
                    return Err(e);
                }
            };
            if cc != 0 {
                let _ = fs::remove_dir_all(&work_dir);
                return Err(format!(
                    "ERR_RUSTC_TEST_COMPILE_FAILED:{}",
                    c_err.chars().take(400).collect::<String>()
                ));
            }
            (cc, None, None)
        };

    let test_args = [
        "--unshare-net",
        "--unshare-pid",
        "--new-session",
        "--die-with-parent",
        "--ro-bind",
        "/usr",
        "/usr",
        "--symlink",
        "usr/lib",
        "/lib",
        "--symlink",
        "usr/lib64",
        "/lib64",
        "--symlink",
        "usr/bin",
        "/bin",
        "--ro-bind",
        "/etc/ld.so.cache",
        "/etc/ld.so.cache",
        "--ro-bind-try",
        "/etc/alternatives",
        "/etc/alternatives",
        "--bind",
        &work_str,
        "/work",
        "--tmpfs",
        "/tmp",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--setenv",
        "PATH",
        "/usr/bin:/bin",
        "--setenv",
        "TMPDIR",
        "/tmp",
        "/work/skill_test",
        "--include-ignored",
        "--nocapture",
    ];
    let (test_code, t_out, t_err) = match run_with_timeout(&bwrap, &test_args, SANDBOX_TIMEOUT) {
        Ok(v) => v,
        Err(e) => {
            let _ = fs::remove_dir_all(&work_dir);
            return Err(e);
        }
    };
    let (passed, failed) = parse_test_counts(&t_out);
    if test_code != 0 || passed == 0 || failed > 0 {
        let _ = fs::remove_dir_all(&work_dir);
        return Err(format!(
            "ERR_SANDBOX_TESTS_FAILED:exit={test_code}:passed={passed}:failed={failed}:{}",
            summarize_test_failure(&t_out, &t_err)
        ));
    }

    let artifact_sha = if let Some(sha) = artifact_sha_opt.take() {
        sha
    } else if art.has_main {
        let bin_args = [
            "--unshare-net",
            "--unshare-pid",
            "--new-session",
            "--die-with-parent",
            "--ro-bind",
            "/usr",
            "/usr",
            "--symlink",
            "usr/lib",
            "/lib",
            "--symlink",
            "usr/lib64",
            "/lib64",
            "--symlink",
            "usr/bin",
            "/bin",
            "--ro-bind",
            "/etc/ld.so.cache",
            "/etc/ld.so.cache",
            "--ro-bind-try",
            "/etc/alternatives",
            "/etc/alternatives",
            "--ro-bind",
            &sysroot_str,
            &sysroot_str,
            "--bind",
            &work_str,
            "/work",
            "--tmpfs",
            "/tmp",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--setenv",
            "PATH",
            "/usr/bin:/bin",
            "--setenv",
            "TMPDIR",
            "/tmp",
            &rustc_str,
            "--edition=2021",
            "-O",
            "/work/skill.rs",
            "-o",
            "/work/skill_bin",
        ];
        let (b_code, _bo, b_err) = match run_with_timeout(&bwrap, &bin_args, SANDBOX_TIMEOUT) {
            Ok(v) => v,
            Err(e) => {
                let _ = fs::remove_dir_all(&work_dir);
                return Err(e);
            }
        };
        if b_code != 0 {
            let _ = fs::remove_dir_all(&work_dir);
            return Err(format!(
                "ERR_RUSTC_BIN_COMPILE_FAILED:{}",
                b_err.chars().take(400).collect::<String>()
            ));
        }
        let bytes = fs::read(work_dir.join("skill_bin")).map_err(|e| format!("ERR_READ_BIN:{e}"))?;
        let sha = sha256_hex(&bytes);
        bin_bytes_opt = Some(bytes);
        sha
    } else {
        let bytes = fs::read(work_dir.join("skill_test")).map_err(|e| format!("ERR_READ_TEST_BIN:{e}"))?;
        sha256_hex(&bytes)
    };

    let _ = fs::remove_dir_all(&work_dir);

    Ok(SandboxVerdict {
        tests_passed: passed,
        compile_exit_code: compile_code,
        test_exit_code: test_code,
        duration_ms: start.elapsed().as_millis(),
        artifact_sha256: artifact_sha,
        bin_bytes: bin_bytes_opt,
    })
}

pub fn validate_single_filename(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("ERR_EXTRA_ARTIFACT_NAME_EMPTY".to_string());
    }
    if name == "." || name == ".." {
        return Err(format!("ERR_EXTRA_ARTIFACT_NAME_INVALID:{name}"));
    }
    if name.contains('\0')
        || name.contains('/')
        || name.contains('\\')
        || name.chars().any(char::is_control)
    {
        return Err("ERR_EXTRA_ARTIFACT_NAME_INVALID".to_string());
    }
    let p = Path::new(name);
    if p.is_absolute() {
        return Err("ERR_EXTRA_ARTIFACT_NAME_ABSOLUTE".to_string());
    }
    let mut comps = p.components();
    match (comps.next(), comps.next()) {
        (Some(std::path::Component::Normal(_)), None) => Ok(()),
        _ => Err("ERR_EXTRA_ARTIFACT_NAME_INVALID".to_string()),
    }
}

pub fn fire_and_stage(
    state_dir: &Path,
    art: &GeneratedArtifact,
    spec_json: &str,
) -> Result<SpitfireManifest, String> {
    valid_id(&art.id)?;
    if let Some(name) = &art.extra_artifact_name {
        validate_single_filename(name)?;
    }
    let _lock = lock_state(state_dir)?;
    for sub in ["staged", "approved", "rejected"] {
        if state_dir
            .join(sub)
            .join(format!("{}.manifest.json", art.id))
            .exists()
        {
            return Err(format!("ERR_ID_ALREADY_DECIDED_OR_STAGED:{}", art.id));
        }
    }

    let verdict = verify_artifact_in_bwrap(art)?;
    let staged_dir = state_dir.join("staged");
    let source_sha = sha256_hex(art.rust_source.as_bytes());
    let spec_sha = sha256_hex(spec_json.as_bytes());
    let extra_sha = art
        .extra_artifact_content
        .as_ref()
        .map(|c| sha256_hex(c.as_bytes()));
    let approval_token = format!(
        "{}-{}",
        art.id,
        &sha256_hex(format!("{source_sha}:{}:{spec_sha}", verdict.artifact_sha256).as_bytes())[..12]
    );

    write_atomic(&staged_dir.join(format!("{}.rs", art.id)), art.rust_source.as_bytes(), 0o600)?;
    write_atomic(&staged_dir.join(format!("{}.spec.json", art.id)), spec_json.as_bytes(), 0o600)?;
    if let Some(bytes) = &verdict.bin_bytes {
        write_atomic(&staged_dir.join(format!("{}.bin", art.id)), bytes, 0o600)?;
    }
    if let (Some(name), Some(content)) = (&art.extra_artifact_name, &art.extra_artifact_content) {
        validate_single_filename(name)?;
        write_atomic(&staged_dir.join(name), content.as_bytes(), 0o600)?;
    }

    let manifest = SpitfireManifest {
        id: art.id.clone(),
        chamber: art.chamber,
        status: "STAGED_AWAITING_OWNER".to_string(),
        created_ts_unix: unix_now(),
        source_sha256: source_sha,
        artifact_sha256: verdict.artifact_sha256,
        spec_sha256: spec_sha,
        has_main: art.has_main,
        tests_passed: verdict.tests_passed,
        compile_exit_code: verdict.compile_exit_code,
        test_exit_code: verdict.test_exit_code,
        duration_ms: verdict.duration_ms,
        approval_token,
        extra_artifact_name: art.extra_artifact_name.clone(),
        extra_artifact_sha256: extra_sha,
        reject_reason: None,
    };
    let m_json = serde_json::to_string_pretty(&manifest).map_err(|e| e.to_string())? + "\n";
    write_atomic(
        &staged_dir.join(format!("{}.manifest.json", art.id)),
        m_json.as_bytes(),
        0o600,
    )?;

    Ok(manifest)
}

fn copy_verified(
    src: &Path,
    dst: &Path,
    expected_sha: &str,
    dst_mode: u32,
) -> Result<(), String> {
    match fs::read(src) {
        Ok(bytes) => {
            if sha256_hex(&bytes) != expected_sha {
                return Err(format!("ERR_SHA_MISMATCH:{}", src.display()));
            }
            write_atomic(dst, &bytes, dst_mode)
        }
        Err(_) => {
            let ok = fs::read(dst)
                .map(|b| sha256_hex(&b) == expected_sha)
                .unwrap_or(false);
            if !ok {
                return Err(format!("ERR_MISSING_STAGED_ARTIFACT:{}", src.display()));
            }
            Ok(())
        }
    }
}

pub fn approve_staged(
    state_dir: &Path,
    id: &str,
    token: &str,
) -> Result<SpitfireManifest, String> {
    valid_id(id)?;
    let _lock = lock_state(state_dir)?;
    let staged_dir = state_dir.join("staged");
    let approved_dir = state_dir.join("approved");
    let m_src = staged_dir.join(format!("{id}.manifest.json"));
    let m_text = fs::read_to_string(&m_src).map_err(|e| format!("ERR_STAGED_NOT_FOUND:{e}"))?;
    let mut manifest: SpitfireManifest =
        serde_json::from_str(&m_text).map_err(|e| format!("ERR_MANIFEST_PARSE:{e}"))?;
    if manifest.approval_token != token.trim() {
        return Err("ERR_APPROVAL_TOKEN_MISMATCH".to_string());
    }
    if let Some(name) = &manifest.extra_artifact_name {
        validate_single_filename(name)?;
    }

    copy_verified(
        &staged_dir.join(format!("{id}.rs")),
        &approved_dir.join(format!("{id}.rs")),
        &manifest.source_sha256,
        0o600,
    )?;
    copy_verified(
        &staged_dir.join(format!("{id}.spec.json")),
        &approved_dir.join(format!("{id}.spec.json")),
        &manifest.spec_sha256,
        0o600,
    )?;
    if manifest.has_main {
        copy_verified(
            &staged_dir.join(format!("{id}.bin")),
            &approved_dir.join(format!("{id}.bin")),
            &manifest.artifact_sha256,
            0o700,
        )?;
    }
    if let (Some(name), Some(sha)) = (&manifest.extra_artifact_name, &manifest.extra_artifact_sha256) {
        validate_single_filename(name)?;
        copy_verified(
            &staged_dir.join(name),
            &approved_dir.join(name),
            sha,
            0o600,
        )?;
    }

    manifest.status = "OWNER_APPROVED".to_string();
    let m_json = serde_json::to_string_pretty(&manifest).map_err(|e| e.to_string())? + "\n";
    write_atomic(
        &approved_dir.join(format!("{id}.manifest.json")),
        m_json.as_bytes(),
        0o600,
    )?;

    let _ = fs::remove_file(staged_dir.join(format!("{id}.rs")));
    let _ = fs::remove_file(staged_dir.join(format!("{id}.spec.json")));
    let _ = fs::remove_file(staged_dir.join(format!("{id}.bin")));
    if let Some(name) = &manifest.extra_artifact_name {
        validate_single_filename(name)?;
        let _ = fs::remove_file(staged_dir.join(name));
    }
    let _ = fs::remove_file(&m_src);

    Ok(manifest)
}

pub fn reject_staged(
    state_dir: &Path,
    id: &str,
    reason: &str,
) -> Result<SpitfireManifest, String> {
    valid_id(id)?;
    let _lock = lock_state(state_dir)?;
    let staged_dir = state_dir.join("staged");
    let rejected_dir = state_dir.join("rejected");
    let m_src = staged_dir.join(format!("{id}.manifest.json"));
    let m_text = fs::read_to_string(&m_src).map_err(|e| format!("ERR_STAGED_NOT_FOUND:{e}"))?;
    let mut manifest: SpitfireManifest =
        serde_json::from_str(&m_text).map_err(|e| format!("ERR_MANIFEST_PARSE:{e}"))?;
    if let Some(name) = &manifest.extra_artifact_name {
        validate_single_filename(name)?;
    }
    manifest.status = "REJECTED".to_string();
    manifest.reject_reason = Some(reason.trim().to_string());
    let m_json = serde_json::to_string_pretty(&manifest).map_err(|e| e.to_string())? + "\n";
    write_atomic(
        &rejected_dir.join(format!("{id}.manifest.json")),
        m_json.as_bytes(),
        0o600,
    )?;

    let _ = fs::remove_file(staged_dir.join(format!("{id}.rs")));
    let _ = fs::remove_file(staged_dir.join(format!("{id}.spec.json")));
    let _ = fs::remove_file(staged_dir.join(format!("{id}.bin")));
    if let Some(name) = &manifest.extra_artifact_name {
        validate_single_filename(name)?;
        let _ = fs::remove_file(staged_dir.join(name));
    }
    let _ = fs::remove_file(&m_src);

    Ok(manifest)
}

pub fn list_manifests(state_dir: &Path) -> Result<Vec<SpitfireManifest>, String> {
    let mut out = Vec::new();
    for sub in ["staged", "approved", "rejected"] {
        let dir = state_dir.join(sub);
        if !dir.exists() {
            continue;
        }
        let entries = fs::read_dir(&dir).map_err(|e| format!("ERR_READ_DIR:{e}"))?;
        for ent in entries.flatten() {
            let p = ent.path();
            if p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with(".manifest.json"))
            {
                if let Ok(txt) = fs::read_to_string(&p) {
                    if let Ok(m) = serde_json::from_str::<SpitfireManifest>(&txt) {
                        out.push(m);
                    }
                }
            }
        }
    }
    out.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(out)
}

pub fn load_manifest(state_dir: &Path, id: &str) -> Result<SpitfireManifest, String> {
    valid_id(id)?;
    for sub in ["staged", "approved", "rejected"] {
        let p = state_dir.join(sub).join(format!("{id}.manifest.json"));
        if p.exists() {
            let txt = fs::read_to_string(&p).map_err(|e| format!("ERR_READ_MANIFEST:{e}"))?;
            return serde_json::from_str(&txt).map_err(|e| format!("ERR_PARSE_MANIFEST:{e}"));
        }
    }
    Err(format!("ERR_MANIFEST_NOT_FOUND:{id}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{fire_spec_json, generate_from_spec};
    use std::sync::atomic::{AtomicUsize, Ordering};

    static SEQ: AtomicUsize = AtomicUsize::new(1);

    fn tmp_state(tag: &str) -> PathBuf {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let d = std::env::temp_dir().join(format!(
            "spitfire-test-{tag}-{}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn determinism_shuffled_json_keys_produce_identical_sha256() {
        let s1 = r#"{"id":"fsm_det","initial":"idle","terminal":["done"],"states":["idle","done"],"events":["go"],"transitions":[{"from":"idle","event":"go","to":"done"}]}"#;
        let s2 = r#"{"transitions":[{"to":"done","event":"go","from":"idle"}],"events":["go"],"states":["done","idle"],"terminal":["done"],"initial":"idle","id":"fsm_det"}"#;
        let a1 = generate_from_spec(ChamberKind::StateMachine, s1).unwrap();
        let a2 = generate_from_spec(ChamberKind::StateMachine, s2).unwrap();
        assert_eq!(sha256_hex(a1.rust_source.as_bytes()), sha256_hex(a2.rust_source.as_bytes()));
    }

    #[test]
    fn rejects_fsm_deadlock_and_template_slot_mismatch_and_unknown_chamber() {
        let bad_fsm = r#"{"id":"fsm_dead","initial":"idle","terminal":["done"],"states":["idle","stuck","done"],"events":["go","finish"],"transitions":[{"from":"idle","event":"go","to":"stuck"},{"from":"idle","event":"finish","to":"done"}]}"#;
        assert!(generate_from_spec(ChamberKind::StateMachine, bad_fsm)
            .unwrap_err()
            .contains("ERR_FSM_DEADLOCK"));

        let bad_tmpl = r#"{"id":"tmpl_bad","allow_roots":["/tmp"],"max_bytes":1024,"mode":{"kind":"template","template":"hi {{missing}}","slots":{"other":"x"}},"positive_samples":[{"name":"ok","input":"","expect_substr":"hi"}]}"#;
        assert!(generate_from_spec(ChamberKind::TemplateInspector, bad_tmpl)
            .unwrap_err()
            .contains("ERR_TEMPLATE_SLOT_MISMATCH"));

        let d = tmp_state("bad-chamber");
        assert!(fire_spec_json(&d, bad_fsm, Some("NOPE"), "state").unwrap_err().contains("ERR_UNKNOWN_CHAMBER"));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn e2e_all_four_chambers_in_bwrap_and_approve_reject_lifecycle() {
        let d = tmp_state("e2e");

        // 1. TEMPLATE_INSPECTOR
        let ti = r#"{"id":"ti_01","allow_roots":["/tmp"],"max_bytes":4096,"mode":{"kind":"template","template":"env={{env}}","slots":{"env":"prod"}},"positive_samples":[{"name":"default_env","input":"","expect_substr":"env=prod"}],"negative_samples":[{"name":"bad_slot","input":"bogus=1"}]}"#;
        let m1 = fire_spec_json(&d, ti, Some("TEMPLATE_INSPECTOR"), "").unwrap();
        assert_eq!(m1.status, "STAGED_AWAITING_OWNER");
        assert!(m1.has_main);
        assert!(m1.tests_passed >= 3);
        assert!(approve_staged(&d, "ti_01", "wrong-token").is_err());
        let app1 = approve_staged(&d, "ti_01", &m1.approval_token).unwrap();
        assert_eq!(app1.status, "OWNER_APPROVED");
        assert!(d.join("approved/ti_01.bin").exists());

        // 2. STATE_MACHINE
        let fsm = r#"{"id":"fsm_01","initial":"queued","terminal":["done","failed"],"states":["queued","running","done","failed"],"events":["start","finish","fail"],"transitions":[{"from":"queued","event":"start","to":"running"},{"from":"running","event":"finish","to":"done"},{"from":"running","event":"fail","to":"failed"}]}"#;
        let m2 = fire_spec_json(&d, fsm, Some("STATE_MACHINE"), "").unwrap();
        assert!(m2.tests_passed >= 1);
        let rej2 = reject_staged(&d, "fsm_01", "not needed").unwrap();
        assert_eq!(rej2.status, "REJECTED");

        // 3. DATA_CONTRACT
        let dc = r#"{"id":"dc_01","fields":{"acct":{"kind":"ascii_ident"},"amt":{"kind":"money_minor_i128","min":0,"max":1000000}},"totals":{"fee":{"kind":"rate_bps","field":"amt","bps":250}}}"#;
        let m3 = fire_spec_json(&d, dc, Some("DATA_CONTRACT"), "").unwrap();
        assert!(m3.tests_passed >= 1);

        // 4. OPENAPI_CHAMBERS
        let oa = r#"{"id":"oa_01","service_prefix":"asana","base_url":"https://app.asana.com/api/1.0","openapi":{"paths":{"/tasks":{"get":{"summary":"List tasks","parameters":[{"name":"project"}]},"post":{"summary":"Create task"}}}}}"#;
        let m4 = fire_spec_json(&d, oa, Some("OPENAPI_CHAMBERS"), "").unwrap();
        assert_eq!(m4.extra_artifact_name.as_deref(), Some("oa_01.chambers.json"));
        assert!(d.join("staged/oa_01.chambers.json").exists());

        let all = list_manifests(&d).unwrap();
        assert_eq!(all.len(), 4);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn pipe_drainer_handles_256kib_stdout_and_stderr_without_blocking_and_caps_output() {
        let py = Path::new("/usr/bin/python3");
        if !py.exists() {
            return;
        }
        let (code, out, err) = run_with_timeout(
            py,
            &[
                "-c",
                "import sys; sys.stdout.write('A'*262144); sys.stderr.write('B'*262144)",
            ],
            Duration::from_secs(10),
        )
        .unwrap();
        assert_eq!(code, 0);
        assert_eq!(out.len(), OUTPUT_CAP);
        assert_eq!(err.len(), OUTPUT_CAP);
    }

    #[test]
    fn write_atomic_enforces_create_new_initial_mode_concurrent_safety_and_error_cleanup() {
        let d = tmp_state("atomic");
        let f600 = d.join("secret.txt");
        write_atomic(&f600, b"hello", 0o600).unwrap();
        assert_eq!(fs::metadata(&f600).unwrap().mode() & 0o777, 0o600);

        let f700 = d.join("bin.sh");
        write_atomic(&f700, b"#!/bin/sh\n", 0o700).unwrap();
        assert_eq!(fs::metadata(&f700).unwrap().mode() & 0o777, 0o700);

        // Concurrent writers to same target must never collide on temp names
        let target = d.join("concurrent.txt");
        let mut handles = Vec::new();
        for i in 0..8 {
            let t = target.clone();
            handles.push(std::thread::spawn(move || {
                for j in 0..10 {
                    write_atomic(&t, format!("t{i}-{j}").as_bytes(), 0o600).unwrap();
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert!(target.exists());

        // Error cleanup: renaming over an existing directory fails (EISDIR) and cleans temp file
        let existing_dir = d.join("is_a_dir");
        fs::create_dir_all(&existing_dir).unwrap();
        assert!(write_atomic(&existing_dir, b"fail", 0o600).is_err());

        for ent in fs::read_dir(&d).unwrap().flatten() {
            let name = ent.file_name().to_string_lossy().into_owned();
            assert!(!name.contains(".tmp."), "leftover temp file: {name}");
        }
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn grandchild_holding_pipe_after_parent_exits_is_bounded_by_shared_deadline() {
        let py = Path::new("/usr/bin/python3");
        if !py.exists() {
            return;
        }
        let t0 = Instant::now();
        let res = run_with_timeout(
            py,
            &["-c", "import os, time\nif os.fork() == 0:\n    time.sleep(10)\n"],
            Duration::from_millis(250),
        );
        assert!(t0.elapsed() < Duration::from_secs(2), "exceeded shared deadline: {:?}", t0.elapsed());
        assert_eq!(res.unwrap_err(), "ERR_SANDBOX_TIMEOUT");
    }

    #[test]
    fn grandchild_holding_pipe_when_parent_times_out_is_bounded_by_shared_deadline() {
        let py = Path::new("/usr/bin/python3");
        if !py.exists() {
            return;
        }
        let t0 = Instant::now();
        let res = run_with_timeout(
            py,
            &["-c", "import os, time\nos.fork()\ntime.sleep(10)\n"],
            Duration::from_millis(250),
        );
        assert!(t0.elapsed() < Duration::from_secs(2), "exceeded shared deadline: {:?}", t0.elapsed());
        assert_eq!(res.unwrap_err(), "ERR_SANDBOX_TIMEOUT");
    }

    #[test]
    fn validate_single_filename_rejects_traversal_and_absolute_paths() {
        for bad in [
            "",
            ".",
            "..",
            "../escape.txt",
            "/tmp/escape.txt",
            "sub/escape.txt",
            "sub\\escape.txt",
            "escape\0.txt",
            "escape\n.txt",
            "escape\r.txt",
            "escape\x7f.txt",
        ] {
            assert!(
                validate_single_filename(bad).is_err(),
                "expected rejection for {bad:?}"
            );
        }
        assert!(validate_single_filename("oa_01.chambers.json").is_ok());
        assert!(validate_single_filename("artifact.txt").is_ok());
    }

    #[test]
    fn extra_artifact_traversal_is_rejected_without_writing_outside_state_dir() {
        let base = tmp_state("traversal-base");
        let state_dir = base.join("state");
        fs::create_dir_all(&state_dir).unwrap();
        let abs_escape = base.join("abs_escape.txt");
        let abs_escape_str = abs_escape.to_string_lossy().into_owned();
        let rel_escape = base.join("escape.txt");
        let rel_escape_in_state = state_dir.join("escape.txt");

        for bad_name in ["../escape.txt", "/tmp/escape.txt", abs_escape_str.as_str()] {
            let art = GeneratedArtifact {
                id: "trav_01".to_string(),
                chamber: ChamberKind::OpenapiChambers,
                rust_source: "fn main() {}\n".to_string(),
                has_main: true,
                extra_artifact_name: Some(bad_name.to_string()),
                extra_artifact_content: Some("pwned".to_string()),
                integration_tests: None,
            };
            assert!(
                fire_and_stage(&state_dir, &art, "{}").is_err(),
                "fire_and_stage must reject {bad_name:?}"
            );
            assert!(!state_dir.join("staged").exists());
            assert!(!rel_escape.exists());
            assert!(!rel_escape_in_state.exists());
            assert!(!abs_escape.exists());
        }

        // Tampered staged manifest must be rejected by approve_staged and reject_staged
        // without copying, removing, or writing outside state_dir.
        let staged_dir = state_dir.join("staged");
        fs::create_dir_all(&staged_dir).unwrap();
        let canary_rel = state_dir.join("escape.txt");
        fs::write(&canary_rel, b"canary-rel").unwrap();
        fs::write(&abs_escape, b"canary-abs").unwrap();

        for (id, bad_name) in [
            ("tamper_rel", "../escape.txt"),
            ("tamper_abs", abs_escape_str.as_str()),
            ("tamper_tmp", "/tmp/escape.txt"),
        ] {
            let src = b"fn main() {}\n";
            let spec = b"{}";
            let extra = b"canary-extra";
            fs::write(staged_dir.join(format!("{id}.rs")), src).unwrap();
            fs::write(staged_dir.join(format!("{id}.spec.json")), spec).unwrap();
            let manifest = SpitfireManifest {
                id: id.to_string(),
                chamber: ChamberKind::OpenapiChambers,
                status: "STAGED_AWAITING_OWNER".to_string(),
                created_ts_unix: 0,
                source_sha256: sha256_hex(src),
                artifact_sha256: sha256_hex(src),
                spec_sha256: sha256_hex(spec),
                has_main: false,
                tests_passed: 1,
                compile_exit_code: 0,
                test_exit_code: 0,
                duration_ms: 1,
                approval_token: "tok-ok".to_string(),
                extra_artifact_name: Some(bad_name.to_string()),
                extra_artifact_sha256: Some(sha256_hex(extra)),
                reject_reason: None,
            };
            let m_json = serde_json::to_string_pretty(&manifest).unwrap();
            fs::write(staged_dir.join(format!("{id}.manifest.json")), m_json).unwrap();

            assert!(approve_staged(&state_dir, id, "tok-ok").is_err());
            assert!(reject_staged(&state_dir, id, "bad").is_err());
            assert!(!state_dir.join("approved").join(format!("{id}.manifest.json")).exists());
            assert!(!state_dir.join("rejected").join(format!("{id}.manifest.json")).exists());
            assert_eq!(fs::read(&canary_rel).unwrap(), b"canary-rel");
            assert_eq!(fs::read(&abs_escape).unwrap(), b"canary-abs");
            assert!(!rel_escape.exists());
        }

        let _ = fs::remove_dir_all(&base);
    }
}
