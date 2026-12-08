//! Linux syscall layer (zero-dependency FFI to libc, which is linked anyway).
//!
//! Design rules enforced here:
//!
//! * All interior filesystem operations are **descriptor-relative** (`openat`,
//!   `renameat`, `linkat`, `unlinkat`, `mkdirat`) — a directory fd is resolved once
//!   and held, so path-component swaps (including symlink swaps) performed after
//!   `SafeDir::open` cannot redirect the operations.
//! * Every file open uses `O_NOFOLLOW` (final-component symlink traversal is
//!   impossible) and `O_CLOEXEC`.
//! * Temporary file names are **unpredictable** (16 bytes from `/dev/urandom`) and
//!   created with `O_CREAT|O_EXCL|O_NOFOLLOW` — no guessing, no truncation of
//!   pre-planted entries.
//!
//! Non-Linux targets are rejected at compile time rather than shipping an untested
//! fallback: the hardening guarantees of this crate are Linux-specific.

#![cfg(target_os = "linux")]

use std::ffi::CString;
use std::io;
use std::os::raw::{c_char, c_int, c_uint, c_void};
use std::path::Path;

pub const AT_FDCWD: c_int = -100;
pub const AT_SYMLINK_NOFOLLOW: c_int = 0x100;

pub const O_RDONLY: c_int = 0o0;
pub const O_WRONLY: c_int = 0o1;
pub const O_RDWR: c_int = 0o2;
pub const O_CREAT: c_int = 0o100;
pub const O_EXCL: c_int = 0o200;
pub const O_DIRECTORY: c_int = 0o200_000;
pub const O_NOFOLLOW: c_int = 0o400_000;
pub const O_CLOEXEC: c_int = 0o2_000_000;

// errno values for Linux (generic ABIs: x86_64, aarch64, riscv64, loongarch).
pub const EINTR: i32 = 4;
pub const EAGAIN: i32 = 11;
pub const ENOENT: i32 = 2;
pub const EACCES: i32 = 13;
pub const EPERM: i32 = 1;
pub const EEXIST: i32 = 17;
pub const ENOTDIR: i32 = 20;
pub const EISDIR: i32 = 21;
pub const EINVAL: i32 = 22;
pub const ENAMETOOLONG: i32 = 36;
pub const EFBIG: i32 = 27;
pub const ENOSPC: i32 = 28;
pub const EIO: i32 = 5;
pub const ELOOP: i32 = 40;
pub const EDQUOT: i32 = 122;

const LOCK_EX: c_int = 2;
const LOCK_UN: c_int = 8;

extern "C" {
    fn open(path: *const c_char, flags: c_int, ...) -> c_int;
    fn openat(dirfd: c_int, pathname: *const c_char, flags: c_int, mode: c_uint) -> c_int;
    fn mkdirat(dirfd: c_int, pathname: *const c_char, mode: c_uint) -> c_int;
    fn renameat(
        olddirfd: c_int,
        oldpath: *const c_char,
        newdirfd: c_int,
        newpath: *const c_char,
    ) -> c_int;
    fn linkat(
        olddirfd: c_int,
        oldpath: *const c_char,
        newdirfd: c_int,
        newpath: *const c_char,
        flags: c_int,
    ) -> c_int;
    fn unlinkat(dirfd: c_int, pathname: *const c_char, flags: c_int) -> c_int;
    fn fsync(fd: c_int) -> c_int;
    fn close(fd: c_int) -> c_int;
    fn flock(fd: c_int, operation: c_int) -> c_int;
    fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
    fn write(fd: c_int, buf: *const c_void, count: usize) -> isize;
    fn fstat(fd: c_int, buf: *mut StatX86) -> c_int;
    fn fstatat(dirfd: c_int, pathname: *const c_char, buf: *mut StatX86, flags: c_int) -> c_int;
}

/// x86_64 / aarch64 Linux `struct stat` layout (we only read st_dev, st_ino
/// and st_mode; the full layout is declared so the kernel fills it correctly).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct StatX86 {
    st_dev: u64,
    st_ino: u64,
    st_nlink: u64,
    st_mode: u32,
    st_uid: u32,
    st_gid: u32,
    __pad0: u32,
    st_rdev: u64,
    st_size: i64,
    st_blksize: i64,
    st_blocks: i64,
    st_atime: i64,
    st_atime_nsec: i64,
    st_mtime: i64,
    st_mtime_nsec: i64,
    st_ctime: i64,
    st_ctime_nsec: i64,
    __unused: [i64; 3],
}

/// Identity (device, inode) of the open file behind `fd`.
pub fn identity_fd(fd: c_int) -> io::Result<(u64, u64)> {
    let mut st = zeroed_stat();
    let rc = unsafe { fstat(fd, &mut st) };
    if rc != 0 {
        return Err(last_error());
    }
    Ok((st.st_dev, st.st_ino))
}

/// Identity of the directory entry `name` (symlinks NOT followed).
pub fn identity_at_nofollow(dirfd: c_int, name: &str) -> io::Result<(u64, u64)> {
    let c = cstr(name)?;
    let mut st = zeroed_stat();
    let rc = unsafe { fstatat(dirfd, c.as_ptr(), &mut st, AT_SYMLINK_NOFOLLOW) };
    if rc != 0 {
        return Err(last_error());
    }
    Ok((st.st_dev, st.st_ino))
}

fn zeroed_stat() -> StatX86 {
    StatX86 {
        st_dev: 0,
        st_ino: 0,
        st_nlink: 0,
        st_mode: 0,
        st_uid: 0,
        st_gid: 0,
        __pad0: 0,
        st_rdev: 0,
        st_size: 0,
        st_blksize: 0,
        st_blocks: 0,
        st_atime: 0,
        st_atime_nsec: 0,
        st_mtime: 0,
        st_mtime_nsec: 0,
        st_ctime: 0,
        st_ctime_nsec: 0,
        __unused: [0; 3],
    }
}

/// Owned file descriptor; closed exactly once on drop.
#[derive(Debug)]
pub struct FdGuard(c_int);

impl FdGuard {
    pub fn raw(&self) -> c_int {
        self.0
    }
}

impl Drop for FdGuard {
    fn drop(&mut self) {
        // SAFETY: `self.0` is a fd we own from open/openat; close it exactly once.
        // close(2) is not retried on EINTR (POSIX leaves the fd in an undefined
        // state after EINTR on close; on Linux the fd is always released).
        unsafe { close(self.0) };
    }
}

pub fn cstr(s: &str) -> io::Result<CString> {
    CString::new(s).map_err(|_| io::Error::from_raw_os_error(EINVAL))
}

fn last_error() -> io::Error {
    io::Error::last_os_error()
}

/// Open a trusted base directory (follows symlinks in the configured base path —
/// the base path is trusted configuration; everything inside is hardened).
pub fn open_dir(path: &Path) -> io::Result<FdGuard> {
    let c = cstr(&path.to_string_lossy())?;
    let fd = unsafe { open(c.as_ptr(), O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0) };
    if fd < 0 {
        return Err(last_error());
    }
    Ok(FdGuard(fd))
}

/// 2026-12-01 Klaudia (T2000 P4-QC-003): like `open_dir`, but the final component must not be a symlink.
pub fn open_dir_nofollow(path: &Path) -> io::Result<FdGuard> {
    let c = cstr(&path.to_string_lossy())?;
    let fd = unsafe { open(c.as_ptr(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC, 0) };
    if fd < 0 {
        return Err(last_error());
    }
    Ok(FdGuard(fd))
}

/// openat with O_NOFOLLOW|O_CLOEXEC always forced on.
pub fn openat_nofollow(
    dirfd: c_int,
    name: &str,
    flags: c_int,
    mode: c_uint,
) -> io::Result<FdGuard> {
    let c = cstr(name)?;
    let fd = unsafe { openat(dirfd, c.as_ptr(), flags | O_NOFOLLOW | O_CLOEXEC, mode) };
    if fd < 0 {
        return Err(last_error());
    }
    Ok(FdGuard(fd))
}

pub fn mkdirat_wrap(dirfd: c_int, name: &str, mode: c_uint) -> io::Result<()> {
    let c = cstr(name)?;
    let rc = unsafe { mkdirat(dirfd, c.as_ptr(), mode) };
    if rc != 0 {
        return Err(last_error());
    }
    Ok(())
}

pub fn renameat_wrap(
    olddir: c_int,
    oldname: &str,
    newdir: c_int,
    newname: &str,
) -> io::Result<()> {
    let co = cstr(oldname)?;
    let cn = cstr(newname)?;
    let rc = unsafe { renameat(olddir, co.as_ptr(), newdir, cn.as_ptr()) };
    if rc != 0 {
        return Err(last_error());
    }
    Ok(())
}

/// Atomic create-new publish: hardlink `oldname` (in `olddir`) to `newname`
/// (in `newdir`). Fails with EEXIST if the destination exists — no replace.
pub fn linkat_wrap(
    olddir: c_int,
    oldname: &str,
    newdir: c_int,
    newname: &str,
) -> io::Result<()> {
    let co = cstr(oldname)?;
    let cn = cstr(newname)?;
    let rc = unsafe { linkat(olddir, co.as_ptr(), newdir, cn.as_ptr(), 0) };
    if rc != 0 {
        return Err(last_error());
    }
    Ok(())
}

/// Remove `name`.
///
/// POSIX `unlink` semantics never traverse the final component: if `name` is
/// a symlink, the symlink itself is removed, never its target — so flags=0
/// is the safe and portable form here. (gVisor rejects the redundant
/// AT_SYMLINK_NOFOLLOW flag on unlinkat with EINVAL; we do not use it.)
pub fn unlinkat_nofollow(dirfd: c_int, name: &str) -> io::Result<()> {
    let c = cstr(name)?;
    let rc = unsafe { unlinkat(dirfd, c.as_ptr(), 0) };
    if rc != 0 {
        return Err(last_error());
    }
    Ok(())
}

/// fsync with EINTR retry. Returns the raw errno on failure so callers can
/// distinguish EINVAL (unsupported) from I/O errors.
pub fn fsync_fd(fd: c_int) -> io::Result<()> {
    loop {
        let rc = unsafe { fsync(fd) };
        if rc == 0 {
            return Ok(());
        }
        let e = last_error();
        if e.raw_os_error() == Some(EINTR) {
            continue;
        }
        return Err(e);
    }
}

/// Write the whole buffer, handling partial writes and EINTR. Surfaces
/// ENOSPC/EFBIG/EDQUOT as ordinary errors — never silently truncates.
pub fn write_full(fd: c_int, mut data: &[u8]) -> io::Result<()> {
    while !data.is_empty() {
        let n = unsafe { write(fd, data.as_ptr() as *const c_void, data.len()) };
        if n < 0 {
            let e = last_error();
            if e.raw_os_error() == Some(EINTR) {
                continue;
            }
            return Err(e);
        }
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "write() returned 0",
            ));
        }
        let n = n as usize;
        data = &data[n..];
    }
    Ok(())
}

/// Read to end with a hard size cap; handles EINTR.
pub fn read_all(fd: c_int, max: usize) -> io::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(4096);
    let mut tmp = [0u8; 8192];
    loop {
        let n = unsafe { read(fd, tmp.as_mut_ptr() as *mut c_void, tmp.len()) };
        if n < 0 {
            let e = last_error();
            if e.raw_os_error() == Some(EINTR) {
                continue;
            }
            return Err(e);
        }
        if n == 0 {
            break;
        }
        let n = n as usize;
        if out.len() + n > max {
            return Err(io::Error::from_raw_os_error(EFBIG));
        }
        out.extend_from_slice(&tmp[..n]);
    }
    Ok(out)
}

pub fn flock_exclusive(fd: c_int) -> io::Result<()> {
    loop {
        let rc = unsafe { flock(fd, LOCK_EX) };
        if rc == 0 {
            return Ok(());
        }
        let e = last_error();
        if e.raw_os_error() == Some(EINTR) {
            continue;
        }
        return Err(e);
    }
}

pub fn flock_unlock(fd: c_int) -> io::Result<()> {
    let rc = unsafe { flock(fd, LOCK_UN) };
    if rc != 0 {
        return Err(last_error());
    }
    Ok(())
}

/// Cryptographically unpredictable bytes from the kernel (for temp names).
pub fn random_bytes(n: usize) -> io::Result<Vec<u8>> {
    use std::io::Read;
    let mut f = std::fs::File::open("/dev/urandom")?;
    let mut v = vec![0u8; n];
    f.read_exact(&mut v)?;
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_dir_and_read() {
        let dir = open_dir(Path::new("/tmp")).expect("open /tmp");
        assert!(dir.raw() >= 0);
    }

    #[test]
    fn random_bytes_are_distinct() {
        let a = random_bytes(16).unwrap();
        let b = random_bytes(16).unwrap();
        assert_eq!(a.len(), 16);
        assert_ne!(a, b);
    }

    #[test]
    fn openat_nofollow_rejects_symlink() {
        let dir = std::env::temp_dir().join(format!("arc-sys-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let link = dir.join("link");
        let target = dir.join("target");
        std::fs::write(&target, b"x").unwrap();
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let dfd = open_dir(&dir).unwrap();
        let r = openat_nofollow(dfd.raw(), "link", O_RDONLY, 0);
        assert!(r.is_err());
        assert_eq!(r.unwrap_err().raw_os_error(), Some(ELOOP));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
