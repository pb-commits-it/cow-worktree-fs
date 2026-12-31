#![allow(unsafe_code)]

use crate::error::{CowError, SpecialFileKind};
use std::cell::RefCell;
use std::collections::HashSet;
use std::ffi::{CString, OsStr};
use std::fs::{File, Metadata};
use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

/// Coarse filesystem timestamp safety margin (20 ms) covering Linux `CLOCK_REALTIME_COARSE`.
pub const RACY_MTIME_MARGIN_NS: i128 = 20_000_000;

thread_local! {
    static HELD_POOL_LOCKS: RefCell<HashSet<(u64, u64)>> = RefCell::new(HashSet::new());
}

/// Returns current wall-clock nanoseconds since UNIX epoch.
pub fn now_ns() -> i128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as i128)
        .unwrap_or(0)
}

/// Extracts `(mtime_ns, ctime_ns)` from Unix file metadata.
pub fn metadata_timestamps_ns(meta: &Metadata) -> (i128, i128) {
    let mtime = (meta.mtime() as i128) * 1_000_000_000 + (meta.mtime_nsec() as i128);
    let ctime = (meta.ctime() as i128) * 1_000_000_000 + (meta.ctime_nsec() as i128);
    (mtime, ctime)
}

/// Classifies a non-regular, non-dir, non-symlink file mode.
#[allow(clippy::unnecessary_cast)]
pub fn classify_special_mode(mode: u32) -> SpecialFileKind {
    match mode & (libc::S_IFMT as u32) {
        x if x == libc::S_IFIFO as u32 => SpecialFileKind::Fifo,
        x if x == libc::S_IFSOCK as u32 => SpecialFileKind::Socket,
        x if x == libc::S_IFBLK as u32 => SpecialFileKind::BlockDevice,
        x if x == libc::S_IFCHR as u32 => SpecialFileKind::CharDevice,
        _ => SpecialFileKind::Other,
    }
}

/// Converts an `OsStr` path or filename into a NUL-terminated `CString`.
pub fn os_to_cstring(s: &OsStr, ctx: &Path) -> Result<CString, CowError> {
    CString::new(s.as_bytes()).map_err(|_| CowError::InvalidPath(ctx.to_path_buf()))
}

/// Sets file `atime` and `mtime` on an open file descriptor via `futimens`.
pub fn set_fd_mtime_ns(file: &File, mtime_ns: i128) -> io::Result<()> {
    let sec = mtime_ns.div_euclid(1_000_000_000) as libc::time_t;
    let nsec = mtime_ns.rem_euclid(1_000_000_000) as libc::c_long;
    let ts = libc::timespec {
        tv_sec: sec,
        tv_nsec: nsec,
    };
    let times = [ts, ts];
    // SAFETY: `file.as_raw_fd()` is an open fd and `times` is a valid 2-element array.
    let rc = unsafe { libc::futimens(file.as_raw_fd(), times.as_ptr()) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Opens a regular file without following symlinks and without blocking on FIFOs.
#[allow(clippy::unnecessary_cast)]
pub fn open_regular_nofollow(path: &Path) -> Result<File, CowError> {
    let cpath = os_to_cstring(path.as_os_str(), path)?;
    let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
    // SAFETY: `cpath` is a valid NUL-terminated string.
    let fd = unsafe { libc::open(cpath.as_ptr(), flags) };
    if fd < 0 {
        return Err(CowError::io(path, io::Error::last_os_error()));
    }
    // SAFETY: `fd` is a newly opened descriptor owned exclusively here.
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    let file = File::from(owned);
    let meta = file.metadata().map_err(|e| CowError::io(path, e))?;
    let ftype = meta.mode() & (libc::S_IFMT as u32);
    if ftype != libc::S_IFREG as u32 {
        return Err(CowError::UnsupportedSpecialFile {
            path: path.to_path_buf(),
            kind: classify_special_mode(meta.mode()),
        });
    }
    Ok(file)
}

/// Advisory `flock`-backed workspace pool lock with per-thread re-entrancy protection.
///
/// Only public `WorkspacePool` entry points acquire `PoolLock`; internal `*_locked` helpers accept
/// a `&PoolLock` proof reference and never re-acquire. Any accidental nested acquisition on the
/// same thread returns `CowError::LockReentrant` immediately instead of self-deadlocking.
pub struct PoolLock {
    _file: File,
    key: (u64, u64),
}

impl PoolLock {
    /// Acquires an exclusive (`LOCK_EX`) advisory `flock` on `lock_path`.
    pub fn acquire_exclusive(lock_path: &Path) -> Result<Self, CowError> {
        Self::acquire_mode(lock_path, libc::LOCK_EX)
    }

    /// Acquires a shared (`LOCK_SH`) advisory `flock` on `lock_path`.
    pub fn acquire_shared(lock_path: &Path) -> Result<Self, CowError> {
        Self::acquire_mode(lock_path, libc::LOCK_SH)
    }

    /// Alias for `acquire_exclusive`.
    pub fn acquire(lock_path: &Path) -> Result<Self, CowError> {
        Self::acquire_exclusive(lock_path)
    }

    fn acquire_mode(lock_path: &Path, op: libc::c_int) -> Result<Self, CowError> {
        let file = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(lock_path)
            .map_err(|e| CowError::io(lock_path, e))?;
        let meta = file.metadata().map_err(|e| CowError::io(lock_path, e))?;
        let key = (meta.dev(), meta.ino());
        let already_held = HELD_POOL_LOCKS.with(|held| held.borrow().contains(&key));
        if already_held {
            return Err(CowError::LockReentrant(lock_path.to_path_buf()));
        }
        loop {
            // SAFETY: `file.as_raw_fd()` is a valid open file descriptor.
            let rc = unsafe { libc::flock(file.as_raw_fd(), op) };
            if rc == 0 {
                break;
            }
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(CowError::io(lock_path, err));
        }
        HELD_POOL_LOCKS.with(|held| {
            held.borrow_mut().insert(key);
        });
        Ok(Self { _file: file, key })
    }
}

impl Drop for PoolLock {
    fn drop(&mut self) {
        // Explicitly release the open-file-description flock before closing `_file` so a
        // concurrently `fork(2)`ed pre-`execve(2)` child in another thread cannot prolong the lock.
        loop {
            // SAFETY: `self._file.as_raw_fd()` is a valid open file descriptor owned by this guard.
            let rc = unsafe { libc::flock(self._file.as_raw_fd(), libc::LOCK_UN) };
            if rc == 0 || io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
                break;
            }
        }
        let key = self.key;
        let _ = HELD_POOL_LOCKS.try_with(|held| {
            held.borrow_mut().remove(&key);
        });
    }
}

/// Touches a marker file and returns its filesystem `ctime_ns` watermark.
pub fn probe_fs_ctime_ns(marker_path: &Path) -> Result<i128, CowError> {
    let file = File::create(marker_path).map_err(|e| CowError::io(marker_path, e))?;
    let meta = file.metadata().map_err(|e| CowError::io(marker_path, e))?;
    let (_, ctime_ns) = metadata_timestamps_ns(&meta);
    let _ = std::fs::remove_file(marker_path);
    Ok(ctime_ns)
}

/// Waits until the filesystem's coarse timestamp clock advances strictly past `watermark_ns`.
pub fn wait_past_fs_tick(marker_path: &Path, watermark_ns: i128) -> Result<(), CowError> {
    for _ in 0..20 {
        let cur = probe_fs_ctime_ns(marker_path)?;
        if cur > watermark_ns {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    Ok(())
}

/// Creates a directory (and missing parents) and restricts the leaf directory to mode `0700`.
pub fn create_dir_0700(path: &Path) -> Result<(), CowError> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir_all(path).map_err(|e| CowError::io(path, e))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
        .map_err(|e| CowError::io(path, e))
}

/// Calls `fsync(2)` on an already-opened directory file descriptor.
pub fn sync_dir_fd(fd: BorrowedFd<'_>, ctx: &Path) -> Result<(), CowError> {
    loop {
        // SAFETY: `fd` is a valid borrowed open directory descriptor.
        let rc = unsafe { libc::fsync(fd.as_raw_fd()) };
        if rc == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return Err(CowError::io(ctx, err));
    }
}

/// Opens a directory descriptor (`O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`) and calls `fsync`.
pub fn sync_dir_path(dir: &Path) -> Result<(), CowError> {
    let cdir = os_to_cstring(dir.as_os_str(), dir)?;
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // SAFETY: `cdir` is a valid NUL-terminated path string.
    let fd = unsafe { libc::open(cdir.as_ptr(), flags) };
    if fd < 0 {
        return Err(CowError::io(dir, io::Error::last_os_error()));
    }
    // SAFETY: `fd` is a newly opened descriptor owned exclusively here.
    let file = File::from(unsafe { OwnedFd::from_raw_fd(fd) });
    file.sync_all().map_err(|e| CowError::io(dir, e))
}

/// Sets file mode bits on an open descriptor via `fchmod`.
pub fn fchmod_dir_fd(fd: &OwnedFd, mode: u32, ctx: &Path) -> Result<(), CowError> {
    // SAFETY: `fd` is an open directory descriptor.
    let rc = unsafe { libc::fchmod(fd.as_raw_fd(), mode as libc::mode_t) };
    if rc == 0 {
        Ok(())
    } else {
        Err(CowError::io(ctx, io::Error::last_os_error()))
    }
}

/// Returns free filesystem bytes at `path` via `statvfs(2)`.
#[allow(clippy::unnecessary_cast)]
pub fn statvfs_free_bytes(path: &Path) -> u64 {
    let Ok(cpath) = os_to_cstring(path.as_os_str(), path) else {
        return 0;
    };
    // SAFETY: `libc::statvfs` is a plain C POD struct initialized before syscall write.
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: `cpath` is NUL-terminated and `st` is valid writable memory.
    let rc = unsafe { libc::statvfs(cpath.as_ptr(), &mut st) };
    if rc == 0 {
        (st.f_bfree as u64).saturating_mul(st.f_frsize as u64)
    } else {
        0
    }
}

/// Detects the filesystem type name hosting `path` via `statfs(2)`.
#[allow(clippy::unnecessary_cast)]
pub fn detect_fs_type(path: &Path) -> String {
    let Ok(cpath) = os_to_cstring(path.as_os_str(), path) else {
        return "unknown".to_string();
    };
    // SAFETY: `libc::statfs` is a plain C POD struct initialized before syscall write.
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: `cpath` is NUL-terminated and `st` is valid writable memory.
    let rc = unsafe { libc::statfs(cpath.as_ptr(), &mut st) };
    if rc != 0 {
        return "unknown".to_string();
    }
    #[cfg(target_os = "linux")]
    {
        match st.f_type as u64 {
            0x0000_ef53 => "ext4".to_string(),
            0x9123_683e => "btrfs".to_string(),
            0x5846_5342 => "xfs".to_string(),
            0x0102_1994 => "tmpfs".to_string(),
            0xca45_1a4e => "bcachefs".to_string(),
            other => format!("linux-0x{other:x}"),
        }
    }
    #[cfg(target_os = "macos")]
    {
        let bytes: Vec<u8> = st
            .f_fstypename
            .iter()
            .take_while(|&&c| c != 0)
            .map(|&c| c as u8)
            .collect();
        String::from_utf8_lossy(&bytes).into_owned()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        "unix".to_string()
    }
}

/// Per-fork advisory `flock` lease stored at `<meta_dir>/leases/<fork_id>.lock`.
///
/// Active `exec` sessions hold a shared lease (`LOCK_SH`); destructive mutators (`checkpoint_rollback`,
/// `checkpoint_drop`, `discard_batch`) attempt a non-blocking exclusive lease (`LOCK_EX | LOCK_NB`)
/// and fail closed with `CowError::ForkBusy` unless `--force` is specified. OS kernels release `flock`
/// leases automatically on process exit or crash.
pub struct ForkLease {
    _file: File,
}

impl ForkLease {
    fn open_lease_file(
        meta_dir: &Path,
        fork_id: &str,
    ) -> Result<(File, std::path::PathBuf), CowError> {
        let leases_dir = meta_dir.join("leases");
        create_dir_0700(&leases_dir)?;
        let path = leases_dir.join(format!("{fork_id}.lock"));
        let file = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&path)
            .map_err(|e| CowError::io(&path, e))?;
        Ok((file, path))
    }

    /// Acquires a shared (`LOCK_SH`) lease for the lifetime of an active `exec` session.
    pub fn acquire_shared_exec(meta_dir: &Path, fork_id: &str) -> Result<Self, CowError> {
        let (file, path) = Self::open_lease_file(meta_dir, fork_id)?;
        loop {
            // SAFETY: `file.as_raw_fd()` is a valid open file descriptor.
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_SH) };
            if rc == 0 {
                return Ok(Self { _file: file });
            }
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(CowError::io(path, err));
        }
    }

    /// Attempts a non-blocking shared (`LOCK_SH | LOCK_NB`) lease (used by `checkpoint_create`
    /// so an agent can checkpoint itself inside `cow-wt exec` while excluding exclusive mutators).
    pub fn try_acquire_shared(meta_dir: &Path, fork_id: &str) -> Result<Self, CowError> {
        let (file, path) = Self::open_lease_file(meta_dir, fork_id)?;
        loop {
            // SAFETY: `file.as_raw_fd()` is a valid open file descriptor.
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) };
            if rc == 0 {
                return Ok(Self { _file: file });
            }
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            if err.kind() == io::ErrorKind::WouldBlock {
                return Err(CowError::ForkBusy(fork_id.to_string()));
            }
            return Err(CowError::io(path, err));
        }
    }

    /// Attempts a non-blocking exclusive (`LOCK_EX | LOCK_NB`) idle lease, returning
    /// `CowError::ForkBusy` immediately if any `exec` or snapshot currently holds a lease.
    pub fn try_acquire_exclusive_idle(meta_dir: &Path, fork_id: &str) -> Result<Self, CowError> {
        let (file, path) = Self::open_lease_file(meta_dir, fork_id)?;
        loop {
            // SAFETY: `file.as_raw_fd()` is a valid open file descriptor.
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if rc == 0 {
                return Ok(Self { _file: file });
            }
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            if err.kind() == io::ErrorKind::WouldBlock {
                return Err(CowError::ForkBusy(fork_id.to_string()));
            }
            return Err(CowError::io(path, err));
        }
    }
}

impl Drop for ForkLease {
    fn drop(&mut self) {
        // Explicitly release the open-file-description flock before closing `_file` so a
        // concurrently `fork(2)`ed pre-`execve(2)` child in another thread cannot prolong the lease
        // and trigger a spurious `ForkBusy` on an immediate subsequent non-blocking acquisition.
        loop {
            // SAFETY: `self._file.as_raw_fd()` is a valid open file descriptor owned by this guard.
            let rc = unsafe { libc::flock(self._file.as_raw_fd(), libc::LOCK_UN) };
            if rc == 0 || io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
                break;
            }
        }
    }
}

/// Result of attempting Linux `renameat2(..., RENAME_EXCHANGE)`.
pub enum ExchangeResult {
    /// Atomically exchanged both entries with zero missing-directory window.
    Exchanged,
    /// Host OS or filesystem does not support `RENAME_EXCHANGE`; caller should fall back to 2-step rename.
    Unsupported,
}

/// Attempts an atomic directory exchange via `renameat2(dir_fd, a, dir_fd, b, RENAME_EXCHANGE)` on Linux.
pub fn renameat2_exchange(
    dir_fd: BorrowedFd<'_>,
    name_a: &OsStr,
    name_b: &OsStr,
    ctx: &Path,
) -> Result<ExchangeResult, CowError> {
    #[cfg(target_os = "linux")]
    {
        let ca = os_to_cstring(name_a, ctx)?;
        let cb = os_to_cstring(name_b, ctx)?;
        // SAFETY: `dir_fd` is an open directory fd and `ca`/`cb` are valid NUL-terminated names.
        let rc = unsafe {
            libc::renameat2(
                dir_fd.as_raw_fd(),
                ca.as_ptr(),
                dir_fd.as_raw_fd(),
                cb.as_ptr(),
                libc::RENAME_EXCHANGE,
            )
        };
        if rc == 0 {
            return Ok(ExchangeResult::Exchanged);
        }
        let err = io::Error::last_os_error();
        if matches!(
            err.raw_os_error(),
            Some(libc::ENOSYS) | Some(libc::EINVAL) | Some(libc::EOPNOTSUPP)
        ) {
            return Ok(ExchangeResult::Unsupported);
        }
        Err(CowError::io(ctx, err))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (dir_fd, name_a, name_b, ctx);
        Ok(ExchangeResult::Unsupported)
    }
}
