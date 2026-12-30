use crate::error::{CowError, SpecialFileKind};
use std::ffi::{CString, OsStr};
use std::fs::{File, Metadata};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

/// Coarse filesystem timestamp safety margin (20 ms) covering Linux `CLOCK_REALTIME_COARSE`.
pub const RACY_MTIME_MARGIN_NS: i128 = 20_000_000;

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

/// Acquires an exclusive advisory `flock` on the lock file. Dropped on close.
pub struct PoolLock {
    _file: File,
}

impl PoolLock {
    pub fn acquire(lock_path: &Path) -> Result<Self, CowError> {
        let file = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(lock_path)
            .map_err(|e| CowError::io(lock_path, e))?;
        // SAFETY: `file.as_raw_fd()` is a valid open file descriptor.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
        if rc != 0 {
            return Err(CowError::io(lock_path, io::Error::last_os_error()));
        }
        Ok(Self { _file: file })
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

/// Relaxes directory permissions via fd-relative `openat(..., O_NOFOLLOW | O_DIRECTORY)` + `fchmod`.
pub fn fchmod_dir_fd(fd: &OwnedFd, mode: u32, ctx: &Path) -> Result<(), CowError> {
    // SAFETY: `fd` is an open directory descriptor.
    let rc = unsafe { libc::fchmod(fd.as_raw_fd(), mode as libc::mode_t) };
    if rc == 0 {
        Ok(())
    } else {
        Err(CowError::io(ctx, io::Error::last_os_error()))
    }
}
