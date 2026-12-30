pub mod apfs;
pub mod ficlone;
pub mod hardlink;

use crate::error::{CowError, SpecialFilePolicy};
use crate::sys::{fchmod_dir_fd, os_to_cstring, sync_dir_path};
use crate::CowStrategy;
use std::ffi::CStr;
use std::fs;
use std::io::Write;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

/// Probes the highest-performing native Copy-on-Write strategy supported in `probe_dir`.
pub fn probe_strategy(probe_dir: &Path) -> CowStrategy {
    #[cfg(target_os = "macos")]
    {
        if apfs::probe_apfs_clonefile(probe_dir) {
            return CowStrategy::ApfsClonefile;
        }
    }
    #[cfg(target_os = "linux")]
    {
        if ficlone::probe_ficlone(probe_dir) {
            return CowStrategy::LinuxFiclone;
        }
    }
    let _ = probe_dir;
    CowStrategy::HardlinkCow
}

/// Clones `src_root` into freshly created `dst_root` using `strategy`.
pub fn clone_workspace(
    strategy: CowStrategy,
    src_root: &Path,
    dst_root: &Path,
    policy: SpecialFilePolicy,
    max_depth: usize,
) -> Result<(), CowError> {
    fs::create_dir_all(dst_root).map_err(|e| CowError::io(dst_root, e))?;
    match strategy {
        CowStrategy::ApfsClonefile => {
            apfs::clone_apfs_workspace(src_root, dst_root, policy, max_depth)
        }
        CowStrategy::LinuxFiclone => {
            ficlone::clone_ficlone_workspace(src_root, dst_root, policy, max_depth)
        }
        CowStrategy::HardlinkCow => {
            hardlink::clone_hardlink_workspace(src_root, dst_root, policy, max_depth)
        }
    }
}

/// Removes a fork tree safely without following symlinks, using hardened `remove_dir_all`
/// with fd-relative `O_NOFOLLOW | O_DIRECTORY` + `fchmod` fallback for read-only directories.
pub fn remove_tree_safe(root: &Path) -> Result<(), CowError> {
    let meta = match fs::symlink_metadata(root) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(CowError::io(root, e)),
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return fs::remove_file(root).map_err(|e| CowError::io(root, e));
    }
    match fs::remove_dir_all(root) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            relax_readonly_dirs_fd(root)?;
            fs::remove_dir_all(root).map_err(|e2| CowError::io(root, e2))
        }
        Err(e) => Err(CowError::io(root, e)),
    }
}

fn relax_readonly_dirs_fd(root: &Path) -> Result<(), CowError> {
    let croot = os_to_cstring(root.as_os_str(), root)?;
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // SAFETY: `croot` is a valid NUL-terminated path.
    let raw = unsafe { libc::open(croot.as_ptr(), flags) };
    if raw < 0 {
        return Err(CowError::io(root, std::io::Error::last_os_error()));
    }
    // SAFETY: `raw` is a newly opened directory descriptor.
    let dir_fd = unsafe { OwnedFd::from_raw_fd(raw) };
    relax_dir_fd_recursive(dir_fd, root, 0)
}

fn relax_dir_fd_recursive(dir_fd: OwnedFd, ctx: &Path, depth: usize) -> Result<(), CowError> {
    if depth > 256 {
        return Ok(());
    }
    let _ = fchmod_dir_fd(&dir_fd, 0o700, ctx);
    // Duplicate fd because `fdopendir` takes ownership of the descriptor it receives.
    // SAFETY: `dir_fd` is a valid open directory fd.
    let dup_fd = unsafe { libc::fcntl(dir_fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
    if dup_fd < 0 {
        return Err(CowError::io(ctx, std::io::Error::last_os_error()));
    }
    // SAFETY: `dup_fd` is exclusively owned by `fdopendir` and closed by `closedir`.
    let dirp = unsafe { libc::fdopendir(dup_fd) };
    if dirp.is_null() {
        // SAFETY: `dup_fd` was not consumed on failure.
        unsafe { libc::close(dup_fd) };
        return Err(CowError::io(ctx, std::io::Error::last_os_error()));
    }
    let mut subdirs: Vec<std::ffi::CString> = Vec::new();
    loop {
        // SAFETY: `dirp` is a live `DIR*` handle from `fdopendir`.
        let ent = unsafe { libc::readdir(dirp) };
        if ent.is_null() {
            break;
        }
        // SAFETY: `d_name` is a NUL-terminated string inside `dirent`.
        let cname = unsafe { CStr::from_ptr((*ent).d_name.as_ptr()) };
        let bytes = cname.to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        if let Ok(owned) = std::ffi::CString::new(bytes) {
            subdirs.push(owned);
        }
    }
    // SAFETY: `dirp` was returned by `fdopendir` and is closed exactly once.
    unsafe { libc::closedir(dirp) };

    for cname in subdirs {
        let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        // SAFETY: `dir_fd` is open and `cname` is NUL-terminated; `O_NOFOLLOW | O_DIRECTORY` skips symlinks/files.
        let child_raw = unsafe { libc::openat(dir_fd.as_raw_fd(), cname.as_ptr(), flags) };
        if child_raw >= 0 {
            // SAFETY: `child_raw` is a newly opened directory descriptor.
            let child_fd = unsafe { OwnedFd::from_raw_fd(child_raw) };
            relax_dir_fd_recursive(child_fd, ctx, depth + 1)?;
        }
    }
    Ok(())
}

use std::sync::atomic::{AtomicU64, Ordering};

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Atomically writes `data` to `target` via sibling temp file + rename (safe copy-up on hardlinks).
pub fn write_file_cow(target: &Path, data: &[u8], exec: bool) -> Result<(), CowError> {
    let mode = if exec { 0o755 } else { 0o644 };
    write_file_cow_mode(target, data, mode, false)
}

/// Atomically writes `data` with explicit mode and optional `fsync` + parent dir `fsync` durability.
pub fn write_file_cow_mode(
    target: &Path,
    data: &[u8],
    mode: u32,
    durable: bool,
) -> Result<(), CowError> {
    let parent = target
        .parent()
        .ok_or_else(|| CowError::InvalidPath(target.to_path_buf()))?;
    fs::create_dir_all(parent).map_err(|e| CowError::io(parent, e))?;
    let fname = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let tmp_path = parent.join(format!(".{fname}.cowtmp.{pid}.{seq}"));
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&tmp_path)
        .map_err(|e| CowError::io(&tmp_path, e))?;
    file.write_all(data)
        .map_err(|e| CowError::io(&tmp_path, e))?;
    file.set_permissions(fs::Permissions::from_mode(mode & 0o777))
        .map_err(|e| CowError::io(&tmp_path, e))?;
    if durable {
        file.sync_all().map_err(|e| CowError::io(&tmp_path, e))?;
    }
    drop(file);
    fs::rename(&tmp_path, target).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        CowError::io(target, e)
    })?;
    if durable {
        sync_dir_path(parent)?;
    }
    Ok(())
}
