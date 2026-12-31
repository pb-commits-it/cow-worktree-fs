pub mod apfs;
pub mod ficlone;
pub mod hardlink;

use crate::confinement::{open_dir_at_fd, open_dir_root_nofollow, read_dir_fd_entries};
use crate::error::{CowError, SpecialFilePolicy};
use crate::sys::{fchmod_dir_fd, sync_dir_path};
use crate::CowStrategy;
use std::fs;
use std::io::Write;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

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
    let dir_fd = open_dir_root_nofollow(root)?;
    relax_dir_fd_recursive(dir_fd, root, 0)
}

fn relax_dir_fd_recursive(dir_fd: OwnedFd, ctx: &Path, depth: usize) -> Result<(), CowError> {
    if depth > 256 {
        return Ok(());
    }
    let _ = fchmod_dir_fd(&dir_fd, 0o700, ctx);
    let entries = read_dir_fd_entries(dir_fd.as_fd(), ctx)?;
    for name in entries {
        if let Ok(child_fd) = open_dir_at_fd(dir_fd.as_fd(), &name, ctx) {
            relax_dir_fd_recursive(child_fd, ctx, depth + 1)?;
        }
    }
    Ok(())
}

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
