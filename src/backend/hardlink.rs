use crate::confinement::{
    fstat_fd, fstatat_nofollow_fd, linkat_beneath_fd, open_dir_at_fd, open_dir_or_create_at_fd,
    open_dir_root_nofollow, open_file_create_new_beneath_fd, open_file_read_at_fd,
    read_dir_fd_entries, readlinkat_fd, symlinkat_fd, validate_symlink_target,
};
use crate::error::{CowError, SpecialFilePolicy};
use crate::merkle::manifest::META_DIR_NAME;
use crate::sys::{
    classify_special_mode, metadata_timestamps_ns, open_regular_nofollow, set_fd_mtime_ns,
};
use std::fs::{self, OpenOptions};
use std::io;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// Builds the immutable read-only (`0444`/`0555`) base snapshot from `src_root` into `base_dir`.
///
/// Regular files are copied into `base_dir` with write bits stripped (`(mode & 0o555) | 0o400`)
/// and preserved `mtime` so the user's live `src_root` stays writable and insulated from fork inodes.
pub fn build_readonly_base_snapshot(
    src_root: &Path,
    base_dir: &Path,
    policy: SpecialFilePolicy,
    max_depth: usize,
) -> Result<(), CowError> {
    if base_dir.exists() {
        crate::backend::remove_tree_safe(base_dir)?;
    }
    fs::create_dir_all(base_dir).map_err(|e| CowError::io(base_dir, e))?;
    let src_fd = open_dir_root_nofollow(src_root)?;
    let dst_fd = open_dir_root_nofollow(base_dir)?;
    copy_into_readonly_base_fd(
        src_fd.as_fd(),
        dst_fd.as_fd(),
        Path::new(""),
        policy,
        0,
        max_depth,
    )
}

fn copy_into_readonly_base_fd(
    src_dir_fd: BorrowedFd<'_>,
    dst_dir_fd: BorrowedFd<'_>,
    rel_dir: &Path,
    policy: SpecialFilePolicy,
    depth: usize,
    max_depth: usize,
) -> Result<(), CowError> {
    if depth > max_depth {
        return Err(CowError::LimitExceeded(format!(
            "directory nesting depth exceeded {max_depth}"
        )));
    }
    let names = read_dir_fd_entries(src_dir_fd, rel_dir)?;
    for name in names {
        if depth == 0 && name == META_DIR_NAME {
            continue;
        }
        let rel = if rel_dir.as_os_str().is_empty() {
            PathBuf::from(&name)
        } else {
            rel_dir.join(&name)
        };
        let stat = fstatat_nofollow_fd(src_dir_fd, &name, &rel)?;
        if stat.is_dir() {
            let child_src = open_dir_at_fd(src_dir_fd, &name, &rel)?;
            let child_dst = open_dir_or_create_at_fd(dst_dir_fd, &name, 0o755, &rel)?;
            copy_into_readonly_base_fd(
                child_src.as_fd(),
                child_dst.as_fd(),
                &rel,
                policy,
                depth + 1,
                max_depth,
            )?;
        } else if stat.is_regular() {
            let mut src_file = open_file_read_at_fd(src_dir_fd, &name, &rel)?;
            let src_stat = fstat_fd(src_file.as_fd(), &rel)?;
            let mut dst_file = open_file_create_new_beneath_fd(dst_dir_fd, &name, 0o600, &rel)?;
            io::copy(&mut src_file, &mut dst_file).map_err(|e| CowError::io(&rel, e))?;
            set_fd_mtime_ns(&dst_file, src_stat.mtime_ns).map_err(|e| CowError::io(&rel, e))?;
            let ro_mode = (src_stat.mode & 0o555) | 0o400;
            dst_file
                .set_permissions(fs::Permissions::from_mode(ro_mode))
                .map_err(|e| CowError::io(&rel, e))?;
        } else if stat.is_symlink() {
            let target = readlinkat_fd(src_dir_fd, &name, &rel)?;
            validate_symlink_target(&rel, &target)?;
            symlinkat_fd(&target, dst_dir_fd, &name, &rel)?;
        } else {
            match policy {
                SpecialFilePolicy::Reject => {
                    return Err(CowError::UnsupportedSpecialFile {
                        path: rel,
                        kind: classify_special_mode(stat.mode),
                    });
                }
                SpecialFilePolicy::Skip => {}
            }
        }
    }
    Ok(())
}

/// Copies a single file into the read-only base snapshot, stripping only write bits (`mode & 0o555`)
/// so private files (e.g. `0600`) become `0400` rather than world-readable `0444`.
pub fn copy_single_readonly_file(
    src: &Path,
    dst: &Path,
    src_meta: &fs::Metadata,
) -> Result<(), CowError> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent).map_err(|e| CowError::io(parent, e))?;
    }
    if fs::symlink_metadata(dst).is_ok() {
        let _ = fs::remove_file(dst);
    }
    let mut src_file = open_regular_nofollow(src)?;
    let mut dst_file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(dst)
        .map_err(|e| CowError::io(dst, e))?;
    io::copy(&mut src_file, &mut dst_file).map_err(|e| CowError::io(dst, e))?;
    let (mtime_ns, _) = metadata_timestamps_ns(src_meta);
    set_fd_mtime_ns(&dst_file, mtime_ns).map_err(|e| CowError::io(dst, e))?;
    let ro_mode = (src_meta.mode() & 0o555) | 0o400;
    dst_file
        .set_permissions(fs::Permissions::from_mode(ro_mode))
        .map_err(|e| CowError::io(dst, e))?;
    Ok(())
}

/// Clones the read-only `base_dir` into `dst_root` as a hardlink farm with `0755` writable dirs.
pub fn clone_hardlink_workspace(
    base_dir: &Path,
    dst_root: &Path,
    policy: SpecialFilePolicy,
    max_depth: usize,
) -> Result<(), CowError> {
    fs::create_dir_all(dst_root).map_err(|e| CowError::io(dst_root, e))?;
    let seed = dst_root
        .file_name()
        .map(|n| {
            n.as_bytes().iter().fold(0usize, |acc, &b| {
                acc.wrapping_mul(31).wrapping_add(b as usize)
            })
        })
        .unwrap_or(0);
    let src_fd = open_dir_root_nofollow(base_dir)?;
    let dst_fd = open_dir_root_nofollow(dst_root)?;
    hardlink_dir_recursive_fd(
        src_fd.as_fd(),
        dst_fd.as_fd(),
        Path::new(""),
        policy,
        0,
        max_depth,
        seed,
    )
}

fn hardlink_dir_recursive_fd(
    src_dir_fd: BorrowedFd<'_>,
    dst_dir_fd: BorrowedFd<'_>,
    rel_dir: &Path,
    policy: SpecialFilePolicy,
    depth: usize,
    max_depth: usize,
    stagger_seed: usize,
) -> Result<(), CowError> {
    if depth > max_depth {
        return Err(CowError::LimitExceeded(format!(
            "directory nesting depth exceeded {max_depth}"
        )));
    }
    let mut entries = read_dir_fd_entries(src_dir_fd, rel_dir)?;
    if entries.len() > 1 {
        let rot = stagger_seed % entries.len();
        entries.rotate_left(rot);
    }
    for name in entries {
        if depth == 0 && name == META_DIR_NAME {
            continue;
        }
        let rel = if rel_dir.as_os_str().is_empty() {
            PathBuf::from(&name)
        } else {
            rel_dir.join(&name)
        };
        let stat = fstatat_nofollow_fd(src_dir_fd, &name, &rel)?;
        if stat.is_dir() {
            let child_src = open_dir_at_fd(src_dir_fd, &name, &rel)?;
            let child_dst = open_dir_or_create_at_fd(dst_dir_fd, &name, 0o755, &rel)?;
            hardlink_dir_recursive_fd(
                child_src.as_fd(),
                child_dst.as_fd(),
                &rel,
                policy,
                depth + 1,
                max_depth,
                stagger_seed,
            )?;
        } else if stat.is_regular() {
            linkat_beneath_fd(src_dir_fd, &name, dst_dir_fd, &name, &rel)?;
        } else if stat.is_symlink() {
            let target = readlinkat_fd(src_dir_fd, &name, &rel)?;
            symlinkat_fd(&target, dst_dir_fd, &name, &rel)?;
        } else {
            match policy {
                SpecialFilePolicy::Reject => {
                    return Err(CowError::UnsupportedSpecialFile {
                        path: rel,
                        kind: classify_special_mode(stat.mode),
                    });
                }
                SpecialFilePolicy::Skip => {}
            }
        }
    }
    Ok(())
}
