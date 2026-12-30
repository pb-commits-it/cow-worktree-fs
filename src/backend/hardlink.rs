use crate::confinement::validate_symlink_target;
use crate::error::{CowError, SpecialFilePolicy};
use crate::merkle::manifest::META_DIR_NAME;
use crate::sys::{
    classify_special_mode, metadata_timestamps_ns, open_regular_nofollow, set_fd_mtime_ns,
};
use std::fs::{self, OpenOptions};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// Builds the immutable read-only (`0444`/`0555`) base snapshot from `src_root` into `base_dir`.
///
/// Regular files are copied into `base_dir` with `0444` (or `0555` if executable) and preserved
/// `mtime` so the user's live `src_root` stays writable and insulated from fork inodes.
pub fn build_readonly_base_snapshot(
    src_root: &Path,
    base_dir: &Path,
    policy: SpecialFilePolicy,
    max_depth: usize,
) -> Result<(), CowError> {
    if base_dir.exists() {
        crate::backend::remove_tree_safe(base_dir)?;
    }
    copy_into_readonly_base(src_root, base_dir, Path::new(""), policy, 0, max_depth)
}

fn copy_into_readonly_base(
    src_dir: &Path,
    dst_dir: &Path,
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
    fs::create_dir_all(dst_dir).map_err(|e| CowError::io(dst_dir, e))?;
    for entry_res in fs::read_dir(src_dir).map_err(|e| CowError::io(src_dir, e))? {
        let entry = entry_res.map_err(|e| CowError::io(src_dir, e))?;
        let name = entry.file_name();
        if depth == 0 && name == META_DIR_NAME {
            continue;
        }
        let src = src_dir.join(&name);
        let dst = dst_dir.join(&name);
        let rel = if rel_dir.as_os_str().is_empty() {
            PathBuf::from(&name)
        } else {
            rel_dir.join(&name)
        };
        let meta = fs::symlink_metadata(&src).map_err(|e| CowError::io(&src, e))?;
        let ftype = meta.file_type();
        if ftype.is_dir() {
            copy_into_readonly_base(&src, &dst, &rel, policy, depth + 1, max_depth)?;
        } else if ftype.is_file() {
            copy_single_readonly_file(&src, &dst, &meta)?;
        } else if ftype.is_symlink() {
            let target = fs::read_link(&src).map_err(|e| CowError::io(&src, e))?;
            validate_symlink_target(&rel, target.as_os_str().as_bytes())?;
            symlink(&target, &dst).map_err(|e| CowError::io(&dst, e))?;
        } else {
            match policy {
                SpecialFilePolicy::Reject => {
                    return Err(CowError::UnsupportedSpecialFile {
                        path: src,
                        kind: classify_special_mode(meta.mode()),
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
    let seed = dst_root
        .file_name()
        .map(|n| {
            n.as_bytes().iter().fold(0usize, |acc, &b| {
                acc.wrapping_mul(31).wrapping_add(b as usize)
            })
        })
        .unwrap_or(0);
    hardlink_dir_recursive(base_dir, dst_root, policy, 0, max_depth, seed)
}

fn hardlink_dir_recursive(
    src_dir: &Path,
    dst_dir: &Path,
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
    fs::create_dir_all(dst_dir).map_err(|e| CowError::io(dst_dir, e))?;
    let mut entries = Vec::new();
    for entry_res in fs::read_dir(src_dir).map_err(|e| CowError::io(src_dir, e))? {
        entries.push(entry_res.map_err(|e| CowError::io(src_dir, e))?);
    }
    if entries.len() > 1 {
        let rot = stagger_seed % entries.len();
        entries.rotate_left(rot);
    }
    for entry in entries {
        let name = entry.file_name();
        if depth == 0 && name == META_DIR_NAME {
            continue;
        }
        let src = src_dir.join(&name);
        let dst = dst_dir.join(&name);
        let ftype = entry.file_type().map_err(|e| CowError::io(&src, e))?;
        if ftype.is_dir() {
            hardlink_dir_recursive(&src, &dst, policy, depth + 1, max_depth, stagger_seed)?;
        } else if ftype.is_file() {
            fs::hard_link(&src, &dst).map_err(|e| CowError::io(&dst, e))?;
        } else if ftype.is_symlink() {
            let target = fs::read_link(&src).map_err(|e| CowError::io(&src, e))?;
            symlink(&target, &dst).map_err(|e| CowError::io(&dst, e))?;
        } else {
            let meta = fs::symlink_metadata(&src).map_err(|e| CowError::io(&src, e))?;
            match policy {
                SpecialFilePolicy::Reject => {
                    return Err(CowError::UnsupportedSpecialFile {
                        path: src,
                        kind: classify_special_mode(meta.mode()),
                    });
                }
                SpecialFilePolicy::Skip => {}
            }
        }
    }
    Ok(())
}
