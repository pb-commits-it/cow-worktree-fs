use crate::confinement::{open_regular_beneath, validate_relative_path, validate_symlink_target};
use crate::error::CowError;
use crate::merkle::merge3::MergePlan;
use crate::sys::{create_dir_0700, os_to_cstring, sync_dir_path};
use crate::EntryKind;
use serde::{Deserialize, Serialize};
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, BorrowedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum JournalState {
    Prepared,
    Applying,
    Committed,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct FileOpRecord {
    pub index: usize,
    pub rel_path: PathBuf,
    pub is_delete: bool,
    pub had_original: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct JournalRecord {
    pub tx_id: String,
    pub state: JournalState,
    #[serde(default)]
    pub pre_mkdir_deletes: Vec<FileOpRecord>,
    pub dirs_to_create: Vec<PathBuf>,
    pub file_ops: Vec<FileOpRecord>,
    pub dirs_to_delete: Vec<PathBuf>,
}

/// Validates target paths, stages files with BLAKE3 verification + mode preservation + `fsync`.
pub(crate) fn stage_transaction(
    root: &Path,
    meta_dir: &Path,
    tx_dir: &Path,
    tx_id: &str,
    plan: &MergePlan,
) -> Result<JournalRecord, CowError> {
    create_dir_0700(tx_dir)?;
    let stage_dir = tx_dir.join("stage");
    let backup_dir = tx_dir.join("backup");
    create_dir_0700(&stage_dir)?;
    create_dir_0700(&backup_dir)?;

    let mut next_idx = 0usize;
    let mut pre_mkdir_deletes = Vec::new();
    for del_path in &plan.pre_mkdir_deletes {
        validate_relative_path(del_path)?;
        reject_symlink_ancestors(root, del_path)?;
        let had_original = fs::symlink_metadata(root.join(del_path)).is_ok();
        pre_mkdir_deletes.push(FileOpRecord {
            index: next_idx,
            rel_path: del_path.clone(),
            is_delete: true,
            had_original,
        });
        next_idx += 1;
    }

    let mut dirs_to_create = Vec::new();
    for rel_dir in &plan.dirs_to_create {
        validate_relative_path(rel_dir)?;
        reject_symlink_ancestors(root, rel_dir)?;
        if fs::symlink_metadata(root.join(rel_dir)).is_err()
            || plan.pre_mkdir_deletes.contains(rel_dir)
        {
            dirs_to_create.push(rel_dir.clone());
        }
    }

    let mut file_ops = Vec::new();
    for upsert in &plan.upserts {
        validate_relative_path(&upsert.path)?;
        reject_symlink_ancestors(root, &upsert.path)?;
        let idx = next_idx;
        next_idx += 1;
        let stage_path = stage_dir.join(format!("op-{idx}"));
        let fork_dir = meta_dir.join("forks").join(upsert.source_fork.as_str());
        match &upsert.meta.kind {
            EntryKind::Regular { exec } => {
                let target_mode = if upsert.meta.mode != 0 {
                    upsert.meta.mode & 0o777
                } else if *exec {
                    0o755
                } else {
                    0o644
                };
                stage_regular_file(
                    &fork_dir,
                    &upsert.path,
                    &stage_path,
                    target_mode,
                    upsert.meta.blake3,
                )?;
            }
            EntryKind::Symlink { target } => {
                validate_symlink_target(&upsert.path, target.as_slice())?;
                let os_target = OsStr::from_bytes(target.as_slice());
                symlink(os_target, &stage_path).map_err(|e| CowError::io(&stage_path, e))?;
            }
            EntryKind::Dir => continue,
        }
        let had_original = fs::symlink_metadata(root.join(&upsert.path)).is_ok();
        file_ops.push(FileOpRecord {
            index: idx,
            rel_path: upsert.path.clone(),
            is_delete: false,
            had_original,
        });
    }

    for del_path in &plan.deletes {
        validate_relative_path(del_path)?;
        reject_symlink_ancestors(root, del_path)?;
        let had_original = fs::symlink_metadata(root.join(del_path)).is_ok();
        let idx = next_idx;
        next_idx += 1;
        file_ops.push(FileOpRecord {
            index: idx,
            rel_path: del_path.clone(),
            is_delete: true,
            had_original,
        });
    }

    let mut dirs_to_delete = Vec::new();
    for rel_dir in &plan.dirs_to_delete {
        validate_relative_path(rel_dir)?;
        reject_symlink_ancestors(root, rel_dir)?;
        dirs_to_delete.push(rel_dir.clone());
    }

    let record = JournalRecord {
        tx_id: tx_id.to_string(),
        state: JournalState::Prepared,
        pre_mkdir_deletes,
        dirs_to_create,
        file_ops,
        dirs_to_delete,
    };
    persist_journal(tx_dir, &record)?;
    sync_dir_path(&stage_dir)?;
    sync_dir_path(tx_dir)?;
    Ok(record)
}

fn stage_regular_file(
    fork_dir: &Path,
    rel: &Path,
    stage_path: &Path,
    mode: u32,
    expected_blake3: [u8; 32],
) -> Result<(), CowError> {
    let mut src = open_regular_beneath(fork_dir, rel)?;
    let mut dst = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(stage_path)
        .map_err(|e| CowError::io(stage_path, e))?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"file\0");
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = src.read(&mut buf).map_err(|e| CowError::io(rel, e))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        dst.write_all(&buf[..n])
            .map_err(|e| CowError::io(stage_path, e))?;
    }
    if *hasher.finalize().as_bytes() != expected_blake3 {
        return Err(CowError::CorruptedMetadata(format!(
            "staged file `{}` changed during merge preparation",
            rel.display()
        )));
    }
    dst.set_permissions(fs::Permissions::from_mode(mode & 0o777))
        .map_err(|e| CowError::io(stage_path, e))?;
    dst.sync_all().map_err(|e| CowError::io(stage_path, e))?;
    Ok(())
}

pub(crate) fn reject_symlink_ancestors(root: &Path, rel: &Path) -> Result<(), CowError> {
    let mut cur = root.to_path_buf();
    if let Some(parent) = rel.parent() {
        for comp in parent.components() {
            if let std::path::Component::Normal(name) = comp {
                cur.push(name);
                if let Ok(meta) = fs::symlink_metadata(&cur) {
                    if meta.file_type().is_symlink() {
                        return Err(CowError::ConfinementViolation {
                            path: rel.to_path_buf(),
                            reason: "symlinked ancestor inside workspace root".to_string(),
                        });
                    }
                }
            }
        }
    }
    Ok(())
}

pub(crate) fn persist_journal(tx_dir: &Path, record: &JournalRecord) -> Result<(), CowError> {
    let bytes = serde_json::to_vec_pretty(record)
        .map_err(|e| CowError::CorruptedMetadata(e.to_string()))?;
    let tmp = tx_dir.join("journal.json.tmp");
    let dst = tx_dir.join("journal.json");
    let mut f = File::create(&tmp).map_err(|e| CowError::io(&tmp, e))?;
    f.write_all(&bytes).map_err(|e| CowError::io(&tmp, e))?;
    f.sync_all().map_err(|e| CowError::io(&tmp, e))?;
    drop(f);
    let csrc = os_to_cstring(tmp.as_os_str(), &tmp)?;
    let cdst = os_to_cstring(dst.as_os_str(), &dst)?;
    // SAFETY: `csrc` and `cdst` are valid NUL-terminated paths inside `tx_dir`.
    let rc =
        unsafe { libc::renameat(libc::AT_FDCWD, csrc.as_ptr(), libc::AT_FDCWD, cdst.as_ptr()) };
    if rc != 0 {
        return Err(CowError::io(&dst, io::Error::last_os_error()));
    }
    sync_dir_path(tx_dir)
}

pub(crate) fn renameat_fd(
    old_dir: BorrowedFd<'_>,
    old_name: &OsStr,
    new_dir: BorrowedFd<'_>,
    new_name: &OsStr,
    ctx: &Path,
) -> Result<(), CowError> {
    let cold = os_to_cstring(old_name, ctx)?;
    let cnew = os_to_cstring(new_name, ctx)?;
    // SAFETY: `old_dir` and `new_dir` are valid open directory fds; names are NUL-terminated.
    let rc = unsafe {
        libc::renameat(
            old_dir.as_raw_fd(),
            cold.as_ptr(),
            new_dir.as_raw_fd(),
            cnew.as_ptr(),
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(CowError::io(ctx, io::Error::last_os_error()))
    }
}

pub(crate) fn unlinkat_fd(
    dir: BorrowedFd<'_>,
    name: &OsStr,
    flags: i32,
    ctx: &Path,
) -> Result<(), CowError> {
    let cname = os_to_cstring(name, ctx)?;
    // SAFETY: `dir` is an open directory fd and `cname` is a valid NUL-terminated filename.
    let rc = unsafe { libc::unlinkat(dir.as_raw_fd(), cname.as_ptr(), flags) };
    if rc == 0 {
        Ok(())
    } else {
        Err(CowError::io(ctx, io::Error::last_os_error()))
    }
}
