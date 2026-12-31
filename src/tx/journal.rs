use crate::backend;
use crate::confinement::{
    fstatat_nofollow_fd, mkdir_p_beneath_fd, open_dir_at_fd, open_dir_beneath_fd,
    open_dir_root_nofollow, open_file_read_at_fd, read_dir_fd_entries, renameat_fd, unlinkat_fd,
    validate_relative_path,
};
use crate::error::CowError;
use crate::merkle::merge3::MergePlan;
use crate::sys::sync_dir_fd;
use crate::tx::stage::{
    persist_journal, stage_transaction, FileOpRecord, JournalRecord, JournalState,
};
use crate::{ForkId, MergeConflict};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::io::Read;
use std::os::fd::{AsFd, BorrowedFd};
use std::path::{Path, PathBuf};
use thiserror::Error;

/// Error returned by `WorkspacePool::merge_atomic`.
#[derive(Debug, Error)]
pub enum MergeError {
    #[error("merge failed with {} conflict(s)", .0.len())]
    Conflicts(Vec<MergeConflict>),

    #[error(transparent)]
    Backend(#[from] CowError),
}

/// Receipt emitted upon a committed atomic merge transaction.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeReceipt {
    pub tx_id: String,
    pub forks_merged: Vec<ForkId>,
    pub files_upserted: usize,
    pub files_deleted: usize,
    pub dirs_created: usize,
    pub dirs_deleted: usize,
    pub new_merkle_root: [u8; 32],
}

/// Fault injection mode for testing mid-apply rollback and crash recovery.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FaultMode {
    #[default]
    None,
    /// Return a simulated I/O error before applying operation `op_index` and roll back immediately.
    FailAtOp(usize),
    /// Abort mid-apply before operation `op_index` leaving `Applying` on disk for restart recovery.
    CrashAtOp(usize),
}

pub(crate) struct CommitOutcome {
    pub tx_dir: PathBuf,
    pub files_upserted: usize,
    pub files_deleted: usize,
    pub dirs_created: usize,
    pub dirs_deleted: usize,
}

/// Executes a conflict-free `MergePlan` atomically against `root` with write-ahead rollback.
///
/// Leaves `tx_dir` in `JournalState::Committed` until the caller finishes syncing `.cow-wt/base/`
/// and `state.json`, ensuring post-commit crashes still trigger recovery on reopen.
pub(crate) fn execute_atomic_plan(
    root: &Path,
    meta_dir: &Path,
    tx_id: &str,
    plan: &MergePlan,
    fault: FaultMode,
) -> Result<CommitOutcome, CowError> {
    let tx_dir = meta_dir.join("tx").join(tx_id);
    let mut record = stage_transaction(root, meta_dir, &tx_dir, tx_id, plan)?;

    record.state = JournalState::Applying;
    persist_journal(&tx_dir, &record)?;

    match apply_record(root, &tx_dir, &record, fault) {
        Ok(()) => {
            sync_touched_parents(root, &record)?;
            record.state = JournalState::Committed;
            persist_journal(&tx_dir, &record)?;
            let upserts = record.file_ops.iter().filter(|op| !op.is_delete).count();
            let deletes = record.file_ops.iter().filter(|op| op.is_delete).count()
                + record.pre_mkdir_deletes.len();
            Ok(CommitOutcome {
                tx_dir,
                files_upserted: upserts,
                files_deleted: deletes,
                dirs_created: record.dirs_to_create.len(),
                dirs_deleted: record.dirs_to_delete.len(),
            })
        }
        Err((err, true)) => Err(err),
        Err((err, false)) => {
            rollback_journal(root, &tx_dir, &record)?;
            backend::remove_tree_safe(&tx_dir)?;
            Err(CowError::TransactionRolledBack(err.to_string()))
        }
    }
}

fn apply_record(
    root: &Path,
    tx_dir: &Path,
    record: &JournalRecord,
    fault: FaultMode,
) -> Result<(), (CowError, bool)> {
    let root_fd = open_dir_root_nofollow(root).map_err(|e| (e, false))?;
    let stage_fd = open_dir_root_nofollow(&tx_dir.join("stage")).map_err(|e| (e, false))?;
    let backup_fd = open_dir_root_nofollow(&tx_dir.join("backup")).map_err(|e| (e, false))?;

    for op in &record.pre_mkdir_deletes {
        if op.had_original {
            let (parent_rel, leaf) = split_parent_leaf(&op.rel_path).map_err(|e| (e, false))?;
            let parent_fd =
                open_dir_beneath_fd(root_fd.as_fd(), parent_rel).map_err(|e| (e, false))?;
            if fstatat_nofollow_fd(parent_fd.as_fd(), leaf, &op.rel_path).is_ok() {
                let backup_name = OsString::from(format!("op-{}", op.index));
                renameat_fd(
                    parent_fd.as_fd(),
                    leaf,
                    backup_fd.as_fd(),
                    &backup_name,
                    &op.rel_path,
                )
                .map_err(|e| (e, false))?;
            }
        }
    }

    for rel_dir in &record.dirs_to_create {
        mkdir_p_beneath_fd(root_fd.as_fd(), rel_dir, 0o755).map_err(|e| (e, false))?;
    }

    for (step, op) in record.file_ops.iter().enumerate() {
        match fault {
            FaultMode::FailAtOp(k) if k == step => {
                return Err((
                    CowError::TransactionRolledBack(format!("injected failure at step {k}")),
                    false,
                ));
            }
            FaultMode::CrashAtOp(k) if k == step => {
                return Err((
                    CowError::TransactionRolledBack(format!("simulated crash at step {k}")),
                    true,
                ));
            }
            _ => {}
        }

        let (parent_rel, leaf) = split_parent_leaf(&op.rel_path).map_err(|e| (e, false))?;
        let parent_fd = open_dir_beneath_fd(root_fd.as_fd(), parent_rel).map_err(|e| (e, false))?;
        let op_name = OsString::from(format!("op-{}", op.index));

        if op.had_original && fstatat_nofollow_fd(parent_fd.as_fd(), leaf, &op.rel_path).is_ok() {
            renameat_fd(
                parent_fd.as_fd(),
                leaf,
                backup_fd.as_fd(),
                &op_name,
                &op.rel_path,
            )
            .map_err(|e| (e, false))?;
        }
        if !op.is_delete {
            renameat_fd(
                stage_fd.as_fd(),
                &op_name,
                parent_fd.as_fd(),
                leaf,
                &op.rel_path,
            )
            .map_err(|e| (e, false))?;
        }
    }

    for rel_dir in &record.dirs_to_delete {
        let (parent_rel, leaf) = split_parent_leaf(rel_dir).map_err(|e| (e, false))?;
        let parent_fd = open_dir_beneath_fd(root_fd.as_fd(), parent_rel).map_err(|e| (e, false))?;
        if let Ok(stat) = fstatat_nofollow_fd(parent_fd.as_fd(), leaf, rel_dir) {
            if stat.is_dir() {
                unlinkat_fd(parent_fd.as_fd(), leaf, libc::AT_REMOVEDIR, rel_dir)
                    .map_err(|e| (e, false))?;
            }
        }
    }
    Ok(())
}

/// Idempotently rolls back any partially applied transaction using held confined directory fds.
pub(crate) fn rollback_journal(
    root: &Path,
    tx_dir: &Path,
    record: &JournalRecord,
) -> Result<(), CowError> {
    validate_record_paths(record)?;
    let root_fd = open_dir_root_nofollow(root)?;
    let stage_fd = open_dir_root_nofollow(&tx_dir.join("stage"))?;
    let backup_fd = open_dir_root_nofollow(&tx_dir.join("backup"))?;

    for rel_dir in record.dirs_to_delete.iter().rev() {
        let _ = mkdir_p_beneath_fd(root_fd.as_fd(), rel_dir, 0o755)?;
    }

    for op in record.file_ops.iter().rev() {
        restore_file_op_fd(root_fd.as_fd(), stage_fd.as_fd(), backup_fd.as_fd(), op)?;
    }

    for rel_dir in record.dirs_to_create.iter().rev() {
        let (parent_rel, leaf) = split_parent_leaf(rel_dir)?;
        if let Ok(parent_fd) = open_dir_beneath_fd(root_fd.as_fd(), parent_rel) {
            if let Ok(stat) = fstatat_nofollow_fd(parent_fd.as_fd(), leaf, rel_dir) {
                if stat.is_dir() {
                    let _ = unlinkat_fd(parent_fd.as_fd(), leaf, libc::AT_REMOVEDIR, rel_dir);
                }
            }
        }
    }

    for op in record.pre_mkdir_deletes.iter().rev() {
        restore_file_op_fd(root_fd.as_fd(), stage_fd.as_fd(), backup_fd.as_fd(), op)?;
    }
    sync_touched_parents(root, record)
}

fn restore_file_op_fd(
    root_fd: BorrowedFd<'_>,
    stage_fd: BorrowedFd<'_>,
    backup_fd: BorrowedFd<'_>,
    op: &FileOpRecord,
) -> Result<(), CowError> {
    let op_name = OsString::from(format!("op-{}", op.index));
    let (parent_rel, leaf) = split_parent_leaf(&op.rel_path)?;

    let staged_exists = fstatat_nofollow_fd(stage_fd, &op_name, &op.rel_path).is_ok();
    if !op.is_delete && !staged_exists {
        if let Ok(parent_fd) = open_dir_beneath_fd(root_fd, parent_rel) {
            if fstatat_nofollow_fd(parent_fd.as_fd(), leaf, &op.rel_path).is_ok() {
                unlinkat_fd(parent_fd.as_fd(), leaf, 0, &op.rel_path)?;
            }
        }
    }
    if fstatat_nofollow_fd(backup_fd, &op_name, &op.rel_path).is_ok() {
        let parent_fd = if parent_rel.as_os_str().is_empty() {
            open_dir_beneath_fd(root_fd, parent_rel)?
        } else {
            mkdir_p_beneath_fd(root_fd, parent_rel, 0o755)?
        };
        renameat_fd(backup_fd, &op_name, parent_fd.as_fd(), leaf, &op.rel_path)?;
    }
    Ok(())
}

/// Recovers any incomplete transactions found under `.cow-wt/tx/` on pool open,
/// validating all paths stored in `journal.json` before touching disk.
pub(crate) fn recover_pending_transactions(root: &Path, meta_dir: &Path) -> Result<bool, CowError> {
    let tx_root = meta_dir.join("tx");
    let tx_root_fd = match open_dir_root_nofollow(&tx_root) {
        Ok(fd) => fd,
        Err(CowError::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound => {
            return Ok(false);
        }
        Err(e) => return Err(e),
    };
    let mut recovered_committed = false;
    let names = read_dir_fd_entries(tx_root_fd.as_fd(), &tx_root)?;
    for name in names {
        let tx_dir = tx_root.join(&name);
        let stat = match fstatat_nofollow_fd(tx_root_fd.as_fd(), &name, &tx_dir) {
            Ok(s) => s,
            Err(CowError::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound => {
                continue;
            }
            Err(e) => return Err(e),
        };
        if !stat.is_dir() {
            continue;
        }
        let tx_dir_fd = open_dir_at_fd(tx_root_fd.as_fd(), &name, &tx_dir)?;
        let jpath = tx_dir.join("journal.json");
        let j_exists =
            match fstatat_nofollow_fd(tx_dir_fd.as_fd(), OsStr::new("journal.json"), &jpath) {
                Ok(s) if s.is_regular() => true,
                Ok(_) => {
                    return Err(CowError::ConfinementViolation {
                        path: jpath,
                        reason: "journal.json is not a regular file".to_string(),
                    });
                }
                Err(CowError::Io { source, .. })
                    if source.kind() == std::io::ErrorKind::NotFound =>
                {
                    false
                }
                Err(e) => return Err(e),
            };
        if !j_exists {
            backend::remove_tree_safe(&tx_dir)?;
            continue;
        }
        let mut jf = open_file_read_at_fd(tx_dir_fd.as_fd(), OsStr::new("journal.json"), &jpath)?;
        let mut raw = Vec::new();
        jf.read_to_end(&mut raw)
            .map_err(|e| CowError::io(&jpath, e))?;
        let record: JournalRecord = serde_json::from_slice(&raw)
            .map_err(|e| CowError::CorruptedMetadata(format!("{}: {e}", jpath.display())))?;
        validate_record_paths(&record)?;
        match record.state {
            JournalState::Prepared => backend::remove_tree_safe(&tx_dir)?,
            JournalState::Applying => {
                rollback_journal(root, &tx_dir, &record)?;
                backend::remove_tree_safe(&tx_dir)?;
            }
            JournalState::Committed => {
                recovered_committed = true;
                backend::remove_tree_safe(&tx_dir)?;
            }
        }
    }
    Ok(recovered_committed)
}

fn validate_record_paths(record: &JournalRecord) -> Result<(), CowError> {
    for p in &record.dirs_to_create {
        validate_relative_path(p)?;
    }
    for p in &record.dirs_to_delete {
        validate_relative_path(p)?;
    }
    for op in &record.pre_mkdir_deletes {
        validate_relative_path(&op.rel_path)?;
    }
    for op in &record.file_ops {
        validate_relative_path(&op.rel_path)?;
    }
    Ok(())
}

fn split_parent_leaf(rel: &Path) -> Result<(&Path, &OsStr), CowError> {
    let leaf = rel
        .file_name()
        .ok_or_else(|| CowError::InvalidPath(rel.to_path_buf()))?;
    let parent = rel.parent().unwrap_or_else(|| Path::new(""));
    Ok((parent, leaf))
}

fn sync_touched_parents(root: &Path, record: &JournalRecord) -> Result<(), CowError> {
    let root_fd = open_dir_root_nofollow(root)?;
    let mut rel_parents: BTreeSet<PathBuf> = BTreeSet::new();
    for op in record
        .file_ops
        .iter()
        .chain(record.pre_mkdir_deletes.iter())
    {
        let parent = op.rel_path.parent().unwrap_or_else(|| Path::new(""));
        rel_parents.insert(parent.to_path_buf());
    }
    for rel_dir in record
        .dirs_to_create
        .iter()
        .chain(record.dirs_to_delete.iter())
    {
        let parent = rel_dir.parent().unwrap_or_else(|| Path::new(""));
        rel_parents.insert(parent.to_path_buf());
    }
    for rel_parent in rel_parents {
        match open_dir_beneath_fd(root_fd.as_fd(), &rel_parent) {
            Ok(dir_fd) => sync_dir_fd(dir_fd.as_fd(), &rel_parent)?,
            Err(CowError::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}
