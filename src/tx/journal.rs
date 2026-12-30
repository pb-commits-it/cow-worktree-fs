use crate::backend;
use crate::confinement::{open_dir_beneath_fd, open_dir_root, validate_relative_path};
use crate::error::CowError;
use crate::merkle::merge3::MergePlan;
use crate::sys::sync_dir_path;
use crate::tx::stage::{
    persist_journal, renameat_fd, stage_transaction, unlinkat_fd, FileOpRecord, JournalRecord,
    JournalState,
};
use crate::{ForkId, MergeConflict};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs;
use std::os::fd::AsFd;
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
    let root_fd = open_dir_root(root).map_err(|e| (e, false))?;
    let stage_fd = open_dir_root(&tx_dir.join("stage")).map_err(|e| (e, false))?;
    let backup_fd = open_dir_root(&tx_dir.join("backup")).map_err(|e| (e, false))?;

    for op in &record.pre_mkdir_deletes {
        if op.had_original && fs::symlink_metadata(root.join(&op.rel_path)).is_ok() {
            let (parent_rel, leaf) = split_parent_leaf(&op.rel_path).map_err(|e| (e, false))?;
            let parent_fd =
                open_dir_beneath_fd(root_fd.as_fd(), parent_rel).map_err(|e| (e, false))?;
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

    for rel_dir in &record.dirs_to_create {
        let abs = root.join(rel_dir);
        fs::create_dir_all(&abs).map_err(|e| (CowError::io(&abs, e), false))?;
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

        if op.had_original && fs::symlink_metadata(root.join(&op.rel_path)).is_ok() {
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
        if root.join(rel_dir).is_dir() {
            unlinkat_fd(parent_fd.as_fd(), leaf, libc::AT_REMOVEDIR, rel_dir)
                .map_err(|e| (e, false))?;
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
    let root_fd = open_dir_root(root)?;
    let stage_dir = tx_dir.join("stage");
    let backup_dir = tx_dir.join("backup");
    let backup_fd = open_dir_root(&backup_dir)?;

    for rel_dir in record.dirs_to_delete.iter().rev() {
        let abs = root.join(rel_dir);
        if !abs.exists() {
            fs::create_dir_all(&abs).map_err(|e| CowError::io(&abs, e))?;
        }
    }

    for op in record.file_ops.iter().rev() {
        restore_file_op(root, &root_fd, &stage_dir, &backup_dir, &backup_fd, op)?;
    }

    for rel_dir in record.dirs_to_create.iter().rev() {
        let abs = root.join(rel_dir);
        if abs.is_dir() {
            let _ = fs::remove_dir(&abs);
        }
    }

    for op in record.pre_mkdir_deletes.iter().rev() {
        restore_file_op(root, &root_fd, &stage_dir, &backup_dir, &backup_fd, op)?;
    }
    sync_touched_parents(root, record)
}

fn restore_file_op(
    root: &Path,
    root_fd: &std::os::fd::OwnedFd,
    stage_dir: &Path,
    backup_dir: &Path,
    backup_fd: &std::os::fd::OwnedFd,
    op: &FileOpRecord,
) -> Result<(), CowError> {
    let target = root.join(&op.rel_path);
    let op_name = OsString::from(format!("op-{}", op.index));
    let backup = backup_dir.join(&op_name);
    let staged = stage_dir.join(&op_name);
    let (parent_rel, leaf) = split_parent_leaf(&op.rel_path)?;

    if !op.is_delete
        && fs::symlink_metadata(&staged).is_err()
        && fs::symlink_metadata(&target).is_ok()
    {
        let parent_fd = open_dir_beneath_fd(root_fd.as_fd(), parent_rel)?;
        unlinkat_fd(parent_fd.as_fd(), leaf, 0, &op.rel_path)?;
    }
    if fs::symlink_metadata(&backup).is_ok() {
        if !parent_rel.as_os_str().is_empty() {
            let _ = fs::create_dir_all(root.join(parent_rel));
        }
        let parent_fd = open_dir_beneath_fd(root_fd.as_fd(), parent_rel)?;
        renameat_fd(
            backup_fd.as_fd(),
            &op_name,
            parent_fd.as_fd(),
            leaf,
            &op.rel_path,
        )?;
    }
    Ok(())
}

/// Recovers any incomplete transactions found under `.cow-wt/tx/` on pool open,
/// validating all paths stored in `journal.json` before touching disk.
pub(crate) fn recover_pending_transactions(root: &Path, meta_dir: &Path) -> Result<bool, CowError> {
    let tx_root = meta_dir.join("tx");
    if !tx_root.is_dir() {
        return Ok(false);
    }
    let mut recovered_committed = false;
    for entry_res in fs::read_dir(&tx_root).map_err(|e| CowError::io(&tx_root, e))? {
        let entry = entry_res.map_err(|e| CowError::io(&tx_root, e))?;
        let tx_dir = entry.path();
        if !tx_dir.is_dir() {
            continue;
        }
        let jpath = tx_dir.join("journal.json");
        if !jpath.is_file() {
            backend::remove_tree_safe(&tx_dir)?;
            continue;
        }
        let raw = fs::read(&jpath).map_err(|e| CowError::io(&jpath, e))?;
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

fn split_parent_leaf(rel: &Path) -> Result<(&Path, &std::ffi::OsStr), CowError> {
    let leaf = rel
        .file_name()
        .ok_or_else(|| CowError::InvalidPath(rel.to_path_buf()))?;
    let parent = rel.parent().unwrap_or_else(|| Path::new(""));
    Ok((parent, leaf))
}

fn sync_touched_parents(root: &Path, record: &JournalRecord) -> Result<(), CowError> {
    let mut parents: BTreeSet<PathBuf> = BTreeSet::new();
    for op in record
        .file_ops
        .iter()
        .chain(record.pre_mkdir_deletes.iter())
    {
        if let Some(p) = root.join(&op.rel_path).parent() {
            parents.insert(p.to_path_buf());
        }
    }
    for p in parents {
        if p.is_dir() {
            sync_dir_path(&p)?;
        }
    }
    Ok(())
}
