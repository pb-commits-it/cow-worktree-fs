use crate::backend;
use crate::confinement::{
    fstatat_nofollow_fd, mkdir_p_beneath_fd, open_dir_at_fd, open_dir_beneath_fd,
    open_dir_root_nofollow, open_file_read_at_fd, read_dir_fd_entries, renameat_fd,
    renameat_noreplace_fd, unlinkat_fd, validate_relative_path,
};
use crate::error::CowError;
use crate::merkle::merge3::MergePlan;
use crate::sys::{fchmod_dir_fd, sync_dir_fd};
use crate::tx::stage::{
    persist_journal, stage_transaction_with_source, FileOpRecord, JournalRecord, JournalState,
    StageSource,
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
    execute_atomic_plan_with_source(
        root,
        meta_dir,
        tx_id,
        plan,
        StageSource::Forks(meta_dir),
        fault,
    )
}

pub(crate) fn execute_atomic_plan_with_source(
    root: &Path,
    meta_dir: &Path,
    tx_id: &str,
    plan: &MergePlan,
    source: StageSource<'_>,
    fault: FaultMode,
) -> Result<CommitOutcome, CowError> {
    let tx_dir = meta_dir.join("tx").join(tx_id);
    let mut record = stage_transaction_with_source(root, source, &tx_dir, tx_id, plan)?;

    record.state = JournalState::Applying;
    persist_journal(&tx_dir, &record)?;

    match apply_record(root, &tx_dir, &record, fault) {
        Ok(()) => {
            sync_touched_parents(root, &record)?;
            record.state = JournalState::Committed;
            persist_journal(&tx_dir, &record)?;
            let upserts = record.upsert_ops.len();
            let deletes = record.delete_ops.len() + record.pre_mkdir_deletes.len();
            let dirs_deleted = record.dirs_to_delete.len() + record.pre_upsert_dir_removals.len();
            Ok(CommitOutcome {
                tx_dir,
                files_upserted: upserts,
                files_deleted: deletes,
                dirs_created: record.dirs_to_create.len(),
                dirs_deleted,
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

fn check_fault(fault: FaultMode, step: usize) -> Result<(), (CowError, bool)> {
    match fault {
        FaultMode::FailAtOp(k) if k == step => Err((
            CowError::TransactionRolledBack(format!("injected failure at step {k}")),
            false,
        )),
        FaultMode::CrashAtOp(k) if k == step => Err((
            CowError::TransactionRolledBack(format!("simulated crash at step {k}")),
            true,
        )),
        _ => Ok(()),
    }
}

fn collect_all_dir_removals_deepest_first(record: &JournalRecord) -> Vec<PathBuf> {
    let mut set: BTreeSet<PathBuf> = BTreeSet::new();
    for d in &record.dirs_to_delete {
        set.insert(d.clone());
    }
    for d in &record.pre_upsert_dir_removals {
        set.insert(d.clone());
    }
    let mut list: Vec<PathBuf> = set.into_iter().collect();
    list.sort_by(|a, b| {
        b.components()
            .count()
            .cmp(&a.components().count())
            .then_with(|| a.cmp(b))
    });
    list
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

    // Phase 1: pre_mkdir_deletes (file/symlink targets becoming directories).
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

    // Phase 2: dirs_to_create (shallowest-first).
    for rel_dir in &record.dirs_to_create {
        mkdir_p_beneath_fd(root_fd.as_fd(), rel_dir, 0o755).map_err(|e| (e, false))?;
    }

    // Phase 3: delete_ops (move deleted regular files and symlinks into backup/).
    let mut step = 0usize;
    for op in &record.delete_ops {
        check_fault(fault, step)?;
        step += 1;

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
    }

    // Phase 4: dirs_to_delete ∪ pre_upsert_dir_removals (deepest-first).
    let dir_removals = collect_all_dir_removals_deepest_first(record);
    for rel_dir in &dir_removals {
        let (parent_rel, leaf) = split_parent_leaf(rel_dir).map_err(|e| (e, false))?;
        let parent_fd = open_dir_beneath_fd(root_fd.as_fd(), parent_rel).map_err(|e| (e, false))?;
        if let Ok(stat) = fstatat_nofollow_fd(parent_fd.as_fd(), leaf, rel_dir) {
            if stat.is_dir() {
                unlinkat_fd(parent_fd.as_fd(), leaf, libc::AT_REMOVEDIR, rel_dir)
                    .map_err(|e| (e, false))?;
            }
        }
    }

    // Phase 5: upsert_ops (regular files & symlinks, including dir->non-dir replacements).
    for op in &record.upsert_ops {
        check_fault(fault, step)?;
        step += 1;

        let (parent_rel, leaf) = split_parent_leaf(&op.rel_path).map_err(|e| (e, false))?;
        let parent_fd = open_dir_beneath_fd(root_fd.as_fd(), parent_rel).map_err(|e| (e, false))?;
        let op_name = OsString::from(format!("op-{}", op.index));

        if op.had_original {
            if fstatat_nofollow_fd(parent_fd.as_fd(), leaf, &op.rel_path).is_ok() {
                renameat_fd(
                    parent_fd.as_fd(),
                    leaf,
                    backup_fd.as_fd(),
                    &op_name,
                    &op.rel_path,
                )
                .map_err(|e| (e, false))?;
            }
            renameat_fd(
                stage_fd.as_fd(),
                &op_name,
                parent_fd.as_fd(),
                leaf,
                &op.rel_path,
            )
            .map_err(|e| (e, false))?;
        } else {
            // Use RENAME_NOREPLACE so a concurrent creation at a new or flipped path fails closed.
            renameat_noreplace_fd(
                stage_fd.as_fd(),
                &op_name,
                parent_fd.as_fd(),
                leaf,
                &op.rel_path,
            )
            .map_err(|e| (e, false))?;
        }
    }

    Ok(())
}

/// Idempotently rolls back any partially applied transaction using held confined directory fds.
///
/// Supports both v0.2 invertible 5-phase journals (`version >= 2`) and legacy v0.1 journals
/// (`version < 2` with `file_ops`) so upgrading right after a v0.1 crash restores backups cleanly.
pub(crate) fn rollback_journal(
    root: &Path,
    tx_dir: &Path,
    record: &JournalRecord,
) -> Result<(), CowError> {
    validate_record_paths(record)?;
    let root_fd = open_dir_root_nofollow(root)?;
    let stage_fd = open_dir_root_nofollow(&tx_dir.join("stage"))?;
    let backup_fd = open_dir_root_nofollow(&tx_dir.join("backup"))?;

    if record.version < 2 && !record.file_ops.is_empty() {
        // Legacy v0.1 Applying journal rollback: exact reverse of v0.1 apply order.
        for rel_dir in record.dirs_to_delete.iter().rev() {
            let _ = mkdir_p_beneath_fd(root_fd.as_fd(), rel_dir, 0o755)?;
        }
        for op in record.file_ops.iter().rev() {
            restore_file_op_fd(root_fd.as_fd(), stage_fd.as_fd(), backup_fd.as_fd(), op)?;
        }
        for rel_dir in record.dirs_to_create.iter().rev() {
            remove_empty_dir_if_exists(root_fd.as_fd(), rel_dir)?;
        }
        for op in record.pre_mkdir_deletes.iter().rev() {
            restore_file_op_fd(root_fd.as_fd(), stage_fd.as_fd(), backup_fd.as_fd(), op)?;
        }
        return sync_touched_parents(root, record);
    }

    // Strict-reverse v0.2 5-phase rollback (Phases 5 -> 4 -> 3 -> 2 -> 1).

    // Reverse Phase 5: unlink placed upserts and restore displaced originals (`had_original == true`).
    for op in record.upsert_ops.iter().rev() {
        restore_file_op_fd(root_fd.as_fd(), stage_fd.as_fd(), backup_fd.as_fd(), op)?;
    }

    // Reverse Phase 4 (part a): recreate removed directories shallowest-first with writable mode
    // so Reverse Phase 3 can restore files inside them even if their original mode was read-only.
    let mut dir_removals_shallowest = collect_all_dir_removals_deepest_first(record);
    dir_removals_shallowest.reverse();
    for rel_dir in &dir_removals_shallowest {
        let _ = mkdir_p_beneath_fd(root_fd.as_fd(), rel_dir, 0o755)?;
    }

    // Reverse Phase 3: restore deleted regular files and symlinks from backup/.
    for op in record.delete_ops.iter().rev() {
        restore_file_op_fd(root_fd.as_fd(), stage_fd.as_fd(), backup_fd.as_fd(), op)?;
    }

    // Reverse Phase 4 (part b): restore recorded original directory modes deepest-first.
    let dir_removals_deepest = collect_all_dir_removals_deepest_first(record);
    for rel_dir in &dir_removals_deepest {
        if let Some(&orig_mode) = record.dir_modes.get(rel_dir) {
            if let Ok(dir_fd) = open_dir_beneath_fd(root_fd.as_fd(), rel_dir) {
                fchmod_dir_fd(&dir_fd, orig_mode & 0o777, rel_dir)?;
            }
        }
    }

    // Reverse Phase 2: remove empty directories created by this transaction (deepest-first).
    for rel_dir in record.dirs_to_create.iter().rev() {
        remove_empty_dir_if_exists(root_fd.as_fd(), rel_dir)?;
    }

    // Reverse Phase 1: restore pre_mkdir_deletes from backup/.
    for op in record.pre_mkdir_deletes.iter().rev() {
        restore_file_op_fd(root_fd.as_fd(), stage_fd.as_fd(), backup_fd.as_fd(), op)?;
    }

    sync_touched_parents(root, record)
}

fn remove_empty_dir_if_exists(root_fd: BorrowedFd<'_>, rel_dir: &Path) -> Result<(), CowError> {
    let (parent_rel, leaf) = split_parent_leaf(rel_dir)?;
    if let Ok(parent_fd) = open_dir_beneath_fd(root_fd, parent_rel) {
        if let Ok(stat) = fstatat_nofollow_fd(parent_fd.as_fd(), leaf, rel_dir) {
            if stat.is_dir() {
                let _ = unlinkat_fd(parent_fd.as_fd(), leaf, libc::AT_REMOVEDIR, rel_dir);
            }
        }
    }
    Ok(())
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
            if let Ok(stat) = fstatat_nofollow_fd(parent_fd.as_fd(), leaf, &op.rel_path) {
                if !stat.is_dir() {
                    unlinkat_fd(parent_fd.as_fd(), leaf, 0, &op.rel_path)?;
                }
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

/// Recovers any incomplete transactions found under `.cow-wt/tx/` on pool open:
/// 1. Checkpoint rollback journals (`rollback.json`) are recovered FIRST (before merge journals).
/// 2. Merge journals (`journal.json`) are recovered with full path validation (`Prepared` removed,
///    `Applying` rolled back and removed, and `Committed` returned WITHOUT deleting so the caller
///    retains the durable retry marker until base pinning, rebuild, and state persistence succeed).
/// 3. Orphan `.tmp-*` and unreferenced checkpoint snaps/manifests/objects are garbage-collected
///    fail-closed (aborting if `stack.json` or any referenced manifest is corrupt).
pub(crate) fn recover_pending_transactions(
    root: &Path,
    meta_dir: &Path,
) -> Result<Vec<PathBuf>, CowError> {
    let tx_root = meta_dir.join("tx");
    let tx_root_fd = match open_dir_root_nofollow(&tx_root) {
        Ok(fd) => fd,
        Err(CowError::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound => {
            crate::checkpoint::gc_all_checkpoint_orphans(meta_dir)?;
            return Ok(Vec::new());
        }
        Err(e) => return Err(e),
    };
    let mut committed_tx_dirs: Vec<PathBuf> = Vec::new();
    let names = read_dir_fd_entries(tx_root_fd.as_fd(), &tx_root)?;

    // Pass 1: Recover checkpoint rollback journals (`rollback.json`) BEFORE merge journals.
    let mut remaining_dirs = Vec::new();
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
        let rpath = tx_dir.join("rollback.json");
        let r_exists =
            match fstatat_nofollow_fd(tx_dir_fd.as_fd(), OsStr::new("rollback.json"), &rpath) {
                Ok(s) if s.is_regular() => true,
                Ok(_) => {
                    return Err(CowError::ConfinementViolation {
                        path: rpath,
                        reason: "rollback.json is not a regular file".to_string(),
                    });
                }
                Err(CowError::Io { source, .. })
                    if source.kind() == std::io::ErrorKind::NotFound =>
                {
                    false
                }
                Err(e) => return Err(e),
            };
        if r_exists {
            let mut rf =
                open_file_read_at_fd(tx_dir_fd.as_fd(), OsStr::new("rollback.json"), &rpath)?;
            let mut raw = Vec::new();
            rf.read_to_end(&mut raw)
                .map_err(|e| CowError::io(&rpath, e))?;
            let journal: crate::checkpoint::CheckpointRollbackJournal =
                serde_json::from_slice(&raw).map_err(|e| {
                    CowError::CorruptedMetadata(format!("{}: {e}", rpath.display()))
                })?;
            crate::checkpoint::recover_checkpoint_rollback_journal(meta_dir, &tx_dir, &journal)?;
        } else {
            remaining_dirs.push(name);
        }
    }

    // Pass 2: Recover merge journals (`journal.json`).
    for name in remaining_dirs {
        let tx_dir = tx_root.join(&name);
        let tx_dir_fd = match open_dir_at_fd(tx_root_fd.as_fd(), &name, &tx_dir) {
            Ok(fd) => fd,
            Err(CowError::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound => {
                continue;
            }
            Err(e) => return Err(e),
        };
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
                // Keep `tx_dir` on disk as a durable retry marker until the caller finishes
                // pinning retired base inodes, rebuilding `.cow-wt/base/`, and persisting both
                // `base_manifest.json` and `state.json`.
                committed_tx_dirs.push(tx_dir);
            }
        }
    }

    // Pass 3: Fail-closed GC of orphan `.tmp-*` dirs and unreferenced checkpoint artifacts.
    crate::checkpoint::gc_all_checkpoint_orphans(meta_dir)?;
    Ok(committed_tx_dirs)
}

fn validate_record_paths(record: &JournalRecord) -> Result<(), CowError> {
    for p in &record.dirs_to_create {
        validate_relative_path(p)?;
    }
    for p in &record.dirs_to_delete {
        validate_relative_path(p)?;
    }
    for p in &record.pre_upsert_dir_removals {
        validate_relative_path(p)?;
    }
    for p in record.dir_modes.keys() {
        validate_relative_path(p)?;
    }
    for op in &record.pre_mkdir_deletes {
        validate_relative_path(&op.rel_path)?;
    }
    for op in &record.file_ops {
        validate_relative_path(&op.rel_path)?;
    }
    for op in &record.delete_ops {
        validate_relative_path(&op.rel_path)?;
    }
    for op in &record.upsert_ops {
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
        .chain(record.delete_ops.iter())
        .chain(record.upsert_ops.iter())
        .chain(record.pre_mkdir_deletes.iter())
    {
        let parent = op.rel_path.parent().unwrap_or_else(|| Path::new(""));
        rel_parents.insert(parent.to_path_buf());
    }
    for rel_dir in record
        .dirs_to_create
        .iter()
        .chain(record.dirs_to_delete.iter())
        .chain(record.pre_upsert_dir_removals.iter())
    {
        let parent = rel_dir.parent().unwrap_or_else(|| Path::new(""));
        rel_parents.insert(parent.to_path_buf());
    }
    let flipped_or_removed: BTreeSet<&Path> = record
        .dirs_to_delete
        .iter()
        .chain(record.pre_upsert_dir_removals.iter())
        .chain(record.dirs_to_create.iter())
        .map(PathBuf::as_path)
        .collect();
    for rel_parent in rel_parents {
        match open_dir_beneath_fd(root_fd.as_fd(), &rel_parent) {
            Ok(dir_fd) => sync_dir_fd(dir_fd.as_fd(), &rel_parent)?,
            Err(CowError::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound => {}
            Err(CowError::ConfinementViolation { .. })
                if rel_parent
                    .ancestors()
                    .any(|a| !a.as_os_str().is_empty() && flipped_or_removed.contains(a)) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}
