use crate::backend;
use crate::confinement::{
    fstat_fd, fstatat_nofollow_fd, linkat_beneath_fd, mkdir_p_beneath_fd, open_dir_at_fd,
    open_dir_beneath_fd, open_dir_root_nofollow, open_file_create_new_beneath_fd,
    open_file_read_at_fd, open_fork_root_fd, open_regular_beneath_fd, read_dir_fd_entries,
    renameat_fd, symlinkat_fd, unlinkat_fd, validate_symlink_target,
};
use crate::error::CowError;
use crate::merkle::manifest::{compute_merkle_root, hash_open_regular_file, Manifest, ScanConfig};
use crate::pool::{hex_root, read_json, retired_pin_name, validate_fork_label, write_json_atomic};
use crate::sys::{
    create_dir_0700, fchmod_dir_fd, now_ns, probe_fs_ctime_ns, renameat2_exchange, set_fd_mtime_ns,
    sync_dir_fd, wait_past_fs_tick, ExchangeResult, ForkLease, PoolLock,
};
use crate::{CowStrategy, EntryKind, EntryMeta, ForkId, WorkspacePool};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::io::{Read, Write};
use std::os::fd::{AsFd, BorrowedFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static OBJ_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Maximum stackable checkpoints retained per fork.
pub const MAX_CHECKPOINTS_PER_FORK: usize = 64;

/// Metadata describing a single stackable checkpoint on a fork.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointMeta {
    pub seq: u64,
    pub label: String,
    pub created_at_ns: i128,
    pub merkle_root: [u8; 32],
    pub file_count: usize,
    pub total_bytes: u64,
    pub modified_from_base: usize,
    #[serde(default)]
    pub ctime_watermark_ns: i128,
}

/// Receipt returned after an atomic checkpoint rollback completes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointRollbackReceipt {
    pub fork_id: ForkId,
    pub restored_label: String,
    pub restored_seq: u64,
    pub pruned_checkpoints: Vec<String>,
    pub merkle_root: [u8; 32],
}

/// Fault-injection hook for testing every crash-recovery point in checkpoint rollback.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CheckpointFaultMode {
    #[default]
    None,
    /// Abort while writing staged files (`Staging` state with partial staged directory).
    CrashDuringStaging,
    /// Abort after staging & bottom-up `fsync` succeed, before entering `Swapping`.
    CrashBeforeSwap,
    /// Force 2-step swap and abort after moving `fork -> backup` before moving `staged -> fork`.
    CrashAfterBackupMove,
    /// Abort after the swap succeeds while journal state is still `Swapping`.
    CrashAfterSwapBeforeCommit,
    /// Abort after marking journal `Committed` before pruning `stack.json` or cleaning backup.
    CrashAfterCommitBeforePrune,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum RollbackState {
    Staging,
    Swapping,
    Committed,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct CheckpointRollbackJournal {
    pub fork_id: String,
    pub target_seq: u64,
    pub target_label: String,
    pub state: RollbackState,
    pub staged_name: String,
    pub backup_name: String,
    pub original_dir_ino: u64,
    #[serde(default)]
    pub staged_dir_ino: u64,
    #[serde(default)]
    pub used_exchange: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(crate) struct CheckpointStack {
    #[serde(default = "default_next_seq")]
    pub next_seq: u64,
    #[serde(default)]
    pub checkpoints: Vec<CheckpointMeta>,
}

fn default_next_seq() -> u64 {
    1
}

/// Validates a checkpoint label (`1..=64` ASCII `[A-Za-z0-9._-]`, not starting with `.` or `-`).
pub fn validate_checkpoint_label(label: &str) -> Result<(), CowError> {
    if label.is_empty()
        || label.len() > 64
        || label.starts_with('.')
        || label.starts_with('-')
        || !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(CowError::InvalidCheckpointLabel(label.to_string()));
    }
    Ok(())
}

pub(crate) fn snap_dir_name(seq: u64, label: &str) -> String {
    format!("{seq}-{label}")
}

pub(crate) fn manifest_file_name(seq: u64, label: &str) -> String {
    format!("{seq}-{label}.json")
}

pub(crate) fn fork_checkpoint_dir(meta_dir: &Path, fork_id: &str) -> PathBuf {
    meta_dir.join("checkpoints").join(fork_id)
}

/// Reads `stack.json` for `fork_id`. Returns `Ok(None)` ONLY when `stack.json` does not exist.
/// Any unreadable or corrupt `stack.json` returns `Err(CowError::CorruptedMetadata)` (fail-closed).
pub(crate) fn load_stack_if_exists(
    meta_dir: &Path,
    fork_id: &str,
) -> Result<Option<CheckpointStack>, CowError> {
    let stack_path = fork_checkpoint_dir(meta_dir, fork_id).join("stack.json");
    match std::fs::symlink_metadata(&stack_path) {
        Ok(_) => read_json(&stack_path).map(Some),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(CowError::io(&stack_path, e)),
    }
}

pub(crate) fn save_stack(
    meta_dir: &Path,
    fork_id: &str,
    stack: &CheckpointStack,
) -> Result<(), CowError> {
    let cp_dir = fork_checkpoint_dir(meta_dir, fork_id);
    create_dir_0700(&cp_dir)?;
    write_json_atomic(&cp_dir.join("stack.json"), stack)
}

/// Creates a durable, content-deduplicated checkpoint for `fork` under an already-held exclusive `PoolLock`.
pub(crate) fn checkpoint_create_locked(
    pool: &WorkspacePool,
    lock: &PoolLock,
    fork: &ForkId,
    label: &str,
    force: bool,
) -> Result<CheckpointMeta, CowError> {
    validate_fork_label(fork.as_str())?;
    validate_checkpoint_label(label)?;

    // Allow self-checkpointing from inside an active `exec` session via a shared lease
    // (every modified file is BLAKE3-verified during copy into `objects/`), while still
    // excluding concurrent exclusive mutators unless `force == true`.
    let _lease = if force {
        None
    } else {
        Some(ForkLease::try_acquire_shared(
            pool.meta_dir(),
            fork.as_str(),
        )?)
    };

    let mut state = pool.read_state_locked(lock)?;
    let rec = state
        .forks
        .get(fork.as_str())
        .cloned()
        .ok_or_else(|| CowError::ForkNotFound(fork.0.clone()))?;

    let cur_base = pool.base_manifest()?;
    if pool.probe_strategy() == CowStrategy::HardlinkCow {
        pool.verify_hardlink_inodes_locked(lock, &mut state, &cur_base)?;
    }
    // Fail closed if fork is already over quota before creating a checkpoint (never re-acquires PoolLock).
    pool.enforce_quota_if_bounded_locked(lock, fork)?;

    let mut stack = load_stack_if_exists(pool.meta_dir(), fork.as_str())?.unwrap_or_default();
    if stack.next_seq == 0 {
        stack.next_seq = 1;
    }
    if stack.checkpoints.iter().any(|c| c.label == label) {
        return Err(CowError::CheckpointAlreadyExists {
            fork_id: fork.0.clone(),
            label: label.to_string(),
        });
    }
    if stack.checkpoints.len() >= MAX_CHECKPOINTS_PER_FORK {
        return Err(CowError::LimitExceeded(format!(
            "checkpoint limit {MAX_CHECKPOINTS_PER_FORK} reached for fork `{}`",
            fork.as_str()
        )));
    }

    let birth_base = pool.load_birth_base_for_record_pub(&rec)?;
    let retired_set = pool.retired_inodes_for_birth(&state, rec.birth_key());
    let fork_dir = pool.meta_dir().join("forks").join(fork.as_str());
    let fork_fd = open_fork_root_fd(pool.meta_dir(), fork.as_str())?;
    let ctime_ceiling = rec.effective_ctime_watermark_ns();

    let scan_cfg = ScanConfig {
        previous: Some(&birth_base),
        strategy: rec.strategy,
        fork_start_floor_ns: Some(rec.created_start_ns),
        fork_end_ctime_ns: Some(ctime_ceiling),
        max_files: pool.config().max_files,
        max_depth: pool.config().max_depth,
        special_file_policy: pool.config().special_file_policy,
        enforce_same_mount: !pool.config().allow_submounts_in_forks,
        extra_known_base_inodes: Some(&retired_set),
        skip_vanished_entries: true,
    };
    let scan = Manifest::scan_fd(fork_fd.as_fd(), &fork_dir, &scan_cfg)?;

    if rec.strategy == CowStrategy::HardlinkCow {
        let violations = pool.verify_hardlink_integrity_with_state(
            &state,
            rec.birth_key(),
            &birth_base,
            &scan.manifest,
            &scan.writable_regulars,
            rec.created_start_ns,
            ctime_ceiling,
        )?;
        if let Some(crate::MergeConflict::HardlinkInPlaceViolation { path, base_ino }) =
            violations.into_iter().next()
        {
            return Err(CowError::HardlinkInPlaceViolation { path, base_ino });
        }
    }
    // Enforce confused-deputy external-hardlink policy on non-ephemera paths entering checkpoint.
    pool.enforce_external_hardlinks_pub(&scan.external_hardlinks, false)?;

    let seq = stack.next_seq;
    let cp_dir = fork_checkpoint_dir(pool.meta_dir(), fork.as_str());
    let objects_dir = cp_dir.join("objects");
    let manifests_dir = cp_dir.join("manifests");
    let snaps_dir = cp_dir.join("snaps");
    create_dir_0700(&cp_dir)?;
    create_dir_0700(&objects_dir)?;
    create_dir_0700(&manifests_dir)?;
    create_dir_0700(&snaps_dir)?;

    let objects_fd = open_dir_root_nofollow(&objects_dir)?;
    let snaps_fd = open_dir_root_nofollow(&snaps_dir)?;
    let tmp_name = OsString::from(format!(
        ".tmp-{seq}-{label}-{}-{}",
        std::process::id(),
        now_ns()
    ));
    let final_name = OsString::from(snap_dir_name(seq, label));
    let tmp_snap_path = snaps_dir.join(&tmp_name);
    create_dir_0700(&tmp_snap_path)?;

    let mut final_manifest = scan.manifest;
    let mut newly_created_objects: Vec<OsString> = Vec::new();
    let build_res = (|| -> Result<(usize, u64, usize), CowError> {
        let mut file_count = 0usize;
        let mut total_bytes = 0u64;
        let mut modified_from_base = 0usize;

        if rec.strategy == CowStrategy::HardlinkCow {
            let base_fd = open_dir_root_nofollow(&pool.meta_dir().join("base"))?;
            let retired_fd = open_dir_root_nofollow(&pool.meta_dir().join("retired")).ok();
            let tmp_snap_fd = open_dir_at_fd(snaps_fd.as_fd(), &tmp_name, &tmp_snap_path)?;
            let mut updated_entries: Vec<(PathBuf, Option<EntryMeta>)> = Vec::new();

            // Create directories first (shallowest-first).
            let mut dirs: Vec<&PathBuf> = final_manifest
                .entries
                .iter()
                .filter_map(|(p, m)| matches!(m.kind, EntryKind::Dir).then_some(p))
                .collect();
            dirs.sort_by_key(|p| (p.components().count(), (*p).clone()));
            for rel_dir in dirs {
                let _ = mkdir_p_beneath_fd(tmp_snap_fd.as_fd(), rel_dir, 0o755)?;
            }

            // Populate regular files and symlinks.
            for (rel, entry) in &final_manifest.entries {
                match &entry.kind {
                    EntryKind::Dir => {}
                    EntryKind::Regular { .. } => {
                        let birth_entry = birth_base.entries.get(rel);
                        let untouched_base = birth_entry.is_some_and(|bm| {
                            bm.kind == entry.kind
                                && bm.ino == entry.ino
                                && (bm.dev == 0 || bm.dev == entry.dev)
                                && bm.blake3 == entry.blake3
                        });
                        let leaf = rel
                            .file_name()
                            .ok_or_else(|| CowError::InvalidPath(rel.clone()))?;
                        let parent = rel.parent().unwrap_or_else(|| Path::new(""));
                        let dst_parent_fd = mkdir_p_beneath_fd(tmp_snap_fd.as_fd(), parent, 0o755)?;

                        let mut linked_verified_base = false;
                        if untouched_base {
                            // Prefer linking from immutable `.cow-wt/base/` (frozen under LOCK_EX)
                            // when this birth-base inode is still live, avoiding races with live fork writes.
                            if let Ok(base_parent_fd) = open_dir_beneath_fd(base_fd.as_fd(), parent)
                            {
                                if let Ok(base_st) =
                                    fstatat_nofollow_fd(base_parent_fd.as_fd(), leaf, rel)
                                {
                                    if base_st.is_regular()
                                        && !base_st.is_writable()
                                        && base_st.ino == entry.ino
                                        && (entry.dev == 0 || base_st.dev == entry.dev)
                                    {
                                        linkat_beneath_fd(
                                            base_parent_fd.as_fd(),
                                            leaf,
                                            dst_parent_fd.as_fd(),
                                            leaf,
                                            rel,
                                        )?;
                                        let linked_st =
                                            fstatat_nofollow_fd(dst_parent_fd.as_fd(), leaf, rel)?;
                                        if linked_st.is_regular()
                                            && !linked_st.is_writable()
                                            && linked_st.ino == entry.ino
                                            && (entry.dev == 0 || linked_st.dev == entry.dev)
                                        {
                                            linked_verified_base = true;
                                        } else {
                                            let _ =
                                                unlinkat_fd(dst_parent_fd.as_fd(), leaf, 0, rel);
                                        }
                                    }
                                }
                            }
                            // Also check pool-private `.cow-wt/retired/<dev>-<ino>` (frozen under
                            // LOCK_EX) for retired birth-base inodes before falling back to fork_fd.
                            if !linked_verified_base && entry.dev != 0 {
                                if let Some(rfd) = retired_fd.as_ref() {
                                    let pin_name = retired_pin_name(entry.dev, entry.ino);
                                    if let Ok(pin_st) =
                                        fstatat_nofollow_fd(rfd.as_fd(), &pin_name, rel)
                                    {
                                        if pin_st.is_regular()
                                            && !pin_st.is_writable()
                                            && pin_st.ino == entry.ino
                                            && pin_st.dev == entry.dev
                                        {
                                            linkat_beneath_fd(
                                                rfd.as_fd(),
                                                &pin_name,
                                                dst_parent_fd.as_fd(),
                                                leaf,
                                                rel,
                                            )?;
                                            let linked_st = fstatat_nofollow_fd(
                                                dst_parent_fd.as_fd(),
                                                leaf,
                                                rel,
                                            )?;
                                            if linked_st.is_regular()
                                                && !linked_st.is_writable()
                                                && linked_st.ino == entry.ino
                                                && linked_st.dev == entry.dev
                                            {
                                                linked_verified_base = true;
                                            } else {
                                                let _ = unlinkat_fd(
                                                    dst_parent_fd.as_fd(),
                                                    leaf,
                                                    0,
                                                    rel,
                                                );
                                            }
                                        }
                                    }
                                }
                            }
                            // Fallback for legacy unpinned retired inodes: link from fork_fd AND immediately
                            // verify post-link `(dev, ino)` and read-only mode via `fstatat`.
                            if !linked_verified_base {
                                if let Ok(src_parent_fd) =
                                    open_dir_beneath_fd(fork_fd.as_fd(), parent)
                                {
                                    if linkat_beneath_fd(
                                        src_parent_fd.as_fd(),
                                        leaf,
                                        dst_parent_fd.as_fd(),
                                        leaf,
                                        rel,
                                    )
                                    .is_ok()
                                    {
                                        let linked_st =
                                            fstatat_nofollow_fd(dst_parent_fd.as_fd(), leaf, rel)?;
                                        if linked_st.is_regular()
                                            && !linked_st.is_writable()
                                            && linked_st.ino == entry.ino
                                            && (entry.dev == 0 || linked_st.dev == entry.dev)
                                        {
                                            linked_verified_base = true;
                                        } else {
                                            // Concurrent writer replaced `rel` with a new/writable inode
                                            // between scan and linkat; unlink and fall back to verified objects/.
                                            let _ =
                                                unlinkat_fd(dst_parent_fd.as_fd(), leaf, 0, rel);
                                        }
                                    }
                                }
                            }
                        }

                        if linked_verified_base {
                            file_count += 1;
                            total_bytes = total_bytes.saturating_add(entry.size);
                        } else {
                            // Modified file or concurrently-replaced file: copy into immutable `0400`
                            // content-addressed `objects/<blake3>` and keep manifest consistent.
                            let cached_hint = if untouched_base { None } else { Some(entry) };
                            match store_live_object_verified(
                                fork_fd.as_fd(),
                                rel,
                                objects_fd.as_fd(),
                                birth_entry,
                                cached_hint,
                                &mut newly_created_objects,
                            )? {
                                Some((obj_name, actual_meta, changed_from_scan)) => {
                                    linkat_beneath_fd(
                                        objects_fd.as_fd(),
                                        &obj_name,
                                        dst_parent_fd.as_fd(),
                                        leaf,
                                        rel,
                                    )?;
                                    file_count += 1;
                                    total_bytes = total_bytes.saturating_add(actual_meta.size);
                                    modified_from_base += 1;
                                    if changed_from_scan || untouched_base {
                                        updated_entries.push((rel.clone(), Some(actual_meta)));
                                    }
                                }
                                None => {
                                    // File was concurrently unlinked between scan and copy; omit from manifest.
                                    updated_entries.push((rel.clone(), None));
                                }
                            }
                        }
                    }
                    EntryKind::Symlink { target } => {
                        let is_changed = birth_base
                            .entries
                            .get(rel)
                            .is_none_or(|bm| bm.kind != entry.kind || bm.blake3 != entry.blake3);
                        if is_changed {
                            modified_from_base += 1;
                        }
                        validate_symlink_target(rel, target.as_slice())?;
                        let leaf = rel
                            .file_name()
                            .ok_or_else(|| CowError::InvalidPath(rel.clone()))?;
                        let parent = rel.parent().unwrap_or_else(|| Path::new(""));
                        let dst_parent_fd = mkdir_p_beneath_fd(tmp_snap_fd.as_fd(), parent, 0o755)?;
                        symlinkat_fd(target.as_slice(), dst_parent_fd.as_fd(), leaf, rel)?;
                    }
                }
            }
            if !updated_entries.is_empty() {
                for (rel, maybe_meta) in updated_entries {
                    match maybe_meta {
                        Some(meta) => {
                            final_manifest.entries.insert(rel, meta);
                        }
                        None => {
                            final_manifest.entries.remove(&rel);
                        }
                    }
                }
                final_manifest.merkle_root = compute_merkle_root(&final_manifest.entries);
            }
            sync_dir_fd(objects_fd.as_fd(), &objects_dir)?;
            sync_tree_bottom_up_fd(
                tmp_snap_fd.as_fd(),
                &tmp_snap_path,
                0,
                pool.config().max_depth + 4,
            )?;
        } else {
            backend::clone_workspace(
                rec.strategy,
                &fork_dir,
                &tmp_snap_path,
                pool.config().special_file_policy,
                pool.config().max_depth,
            )?;
            let tmp_snap_fd = open_dir_at_fd(snaps_fd.as_fd(), &tmp_name, &tmp_snap_path)?;
            for (rel, entry) in &final_manifest.entries {
                if matches!(entry.kind, EntryKind::Regular { .. }) {
                    file_count += 1;
                    total_bytes = total_bytes.saturating_add(entry.size);
                    let is_changed = birth_base
                        .entries
                        .get(rel)
                        .is_none_or(|bm| bm.kind != entry.kind || bm.blake3 != entry.blake3);
                    if is_changed {
                        modified_from_base += 1;
                    }
                    // Mark cloned snapshot files read-only (`(mode & 0o555) | 0o400`) without widening privacy bits.
                    if let Ok(f) = open_regular_beneath_fd(tmp_snap_fd.as_fd(), rel) {
                        let ro_mode = (entry.mode & 0o555) | 0o400;
                        let _ = f
                            .set_permissions(std::os::unix::fs::PermissionsExt::from_mode(ro_mode));
                        let _ = f.sync_all();
                    }
                } else if matches!(entry.kind, EntryKind::Symlink { .. }) {
                    let is_changed = birth_base
                        .entries
                        .get(rel)
                        .is_none_or(|bm| bm.kind != entry.kind || bm.blake3 != entry.blake3);
                    if is_changed {
                        modified_from_base += 1;
                    }
                }
            }
            sync_tree_bottom_up_fd(
                tmp_snap_fd.as_fd(),
                &tmp_snap_path,
                0,
                pool.config().max_depth + 4,
            )?;
        }

        Ok((file_count, total_bytes, modified_from_base))
    })();

    let (file_count, total_bytes, modified_from_base) = match build_res {
        Ok(counts) => counts,
        Err(e) => {
            let _ = backend::remove_tree_safe(&tmp_snap_path);
            for obj_name in &newly_created_objects {
                let _ = unlinkat_fd(objects_fd.as_fd(), obj_name, 0, &objects_dir);
            }
            return Err(e);
        }
    };

    // Enforce workspace quota (including newly stored `max_checkpoint_bytes`) before publishing.
    if let Err(quota_err) = pool.enforce_quota_if_bounded_locked(lock, fork) {
        let _ = backend::remove_tree_safe(&tmp_snap_path);
        for obj_name in &newly_created_objects {
            let _ = unlinkat_fd(objects_fd.as_fd(), obj_name, 0, &objects_dir);
        }
        return Err(quota_err);
    }

    // Atomically publish snapshot dir, manifest JSON, and finally stack.json (with bottom-up fsync).
    renameat_fd(
        snaps_fd.as_fd(),
        &tmp_name,
        snaps_fd.as_fd(),
        &final_name,
        &snaps_dir,
    )?;
    sync_dir_fd(snaps_fd.as_fd(), &snaps_dir)?;

    let manifest_path = manifests_dir.join(manifest_file_name(seq, label));
    write_json_atomic(&manifest_path, &final_manifest)?;

    // Advance watermarks after hardlink creation (all live + retired base inodes were verified above).
    let post_ctime = probe_fs_ctime_ns(&pool.meta_dir().join(".ctime-probe"))?;
    wait_past_fs_tick(&pool.meta_dir().join(".ctime-probe"), post_ctime)?;

    let meta = CheckpointMeta {
        seq,
        label: label.to_string(),
        created_at_ns: now_ns(),
        merkle_root: final_manifest.merkle_root,
        file_count,
        total_bytes,
        modified_from_base,
        ctime_watermark_ns: post_ctime,
    };
    stack.next_seq = seq + 1;
    stack.checkpoints.push(meta.clone());
    // Persist stack.json first, then advance pool + other checkpoint watermarks.
    save_stack(pool.meta_dir(), fork.as_str(), &stack)?;
    pool.advance_all_watermarks_locked(lock, &mut state, post_ctime)?;
    pool.write_state_locked(lock, &state)?;
    Ok(meta)
}

/// Lists all checkpoints recorded on `fork` under an already-held shared/exclusive `PoolLock`.
pub(crate) fn checkpoint_list_locked(
    pool: &WorkspacePool,
    lock: &PoolLock,
    fork: &ForkId,
) -> Result<Vec<CheckpointMeta>, CowError> {
    validate_fork_label(fork.as_str())?;
    let state = pool.read_state_locked(lock)?;
    if !state.forks.contains_key(fork.as_str()) {
        return Err(CowError::ForkNotFound(fork.0.clone()));
    }
    Ok(load_stack_if_exists(pool.meta_dir(), fork.as_str())?
        .map(|s| s.checkpoints)
        .unwrap_or_default())
}

/// Atomically rolls back `fork` to `label`, pruning newer checkpoints with durable crash recovery.
pub(crate) fn checkpoint_rollback_locked(
    pool: &WorkspacePool,
    lock: &PoolLock,
    fork: &ForkId,
    label: &str,
    force: bool,
    fault: CheckpointFaultMode,
) -> Result<CheckpointRollbackReceipt, CowError> {
    validate_fork_label(fork.as_str())?;
    validate_checkpoint_label(label)?;

    let _lease = if force {
        None
    } else {
        Some(ForkLease::try_acquire_exclusive_idle(
            pool.meta_dir(),
            fork.as_str(),
        )?)
    };

    let mut state = pool.read_state_locked(lock)?;
    let rec = state
        .forks
        .get(fork.as_str())
        .cloned()
        .ok_or_else(|| CowError::ForkNotFound(fork.0.clone()))?;

    let cur_base = pool.base_manifest()?;
    if pool.probe_strategy() == CowStrategy::HardlinkCow {
        pool.verify_hardlink_inodes_locked(lock, &mut state, &cur_base)?;
    }

    let stack = load_stack_if_exists(pool.meta_dir(), fork.as_str())?.unwrap_or_default();
    let target_cp = stack
        .checkpoints
        .iter()
        .find(|c| c.label == label)
        .cloned()
        .ok_or_else(|| CowError::CheckpointNotFound {
            fork_id: fork.0.clone(),
            label: label.to_string(),
        })?;

    let cp_dir = fork_checkpoint_dir(pool.meta_dir(), fork.as_str());
    let manifest_path = cp_dir
        .join("manifests")
        .join(manifest_file_name(target_cp.seq, &target_cp.label));
    let cp_manifest: Manifest = read_json(&manifest_path)?;
    let birth_base = pool.load_birth_base_for_record_pub(&rec)?;

    let forks_dir = pool.meta_dir().join("forks");
    let forks_fd = open_dir_root_nofollow(&forks_dir)?;
    let orig_stat = fstatat_nofollow_fd(
        forks_fd.as_fd(),
        OsStr::new(fork.as_str()),
        &forks_dir.join(fork.as_str()),
    )?;
    if !orig_stat.is_dir() {
        return Err(CowError::CorruptedMetadata(format!(
            "fork `{}` is not a directory",
            fork.as_str()
        )));
    }

    let nonce = format!("{}-{}", std::process::id(), now_ns());
    let tx_root = pool.meta_dir().join("tx");
    let tx_dir_name = format!("ckpt-{}-{nonce}", fork.as_str());
    let tx_dir = tx_root.join(&tx_dir_name);
    create_dir_0700(&tx_dir)?;
    let tx_root_fd = open_dir_root_nofollow(&tx_root)?;
    sync_dir_fd(tx_root_fd.as_fd(), &tx_root)?;

    let staged_name = format!(".rollback-{}-{nonce}", fork.as_str());
    let backup_name = format!(".backup-{}-{nonce}", fork.as_str());
    let staged_path = forks_dir.join(&staged_name);

    // 1. Write Staging journal BEFORE staging begins.
    let mut journal = CheckpointRollbackJournal {
        fork_id: fork.0.clone(),
        target_seq: target_cp.seq,
        target_label: target_cp.label.clone(),
        state: RollbackState::Staging,
        staged_name: staged_name.clone(),
        backup_name: backup_name.clone(),
        original_dir_ino: orig_stat.ino,
        staged_dir_ino: 0,
        used_exchange: false,
    };
    persist_rollback_journal(&tx_dir, &journal)?;

    // 2. Create staged directory, record its inode, and stage verified restored tree.
    let stage_res = (|| -> Result<(), CowError> {
        create_dir_0700(&staged_path)?;
        let staged_fd = open_dir_at_fd(forks_fd.as_fd(), OsStr::new(&staged_name), &staged_path)?;
        fchmod_dir_fd(&staged_fd, 0o755, &staged_path)?;
        let staged_stat = fstat_fd(staged_fd.as_fd(), &staged_path)?;
        journal.staged_dir_ino = staged_stat.ino;
        persist_rollback_journal(&tx_dir, &journal)?;

        if fault == CheckpointFaultMode::CrashDuringStaging {
            let marker = OsStr::new(".partial-stage");
            let mut f =
                open_file_create_new_beneath_fd(staged_fd.as_fd(), marker, 0o600, &staged_path)?;
            let _ = f.write_all(b"partial");
            return Err(CowError::TransactionRolledBack(
                "simulated crash during checkpoint staging".to_string(),
            ));
        }

        let snap_path = cp_dir
            .join("snaps")
            .join(snap_dir_name(target_cp.seq, &target_cp.label));
        let snap_fd = open_dir_root_nofollow(&snap_path)?;
        let objects_dir = cp_dir.join("objects");
        let objects_fd = if objects_dir.is_dir() {
            Some(open_dir_root_nofollow(&objects_dir)?)
        } else {
            None
        };

        if rec.strategy == CowStrategy::HardlinkCow {
            // Create directories shallowest-first (writable during population).
            let mut dirs: Vec<(&PathBuf, u32)> = cp_manifest
                .entries
                .iter()
                .filter_map(|(p, m)| {
                    matches!(m.kind, EntryKind::Dir).then_some((p, m.mode & 0o777))
                })
                .collect();
            dirs.sort_by_key(|(p, _)| (p.components().count(), (*p).clone()));
            for (rel_dir, _) in &dirs {
                let _ = mkdir_p_beneath_fd(staged_fd.as_fd(), rel_dir, 0o755)?;
            }

            // Populate files and symlinks.
            for (rel, cp_meta) in &cp_manifest.entries {
                match &cp_meta.kind {
                    EntryKind::Dir => {}
                    EntryKind::Symlink { target } => {
                        validate_symlink_target(rel, target.as_slice())?;
                        let leaf = rel
                            .file_name()
                            .ok_or_else(|| CowError::InvalidPath(rel.clone()))?;
                        let parent = rel.parent().unwrap_or_else(|| Path::new(""));
                        let dst_parent_fd = mkdir_p_beneath_fd(staged_fd.as_fd(), parent, 0o755)?;
                        symlinkat_fd(target.as_slice(), dst_parent_fd.as_fd(), leaf, rel)?;
                    }
                    EntryKind::Regular { .. } => {
                        let leaf = rel
                            .file_name()
                            .ok_or_else(|| CowError::InvalidPath(rel.clone()))?;
                        let parent = rel.parent().unwrap_or_else(|| Path::new(""));
                        let dst_parent_fd = mkdir_p_beneath_fd(staged_fd.as_fd(), parent, 0o755)?;

                        let is_untouched_birth_base =
                            birth_base.entries.get(rel).is_some_and(|bm| {
                                bm.kind == cp_meta.kind
                                    && bm.ino == cp_meta.ino
                                    && (bm.dev == 0 || bm.dev == cp_meta.dev)
                                    && bm.blake3 == cp_meta.blake3
                            });

                        if is_untouched_birth_base {
                            // Verify untouched birth-base inode against checkpoint's own watermark BEFORE re-linking!
                            let mut snap_file = open_regular_beneath_fd(snap_fd.as_fd(), rel)?;
                            let st = fstat_fd(snap_file.as_fd(), rel)?;
                            let clean = !st.is_writable()
                                && st.ino == cp_meta.ino
                                && (cp_meta.dev == 0 || st.dev == cp_meta.dev)
                                && st.size == cp_meta.size
                                && st.mtime_ns == cp_meta.mtime_ns
                                && st.ctime_ns <= target_cp.ctime_watermark_ns;
                            if !clean {
                                let actual = hash_open_regular_file(&mut snap_file, rel)?;
                                if actual != cp_meta.blake3 || st.is_writable() {
                                    return Err(CowError::HardlinkInPlaceViolation {
                                        path: rel.clone(),
                                        base_ino: cp_meta.ino,
                                    });
                                }
                            }
                            drop(snap_file);
                            let snap_parent_fd = open_dir_beneath_fd(snap_fd.as_fd(), parent)?;
                            linkat_beneath_fd(
                                snap_parent_fd.as_fd(),
                                leaf,
                                dst_parent_fd.as_fd(),
                                leaf,
                                rel,
                            )?;
                        } else {
                            // Modified/added file: ALWAYS copy into a fresh writable inode verifying BLAKE3
                            // so `objects/` is never exposed inside `forks/<fork_id>`.
                            let obj_name = OsString::from(hex_root(&cp_meta.blake3));
                            let mut src_file = if let Some(ofd) = objects_fd.as_ref() {
                                match open_file_read_at_fd(ofd.as_fd(), &obj_name, rel) {
                                    Ok(f) => f,
                                    Err(_) => open_regular_beneath_fd(snap_fd.as_fd(), rel)?,
                                }
                            } else {
                                open_regular_beneath_fd(snap_fd.as_fd(), rel)?
                            };
                            let target_mode = if cp_meta.mode != 0 {
                                cp_meta.mode & 0o777
                            } else {
                                0o644
                            };
                            let mut dst_file = open_file_create_new_beneath_fd(
                                dst_parent_fd.as_fd(),
                                leaf,
                                target_mode,
                                rel,
                            )?;
                            copy_and_verify_blake3(
                                &mut src_file,
                                &mut dst_file,
                                cp_meta.blake3,
                                rel,
                            )?;
                            set_fd_mtime_ns(&dst_file, cp_meta.mtime_ns)
                                .map_err(|e| CowError::io(rel, e))?;
                            dst_file.sync_all().map_err(|e| CowError::io(rel, e))?;
                        }
                    }
                }
            }

            // Restore recorded directory modes deepest-first.
            for (rel_dir, mode) in dirs.into_iter().rev() {
                if mode != 0 {
                    if let Ok(dfd) = open_dir_beneath_fd(staged_fd.as_fd(), rel_dir) {
                        let _ = fchmod_dir_fd(&dfd, mode, rel_dir);
                    }
                }
            }
        } else {
            backend::clone_workspace(
                rec.strategy,
                &snap_path,
                &staged_path,
                pool.config().special_file_policy,
                pool.config().max_depth,
            )?;
            for (rel, cp_meta) in &cp_manifest.entries {
                if matches!(cp_meta.kind, EntryKind::Regular { .. }) {
                    let mut f = open_regular_beneath_fd(staged_fd.as_fd(), rel)?;
                    let actual = hash_open_regular_file(&mut f, rel)?;
                    if actual != cp_meta.blake3 {
                        return Err(CowError::CorruptedMetadata(format!(
                            "checkpoint snapshot file `{}` failed BLAKE3 verification",
                            rel.display()
                        )));
                    }
                    let target_mode = if cp_meta.mode != 0 {
                        cp_meta.mode & 0o777
                    } else {
                        0o644
                    };
                    f.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(target_mode))
                        .map_err(|e| CowError::io(rel, e))?;
                    f.sync_all().map_err(|e| CowError::io(rel, e))?;
                }
            }
        }

        // Bottom-up fsync of the entire staged tree + parent `forks/` dir BEFORE swapping.
        sync_tree_bottom_up_fd(
            staged_fd.as_fd(),
            &staged_path,
            0,
            pool.config().max_depth + 4,
        )?;
        sync_dir_fd(forks_fd.as_fd(), &forks_dir)?;
        Ok(())
    })();

    if let Err(err) = stage_res {
        if fault != CheckpointFaultMode::CrashDuringStaging {
            // Non-crash staging error (e.g. HardlinkInPlaceViolation): clean up staged tree & journal.
            let _ = backend::remove_tree_safe(&staged_path);
            let _ = backend::remove_tree_safe(&tx_dir);
        }
        return Err(err);
    }

    if fault == CheckpointFaultMode::CrashBeforeSwap {
        return Err(CowError::TransactionRolledBack(
            "simulated crash before checkpoint swap".to_string(),
        ));
    }

    // 3. Atomic swap: prefer Linux `renameat2(RENAME_EXCHANGE)`, fall back to 2-step `renameat`.
    // When `CrashAfterBackupMove` is injected, exercise the 2-step path deterministically.
    let try_exchange =
        cfg!(target_os = "linux") && fault != CheckpointFaultMode::CrashAfterBackupMove;
    let mut used_exchange = false;

    if try_exchange {
        journal.state = RollbackState::Swapping;
        journal.used_exchange = true;
        persist_rollback_journal(&tx_dir, &journal)?;

        match renameat2_exchange(
            forks_fd.as_fd(),
            OsStr::new(&staged_name),
            OsStr::new(fork.as_str()),
            &forks_dir,
        )? {
            ExchangeResult::Exchanged => {
                sync_dir_fd(forks_fd.as_fd(), &forks_dir)?;
                used_exchange = true;
            }
            ExchangeResult::Unsupported => {
                journal.used_exchange = false;
                persist_rollback_journal(&tx_dir, &journal)?;
            }
        }
    }

    if !used_exchange {
        journal.state = RollbackState::Swapping;
        journal.used_exchange = false;
        persist_rollback_journal(&tx_dir, &journal)?;

        renameat_fd(
            forks_fd.as_fd(),
            OsStr::new(fork.as_str()),
            forks_fd.as_fd(),
            OsStr::new(&backup_name),
            &forks_dir,
        )?;
        sync_dir_fd(forks_fd.as_fd(), &forks_dir)?;

        if fault == CheckpointFaultMode::CrashAfterBackupMove {
            return Err(CowError::TransactionRolledBack(
                "simulated crash after backup move".to_string(),
            ));
        }

        renameat_fd(
            forks_fd.as_fd(),
            OsStr::new(&staged_name),
            forks_fd.as_fd(),
            OsStr::new(fork.as_str()),
            &forks_dir,
        )?;
        sync_dir_fd(forks_fd.as_fd(), &forks_dir)?;
    }

    if fault == CheckpointFaultMode::CrashAfterSwapBeforeCommit {
        return Err(CowError::TransactionRolledBack(
            "simulated crash after swap before commit".to_string(),
        ));
    }

    // 4. Mark journal Committed durably.
    journal.state = RollbackState::Committed;
    persist_rollback_journal(&tx_dir, &journal)?;

    if fault == CheckpointFaultMode::CrashAfterCommitBeforePrune {
        return Err(CowError::TransactionRolledBack(
            "simulated crash after commit before prune".to_string(),
        ));
    }

    // 5. Idempotently finalize: durably prune stack.json first, remove old fork tree & pruned
    //    checkpoints/objects, remove rollback journal, and advance watermarks.
    let pruned = finalize_committed_rollback(pool.meta_dir(), &journal, &tx_dir)?;

    let post_ctime = probe_fs_ctime_ns(&pool.meta_dir().join(".ctime-probe"))?;
    wait_past_fs_tick(&pool.meta_dir().join(".ctime-probe"), post_ctime)?;
    pool.advance_all_watermarks_locked(lock, &mut state, post_ctime)?;
    pool.write_state_locked(lock, &state)?;

    Ok(CheckpointRollbackReceipt {
        fork_id: fork.clone(),
        restored_label: target_cp.label,
        restored_seq: target_cp.seq,
        pruned_checkpoints: pruned,
        merkle_root: cp_manifest.merkle_root,
    })
}

/// Drops a single checkpoint from `fork` under an already-held exclusive `PoolLock`.
pub(crate) fn checkpoint_drop_locked(
    pool: &WorkspacePool,
    lock: &PoolLock,
    fork: &ForkId,
    label: &str,
    force: bool,
) -> Result<(), CowError> {
    validate_fork_label(fork.as_str())?;
    validate_checkpoint_label(label)?;

    let _lease = if force {
        None
    } else {
        Some(ForkLease::try_acquire_exclusive_idle(
            pool.meta_dir(),
            fork.as_str(),
        )?)
    };

    let mut state = pool.read_state_locked(lock)?;
    if !state.forks.contains_key(fork.as_str()) {
        return Err(CowError::ForkNotFound(fork.0.clone()));
    }
    let cur_base = pool.base_manifest()?;
    if pool.probe_strategy() == CowStrategy::HardlinkCow {
        pool.verify_hardlink_inodes_locked(lock, &mut state, &cur_base)?;
    }

    let mut stack = load_stack_if_exists(pool.meta_dir(), fork.as_str())?.unwrap_or_default();
    let Some(pos) = stack.checkpoints.iter().position(|c| c.label == label) else {
        return Err(CowError::CheckpointNotFound {
            fork_id: fork.0.clone(),
            label: label.to_string(),
        });
    };
    let removed = stack.checkpoints.remove(pos);

    // Durable stack.json update FIRST, then delete snap/manifest and GC unreferenced objects.
    save_stack(pool.meta_dir(), fork.as_str(), &stack)?;
    let cp_dir = fork_checkpoint_dir(pool.meta_dir(), fork.as_str());
    let _ = backend::remove_tree_safe(
        &cp_dir
            .join("snaps")
            .join(snap_dir_name(removed.seq, &removed.label)),
    );
    let _ = std::fs::remove_file(
        cp_dir
            .join("manifests")
            .join(manifest_file_name(removed.seq, &removed.label)),
    );
    gc_fork_checkpoint_orphans(pool.meta_dir(), fork.as_str())?;

    let post_ctime = probe_fs_ctime_ns(&pool.meta_dir().join(".ctime-probe"))?;
    wait_past_fs_tick(&pool.meta_dir().join(".ctime-probe"), post_ctime)?;
    pool.advance_all_watermarks_locked(lock, &mut state, post_ctime)?;
    pool.write_state_locked(lock, &state)?;
    Ok(())
}

/// Validates and recovers a single checkpoint rollback journal (`rollback.json`) according to the
/// exhaustive `(state, used_exchange, fork_present, staged_present, backup_present)` recovery table.
pub(crate) fn recover_checkpoint_rollback_journal(
    meta_dir: &Path,
    tx_dir: &Path,
    journal: &CheckpointRollbackJournal,
) -> Result<(), CowError> {
    validate_rollback_journal(journal)?;
    let forks_dir = meta_dir.join("forks");
    let forks_fd = open_dir_root_nofollow(&forks_dir)?;

    let fork_stat = fstatat_nofollow_fd(
        forks_fd.as_fd(),
        OsStr::new(&journal.fork_id),
        &forks_dir.join(&journal.fork_id),
    )
    .ok();
    let staged_exists = fstatat_nofollow_fd(
        forks_fd.as_fd(),
        OsStr::new(&journal.staged_name),
        &forks_dir.join(&journal.staged_name),
    )
    .is_ok();
    let backup_exists = fstatat_nofollow_fd(
        forks_fd.as_fd(),
        OsStr::new(&journal.backup_name),
        &forks_dir.join(&journal.backup_name),
    )
    .is_ok();

    match journal.state {
        RollbackState::Staging => {
            if staged_exists {
                backend::remove_tree_safe(&forks_dir.join(&journal.staged_name))?;
            }
            if backup_exists {
                backend::remove_tree_safe(&forks_dir.join(&journal.backup_name))?;
            }
            sync_dir_fd(forks_fd.as_fd(), &forks_dir)?;
            backend::remove_tree_safe(tx_dir)?;
        }
        RollbackState::Swapping if journal.used_exchange => {
            let Some(fstat) = fork_stat else {
                return Err(CowError::CorruptedMetadata(format!(
                    "checkpoint rollback recovery: fork `{}` missing during RENAME_EXCHANGE",
                    journal.fork_id
                )));
            };
            if fstat.ino == journal.original_dir_ino {
                // Swap did NOT execute: clean up staged tree and leave original fork intact.
                if staged_exists {
                    backend::remove_tree_safe(&forks_dir.join(&journal.staged_name))?;
                }
                sync_dir_fd(forks_fd.as_fd(), &forks_dir)?;
                backend::remove_tree_safe(tx_dir)?;
            } else if journal.staged_dir_ino != 0 && fstat.ino == journal.staged_dir_ino {
                // Swap SUCCEEDED: roll forward idempotently (prune stack.json first, then clean old tree).
                let _ = finalize_committed_rollback(meta_dir, journal, tx_dir)?;
            } else {
                return Err(CowError::CorruptedMetadata(format!(
                    "checkpoint rollback recovery: fork `{}` inode {} matches neither original {} nor staged {}",
                    journal.fork_id, fstat.ino, journal.original_dir_ino, journal.staged_dir_ino
                )));
            }
        }
        RollbackState::Swapping => {
            let fork_exists = fork_stat.is_some();
            match (fork_exists, staged_exists, backup_exists) {
                (true, true, false) => {
                    // Crash before backup move: discard staged tree, keep original fork.
                    backend::remove_tree_safe(&forks_dir.join(&journal.staged_name))?;
                    sync_dir_fd(forks_fd.as_fd(), &forks_dir)?;
                    backend::remove_tree_safe(tx_dir)?;
                }
                (false, _, true) => {
                    // Crash after backup move, before staged -> fork: restore backup -> fork, discard staged if present.
                    renameat_fd(
                        forks_fd.as_fd(),
                        OsStr::new(&journal.backup_name),
                        forks_fd.as_fd(),
                        OsStr::new(&journal.fork_id),
                        &forks_dir,
                    )?;
                    sync_dir_fd(forks_fd.as_fd(), &forks_dir)?;
                    if staged_exists {
                        backend::remove_tree_safe(&forks_dir.join(&journal.staged_name))?;
                        sync_dir_fd(forks_fd.as_fd(), &forks_dir)?;
                    }
                    backend::remove_tree_safe(tx_dir)?;
                }
                (true, false, true) | (true, false, false) => {
                    // Swap completed: roll forward idempotently.
                    let _ = finalize_committed_rollback(meta_dir, journal, tx_dir)?;
                }
                (false, _, false) => {
                    return Err(CowError::CorruptedMetadata(format!(
                        "checkpoint rollback recovery: both fork `{}` and backup `{}` are missing",
                        journal.fork_id, journal.backup_name
                    )));
                }
                (true, true, true) => {
                    // Ambiguous extra dir: check inode to decide safely.
                    let ino = fork_stat.map(|s| s.ino).unwrap_or(0);
                    if ino == journal.original_dir_ino {
                        backend::remove_tree_safe(&forks_dir.join(&journal.staged_name))?;
                        backend::remove_tree_safe(&forks_dir.join(&journal.backup_name))?;
                        sync_dir_fd(forks_fd.as_fd(), &forks_dir)?;
                        backend::remove_tree_safe(tx_dir)?;
                    } else if journal.staged_dir_ino != 0 && ino == journal.staged_dir_ino {
                        let _ = finalize_committed_rollback(meta_dir, journal, tx_dir)?;
                    } else {
                        return Err(CowError::CorruptedMetadata(format!(
                            "checkpoint rollback recovery: ambiguous state for fork `{}`",
                            journal.fork_id
                        )));
                    }
                }
            }
        }
        RollbackState::Committed => {
            let _ = finalize_committed_rollback(meta_dir, journal, tx_dir)?;
        }
    }
    Ok(())
}

fn finalize_committed_rollback(
    meta_dir: &Path,
    journal: &CheckpointRollbackJournal,
    tx_dir: &Path,
) -> Result<Vec<String>, CowError> {
    let mut pruned_labels = Vec::new();
    let mut stack = load_stack_if_exists(meta_dir, &journal.fork_id)?.unwrap_or_default();
    let mut to_remove = Vec::new();
    stack.checkpoints.retain(|cp| {
        if cp.seq > journal.target_seq {
            pruned_labels.push(cp.label.clone());
            to_remove.push((cp.seq, cp.label.clone()));
            false
        } else {
            true
        }
    });
    // Durably persist pruned stack.json BEFORE removing any snapshot/manifest/object.
    save_stack(meta_dir, &journal.fork_id, &stack)?;

    let forks_dir = meta_dir.join("forks");
    let _ = backend::remove_tree_safe(&forks_dir.join(&journal.backup_name));
    let _ = backend::remove_tree_safe(&forks_dir.join(&journal.staged_name));
    if let Ok(forks_fd) = open_dir_root_nofollow(&forks_dir) {
        let _ = sync_dir_fd(forks_fd.as_fd(), &forks_dir);
    }

    let cp_dir = fork_checkpoint_dir(meta_dir, &journal.fork_id);
    for (seq, label) in to_remove {
        let _ = backend::remove_tree_safe(&cp_dir.join("snaps").join(snap_dir_name(seq, &label)));
        let _ = std::fs::remove_file(
            cp_dir
                .join("manifests")
                .join(manifest_file_name(seq, &label)),
        );
    }
    gc_fork_checkpoint_orphans(meta_dir, &journal.fork_id)?;
    backend::remove_tree_safe(tx_dir)?;
    Ok(pruned_labels)
}

/// Garbage-collects orphan `.tmp-*` directories and unreferenced checkpoint snaps, manifests,
/// and content-addressed objects across all forks under `.cow-wt/checkpoints/`.
///
/// Fails closed if any fork's `stack.json` or referenced checkpoint manifest is unreadable or
/// corrupt so GC never deletes live checkpoints on metadata error.
pub(crate) fn gc_all_checkpoint_orphans(meta_dir: &Path) -> Result<(), CowError> {
    let ckpt_root = meta_dir.join("checkpoints");
    let root_fd = match open_dir_root_nofollow(&ckpt_root) {
        Ok(fd) => fd,
        Err(CowError::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound => {
            return Ok(());
        }
        Err(e) => return Err(e),
    };
    let names = read_dir_fd_entries(root_fd.as_fd(), &ckpt_root)?;
    for name in names {
        let Some(fork_id) = name.to_str() else {
            continue;
        };
        if validate_fork_label(fork_id).is_err() {
            continue;
        }
        let stat = fstatat_nofollow_fd(root_fd.as_fd(), &name, &ckpt_root.join(&name))?;
        if stat.is_dir() {
            gc_fork_checkpoint_orphans(meta_dir, fork_id)?;
        }
    }
    Ok(())
}

/// Fail-closed orphan GC for a single fork's checkpoint store.
pub(crate) fn gc_fork_checkpoint_orphans(meta_dir: &Path, fork_id: &str) -> Result<(), CowError> {
    validate_fork_label(fork_id)?;
    let cp_dir = fork_checkpoint_dir(meta_dir, fork_id);
    if !cp_dir.is_dir() {
        return Ok(());
    }
    let stack_opt = load_stack_if_exists(meta_dir, fork_id)?;
    let Some(stack) = stack_opt else {
        // If `stack.json` does not exist yet (e.g. crashed during first checkpoint creation),
        // clean only `.tmp-*` staging artifacts; never delete non-tmp entries blindly.
        clean_tmp_prefix_entries(&cp_dir.join("snaps"))?;
        clean_tmp_prefix_entries(&cp_dir.join("objects"))?;
        clean_tmp_prefix_entries(&cp_dir.join("manifests"))?;
        return Ok(());
    };

    let mut ref_snaps: BTreeSet<String> = BTreeSet::new();
    let mut ref_manifests: BTreeSet<String> = BTreeSet::new();
    let mut ref_objects: BTreeSet<String> = BTreeSet::new();

    for cp in &stack.checkpoints {
        let sname = snap_dir_name(cp.seq, &cp.label);
        let mname = manifest_file_name(cp.seq, &cp.label);
        ref_snaps.insert(sname);
        ref_manifests.insert(mname.clone());

        let mpath = cp_dir.join("manifests").join(&mname);
        // Fail closed if any referenced checkpoint manifest is missing or unparseable!
        let m: Manifest = read_json(&mpath)?;
        for entry in m.entries.values() {
            if matches!(entry.kind, EntryKind::Regular { .. }) {
                ref_objects.insert(hex_root(&entry.blake3));
            }
        }
    }

    // 1. Prune unreferenced & `.tmp-*` snaps.
    let snaps_dir = cp_dir.join("snaps");
    if let Ok(snaps_fd) = open_dir_root_nofollow(&snaps_dir) {
        for name in read_dir_fd_entries(snaps_fd.as_fd(), &snaps_dir)? {
            let keep = name.to_str().is_some_and(|s| ref_snaps.contains(s));
            if !keep {
                backend::remove_tree_safe(&snaps_dir.join(&name))?;
            }
        }
    }

    // 2. Prune unreferenced & `.tmp-*` manifests.
    let manifests_dir = cp_dir.join("manifests");
    if let Ok(mfd) = open_dir_root_nofollow(&manifests_dir) {
        for name in read_dir_fd_entries(mfd.as_fd(), &manifests_dir)? {
            let keep = name.to_str().is_some_and(|s| ref_manifests.contains(s));
            if !keep {
                let _ = unlinkat_fd(mfd.as_fd(), &name, 0, &manifests_dir.join(&name));
            }
        }
    }

    // 3. Prune unreferenced & `.tmp-*` objects.
    let objects_dir = cp_dir.join("objects");
    if let Ok(ofd) = open_dir_root_nofollow(&objects_dir) {
        for name in read_dir_fd_entries(ofd.as_fd(), &objects_dir)? {
            let keep = name.to_str().is_some_and(|s| ref_objects.contains(s));
            if !keep {
                let _ = unlinkat_fd(ofd.as_fd(), &name, 0, &objects_dir.join(&name));
            }
        }
    }

    Ok(())
}

fn clean_tmp_prefix_entries(dir: &Path) -> Result<(), CowError> {
    let Ok(fd) = open_dir_root_nofollow(dir) else {
        return Ok(());
    };
    for name in read_dir_fd_entries(fd.as_fd(), dir)? {
        if name.to_str().is_some_and(|s| s.starts_with(".tmp-")) {
            backend::remove_tree_safe(&dir.join(&name))?;
        }
    }
    Ok(())
}

fn validate_rollback_journal(j: &CheckpointRollbackJournal) -> Result<(), CowError> {
    validate_fork_label(&j.fork_id)?;
    validate_checkpoint_label(&j.target_label)?;
    validate_internal_dir_name(&j.staged_name, ".rollback-")?;
    validate_internal_dir_name(&j.backup_name, ".backup-")?;
    Ok(())
}

fn validate_internal_dir_name(name: &str, required_prefix: &str) -> Result<(), CowError> {
    if !name.starts_with(required_prefix)
        || name.len() > 128
        || name.contains('/')
        || name.contains('\0')
        || name.contains("..")
    {
        return Err(CowError::ConfinementViolation {
            path: PathBuf::from(name),
            reason: format!(
                "invalid checkpoint rollback temp name (expected `{required_prefix}*`)"
            ),
        });
    }
    Ok(())
}

fn persist_rollback_journal(
    tx_dir: &Path,
    journal: &CheckpointRollbackJournal,
) -> Result<(), CowError> {
    let bytes = serde_json::to_vec_pretty(journal)
        .map_err(|e| CowError::CorruptedMetadata(e.to_string()))?;
    let tx_fd = open_dir_root_nofollow(tx_dir)?;
    let tmp_name = OsStr::new("rollback.json.tmp");
    let dst_name = OsStr::new("rollback.json");
    let _ = unlinkat_fd(tx_fd.as_fd(), tmp_name, 0, tx_dir);
    let mut f = open_file_create_new_beneath_fd(tx_fd.as_fd(), tmp_name, 0o600, tx_dir)?;
    f.write_all(&bytes).map_err(|e| CowError::io(tx_dir, e))?;
    f.sync_all().map_err(|e| CowError::io(tx_dir, e))?;
    drop(f);
    renameat_fd(tx_fd.as_fd(), tmp_name, tx_fd.as_fd(), dst_name, tx_dir)?;
    sync_dir_fd(tx_fd.as_fd(), tx_dir)
}

/// Stores a regular file from `fork_fd` into content-addressed read-only `objects/<blake3>`,
/// verifying live bytes and catching any in-place tamper on a shared birth-base inode.
///
/// Returns `Ok(None)` if the file was concurrently unlinked (`ENOENT`), or
/// `Ok(Some((obj_name, actual_meta, changed_from_scan)))` on success.
fn store_live_object_verified(
    fork_fd: BorrowedFd<'_>,
    rel: &Path,
    objects_fd: BorrowedFd<'_>,
    birth_entry: Option<&EntryMeta>,
    cached_scan_entry: Option<&EntryMeta>,
    newly_created_objects: &mut Vec<OsString>,
) -> Result<Option<(OsString, EntryMeta, bool)>, CowError> {
    let mut src = match open_regular_beneath_fd(fork_fd, rel) {
        Ok(f) => f,
        Err(CowError::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound => {
            return Ok(None);
        }
        Err(e) => return Err(e),
    };
    let src_stat = fstat_fd(src.as_fd(), rel)?;

    // Fast content-deduplication path when file stat is completely unchanged since scan and
    // an immutable `0400` object already exists in `objects/`.
    if let Some(entry) = cached_scan_entry {
        let same_stat = src_stat.ino == entry.ino
            && (entry.dev == 0 || src_stat.dev == entry.dev)
            && src_stat.size == entry.size
            && src_stat.mtime_ns == entry.mtime_ns
            && src_stat.ctime_ns == entry.ctime_ns
            && (src_stat.mode & 0o777) == (entry.mode & 0o777);
        if same_stat {
            let obj_name = OsString::from(hex_root(&entry.blake3));
            if let Ok(st) = fstatat_nofollow_fd(objects_fd, &obj_name, rel) {
                if st.is_regular() && !st.is_writable() {
                    return Ok(Some((obj_name, entry.clone(), false)));
                }
            }
        }
    }

    let seq = OBJ_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_name = OsString::from(format!(
        ".tmp-obj-{}-{}-{seq}",
        std::process::id(),
        now_ns()
    ));
    let mut dst = open_file_create_new_beneath_fd(objects_fd, &tmp_name, 0o600, rel)?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"file\0");
    let mut buf = [0u8; 64 * 1024];
    let mut copied = 0u64;
    loop {
        let n = match src.read(&mut buf) {
            Ok(n) => n,
            Err(e) => {
                drop(dst);
                let _ = unlinkat_fd(objects_fd, &tmp_name, 0, rel);
                return Err(CowError::io(rel, e));
            }
        };
        if n == 0 {
            break;
        }
        copied = copied.saturating_add(n as u64);
        hasher.update(&buf[..n]);
        if let Err(e) = dst.write_all(&buf[..n]) {
            drop(dst);
            let _ = unlinkat_fd(objects_fd, &tmp_name, 0, rel);
            return Err(CowError::io(rel, e));
        }
    }
    let actual_blake3 = *hasher.finalize().as_bytes();

    // Fail closed if a shared birth-base inode was tampered with in place.
    if let Some(bm) = birth_entry {
        if matches!(bm.kind, EntryKind::Regular { .. })
            && src_stat.ino == bm.ino
            && (bm.dev == 0 || src_stat.dev == bm.dev)
            && (src_stat.is_writable() || actual_blake3 != bm.blake3)
        {
            drop(dst);
            let _ = unlinkat_fd(objects_fd, &tmp_name, 0, rel);
            return Err(CowError::HardlinkInPlaceViolation {
                path: rel.to_path_buf(),
                base_ino: bm.ino,
            });
        }
    }

    // Store objects strictly owner-read-only (`0400`) inside the `0700` checkpoints dir so private
    // files are never widened and deduplicated payloads stay immutable.
    if let Err(e) = dst.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(0o400)) {
        drop(dst);
        let _ = unlinkat_fd(objects_fd, &tmp_name, 0, rel);
        return Err(CowError::io(rel, e));
    }
    if let Err(e) = dst.sync_all() {
        drop(dst);
        let _ = unlinkat_fd(objects_fd, &tmp_name, 0, rel);
        return Err(CowError::io(rel, e));
    }
    drop(dst);

    let obj_name = OsString::from(hex_root(&actual_blake3));
    if let Ok(st) = fstatat_nofollow_fd(objects_fd, &obj_name, rel) {
        if st.is_regular() && !st.is_writable() {
            let _ = unlinkat_fd(objects_fd, &tmp_name, 0, rel);
        } else if let Err(e) = renameat_fd(objects_fd, &tmp_name, objects_fd, &obj_name, rel) {
            let _ = unlinkat_fd(objects_fd, &tmp_name, 0, rel);
            return Err(e);
        } else {
            newly_created_objects.push(obj_name.clone());
        }
    } else if let Err(e) = renameat_fd(objects_fd, &tmp_name, objects_fd, &obj_name, rel) {
        let _ = unlinkat_fd(objects_fd, &tmp_name, 0, rel);
        return Err(e);
    } else {
        newly_created_objects.push(obj_name.clone());
    }

    // Record `ino = 0` when falling back from a birth-base inode match so rollback always
    // copies out of `objects/` into a fresh writable fork inode rather than hardlinking `objects/`.
    let matches_birth_ino = birth_entry
        .is_some_and(|bm| bm.ino == src_stat.ino && (bm.dev == 0 || bm.dev == src_stat.dev));
    let actual_kind = EntryKind::Regular {
        exec: src_stat.is_exec(),
    };
    let actual_meta = EntryMeta {
        kind: actual_kind.clone(),
        size: copied,
        mtime_ns: src_stat.mtime_ns,
        ctime_ns: src_stat.ctime_ns,
        dev: if matches_birth_ino { 0 } else { src_stat.dev },
        ino: if matches_birth_ino { 0 } else { src_stat.ino },
        mode: src_stat.mode & 0o777,
        blake3: actual_blake3,
    };
    let changed_from_scan = cached_scan_entry.is_none_or(|e| {
        e.kind != actual_meta.kind
            || e.size != actual_meta.size
            || e.blake3 != actual_meta.blake3
            || (e.mode & 0o777) != actual_meta.mode
            || e.ino != actual_meta.ino
            || e.dev != actual_meta.dev
    });
    Ok(Some((obj_name, actual_meta, changed_from_scan)))
}

fn copy_and_verify_blake3<R: Read, W: Write>(
    src: &mut R,
    dst: &mut W,
    expected_blake3: [u8; 32],
    ctx: &Path,
) -> Result<(), CowError> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"file\0");
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = src.read(&mut buf).map_err(|e| CowError::io(ctx, e))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        dst.write_all(&buf[..n]).map_err(|e| CowError::io(ctx, e))?;
    }
    if *hasher.finalize().as_bytes() != expected_blake3 {
        return Err(CowError::CorruptedMetadata(format!(
            "file `{}` failed BLAKE3 verification during checkpoint transfer",
            ctx.display()
        )));
    }
    Ok(())
}

/// Recursively calls `fsync(2)` on every directory bottom-up (deepest children first, then `dir_fd`),
/// holding strictly O(depth) open directory descriptors so wide trees never hit `EMFILE`.
pub(crate) fn sync_tree_bottom_up_fd(
    dir_fd: BorrowedFd<'_>,
    ctx: &Path,
    depth: usize,
    max_depth: usize,
) -> Result<(), CowError> {
    if depth > max_depth {
        return Err(CowError::LimitExceeded(format!(
            "directory nesting depth exceeded {max_depth}"
        )));
    }
    let names = read_dir_fd_entries(dir_fd, ctx)?;
    for name in names {
        let child_ctx = ctx.join(&name);
        let stat = fstatat_nofollow_fd(dir_fd, &name, &child_ctx)?;
        if stat.is_dir() {
            let child_fd = open_dir_at_fd(dir_fd, &name, &child_ctx)?;
            sync_tree_bottom_up_fd(child_fd.as_fd(), &child_ctx, depth + 1, max_depth)?;
        }
    }
    sync_dir_fd(dir_fd, ctx)
}
