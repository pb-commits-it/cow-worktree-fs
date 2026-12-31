use crate::confinement::{
    fstatat_beneath_fd, fstatat_nofollow_fd, open_dir_at_fd, open_dir_root_nofollow,
    open_file_create_new_beneath_fd, open_file_read_at_fd, open_fork_root_fd,
    open_regular_beneath_fd, renameat_fd, symlinkat_fd, validate_relative_path,
    validate_symlink_target,
};
use crate::error::CowError;
use crate::merkle::merge3::MergePlan;
use crate::sys::{create_dir_0700, sync_dir_fd};
use crate::EntryKind;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::io::{Read, Write};
use std::os::fd::{AsFd, BorrowedFd};
use std::path::{Component, Path, PathBuf};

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
    /// Legacy v0.1 combined ops list (retained for seamless crash recovery of v0.1 `Applying` journals).
    #[serde(default)]
    pub file_ops: Vec<FileOpRecord>,
    pub dirs_to_delete: Vec<PathBuf>,
    /// Journal format version (`0`/`1` = v0.1 legacy order; `2` = v0.2 invertible 5-phase order).
    #[serde(default)]
    pub version: u32,
    /// Phase 3 file/symlink deletions (run before directory removals and upserts in v0.2).
    #[serde(default)]
    pub delete_ops: Vec<FileOpRecord>,
    /// Phase 4 directories being replaced by non-directories in Phase 5 (`dir -> file`/`symlink`).
    #[serde(default)]
    pub pre_upsert_dir_removals: Vec<PathBuf>,
    /// Original Unix mode bits for directories removed in Phase 4 so rollback restores modes verbatim.
    #[serde(default)]
    pub dir_modes: BTreeMap<PathBuf, u32>,
    /// Phase 5 regular-file and symlink upserts (run after deletes and directory removals in v0.2).
    #[serde(default)]
    pub upsert_ops: Vec<FileOpRecord>,
}

/// Source from which `stage_transaction_with_source` reads regular-file payloads.
#[derive(Clone, Copy)]
pub(crate) enum StageSource<'a> {
    /// Read from active fork trees beneath `<meta_dir>/forks/<source_fork>/<rel>`.
    Forks(&'a Path),
    /// Read content-addressed blobs from `blobs/<blake3-hex>` strictly beneath a verified bundle fd.
    BundleFd(BorrowedFd<'a>),
}

/// Validates target paths, stages files with BLAKE3 verification + mode preservation + `fsync`,
/// and records an invertible 5-phase `JournalRecord` (`version = 2`).
pub(crate) fn stage_transaction_with_source(
    root: &Path,
    source: StageSource<'_>,
    tx_dir: &Path,
    tx_id: &str,
    plan: &MergePlan,
) -> Result<JournalRecord, CowError> {
    create_dir_0700(tx_dir)?;
    let stage_dir = tx_dir.join("stage");
    let backup_dir = tx_dir.join("backup");
    create_dir_0700(&stage_dir)?;
    create_dir_0700(&backup_dir)?;

    let root_fd = open_dir_root_nofollow(root)?;
    let stage_fd = open_dir_root_nofollow(&stage_dir)?;
    let tx_fd = open_dir_root_nofollow(tx_dir)?;

    let pre_mkdir_set: BTreeSet<&Path> = plan
        .pre_mkdir_deletes
        .iter()
        .map(PathBuf::as_path)
        .collect();
    let pre_upsert_dir_set: BTreeSet<&Path> = plan
        .pre_upsert_dir_removals
        .iter()
        .map(PathBuf::as_path)
        .collect();

    let mut next_idx = 0usize;

    // Phase 1: pre_mkdir_deletes (file/symlink targets becoming directories).
    let mut pre_mkdir_deletes = Vec::new();
    for del_path in &plan.pre_mkdir_deletes {
        validate_relative_path(del_path)?;
        reject_symlink_ancestors_fd(root_fd.as_fd(), del_path, &BTreeSet::new())?;
        let had_original = fstatat_beneath_fd(root_fd.as_fd(), del_path)?.is_some();
        pre_mkdir_deletes.push(FileOpRecord {
            index: next_idx,
            rel_path: del_path.clone(),
            is_delete: true,
            had_original,
        });
        next_idx += 1;
    }

    // Phase 2: dirs_to_create (shallowest-first).
    let mut dirs_to_create = Vec::new();
    for rel_dir in &plan.dirs_to_create {
        validate_relative_path(rel_dir)?;
        reject_symlink_ancestors_fd(root_fd.as_fd(), rel_dir, &pre_mkdir_set)?;
        let exists = match fstatat_beneath_fd(root_fd.as_fd(), rel_dir) {
            Ok(Some(_)) => true,
            Ok(None) => false,
            Err(CowError::ConfinementViolation { .. })
                if has_ancestor_in(rel_dir, &pre_mkdir_set) =>
            {
                false
            }
            Err(e) => return Err(e),
        };
        if !exists || pre_mkdir_set.contains(rel_dir.as_path()) {
            dirs_to_create.push(rel_dir.clone());
        }
    }

    // Phase 3: delete_ops (files/symlinks deleted, including descendants of dir -> non-dir flips).
    let mut delete_ops = Vec::new();
    for del_path in &plan.deletes {
        validate_relative_path(del_path)?;
        reject_symlink_ancestors_fd(root_fd.as_fd(), del_path, &pre_mkdir_set)?;
        let had_original = fstatat_beneath_fd(root_fd.as_fd(), del_path)?.is_some();
        let idx = next_idx;
        next_idx += 1;
        delete_ops.push(FileOpRecord {
            index: idx,
            rel_path: del_path.clone(),
            is_delete: true,
            had_original,
        });
    }

    // Phase 4: dirs_to_delete ∪ pre_upsert_dir_removals with recorded original modes for rollback.
    let mut dirs_to_delete = Vec::new();
    let mut pre_upsert_dir_removals = Vec::new();
    let mut dir_modes: BTreeMap<PathBuf, u32> = BTreeMap::new();
    for rel_dir in &plan.dirs_to_delete {
        validate_relative_path(rel_dir)?;
        reject_symlink_ancestors_fd(root_fd.as_fd(), rel_dir, &pre_mkdir_set)?;
        if let Some(stat) = fstatat_beneath_fd(root_fd.as_fd(), rel_dir)? {
            if stat.is_dir() {
                dir_modes.insert(rel_dir.clone(), stat.mode & 0o777);
            }
        }
        dirs_to_delete.push(rel_dir.clone());
    }
    for rel_dir in &plan.pre_upsert_dir_removals {
        validate_relative_path(rel_dir)?;
        reject_symlink_ancestors_fd(root_fd.as_fd(), rel_dir, &pre_mkdir_set)?;
        if let Some(stat) = fstatat_beneath_fd(root_fd.as_fd(), rel_dir)? {
            if stat.is_dir() {
                dir_modes.insert(rel_dir.clone(), stat.mode & 0o777);
            }
        }
        pre_upsert_dir_removals.push(rel_dir.clone());
    }

    // Phase 5: upsert_ops (staged regular files & symlinks).
    // Any path in `pre_upsert_dir_removals` gets `had_original = false` explicitly because Phase 4
    // removes the old directory before Phase 5 places the replacement file or symlink.
    let bundle_blobs_fd = match source {
        StageSource::Forks(_) => None,
        StageSource::BundleFd(bfd) => {
            if plan
                .upserts
                .iter()
                .any(|u| matches!(u.meta.kind, EntryKind::Regular { .. }))
            {
                Some(open_dir_at_fd(
                    bfd,
                    OsStr::new("blobs"),
                    Path::new("blobs"),
                )?)
            } else {
                None
            }
        }
    };

    let mut upsert_ops = Vec::new();
    for upsert in &plan.upserts {
        validate_relative_path(&upsert.path)?;
        reject_symlink_ancestors_fd(root_fd.as_fd(), &upsert.path, &pre_mkdir_set)?;
        let idx = next_idx;
        next_idx += 1;
        let op_name = OsString::from(format!("op-{idx}"));
        match &upsert.meta.kind {
            EntryKind::Regular { exec } => {
                let target_mode = if upsert.meta.mode != 0 {
                    upsert.meta.mode & 0o777
                } else if *exec {
                    0o755
                } else {
                    0o644
                };
                let mut src = match source {
                    StageSource::Forks(meta_dir) => {
                        let fork_fd = open_fork_root_fd(meta_dir, upsert.source_fork.as_str())?;
                        open_regular_beneath_fd(fork_fd.as_fd(), &upsert.path)?
                    }
                    StageSource::BundleFd(_) => {
                        let blobs_fd = bundle_blobs_fd.as_ref().ok_or_else(|| {
                            CowError::CorruptedMetadata(
                                "bundle missing blobs/ directory for regular upsert".to_string(),
                            )
                        })?;
                        let blob_hex = crate::pool::hex_root(&upsert.meta.blake3);
                        open_file_read_at_fd(blobs_fd.as_fd(), OsStr::new(&blob_hex), &upsert.path)?
                    }
                };
                stage_regular_reader(
                    &mut src,
                    &upsert.path,
                    stage_fd.as_fd(),
                    &op_name,
                    target_mode,
                    upsert.meta.blake3,
                )?;
            }
            EntryKind::Symlink { target } => {
                validate_symlink_target(&upsert.path, target.as_slice())?;
                symlinkat_fd(target.as_slice(), stage_fd.as_fd(), &op_name, &upsert.path)?;
            }
            EntryKind::Dir => continue,
        }
        let had_original = if pre_upsert_dir_set.contains(upsert.path.as_path()) {
            false
        } else {
            match fstatat_beneath_fd(root_fd.as_fd(), &upsert.path) {
                Ok(Some(_)) => true,
                Ok(None) => false,
                Err(CowError::ConfinementViolation { .. })
                    if has_ancestor_in(&upsert.path, &pre_mkdir_set) =>
                {
                    false
                }
                Err(e) => return Err(e),
            }
        };
        upsert_ops.push(FileOpRecord {
            index: idx,
            rel_path: upsert.path.clone(),
            is_delete: false,
            had_original,
        });
    }

    let record = JournalRecord {
        tx_id: tx_id.to_string(),
        state: JournalState::Prepared,
        pre_mkdir_deletes,
        dirs_to_create,
        file_ops: Vec::new(),
        dirs_to_delete,
        version: 2,
        delete_ops,
        pre_upsert_dir_removals,
        dir_modes,
        upsert_ops,
    };
    persist_journal(tx_dir, &record)?;
    sync_dir_fd(stage_fd.as_fd(), &stage_dir)?;
    sync_dir_fd(tx_fd.as_fd(), tx_dir)?;
    Ok(record)
}

fn has_ancestor_in(rel: &Path, set: &BTreeSet<&Path>) -> bool {
    rel.ancestors()
        .skip(1)
        .any(|a| !a.as_os_str().is_empty() && set.contains(a))
}

fn stage_regular_reader<R: Read>(
    src: &mut R,
    rel: &Path,
    stage_fd: BorrowedFd<'_>,
    stage_name: &OsStr,
    mode: u32,
    expected_blake3: [u8; 32],
) -> Result<(), CowError> {
    let mut dst = open_file_create_new_beneath_fd(stage_fd, stage_name, mode, rel)?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"file\0");
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = src.read(&mut buf).map_err(|e| CowError::io(rel, e))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        dst.write_all(&buf[..n]).map_err(|e| CowError::io(rel, e))?;
    }
    if *hasher.finalize().as_bytes() != expected_blake3 {
        return Err(CowError::CorruptedMetadata(format!(
            "staged file `{}` changed during merge preparation",
            rel.display()
        )));
    }
    dst.sync_all().map_err(|e| CowError::io(rel, e))?;
    Ok(())
}

/// Checks every existing strict ancestor of `rel` beneath `root_fd` via `fstatat(AT_SYMLINK_NOFOLLOW)`
/// + `openat(O_DIRECTORY | O_NOFOLLOW)`, rejecting symlinked ancestors unless replaced in `allowed_replaced`.
pub(crate) fn reject_symlink_ancestors_fd(
    root_fd: BorrowedFd<'_>,
    rel: &Path,
    allowed_replaced: &BTreeSet<&Path>,
) -> Result<(), CowError> {
    let Some(parent) = rel.parent() else {
        return Ok(());
    };
    if parent.as_os_str().is_empty() {
        return Ok(());
    }
    let mut cur_path = PathBuf::new();
    let mut held: Option<std::os::fd::OwnedFd> = None;
    for comp in parent.components() {
        let Component::Normal(name) = comp else {
            return Err(CowError::InvalidPath(rel.to_path_buf()));
        };
        cur_path.push(name);
        let dir_fd = match &held {
            Some(fd) => fd.as_fd(),
            None => root_fd,
        };
        match fstatat_nofollow_fd(dir_fd, name, &cur_path) {
            Ok(stat) => {
                if stat.is_symlink() {
                    if allowed_replaced.contains(cur_path.as_path()) {
                        return Ok(());
                    }
                    return Err(CowError::ConfinementViolation {
                        path: rel.to_path_buf(),
                        reason: "symlinked ancestor inside workspace root".to_string(),
                    });
                }
                if !stat.is_dir() {
                    if allowed_replaced.contains(cur_path.as_path()) {
                        return Ok(());
                    }
                    return Err(CowError::ConfinementViolation {
                        path: rel.to_path_buf(),
                        reason: "non-directory ancestor inside workspace root".to_string(),
                    });
                }
                let next = open_dir_at_fd(dir_fd, name, &cur_path)?;
                held = Some(next);
            }
            Err(CowError::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound => {
                return Ok(());
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

pub(crate) fn persist_journal(tx_dir: &Path, record: &JournalRecord) -> Result<(), CowError> {
    let bytes = serde_json::to_vec_pretty(record)
        .map_err(|e| CowError::CorruptedMetadata(e.to_string()))?;
    let tx_fd = open_dir_root_nofollow(tx_dir)?;
    let tmp_name = OsStr::new("journal.json.tmp");
    let dst_name = OsStr::new("journal.json");
    let _ = crate::confinement::unlinkat_fd(tx_fd.as_fd(), tmp_name, 0, tx_dir);
    let mut f = open_file_create_new_beneath_fd(tx_fd.as_fd(), tmp_name, 0o600, tx_dir)?;
    f.write_all(&bytes).map_err(|e| CowError::io(tx_dir, e))?;
    f.sync_all().map_err(|e| CowError::io(tx_dir, e))?;
    drop(f);
    renameat_fd(tx_fd.as_fd(), tmp_name, tx_fd.as_fd(), dst_name, tx_dir)?;
    sync_dir_fd(tx_fd.as_fd(), tx_dir)
}
