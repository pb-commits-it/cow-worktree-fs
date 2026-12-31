use crate::confinement::{
    fstatat_nofollow_fd, open_dir_at_fd, open_dir_root_nofollow, open_fork_root_fd,
    read_dir_fd_entries, EntryStat,
};
use crate::error::CowError;
use crate::merkle::manifest::{Manifest, META_DIR_NAME};
use crate::CowStrategy;
use crate::EntryKind;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::ffi::OsString;
use std::os::fd::{AsFd, BorrowedFd};
use std::path::{Path, PathBuf};

/// Resource dimension enforced by `WorkspaceQuota`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum QuotaResource {
    TotalBytes,
    AllocatedBytes,
    DeltaBytes,
    TmpBytes,
    CheckpointBytes,
    Files,
    Inodes,
}

/// Per-pool default or per-fork override resource limits.
///
/// Designed for runaway and cooperative agent containment (not kernel-hard OS sandboxing for
/// same-UID processes writing outside the workspace). Soft live `exec` overshoot is bounded by
/// `write_rate * (adaptive_interval + walk_duration)`, backed by hard fail-closed rejection on
/// `write_cow`, `checkpoint_create`, `plan_merge`, and `merge_atomic`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceQuota {
    /// Maximum unique-inode logical `st_size` bytes across `forks/<id>` + `tmp/<id>`.
    #[serde(default)]
    pub max_total_bytes: Option<u64>,
    /// Maximum unique-inode allocated `st_blocks * 512` bytes across `forks/<id>` + `tmp/<id>`.
    ///
    /// Note: on `HardlinkCow`, this counts unique inodes reachable from the fork including shared
    /// read-only base hardlinks; pair with `max_delta_bytes` to bound fork-local CoW divergence.
    #[serde(default)]
    pub max_allocated_bytes: Option<u64>,
    /// Maximum unique-inode non-base logical bytes inside `forks/<id>` (separate from `$TMPDIR`).
    #[serde(default)]
    pub max_delta_bytes: Option<u64>,
    /// Maximum unique-inode logical bytes inside `.cow-wt/tmp/<id>` (`$TMPDIR`).
    #[serde(default)]
    pub max_tmp_bytes: Option<u64>,
    /// Maximum unique-inode logical bytes under `.cow-wt/checkpoints/<id>/objects`.
    #[serde(default)]
    pub max_checkpoint_bytes: Option<u64>,
    /// Maximum filesystem entry count across `forks/<id>` + `tmp/<id>`.
    #[serde(default)]
    pub max_files: Option<usize>,
    /// Maximum distinct `(st_dev, st_ino)` count across regular files, symlinks, and directories.
    #[serde(default)]
    pub max_inodes: Option<u64>,
}

impl WorkspaceQuota {
    /// Returns `true` when no resource limit is configured.
    pub fn is_unbounded(&self) -> bool {
        self.max_total_bytes.is_none()
            && self.max_allocated_bytes.is_none()
            && self.max_delta_bytes.is_none()
            && self.max_tmp_bytes.is_none()
            && self.max_checkpoint_bytes.is_none()
            && self.max_files.is_none()
            && self.max_inodes.is_none()
    }

    /// Evaluates `usage` against configured limits, returning the first violated dimension.
    pub fn check_usage(&self, usage: &QuotaUsage) -> Option<QuotaBreach> {
        if let Some(lim) = self.max_total_bytes {
            if usage.total_bytes > lim {
                return Some(QuotaBreach {
                    resource: QuotaResource::TotalBytes,
                    limit: lim,
                    observed: usage.total_bytes,
                });
            }
        }
        if let Some(lim) = self.max_allocated_bytes {
            if usage.allocated_bytes > lim {
                return Some(QuotaBreach {
                    resource: QuotaResource::AllocatedBytes,
                    limit: lim,
                    observed: usage.allocated_bytes,
                });
            }
        }
        if let Some(lim) = self.max_delta_bytes {
            if usage.delta_bytes > lim {
                return Some(QuotaBreach {
                    resource: QuotaResource::DeltaBytes,
                    limit: lim,
                    observed: usage.delta_bytes,
                });
            }
        }
        if let Some(lim) = self.max_tmp_bytes {
            if usage.tmp_bytes > lim {
                return Some(QuotaBreach {
                    resource: QuotaResource::TmpBytes,
                    limit: lim,
                    observed: usage.tmp_bytes,
                });
            }
        }
        if let Some(lim) = self.max_checkpoint_bytes {
            if usage.checkpoint_bytes > lim {
                return Some(QuotaBreach {
                    resource: QuotaResource::CheckpointBytes,
                    limit: lim,
                    observed: usage.checkpoint_bytes,
                });
            }
        }
        if let Some(lim) = self.max_files {
            if usage.files > lim {
                return Some(QuotaBreach {
                    resource: QuotaResource::Files,
                    limit: lim as u64,
                    observed: usage.files as u64,
                });
            }
        }
        if let Some(lim) = self.max_inodes {
            if usage.inodes > lim {
                return Some(QuotaBreach {
                    resource: QuotaResource::Inodes,
                    limit: lim,
                    observed: usage.inodes,
                });
            }
        }
        None
    }
}

/// First violated quota resource reported by `check_quota` or live `exec` enforcement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuotaBreach {
    pub resource: QuotaResource,
    pub limit: u64,
    pub observed: u64,
}

/// Measured filesystem consumption across a fork, its `$TMPDIR`, and its checkpoint object store.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuotaUsage {
    pub total_bytes: u64,
    pub allocated_bytes: u64,
    pub delta_bytes: u64,
    pub tmp_bytes: u64,
    pub checkpoint_bytes: u64,
    pub files: usize,
    pub inodes: u64,
    pub breach: Option<QuotaBreach>,
}

/// Set of birth-base inodes used to distinguish untouched base hardlinks from fork-local delta bytes.
pub(crate) struct BirthInodeIndex {
    dev_inos: HashSet<(u64, u64)>,
    legacy_inos: HashSet<u64>,
}

impl BirthInodeIndex {
    pub(crate) fn from_manifest(birth_base: &Manifest) -> Self {
        let mut dev_inos = HashSet::new();
        let mut legacy_inos = HashSet::new();
        for meta in birth_base.entries.values() {
            if matches!(meta.kind, EntryKind::Regular { .. }) {
                if meta.dev != 0 {
                    dev_inos.insert((meta.dev, meta.ino));
                } else {
                    legacy_inos.insert(meta.ino);
                }
            }
        }
        Self {
            dev_inos,
            legacy_inos,
        }
    }

    pub(crate) fn is_birth_base_inode(&self, dev: u64, ino: u64) -> bool {
        self.dev_inos.contains(&(dev, ino)) || self.legacy_inos.contains(&ino)
    }
}

struct WalkAccum<'a> {
    strategy: CowStrategy,
    birth_base: &'a Manifest,
    birth_inodes: &'a BirthInodeIndex,
    fork_watermark_ns: i128,
    seen_inodes: HashSet<(u64, u64)>,
    seen_delta_inodes: HashSet<(u64, u64)>,
    seen_tmp_inodes: HashSet<(u64, u64)>,
    total_bytes: u64,
    allocated_bytes: u64,
    delta_bytes: u64,
    tmp_bytes: u64,
    files: usize,
    live_mode: bool,
    max_files_cap: usize,
    max_depth: usize,
    early_breach: Option<QuotaBreach>,
}

/// Measures quota usage across `forks/<fork_id>`, `tmp/<fork_id>`, and `checkpoints/<fork_id>/objects`
/// strictly via held directory file descriptors (zero `PoolLock` acquisition).
#[allow(clippy::too_many_arguments)]
pub(crate) fn measure_fork_quota(
    meta_dir: &Path,
    fork_id: &str,
    strategy: CowStrategy,
    birth_base: &Manifest,
    fork_watermark_ns: i128,
    quota: &WorkspaceQuota,
    pool_max_files: usize,
    pool_max_depth: usize,
    live_mode: bool,
) -> Result<QuotaUsage, CowError> {
    let birth_inodes = BirthInodeIndex::from_manifest(birth_base);
    let max_files_cap = quota
        .max_files
        .map(|q| q.min(pool_max_files))
        .unwrap_or(pool_max_files);

    let mut acc = WalkAccum {
        strategy,
        birth_base,
        birth_inodes: &birth_inodes,
        fork_watermark_ns,
        seen_inodes: HashSet::new(),
        seen_delta_inodes: HashSet::new(),
        seen_tmp_inodes: HashSet::new(),
        total_bytes: 0,
        allocated_bytes: 0,
        delta_bytes: 0,
        tmp_bytes: 0,
        files: 0,
        live_mode,
        max_files_cap,
        max_depth: pool_max_depth,
        early_breach: None,
    };

    // 1. Walk `forks/<fork_id>` via held fd.
    let fork_fd = open_fork_root_fd(meta_dir, fork_id)?;
    walk_tree_fd(fork_fd.as_fd(), false, &mut acc)?;

    // 2. Walk `tmp/<fork_id>` via held fd if present.
    if acc.early_breach.is_none() {
        let tmp_dir = meta_dir.join("tmp").join(fork_id);
        match open_dir_root_nofollow(&tmp_dir) {
            Ok(tmp_fd) => walk_tree_fd(tmp_fd.as_fd(), true, &mut acc)?,
            Err(CowError::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }

    // 3. Measure unique object bytes under `checkpoints/<fork_id>/objects`.
    let checkpoint_bytes = measure_checkpoint_objects_bytes(meta_dir, fork_id, live_mode)?;

    let mut usage = QuotaUsage {
        total_bytes: acc.total_bytes,
        allocated_bytes: acc.allocated_bytes,
        delta_bytes: acc.delta_bytes,
        tmp_bytes: acc.tmp_bytes,
        checkpoint_bytes,
        files: acc.files,
        inodes: acc.seen_inodes.len() as u64,
        breach: None,
    };

    usage.breach = acc.early_breach.or_else(|| quota.check_usage(&usage));
    Ok(usage)
}

struct DfsFrame {
    dir_fd: std::os::fd::OwnedFd,
    rel_dir: PathBuf,
    depth: usize,
    pending: std::vec::IntoIter<OsString>,
}

fn walk_tree_fd(
    root_fd: BorrowedFd<'_>,
    is_tmp: bool,
    acc: &mut WalkAccum<'_>,
) -> Result<(), CowError> {
    let initial = crate::confinement::open_dir_beneath_fd(root_fd, Path::new(""))?;
    let initial_names = match read_dir_fd_entries(initial.as_fd(), Path::new("")) {
        Ok(n) => n,
        Err(CowError::Io { source, .. })
            if acc.live_mode && source.kind() == std::io::ErrorKind::NotFound =>
        {
            return Ok(());
        }
        Err(e) => return Err(e),
    };

    // Explicit depth-first stack keeps open directory FDs strictly O(depth) even on wide trees.
    let mut stack: Vec<DfsFrame> = vec![DfsFrame {
        dir_fd: initial,
        rel_dir: PathBuf::new(),
        depth: 0,
        pending: initial_names.into_iter(),
    }];

    while let Some(frame) = stack.last_mut() {
        let Some(name) = frame.pending.next() else {
            stack.pop();
            continue;
        };

        if !is_tmp && frame.depth == 0 && name == META_DIR_NAME {
            continue;
        }
        let rel = if frame.rel_dir.as_os_str().is_empty() {
            PathBuf::from(&name)
        } else {
            frame.rel_dir.join(&name)
        };
        let stat = match fstatat_nofollow_fd(frame.dir_fd.as_fd(), &name, &rel) {
            Ok(s) => s,
            Err(CowError::Io { source, .. })
                if acc.live_mode && source.kind() == std::io::ErrorKind::NotFound =>
            {
                // Benign skip when a running agent unlinks a file concurrently mid-walk.
                continue;
            }
            Err(e) => return Err(e),
        };

        acc.files += 1;
        if acc.files > acc.max_files_cap {
            if acc.live_mode {
                acc.early_breach = Some(QuotaBreach {
                    resource: QuotaResource::Files,
                    limit: acc.max_files_cap as u64,
                    observed: acc.files as u64,
                });
                return Ok(());
            }
            if acc.files > acc.max_files_cap.saturating_add(10_000) {
                return Err(CowError::LimitExceeded(format!(
                    "file count exceeded {}",
                    acc.max_files_cap
                )));
            }
        }

        account_entry(&rel, stat, is_tmp, acc);

        if stat.is_dir() {
            let next_depth = frame.depth + 1;
            if next_depth > acc.max_depth {
                return Err(CowError::LimitExceeded(format!(
                    "directory nesting depth exceeded {}",
                    acc.max_depth
                )));
            }
            let child_fd = match open_dir_at_fd(frame.dir_fd.as_fd(), &name, &rel) {
                Ok(fd) => fd,
                Err(CowError::Io { source, .. })
                    if acc.live_mode && source.kind() == std::io::ErrorKind::NotFound =>
                {
                    continue;
                }
                Err(e) => return Err(e),
            };
            let child_names = match read_dir_fd_entries(child_fd.as_fd(), &rel) {
                Ok(n) => n,
                Err(CowError::Io { source, .. })
                    if acc.live_mode && source.kind() == std::io::ErrorKind::NotFound =>
                {
                    continue;
                }
                Err(e) => return Err(e),
            };
            stack.push(DfsFrame {
                dir_fd: child_fd,
                rel_dir: rel,
                depth: next_depth,
                pending: child_names.into_iter(),
            });
        }
    }
    Ok(())
}

fn account_entry(rel: &Path, stat: EntryStat, is_tmp: bool, acc: &mut WalkAccum<'_>) {
    let key = (stat.dev, stat.ino);
    let newly_seen = acc.seen_inodes.insert(key);
    if newly_seen {
        if stat.is_regular() || stat.is_symlink() {
            acc.total_bytes = acc.total_bytes.saturating_add(stat.size);
        }
        acc.allocated_bytes = acc
            .allocated_bytes
            .saturating_add(stat.blocks.saturating_mul(512));
    }

    if is_tmp {
        if (stat.is_regular() || stat.is_symlink()) && acc.seen_tmp_inodes.insert(key) {
            acc.tmp_bytes = acc.tmp_bytes.saturating_add(stat.size);
        }
    } else if stat.is_regular() {
        let is_delta = match acc.strategy {
            CowStrategy::HardlinkCow => !acc.birth_inodes.is_birth_base_inode(stat.dev, stat.ino),
            CowStrategy::ApfsClonefile | CowStrategy::LinuxFiclone => {
                match acc.birth_base.entries.get(rel) {
                    Some(bm) if matches!(bm.kind, EntryKind::Regular { .. }) => {
                        bm.size != stat.size
                            || bm.mtime_ns != stat.mtime_ns
                            || stat.ctime_ns > acc.fork_watermark_ns
                    }
                    _ => true,
                }
            }
        };
        if is_delta && acc.seen_delta_inodes.insert(key) {
            acc.delta_bytes = acc.delta_bytes.saturating_add(stat.size);
        }
    } else if stat.is_symlink() {
        let is_delta = match acc.birth_base.entries.get(rel) {
            Some(bm) if matches!(bm.kind, EntryKind::Symlink { .. }) => {
                bm.size != stat.size || stat.ctime_ns > acc.fork_watermark_ns
            }
            _ => true,
        };
        if is_delta && acc.seen_delta_inodes.insert(key) {
            acc.delta_bytes = acc.delta_bytes.saturating_add(stat.size);
        }
    }
}

fn measure_checkpoint_objects_bytes(
    meta_dir: &Path,
    fork_id: &str,
    live_mode: bool,
) -> Result<u64, CowError> {
    let obj_dir = meta_dir.join("checkpoints").join(fork_id).join("objects");
    let obj_fd = match open_dir_root_nofollow(&obj_dir) {
        Ok(fd) => fd,
        Err(CowError::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound => {
            return Ok(0);
        }
        Err(e) => return Err(e),
    };
    let names = match read_dir_fd_entries(obj_fd.as_fd(), &obj_dir) {
        Ok(n) => n,
        Err(CowError::Io { source, .. })
            if live_mode && source.kind() == std::io::ErrorKind::NotFound =>
        {
            return Ok(0);
        }
        Err(e) => return Err(e),
    };
    let mut seen: HashSet<(u64, u64)> = HashSet::new();
    let mut bytes = 0u64;
    for name in names {
        let p = obj_dir.join(&name);
        let stat = match fstatat_nofollow_fd(obj_fd.as_fd(), &name, &p) {
            Ok(s) => s,
            Err(CowError::Io { source, .. })
                if live_mode && source.kind() == std::io::ErrorKind::NotFound =>
            {
                continue;
            }
            Err(e) => return Err(e),
        };
        if stat.is_regular() && seen.insert((stat.dev, stat.ino)) {
            bytes = bytes.saturating_add(stat.size);
        }
    }
    Ok(bytes)
}
