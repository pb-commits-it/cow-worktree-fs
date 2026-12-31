use crate::backend::{self, hardlink};
use crate::checkpoint::{self, CheckpointFaultMode, CheckpointMeta, CheckpointRollbackReceipt};
use crate::confinement::{
    copy_regular_beneath_verified, fstat_fd, fstatat_beneath_fd, fstatat_nofollow_fd,
    linkat_beneath_fd, mkdir_p_beneath_fd, open_dir_beneath_fd, open_dir_root_nofollow,
    open_file_read_at_fd, open_fork_root_fd, open_regular_beneath_fd, read_dir_fd_entries,
    readlinkat_fd, symlinkat_fd, unlinkat_fd, validate_relative_path, verify_regular_beneath_fd,
    write_file_beneath,
};
use crate::error::{CowError, SpecialFilePolicy};
use crate::export::{self, BundleReceipt, CanonicalDiffReport, SarifLog};
use crate::merkle::manifest::{
    compute_merkle_root, hash_dir, hash_open_regular_file, ExternalHardlinkFinding, Manifest,
    ScanConfig, META_DIR_NAME,
};
use crate::merkle::{
    compute_diff, compute_plan_digest, solve_nway, DiffStats, MergePlan, MultiWorkspaceMergeReport,
    WorkspaceDiff,
};
use crate::quota::{measure_fork_quota, BirthInodeIndex, QuotaUsage, WorkspaceQuota};
use crate::sys::{
    create_dir_0700, now_ns, probe_fs_ctime_ns, sync_dir_fd, wait_past_fs_tick, ForkLease,
    PoolLock, RACY_MTIME_MARGIN_NS,
};
use crate::tx::journal::{
    execute_atomic_plan, recover_pending_transactions, FaultMode, MergeError, MergeReceipt,
};
use crate::tx::verify_root::{validate_projected_symlinks, verify_root_matches_base};
use crate::{CowStrategy, EntryKind, EntryMeta, ForkId, MergeConflict};
use globset::{Glob, GlobSet, GlobSetBuilder};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::ffi::OsString;
use std::fs;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

/// Default ephemera globs excluded from diffs and merges unless `--include-ephemera` is passed.
pub const DEFAULT_EPHEMERA_GLOBS: &[&str] = &["target/**", "node_modules/**", ".venv/**"];

/// Confused-deputy hygiene policy for non-ephemera external hardlinks entering merge, checkpoint,
/// or patch-bundle export paths.
///
/// An entry inside a fork is classified as an external hardlink only if its inode is NOT a known
/// birth-base inode (live or retired) AND its `st_nlink` exceeds the count of links to that inode
/// inside the fork itself. Intra-fork hardlinks (`ln a.txt b.txt`) and ephemera cache links
/// (such as `pnpm` inside `node_modules/**`, `uv` inside `.venv/**`, or `ccache` inside `target/**`)
/// are not rejected under default settings.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExternalHardlinkPolicy {
    /// Reject non-ephemera external hardlinks entering merge, checkpoint, or export.
    #[default]
    Reject,
    /// Emit a warning to `stderr` and permit the operation.
    Warn,
    /// Permit external hardlinks silently.
    Allow,
}

/// Configuration for initializing or opening a `WorkspacePool`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PoolConfig {
    pub ephemera_globs: Vec<String>,
    pub force_strategy: Option<CowStrategy>,
    pub special_file_policy: SpecialFilePolicy,
    pub max_files: usize,
    pub max_depth: usize,
    pub max_forks: usize,
    #[serde(default)]
    pub external_hardlink_policy: ExternalHardlinkPolicy,
    #[serde(default)]
    pub allow_submounts_in_forks: bool,
    #[serde(default)]
    pub default_quota: WorkspaceQuota,
}

impl Default for PoolConfig {
    fn default() -> Self {
        Self {
            ephemera_globs: DEFAULT_EPHEMERA_GLOBS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            force_strategy: None,
            special_file_policy: SpecialFilePolicy::Reject,
            max_files: 500_000,
            max_depth: 128,
            max_forks: 256,
            external_hardlink_policy: ExternalHardlinkPolicy::Reject,
            allow_submounts_in_forks: false,
            default_quota: WorkspaceQuota::default(),
        }
    }
}

impl PoolConfig {
    /// Overrides strategy probing with an explicit strategy (useful for tests/benchmarks).
    pub fn with_force_strategy(mut self, strategy: Option<CowStrategy>) -> Self {
        self.force_strategy = strategy;
        self
    }

    /// Replaces the configured ephemera glob list.
    pub fn with_ephemera_globs(mut self, globs: Vec<String>) -> Self {
        self.ephemera_globs = globs;
        self
    }

    /// Sets the confused-deputy policy for external hardlinks entering merge/checkpoint/export.
    pub fn with_external_hardlink_policy(mut self, policy: ExternalHardlinkPolicy) -> Self {
        self.external_hardlink_policy = policy;
        self
    }

    /// Controls whether mount-point crossings (`st_dev != fork_root_dev`) are permitted in forks.
    pub fn with_allow_submounts_in_forks(mut self, allow: bool) -> Self {
        self.allow_submounts_in_forks = allow;
        self
    }

    /// Sets the default per-workspace resource quota persisted in `.cow-wt/state.json`.
    pub fn with_default_quota(mut self, quota: WorkspaceQuota) -> Self {
        self.default_quota = quota;
        self
    }
}

pub(crate) struct UnlockedQuotaContext {
    pub birth_base: Manifest,
    pub fork_watermark_ns: i128,
    pub quota: WorkspaceQuota,
    pub pool_max_files: usize,
    pub pool_max_depth: usize,
}

pub(crate) struct PreparedMerge {
    pub plan: MergePlan,
    pub fork_roots: BTreeMap<ForkId, String>,
    pub unique_forks: Vec<ForkId>,
}

/// On-disk `state.json` schema version written by v0.2 pools.
pub(crate) const POOL_FORMAT_VERSION: u32 = 2;

fn default_format_version_1() -> u32 {
    1
}

/// Base regular-file inode that was replaced or deleted in `.cow-wt/base/` while active forks
/// or checkpoints still referenced its birth base generation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RetiredBaseInode {
    pub birth_merkle_root: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub birth_snapshot_id: String,
    pub path: PathBuf,
    #[serde(default)]
    pub dev: u64,
    pub ino: u64,
    pub size: u64,
    pub mtime_ns: i128,
    pub blake3: [u8; 32],
}

impl RetiredBaseInode {
    /// Physical birth-generation key (falls back to `birth_merkle_root` for legacy state files).
    pub(crate) fn birth_key(&self) -> &str {
        if !self.birth_snapshot_id.is_empty() {
            &self.birth_snapshot_id
        } else {
            &self.birth_merkle_root
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct ForkRecord {
    pub id: ForkId,
    pub strategy: CowStrategy,
    pub created_start_ns: i128,
    pub created_end_ctime_ns: i128,
    #[serde(default)]
    pub ctime_watermark_ns: i128,
    #[serde(default)]
    pub birth_merkle_root: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub birth_snapshot_id: String,
    #[serde(default)]
    pub quota_override: Option<WorkspaceQuota>,
}

impl ForkRecord {
    pub(crate) fn effective_ctime_watermark_ns(&self) -> i128 {
        if self.ctime_watermark_ns != 0 {
            self.ctime_watermark_ns
        } else {
            self.created_end_ctime_ns
        }
    }

    /// Physical birth-generation key (falls back to `birth_merkle_root` for legacy state files).
    pub(crate) fn birth_key(&self) -> &str {
        if !self.birth_snapshot_id.is_empty() {
            &self.birth_snapshot_id
        } else {
            &self.birth_merkle_root
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct PoolState {
    #[serde(default = "default_format_version_1")]
    pub format_version: u32,
    pub strategy: CowStrategy,
    pub ephemera_globs: Vec<String>,
    #[serde(default)]
    pub last_link_ctime_ns: i128,
    #[serde(default)]
    pub base_ctime_watermark_ns: i128,
    #[serde(default)]
    pub retired_base_inodes: Vec<RetiredBaseInode>,
    #[serde(default)]
    pub default_quota: WorkspaceQuota,
    pub forks: BTreeMap<String, ForkRecord>,
}

impl PoolState {
    pub(crate) fn effective_base_ctime_watermark_ns(&self) -> i128 {
        if self.base_ctime_watermark_ns != 0 {
            self.base_ctime_watermark_ns
        } else {
            self.last_link_ctime_ns
        }
    }
}

/// Handle to an active speculative workspace fork.
#[derive(Clone, Debug)]
pub struct ForkHandle {
    id: ForkId,
    path: PathBuf,
    tmp_dir: PathBuf,
    meta_dir: PathBuf,
    strategy: CowStrategy,
}

impl ForkHandle {
    pub fn id(&self) -> &ForkId {
        &self.id
    }
    pub fn path(&self) -> &Path {
        &self.path
    }
    pub fn tmp_dir(&self) -> &Path {
        &self.tmp_dir
    }
    pub fn strategy(&self) -> CowStrategy {
        self.strategy
    }
    pub(crate) fn meta_dir(&self) -> &Path {
        &self.meta_dir
    }

    /// Writes `data` to a relative path inside this fork via held-fd `openat` + atomic `renameat`
    /// copy-up, preventing symlink-swap TOCTOU races without acquiring `PoolLock`.
    ///
    /// When a workspace quota is active on this fork (or pool default), performs a lock-free
    /// single-writer advisory quota projection (O(1) bypass when unbounded) before mutating disk.
    pub fn write_cow(&self, rel: impl AsRef<Path>, data: &[u8]) -> Result<(), CowError> {
        let rel = rel.as_ref();
        validate_relative_path(rel)?;
        let fork_fd = open_fork_root_fd(&self.meta_dir, self.id.as_str())?;
        self.project_write_quota_unlocked(fork_fd.as_fd(), rel, data.len() as u64)?;
        write_file_beneath(fork_fd.as_fd(), rel, data, 0o644, false)
    }

    fn project_write_quota_unlocked(
        &self,
        fork_fd: std::os::fd::BorrowedFd<'_>,
        rel: &Path,
        new_len: u64,
    ) -> Result<(), CowError> {
        let state: PoolState = read_json(&self.meta_dir.join("state.json"))?;
        let Some(rec) = state.forks.get(self.id.as_str()) else {
            return Err(CowError::ForkNotFound(self.id.0.clone()));
        };
        let quota = rec.quota_override.as_ref().unwrap_or(&state.default_quota);
        if quota.is_unbounded() {
            return Ok(());
        }

        let birth_base = load_birth_base_for_record(&self.meta_dir, rec)?;
        let usage = measure_fork_quota(
            &self.meta_dir,
            self.id.as_str(),
            rec.strategy,
            &birth_base,
            rec.effective_ctime_watermark_ns(),
            quota,
            500_000,
            128,
            false,
        )?;
        let birth_inodes = BirthInodeIndex::from_manifest(&birth_base);
        let existing = match fstatat_beneath_fd(fork_fd, rel) {
            Ok(s) => s,
            Err(CowError::ConfinementViolation { .. }) => None,
            Err(e) => return Err(e),
        };

        let mut projected = usage;
        // Account for missing ancestor directories that `write_file_beneath` will create.
        if let Some(parent) = rel.parent() {
            let mut cur = PathBuf::new();
            for comp in parent.components() {
                if let std::path::Component::Normal(name) = comp {
                    cur.push(name);
                    if fstatat_beneath_fd(fork_fd, &cur).ok().flatten().is_none() {
                        projected.files = projected.files.saturating_add(1);
                        projected.inodes = projected.inodes.saturating_add(1);
                    }
                }
            }
        }

        match existing {
            Some(old) if old.is_regular() => {
                let was_birth_base = rec.strategy == CowStrategy::HardlinkCow
                    && birth_inodes.is_birth_base_inode(old.dev, old.ino);
                if was_birth_base {
                    // Copy-up replaces a shared base hardlink with a fresh fork-local inode.
                    projected.total_bytes = projected
                        .total_bytes
                        .saturating_sub(old.size)
                        .saturating_add(new_len);
                    projected.delta_bytes = projected.delta_bytes.saturating_add(new_len);
                } else if old.nlink <= 1 {
                    // Overwriting a unique fork-local file replaces its logical size in place.
                    projected.total_bytes = projected
                        .total_bytes
                        .saturating_sub(old.size)
                        .saturating_add(new_len);
                    projected.delta_bytes = projected
                        .delta_bytes
                        .saturating_sub(old.size)
                        .saturating_add(new_len);
                } else {
                    // Overwriting one link of an intra-fork hardlink leaves the old inode alive.
                    projected.total_bytes = projected.total_bytes.saturating_add(new_len);
                    projected.delta_bytes = projected.delta_bytes.saturating_add(new_len);
                    projected.inodes = projected.inodes.saturating_add(1);
                }
            }
            Some(_) => {
                projected.total_bytes = projected.total_bytes.saturating_add(new_len);
                projected.delta_bytes = projected.delta_bytes.saturating_add(new_len);
            }
            None => {
                projected.files = projected.files.saturating_add(1);
                projected.inodes = projected.inodes.saturating_add(1);
                projected.total_bytes = projected.total_bytes.saturating_add(new_len);
                projected.delta_bytes = projected.delta_bytes.saturating_add(new_len);
            }
        }

        if let Some(breach) = quota.check_usage(&projected) {
            return Err(CowError::QuotaExceeded {
                fork_id: self.id.0.clone(),
                resource: breach.resource,
                limit: breach.limit,
                observed: breach.observed,
            });
        }
        Ok(())
    }
}

/// Manages `.cow-wt/` metadata, base manifests, and active Copy-on-Write forks.
///
/// Locking invariant: only public entry-point methods acquire `PoolLock` (`LOCK_EX` for mutating
/// operations, `LOCK_SH` for read-only operations). All internal `*_locked` helpers receive a
/// `&PoolLock` proof reference and never re-acquire the pool lock.
#[derive(Clone, Debug)]
pub struct WorkspacePool {
    root: PathBuf,
    meta_dir: PathBuf,
    cfg: PoolConfig,
    strategy: CowStrategy,
    ephemera_set: GlobSet,
}

impl WorkspacePool {
    /// Opens an existing workspace pool at `root` or initializes `.cow-wt/` if absent.
    pub fn open_or_init(root: &Path, cfg: PoolConfig) -> Result<Self, CowError> {
        if !root.is_dir() {
            return Err(CowError::InvalidWorkspaceRoot(root.to_path_buf()));
        }
        let root = fs::canonicalize(root).map_err(|e| CowError::io(root, e))?;
        let meta_dir = root.join(META_DIR_NAME);
        create_dir_0700(&meta_dir)?;
        create_dir_0700(&meta_dir.join("forks"))?;
        create_dir_0700(&meta_dir.join("tmp"))?;
        create_dir_0700(&meta_dir.join("bases"))?;
        create_dir_0700(&meta_dir.join("tx"))?;
        create_dir_0700(&meta_dir.join("checkpoints"))?;
        create_dir_0700(&meta_dir.join("leases"))?;
        create_dir_0700(&meta_dir.join("retired"))?;
        let _lock = PoolLock::acquire_exclusive(&meta_dir.join("pool.lock"))?;

        let state_path = meta_dir.join("state.json");
        let manifest_path = meta_dir.join("base_manifest.json");

        let (strategy, ephemera_globs, effective_default_quota) =
            if state_path.exists() && manifest_path.exists() {
                let mut state: PoolState = read_json(&state_path)?;
                let old_base: Manifest = read_json(&manifest_path)?;
                let selected = cfg.force_strategy.unwrap_or(state.strategy);
                let committed_tx_dirs = recover_pending_transactions(&root, &meta_dir)?;
                let mut state_dirty = false;
                let cur_base = if !committed_tx_dirs.is_empty() {
                    // Pin every live base inode referenced by any active fork's physical birth
                    // generation BEFORE rebuilding `.cow-wt/base/` so ext4 cannot recycle retired
                    // inode numbers. Keep `committed_tx_dirs` intact until pinning, base rebuild,
                    // `base_manifest.json`, AND `state.json` persistence ALL succeed.
                    if selected == CowStrategy::HardlinkCow && !state.forks.is_empty() {
                        pin_all_referenced_base_inodes(&meta_dir, &state, &old_base)?;
                    }
                    let rebuilt = rebuild_base_and_manifest(&root, &meta_dir, selected, &cfg)?;
                    if selected == CowStrategy::HardlinkCow {
                        record_retired_inodes_for_active_births(
                            &meta_dir, &mut state, &old_base, &rebuilt,
                        )?;
                    }
                    state_dirty = true;
                    rebuilt
                } else {
                    old_base
                };
                if !cfg.default_quota.is_unbounded() && state.default_quota != cfg.default_quota {
                    state.default_quota = cfg.default_quota.clone();
                    state_dirty = true;
                }
                if state.format_version < POOL_FORMAT_VERSION {
                    upgrade_v01_state(&meta_dir, &mut state, &cur_base)?;
                    state_dirty = true;
                }
                if state_dirty {
                    write_json_atomic(&state_path, &state)?;
                }
                if !committed_tx_dirs.is_empty() {
                    for tx_dir in &committed_tx_dirs {
                        backend::remove_tree_safe(tx_dir)?;
                    }
                    let tx_root = meta_dir.join("tx");
                    if let Ok(tx_root_fd) = open_dir_root_nofollow(&tx_root) {
                        sync_dir_fd(tx_root_fd.as_fd(), &tx_root)?;
                    }
                }
                (selected, state.ephemera_globs, state.default_quota)
            } else {
                let probed = backend::probe_strategy(&meta_dir.join("probe"));
                let selected = cfg.force_strategy.unwrap_or(probed);
                let scan_root = if selected == CowStrategy::HardlinkCow {
                    let base_dir = meta_dir.join("base");
                    hardlink::build_readonly_base_snapshot(
                        &root,
                        &base_dir,
                        cfg.special_file_policy,
                        cfg.max_depth,
                    )?;
                    base_dir
                } else {
                    root.clone()
                };
                let scan_cfg = ScanConfig {
                    previous: None,
                    strategy: selected,
                    fork_start_floor_ns: None,
                    fork_end_ctime_ns: None,
                    max_files: cfg.max_files,
                    max_depth: cfg.max_depth,
                    special_file_policy: cfg.special_file_policy,
                    enforce_same_mount: false,
                    extra_known_base_inodes: None,
                    skip_vanished_entries: false,
                };
                let scan = Manifest::scan(&scan_root, &scan_cfg)?;
                store_base_snapshot(&meta_dir, &scan.manifest)?;
                write_json_atomic(&manifest_path, &scan.manifest)?;
                let init_ctime_ns = probe_fs_ctime_ns(&meta_dir.join(".ctime-probe"))?;
                wait_past_fs_tick(&meta_dir.join(".ctime-probe"), init_ctime_ns)?;
                let state = PoolState {
                    format_version: POOL_FORMAT_VERSION,
                    strategy: selected,
                    ephemera_globs: cfg.ephemera_globs.clone(),
                    last_link_ctime_ns: init_ctime_ns,
                    base_ctime_watermark_ns: init_ctime_ns,
                    retired_base_inodes: Vec::new(),
                    default_quota: cfg.default_quota.clone(),
                    forks: BTreeMap::new(),
                };
                write_json_atomic(&state_path, &state)?;
                (
                    selected,
                    cfg.ephemera_globs.clone(),
                    cfg.default_quota.clone(),
                )
            };
        let ephemera_set = compile_ephemera_globs(&ephemera_globs)?;
        let mut cfg = cfg;
        cfg.ephemera_globs = ephemera_globs;
        cfg.default_quota = effective_default_quota;

        Ok(Self {
            root,
            meta_dir,
            cfg,
            strategy,
            ephemera_set,
        })
    }

    pub fn probe_strategy(&self) -> CowStrategy {
        self.strategy
    }
    pub fn root(&self) -> &Path {
        &self.root
    }
    pub fn meta_dir(&self) -> &Path {
        &self.meta_dir
    }
    pub fn config(&self) -> &PoolConfig {
        &self.cfg
    }
    pub fn base_manifest(&self) -> Result<Manifest, CowError> {
        read_json(&self.meta_dir.join("base_manifest.json"))
    }

    /// Creates a new isolated CoW fork with the given `label`.
    pub fn fork(&self, label: &str) -> Result<ForkHandle, CowError> {
        let mut batch = self.fork_batch(&[label.to_string()])?;
        Ok(batch.remove(0))
    }

    /// Creates multiple isolated CoW forks in parallel under a single exclusive pool lock update.
    pub fn fork_batch(&self, labels: &[String]) -> Result<Vec<ForkHandle>, CowError> {
        if labels.is_empty() {
            return Ok(Vec::new());
        }
        let mut seen = BTreeSet::new();
        for label in labels {
            validate_fork_label(label)?;
            if !seen.insert(label.as_str()) {
                return Err(CowError::ForkAlreadyExists(label.clone()));
            }
        }
        let lock = PoolLock::acquire_exclusive(&self.meta_dir.join("pool.lock"))?;
        let state_path = self.meta_dir.join("state.json");
        let mut state: PoolState = read_json(&state_path)?;
        for label in labels {
            if state.forks.contains_key(label) {
                return Err(CowError::ForkAlreadyExists(label.clone()));
            }
        }
        if state.forks.len() + labels.len() > self.cfg.max_forks {
            return Err(CowError::LimitExceeded(format!(
                "active fork limit {} reached",
                self.cfg.max_forks
            )));
        }

        if self.strategy == CowStrategy::HardlinkCow {
            let cur_base = self.base_manifest()?;
            self.verify_hardlink_inodes_locked(&lock, &mut state, &cur_base)?;
        }

        let (birth_manifest, birth_snap_id) = if self.strategy == CowStrategy::HardlinkCow {
            let cur = self.base_manifest()?;
            let snap_id = store_base_snapshot(&self.meta_dir, &cur)?;
            (cur, snap_id)
        } else {
            let prev = self.base_manifest().ok();
            let scan_cfg = ScanConfig {
                previous: prev.as_ref(),
                strategy: self.strategy,
                fork_start_floor_ns: None,
                fork_end_ctime_ns: None,
                max_files: self.cfg.max_files,
                max_depth: self.cfg.max_depth,
                special_file_policy: self.cfg.special_file_policy,
                enforce_same_mount: false,
                extra_known_base_inodes: None,
                skip_vanished_entries: false,
            };
            let live = Manifest::scan(&self.root, &scan_cfg)?.manifest;
            let snap_id = store_base_snapshot(&self.meta_dir, &live)?;
            (live, snap_id)
        };
        let birth_hex = hex_root(&birth_manifest.merkle_root);

        let start_ns = now_ns();
        let src_tree = if self.strategy == CowStrategy::HardlinkCow {
            self.meta_dir.join("base")
        } else {
            self.root.clone()
        };
        let strategy = self.strategy;
        let policy = self.cfg.special_file_policy;
        let max_depth = self.cfg.max_depth;
        let meta_dir = self.meta_dir.clone();

        let cloned: Result<Vec<ForkHandle>, CowError> = labels
            .par_iter()
            .map(|label| {
                let fork_dir = meta_dir.join("forks").join(label);
                let tmp_dir = meta_dir.join("tmp").join(label);
                backend::clone_workspace(strategy, &src_tree, &fork_dir, policy, max_depth)?;
                create_dir_0700(&tmp_dir)?;
                Ok(ForkHandle {
                    id: ForkId(label.clone()),
                    path: fork_dir,
                    tmp_dir,
                    meta_dir: meta_dir.clone(),
                    strategy,
                })
            })
            .collect();

        let handles = match cloned {
            Ok(h) => h,
            Err(err) => {
                for label in labels {
                    let _ = backend::remove_tree_safe(&self.meta_dir.join("forks").join(label));
                    let _ = backend::remove_tree_safe(&self.meta_dir.join("tmp").join(label));
                }
                return Err(err);
            }
        };

        let end_ctime_ns = probe_fs_ctime_ns(&self.meta_dir.join(".ctime-probe"))?;
        wait_past_fs_tick(&self.meta_dir.join(".ctime-probe"), end_ctime_ns)?;
        for h in &handles {
            state.forks.insert(
                h.id.0.clone(),
                ForkRecord {
                    id: h.id.clone(),
                    strategy: self.strategy,
                    created_start_ns: start_ns,
                    created_end_ctime_ns: end_ctime_ns,
                    ctime_watermark_ns: end_ctime_ns,
                    birth_merkle_root: birth_hex.clone(),
                    birth_snapshot_id: birth_snap_id.clone(),
                    quota_override: None,
                },
            );
        }
        self.advance_all_watermarks_locked(&lock, &mut state, end_ctime_ns)?;
        write_json_atomic(&state_path, &state)?;
        Ok(handles)
    }

    /// Registers forks whose directories were cloned in parallel by the benchmark harness.
    pub(crate) fn register_precloned_forks(&self, labels: &[String]) -> Result<(), CowError> {
        let lock = PoolLock::acquire_exclusive(&self.meta_dir.join("pool.lock"))?;
        let state_path = self.meta_dir.join("state.json");
        let mut state: PoolState = read_json(&state_path)?;
        let base = self.base_manifest()?;
        let birth_hex = hex_root(&base.merkle_root);
        let birth_snap_id = store_base_snapshot(&self.meta_dir, &base)?;
        let now = now_ns();
        let end_ctime_ns = probe_fs_ctime_ns(&self.meta_dir.join(".ctime-probe"))?;
        wait_past_fs_tick(&self.meta_dir.join(".ctime-probe"), end_ctime_ns)?;
        for label in labels {
            state.forks.insert(
                label.clone(),
                ForkRecord {
                    id: ForkId(label.clone()),
                    strategy: self.strategy,
                    created_start_ns: now,
                    created_end_ctime_ns: end_ctime_ns,
                    ctime_watermark_ns: end_ctime_ns,
                    birth_merkle_root: birth_hex.clone(),
                    birth_snapshot_id: birth_snap_id.clone(),
                    quota_override: None,
                },
            );
        }
        self.advance_all_watermarks_locked(&lock, &mut state, end_ctime_ns)?;
        write_json_atomic(&state_path, &state)
    }

    /// Resolves a `ForkHandle` for an existing registered fork (lock-free atomic snapshot read).
    pub fn fork_handle(&self, fork: &ForkId) -> Result<ForkHandle, CowError> {
        validate_fork_label(fork.as_str())?;
        let state: PoolState = read_json(&self.meta_dir.join("state.json"))?;
        let rec = state
            .forks
            .get(fork.as_str())
            .ok_or_else(|| CowError::ForkNotFound(fork.0.clone()))?;
        Ok(ForkHandle {
            id: rec.id.clone(),
            path: self.meta_dir.join("forks").join(fork.as_str()),
            tmp_dir: self.meta_dir.join("tmp").join(fork.as_str()),
            meta_dir: self.meta_dir.clone(),
            strategy: rec.strategy,
        })
    }

    /// Computes the stat-cached BLAKE3 Merkle diff for `fork` (excluding ephemera globs).
    pub fn diff(&self, fork: ForkId) -> Result<WorkspaceDiff, CowError> {
        self.diff_with_options(&fork, false)
    }

    /// Computes the stat-cached BLAKE3 Merkle diff for `fork` with optional ephemera inclusion.
    pub fn diff_with_options(
        &self,
        fork: &ForkId,
        include_ephemera: bool,
    ) -> Result<WorkspaceDiff, CowError> {
        let lock = PoolLock::acquire_shared(&self.meta_dir.join("pool.lock"))?;
        let (diff, _) = self.diff_locked(&lock, fork, include_ephemera)?;
        Ok(diff)
    }

    pub(crate) fn read_state_locked(&self, _lock: &PoolLock) -> Result<PoolState, CowError> {
        read_json(&self.meta_dir.join("state.json"))
    }

    pub(crate) fn write_state_locked(
        &self,
        _lock: &PoolLock,
        state: &PoolState,
    ) -> Result<(), CowError> {
        write_json_atomic(&self.meta_dir.join("state.json"), state)
    }

    pub(crate) fn retired_inodes_for_birth(
        &self,
        state: &PoolState,
        birth_key: &str,
    ) -> BTreeSet<(u64, u64)> {
        state
            .retired_base_inodes
            .iter()
            .filter(|r| r.birth_key() == birth_key)
            .map(|r| (r.dev, r.ino))
            .collect()
    }

    pub(crate) fn diff_locked(
        &self,
        lock: &PoolLock,
        fork: &ForkId,
        include_ephemera: bool,
    ) -> Result<(WorkspaceDiff, Vec<ExternalHardlinkFinding>), CowError> {
        let (diff, _, ext) = self.diff_with_manifest_locked(lock, fork, include_ephemera)?;
        Ok((diff, ext))
    }

    pub(crate) fn diff_with_manifest_locked(
        &self,
        _lock: &PoolLock,
        fork: &ForkId,
        include_ephemera: bool,
    ) -> Result<(WorkspaceDiff, Manifest, Vec<ExternalHardlinkFinding>), CowError> {
        validate_fork_label(fork.as_str())?;
        let state: PoolState = read_json(&self.meta_dir.join("state.json"))?;
        let rec = state
            .forks
            .get(fork.as_str())
            .ok_or_else(|| CowError::ForkNotFound(fork.0.clone()))?;
        let birth_base = self.load_birth_base_for_record(rec)?;
        let retired_set = self.retired_inodes_for_birth(&state, rec.birth_key());
        let fork_dir = self.meta_dir.join("forks").join(fork.as_str());
        let fork_fd = open_fork_root_fd(&self.meta_dir, fork.as_str())?;
        // Per-fork watermark ceiling (never the legacy pool-global watermark).
        let ctime_ceiling = rec.effective_ctime_watermark_ns();
        let scan_cfg = ScanConfig {
            previous: Some(&birth_base),
            strategy: rec.strategy,
            fork_start_floor_ns: Some(rec.created_start_ns),
            fork_end_ctime_ns: Some(ctime_ceiling),
            max_files: self.cfg.max_files,
            max_depth: self.cfg.max_depth,
            special_file_policy: self.cfg.special_file_policy,
            enforce_same_mount: !self.cfg.allow_submounts_in_forks,
            extra_known_base_inodes: Some(&retired_set),
            skip_vanished_entries: false,
        };
        let scan = Manifest::scan_fd(fork_fd.as_fd(), &fork_dir, &scan_cfg)?;
        let violations = if rec.strategy == CowStrategy::HardlinkCow {
            self.verify_hardlink_integrity_with_state(
                &state,
                rec.birth_key(),
                &birth_base,
                &scan.manifest,
                &scan.writable_regulars,
                rec.created_start_ns,
                ctime_ceiling,
            )?
        } else {
            Vec::new()
        };
        let stats = DiffStats {
            files_scanned: scan.files_scanned,
            files_rehashed: scan.files_rehashed,
            cache_hits: scan.cache_hits,
        };
        let ephemera = (!include_ephemera).then_some(&self.ephemera_set);
        let diff = compute_diff(&birth_base, &scan.manifest, ephemera, stats, violations);
        Ok((diff, scan.manifest, scan.external_hardlinks))
    }

    pub(crate) fn enforce_external_hardlinks_pub(
        &self,
        findings: &[ExternalHardlinkFinding],
        include_ephemera: bool,
    ) -> Result<(), CowError> {
        self.enforce_external_hardlinks(findings, include_ephemera)
    }

    pub(crate) fn load_birth_base_for_record_pub(
        &self,
        rec: &ForkRecord,
    ) -> Result<Manifest, CowError> {
        self.load_birth_base_for_record(rec)
    }

    fn enforce_external_hardlinks(
        &self,
        findings: &[ExternalHardlinkFinding],
        include_ephemera: bool,
    ) -> Result<(), CowError> {
        for finding in findings {
            if !include_ephemera && self.ephemera_set.is_match(&finding.path) {
                continue;
            }
            match self.cfg.external_hardlink_policy {
                ExternalHardlinkPolicy::Reject => {
                    return Err(CowError::ExternalHardlink {
                        path: finding.path.clone(),
                        ino: finding.ino,
                        nlink: finding.nlink,
                        in_fork_links: finding.in_fork_links,
                    });
                }
                ExternalHardlinkPolicy::Warn => {
                    eprintln!(
                        "warning: external hardlink at `{}` (ino={}, nlink={}, in_fork_links={})",
                        finding.path.display(),
                        finding.ino,
                        finding.nlink,
                        finding.in_fork_links
                    );
                }
                ExternalHardlinkPolicy::Allow => {}
            }
        }
        Ok(())
    }

    fn load_birth_base_for_record(&self, rec: &ForkRecord) -> Result<Manifest, CowError> {
        load_birth_base_for_record(&self.meta_dir, rec)
    }

    /// Read-only verification of all live `.cow-wt/base/` inodes AND every retired base inode
    /// still held by active forks or checkpoints against their per-record ctime watermarks.
    pub(crate) fn verify_hardlink_inodes_readonly_locked(
        &self,
        _lock: &PoolLock,
        state: &PoolState,
        base: &Manifest,
    ) -> Result<(), CowError> {
        let base_watermark = state.effective_base_ctime_watermark_ns();
        let base_dir = self.meta_dir.join("base");
        let base_fd = open_dir_root_nofollow(&base_dir)?;
        for (rel, base_meta) in &base.entries {
            if !matches!(base_meta.kind, EntryKind::Regular { .. }) {
                continue;
            }
            if let Ok(mut file) = open_regular_beneath_fd(base_fd.as_fd(), rel) {
                let stat = fstat_fd(file.as_fd(), rel)?;
                let writable = stat.is_writable();
                if writable
                    || stat.size != base_meta.size
                    || stat.mtime_ns != base_meta.mtime_ns
                    || stat.ctime_ns > base_watermark
                {
                    let actual_hash = hash_open_regular_file(&mut file, rel)?;
                    if actual_hash != base_meta.blake3 || writable {
                        return Err(CowError::HardlinkInPlaceViolation {
                            path: rel.clone(),
                            base_ino: base_meta.ino,
                        });
                    }
                }
            }
        }

        // Verify every retired base inode (preferring its pinned link in `.cow-wt/retired/`
        // with legacy fallback across active forks and checkpoints).
        if !state.retired_base_inodes.is_empty() {
            let retired_fd = open_dir_root_nofollow(&self.meta_dir.join("retired")).ok();
            let birth_watermarks = self.compute_birth_watermarks(state)?;
            for ret in &state.retired_base_inodes {
                self.verify_retired_inode(
                    state,
                    retired_fd.as_ref().map(|f| f.as_fd()),
                    &birth_watermarks,
                    ret,
                )?;
            }
        }
        Ok(())
    }

    /// Verifies live + retired hardlink base inodes under `LOCK_EX` and prunes retired entries
    /// whose `birth_merkle_root` is no longer referenced by any active fork.
    pub(crate) fn verify_hardlink_inodes_locked(
        &self,
        lock: &PoolLock,
        state: &mut PoolState,
        base: &Manifest,
    ) -> Result<(), CowError> {
        self.verify_hardlink_inodes_readonly_locked(lock, state, base)?;
        prune_unreferenced_retired_inodes(&self.meta_dir, state);
        Ok(())
    }

    fn compute_birth_watermarks(
        &self,
        state: &PoolState,
    ) -> Result<BTreeMap<String, i128>, CowError> {
        let base_wm = state.effective_base_ctime_watermark_ns();
        let mut by_birth: BTreeMap<String, i128> = BTreeMap::new();
        for rec in state.forks.values() {
            let entry = by_birth
                .entry(rec.birth_key().to_string())
                .or_insert(base_wm);
            *entry = (*entry).min(rec.effective_ctime_watermark_ns());
            if let Some(stack) = checkpoint::load_stack_if_exists(&self.meta_dir, rec.id.as_str())?
            {
                for cp in &stack.checkpoints {
                    *entry = (*entry).min(cp.ctime_watermark_ns);
                }
            }
        }
        Ok(by_birth)
    }

    fn verify_retired_inode(
        &self,
        state: &PoolState,
        retired_fd: Option<BorrowedFd<'_>>,
        birth_watermarks: &BTreeMap<String, i128>,
        ret: &RetiredBaseInode,
    ) -> Result<(), CowError> {
        if ret.dev != 0 {
            if let Some(rfd) = retired_fd {
                let pin_name = retired_pin_name(ret.dev, ret.ino);
                if let Ok(mut file) = open_file_read_at_fd(rfd, &pin_name, &ret.path) {
                    let stat = fstat_fd(file.as_fd(), &ret.path)?;
                    if stat.dev == ret.dev && stat.ino == ret.ino {
                        // When `nlink <= 1`, only this pool-private pin holds the inode (zero
                        // active forks or checkpoints share it), so it cannot poison any live
                        // workspace while remaining pinned to block filesystem inode recycling.
                        if stat.nlink <= 1 {
                            return Ok(());
                        }
                        let watermark = birth_watermarks
                            .get(ret.birth_key())
                            .copied()
                            .unwrap_or_else(|| state.effective_base_ctime_watermark_ns());
                        let writable = stat.is_writable();
                        if writable
                            || stat.size != ret.size
                            || stat.mtime_ns != ret.mtime_ns
                            || stat.ctime_ns > watermark
                        {
                            let actual_hash = hash_open_regular_file(&mut file, &ret.path)?;
                            if actual_hash != ret.blake3 || writable {
                                return Err(CowError::HardlinkInPlaceViolation {
                                    path: ret.path.clone(),
                                    base_ino: ret.ino,
                                });
                            }
                        }
                        return Ok(());
                    }
                }
            }
        }
        // Fallback for legacy states lacking a pinned `.cow-wt/retired/` link.
        self.verify_retired_inode_across_holders(state, ret)
    }

    fn verify_retired_inode_across_holders(
        &self,
        state: &PoolState,
        ret: &RetiredBaseInode,
    ) -> Result<(), CowError> {
        for rec in state.forks.values() {
            if rec.birth_key() != ret.birth_key() {
                continue;
            }
            // Check live fork tree.
            if let Ok(fork_fd) = open_fork_root_fd(&self.meta_dir, rec.id.as_str()) {
                check_retired_inode_in_tree(
                    fork_fd.as_fd(),
                    ret,
                    rec.effective_ctime_watermark_ns(),
                )?;
            }
            // Check every checkpoint snapshot of this fork.
            if let Some(stack) = checkpoint::load_stack_if_exists(&self.meta_dir, rec.id.as_str())?
            {
                let snaps_root =
                    checkpoint::fork_checkpoint_dir(&self.meta_dir, rec.id.as_str()).join("snaps");
                for cp in &stack.checkpoints {
                    let sdir = snaps_root.join(checkpoint::snap_dir_name(cp.seq, &cp.label));
                    if let Ok(snap_fd) = open_dir_root_nofollow(&sdir) {
                        check_retired_inode_in_tree(snap_fd.as_fd(), ret, cp.ctime_watermark_ns)?;
                    }
                }
            }
        }
        Ok(())
    }

    /// Advances base, per-fork, and per-checkpoint ctime watermarks ONLY AFTER all live and
    /// retired inodes have been verified clean and the filesystem clock has ticked past `new_ctime`.
    ///
    /// Note on residual race: because link-mutating operations bump shared-inode ctimes before
    /// probing `new_ctime`, a concurrent same-UID tamper occurring strictly between an inode's
    /// verification and the post-operation `probe_fs_ctime_ns` call could fall at or below
    /// `new_ctime`. Same-UID adversaries are outside the non-sandbox threat model.
    pub(crate) fn advance_all_watermarks_locked(
        &self,
        _lock: &PoolLock,
        state: &mut PoolState,
        new_ctime_ns: i128,
    ) -> Result<(), CowError> {
        state.base_ctime_watermark_ns = state.effective_base_ctime_watermark_ns().max(new_ctime_ns);
        state.last_link_ctime_ns = state.last_link_ctime_ns.max(new_ctime_ns);
        for rec in state.forks.values_mut() {
            rec.ctime_watermark_ns = rec.effective_ctime_watermark_ns().max(new_ctime_ns);
        }
        prune_unreferenced_retired_inodes(&self.meta_dir, state);

        // Advance per-checkpoint watermarks in each active fork's `stack.json`.
        for fork_id in state.forks.keys() {
            if let Some(mut stack) = checkpoint::load_stack_if_exists(&self.meta_dir, fork_id)? {
                let mut changed = false;
                for cp in &mut stack.checkpoints {
                    if new_ctime_ns > cp.ctime_watermark_ns {
                        cp.ctime_watermark_ns = new_ctime_ns;
                        changed = true;
                    }
                }
                if changed {
                    checkpoint::save_stack(&self.meta_dir, fork_id, &stack)?;
                }
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn verify_hardlink_integrity_with_state(
        &self,
        state: &PoolState,
        birth_key: &str,
        base: &Manifest,
        fork: &Manifest,
        writable_regulars: &BTreeSet<PathBuf>,
        fork_start_ns: i128,
        ctime_ceiling_ns: i128,
    ) -> Result<Vec<MergeConflict>, CowError> {
        let base_dir = self.meta_dir.join("base");
        let base_fd = open_dir_root_nofollow(&base_dir)?;
        let retired_fd = open_dir_root_nofollow(&self.meta_dir.join("retired")).ok();
        let birth_watermarks = if state.retired_base_inodes.is_empty() {
            BTreeMap::new()
        } else {
            self.compute_birth_watermarks(state)?
        };
        let racy_floor = fork_start_ns.saturating_sub(RACY_MTIME_MARGIN_NS);
        let mut violations = Vec::new();
        let mut flagged: BTreeSet<PathBuf> = BTreeSet::new();

        for (rel, base_meta) in &base.entries {
            if !matches!(base_meta.kind, EntryKind::Regular { .. }) {
                continue;
            }
            if let Some(fork_meta) = fork.entries.get(rel) {
                if fork_meta.ino == base_meta.ino
                    && (base_meta.dev == 0 || fork_meta.dev == base_meta.dev)
                {
                    let writable = writable_regulars.contains(rel);
                    if fork_meta.blake3 != base_meta.blake3 || writable {
                        flagged.insert(rel.clone());
                        violations.push(MergeConflict::HardlinkInPlaceViolation {
                            path: rel.clone(),
                            base_ino: base_meta.ino,
                        });
                    }
                    continue;
                }
            }
            if flagged.contains(rel) {
                continue;
            }
            let mut checked_live_base = false;
            if let Ok(mut file) = open_regular_beneath_fd(base_fd.as_fd(), rel) {
                let stat = fstat_fd(file.as_fd(), rel)?;
                if stat.ino == base_meta.ino && (base_meta.dev == 0 || stat.dev == base_meta.dev) {
                    checked_live_base = true;
                    let writable = stat.is_writable();
                    let suspicious = writable
                        || stat.size != base_meta.size
                        || stat.mtime_ns != base_meta.mtime_ns
                        || stat.mtime_ns >= racy_floor
                        || stat.ctime_ns > ctime_ceiling_ns;
                    if suspicious {
                        let actual_hash = hash_open_regular_file(&mut file, rel)?;
                        if actual_hash != base_meta.blake3 || writable {
                            flagged.insert(rel.clone());
                            violations.push(MergeConflict::HardlinkInPlaceViolation {
                                path: rel.clone(),
                                base_ino: base_meta.ino,
                            });
                        }
                    }
                }
            }
            if !checked_live_base {
                // Inode was retired from `.cow-wt/base/` by a later merge; verify its pinned
                // `.cow-wt/retired/` link (or legacy holder fallback) so unlinking in the
                // tampering fork cannot hide an in-place mutation.
                if let Some(ret) = state.retired_base_inodes.iter().find(|r| {
                    r.birth_key() == birth_key
                        && r.path == *rel
                        && r.ino == base_meta.ino
                        && (r.dev == 0 || base_meta.dev == 0 || r.dev == base_meta.dev)
                }) {
                    if let Err(CowError::HardlinkInPlaceViolation { path, base_ino }) = self
                        .verify_retired_inode(
                            state,
                            retired_fd.as_ref().map(|f| f.as_fd()),
                            &birth_watermarks,
                            ret,
                        )
                    {
                        flagged.insert(path.clone());
                        violations.push(MergeConflict::HardlinkInPlaceViolation { path, base_ino });
                    }
                }
            }
        }
        Ok(violations)
    }

    /// Creates a stackable, content-deduplicated checkpoint for `fork`.
    pub fn checkpoint_create(
        &self,
        fork: &ForkId,
        label: &str,
    ) -> Result<CheckpointMeta, CowError> {
        self.checkpoint_create_with_options(fork, label, false)
    }

    /// Creates a stackable checkpoint for `fork`, optionally overriding busy-lease exclusion.
    pub fn checkpoint_create_with_options(
        &self,
        fork: &ForkId,
        label: &str,
        force: bool,
    ) -> Result<CheckpointMeta, CowError> {
        let lock = PoolLock::acquire_exclusive(&self.meta_dir.join("pool.lock"))?;
        checkpoint::checkpoint_create_locked(self, &lock, fork, label, force)
    }

    /// Lists all stackable checkpoints recorded for `fork` in creation order.
    pub fn checkpoint_list(&self, fork: &ForkId) -> Result<Vec<CheckpointMeta>, CowError> {
        let lock = PoolLock::acquire_shared(&self.meta_dir.join("pool.lock"))?;
        checkpoint::checkpoint_list_locked(self, &lock, fork)
    }

    /// Atomically rolls back `fork` to checkpoint `label`, pruning any newer checkpoints.
    pub fn checkpoint_rollback(
        &self,
        fork: &ForkId,
        label: &str,
    ) -> Result<CheckpointRollbackReceipt, CowError> {
        self.checkpoint_rollback_with_options(fork, label, false, CheckpointFaultMode::None)
    }

    /// Atomically rolls back `fork` to `label` with an injectable crash fault hook for recovery tests.
    pub fn checkpoint_rollback_with_fault(
        &self,
        fork: &ForkId,
        label: &str,
        fault: CheckpointFaultMode,
    ) -> Result<CheckpointRollbackReceipt, CowError> {
        self.checkpoint_rollback_with_options(fork, label, false, fault)
    }

    /// Atomically rolls back `fork` to `label` with configurable `--force` lease override and fault hook.
    pub fn checkpoint_rollback_with_options(
        &self,
        fork: &ForkId,
        label: &str,
        force: bool,
        fault: CheckpointFaultMode,
    ) -> Result<CheckpointRollbackReceipt, CowError> {
        let lock = PoolLock::acquire_exclusive(&self.meta_dir.join("pool.lock"))?;
        checkpoint::checkpoint_rollback_locked(self, &lock, fork, label, force, fault)
    }

    /// Drops a single checkpoint `label` from `fork` and garbage-collects unreferenced objects.
    pub fn checkpoint_drop(&self, fork: &ForkId, label: &str) -> Result<(), CowError> {
        self.checkpoint_drop_with_options(fork, label, false)
    }

    /// Drops a single checkpoint `label` from `fork`, optionally overriding busy-lease exclusion.
    pub fn checkpoint_drop_with_options(
        &self,
        fork: &ForkId,
        label: &str,
        force: bool,
    ) -> Result<(), CowError> {
        let lock = PoolLock::acquire_exclusive(&self.meta_dir.join("pool.lock"))?;
        checkpoint::checkpoint_drop_locked(self, &lock, fork, label, force)
    }

    /// Discards an active fork, cleaning read-only hardlink trees, checkpoints, leases, and tmp dirs.
    pub fn discard(&self, fork: ForkId) -> Result<(), CowError> {
        self.discard_batch(&[fork])
    }

    /// Discards multiple active forks in parallel under a single exclusive pool lock update.
    pub fn discard_batch(&self, forks: &[ForkId]) -> Result<(), CowError> {
        self.discard_batch_with_options(forks, false)
    }

    /// Discards multiple active forks, optionally overriding active `exec` leases (`force = true`).
    ///
    /// When `force == false`, fails closed if any live or retired hardlink base inode is tampered.
    /// When `force == true`, allows removing tampered forks to un-wedge a pool without advancing
    /// any trust watermark over unverified inodes.
    pub fn discard_batch_with_options(
        &self,
        forks: &[ForkId],
        force: bool,
    ) -> Result<(), CowError> {
        if forks.is_empty() {
            return Ok(());
        }
        for fork in forks {
            validate_fork_label(fork.as_str())?;
        }
        let lock = PoolLock::acquire_exclusive(&self.meta_dir.join("pool.lock"))?;
        let state_path = self.meta_dir.join("state.json");
        let mut state: PoolState = read_json(&state_path)?;
        for fork in forks {
            if !state.forks.contains_key(fork.as_str()) {
                return Err(CowError::ForkNotFound(fork.0.clone()));
            }
        }

        // Acquire exclusive idle leases across all requested forks BEFORE mutating anything.
        let mut held_leases: Vec<ForkLease> = Vec::new();
        if !force {
            for fork in forks {
                held_leases.push(ForkLease::try_acquire_exclusive_idle(
                    &self.meta_dir,
                    fork.as_str(),
                )?);
            }
        }

        let verified_clean = if self.strategy == CowStrategy::HardlinkCow {
            let cur_base = self.base_manifest()?;
            match self.verify_hardlink_inodes_locked(&lock, &mut state, &cur_base) {
                Ok(()) => true,
                Err(err) if !force => return Err(err),
                Err(_) => false,
            }
        } else {
            true
        };

        let meta_dir = self.meta_dir.clone();
        forks
            .par_iter()
            .try_for_each(|fork| -> Result<(), CowError> {
                backend::remove_tree_safe(&meta_dir.join("forks").join(fork.as_str()))?;
                backend::remove_tree_safe(&meta_dir.join("tmp").join(fork.as_str()))?;
                backend::remove_tree_safe(&meta_dir.join("checkpoints").join(fork.as_str()))?;
                Ok(())
            })?;
        drop(held_leases);
        for fork in forks {
            let _ = fs::remove_file(
                self.meta_dir
                    .join("leases")
                    .join(format!("{}.lock", fork.as_str())),
            );
            state.forks.remove(fork.as_str());
        }
        prune_unreferenced_retired_inodes(&self.meta_dir, &mut state);
        if verified_clean {
            let post_ctime = probe_fs_ctime_ns(&self.meta_dir.join(".ctime-probe"))?;
            wait_past_fs_tick(&self.meta_dir.join(".ctime-probe"), post_ctime)?;
            self.advance_all_watermarks_locked(&lock, &mut state, post_ctime)?;
        }
        write_json_atomic(&state_path, &state)?;
        Ok(())
    }

    /// Lists all active fork identifiers registered in this pool.
    pub fn list_forks(&self) -> Result<Vec<ForkId>, CowError> {
        let _lock = PoolLock::acquire_shared(&self.meta_dir.join("pool.lock"))?;
        let state: PoolState = read_json(&self.meta_dir.join("state.json"))?;
        Ok(state.forks.keys().cloned().map(ForkId).collect())
    }

    /// Reads fork quota and birth-base context lock-free for live `exec` monitoring.
    pub(crate) fn read_quota_context_unlocked(
        &self,
        fork: &ForkId,
    ) -> Result<UnlockedQuotaContext, CowError> {
        validate_fork_label(fork.as_str())?;
        let state: PoolState = read_json(&self.meta_dir.join("state.json"))?;
        let rec = state
            .forks
            .get(fork.as_str())
            .ok_or_else(|| CowError::ForkNotFound(fork.0.clone()))?;
        let quota = rec
            .quota_override
            .clone()
            .unwrap_or_else(|| state.default_quota.clone());
        let birth_base = self.load_birth_base_for_record(rec)?;
        Ok(UnlockedQuotaContext {
            birth_base,
            fork_watermark_ns: rec.effective_ctime_watermark_ns(),
            quota,
            pool_max_files: self.cfg.max_files,
            pool_max_depth: self.cfg.max_depth,
        })
    }

    /// Updates the pool-wide default quota persisted in `.cow-wt/state.json` under `LOCK_EX`.
    pub fn set_pool_quota(&self, quota: WorkspaceQuota) -> Result<(), CowError> {
        let lock = PoolLock::acquire_exclusive(&self.meta_dir.join("pool.lock"))?;
        let mut state = self.read_state_locked(&lock)?;
        state.default_quota = quota;
        self.write_state_locked(&lock, &state)
    }

    /// Sets or clears (`None`) a per-fork quota override persisted in `.cow-wt/state.json` under `LOCK_EX`.
    pub fn set_fork_quota(
        &self,
        fork: &ForkId,
        quota: Option<WorkspaceQuota>,
    ) -> Result<(), CowError> {
        validate_fork_label(fork.as_str())?;
        let lock = PoolLock::acquire_exclusive(&self.meta_dir.join("pool.lock"))?;
        let mut state = self.read_state_locked(&lock)?;
        let rec = state
            .forks
            .get_mut(fork.as_str())
            .ok_or_else(|| CowError::ForkNotFound(fork.0.clone()))?;
        rec.quota_override = quota;
        self.write_state_locked(&lock, &state)
    }

    /// Returns the effective `WorkspaceQuota` configured for `fork` (override or pool default).
    pub fn effective_quota(&self, fork: &ForkId) -> Result<WorkspaceQuota, CowError> {
        validate_fork_label(fork.as_str())?;
        let lock = PoolLock::acquire_shared(&self.meta_dir.join("pool.lock"))?;
        let state = self.read_state_locked(&lock)?;
        let rec = state
            .forks
            .get(fork.as_str())
            .ok_or_else(|| CowError::ForkNotFound(fork.0.clone()))?;
        Ok(rec
            .quota_override
            .clone()
            .unwrap_or_else(|| state.default_quota.clone()))
    }

    /// Measures current resource usage and evaluates quota limits for `fork` under `LOCK_SH`.
    pub fn check_quota(&self, fork: &ForkId) -> Result<QuotaUsage, CowError> {
        let lock = PoolLock::acquire_shared(&self.meta_dir.join("pool.lock"))?;
        self.check_quota_locked(&lock, fork)
    }

    /// Measures and enforces quota limits for `fork` under `LOCK_SH`, returning `CowError::QuotaExceeded` on breach.
    pub fn enforce_quota(&self, fork: &ForkId) -> Result<QuotaUsage, CowError> {
        let lock = PoolLock::acquire_shared(&self.meta_dir.join("pool.lock"))?;
        self.enforce_quota_locked(&lock, fork)
    }

    pub(crate) fn check_quota_locked(
        &self,
        lock: &PoolLock,
        fork: &ForkId,
    ) -> Result<QuotaUsage, CowError> {
        validate_fork_label(fork.as_str())?;
        let state = self.read_state_locked(lock)?;
        let rec = state
            .forks
            .get(fork.as_str())
            .ok_or_else(|| CowError::ForkNotFound(fork.0.clone()))?;
        let quota = rec.quota_override.as_ref().unwrap_or(&state.default_quota);
        let birth_base = self.load_birth_base_for_record(rec)?;
        measure_fork_quota(
            &self.meta_dir,
            fork.as_str(),
            rec.strategy,
            &birth_base,
            rec.effective_ctime_watermark_ns(),
            quota,
            self.cfg.max_files,
            self.cfg.max_depth,
            false,
        )
    }

    pub(crate) fn enforce_quota_locked(
        &self,
        lock: &PoolLock,
        fork: &ForkId,
    ) -> Result<QuotaUsage, CowError> {
        let usage = self.check_quota_locked(lock, fork)?;
        if let Some(breach) = &usage.breach {
            return Err(CowError::QuotaExceeded {
                fork_id: fork.0.clone(),
                resource: breach.resource,
                limit: breach.limit,
                observed: breach.observed,
            });
        }
        Ok(usage)
    }

    /// Checks quota usage under an already-held `PoolLock` ONLY when a quota limit is active
    /// for `fork` (returns `Ok(None)` in O(1) when unbounded).
    pub(crate) fn check_quota_if_bounded_locked(
        &self,
        lock: &PoolLock,
        fork: &ForkId,
    ) -> Result<Option<QuotaUsage>, CowError> {
        validate_fork_label(fork.as_str())?;
        let state = self.read_state_locked(lock)?;
        let rec = state
            .forks
            .get(fork.as_str())
            .ok_or_else(|| CowError::ForkNotFound(fork.0.clone()))?;
        let quota = rec.quota_override.as_ref().unwrap_or(&state.default_quota);
        if quota.is_unbounded() {
            return Ok(None);
        }
        let birth_base = self.load_birth_base_for_record(rec)?;
        let usage = measure_fork_quota(
            &self.meta_dir,
            fork.as_str(),
            rec.strategy,
            &birth_base,
            rec.effective_ctime_watermark_ns(),
            quota,
            self.cfg.max_files,
            self.cfg.max_depth,
            false,
        )?;
        Ok(Some(usage))
    }

    /// Enforces quota limits under an already-held `PoolLock` when bounded (O(1) no-op when unbounded).
    pub(crate) fn enforce_quota_if_bounded_locked(
        &self,
        lock: &PoolLock,
        fork: &ForkId,
    ) -> Result<(), CowError> {
        if let Some(usage) = self.check_quota_if_bounded_locked(lock, fork)? {
            if let Some(breach) = usage.breach {
                return Err(CowError::QuotaExceeded {
                    fork_id: fork.0.clone(),
                    resource: breach.resource,
                    limit: breach.limit,
                    observed: breach.observed,
                });
            }
        }
        Ok(())
    }

    /// Plans a multi-workspace 3-way merge across `forks`, returning a commutative conflict matrix,
    /// sound Wave 1 `clean_subset` / `clean_plan`, informational Wave 2+ groupings, and a pinned
    /// anti-TOCTOU `report_blake3` digest under a shared pool lock.
    pub fn plan_merge(
        &self,
        forks: &[ForkId],
        include_ephemera: bool,
    ) -> Result<MultiWorkspaceMergeReport, CowError> {
        let lock = PoolLock::acquire_shared(&self.meta_dir.join("pool.lock"))?;
        crate::merkle::planner::plan_merge_locked(self, &lock, forks, include_ephemera)
    }

    /// Computes a dry-run merge plan across `forks` without mutating the base workspace.
    pub fn merge_dry_run(
        &self,
        forks: &[ForkId],
        include_ephemera: bool,
    ) -> Result<MergePlan, MergeError> {
        let lock = PoolLock::acquire_shared(&self.meta_dir.join("pool.lock"))?;
        let state: PoolState = read_json(&self.meta_dir.join("state.json"))?;
        let current_base = self.base_manifest()?;
        if self.strategy == CowStrategy::HardlinkCow {
            if let Err(CowError::HardlinkInPlaceViolation { path, base_ino }) =
                self.verify_hardlink_inodes_readonly_locked(&lock, &state, &current_base)
            {
                return Err(MergeError::Conflicts(vec![
                    MergeConflict::HardlinkInPlaceViolation { path, base_ino },
                ]));
            }
        }
        let prepared =
            self.prepare_merge_plan_locked(&lock, &current_base, forks, include_ephemera)?;
        Ok(prepared.plan)
    }

    pub(crate) fn prepare_merge_plan_locked(
        &self,
        lock: &PoolLock,
        current_base: &Manifest,
        forks: &[ForkId],
        include_ephemera: bool,
    ) -> Result<PreparedMerge, MergeError> {
        let state: PoolState = read_json(&self.meta_dir.join("state.json"))?;
        // Deduplicate fork IDs in deterministic sorted order.
        let mut unique_set: BTreeSet<ForkId> = BTreeSet::new();
        for fid in forks {
            validate_fork_label(fid.as_str())?;
            unique_set.insert(fid.clone());
        }
        let unique_forks: Vec<ForkId> = unique_set.into_iter().collect();

        let mut diffs = Vec::with_capacity(unique_forks.len());
        let mut fork_roots: BTreeMap<ForkId, String> = BTreeMap::new();
        let mut stale_conflicts = Vec::new();
        for fid in &unique_forks {
            let rec = state
                .forks
                .get(fid.as_str())
                .ok_or_else(|| CowError::ForkNotFound(fid.0.clone()))?;
            self.enforce_quota_if_bounded_locked(lock, fid)?;
            let birth_base = self.load_birth_base_for_record(rec)?;
            let (diff, manifest, ext_links) =
                self.diff_with_manifest_locked(lock, fid, include_ephemera)?;
            self.enforce_external_hardlinks(&ext_links, include_ephemera)?;
            fork_roots.insert(fid.clone(), hex_root(&manifest.merkle_root));
            if birth_base.merkle_root != current_base.merkle_root {
                collect_stale_base_conflicts(
                    fid,
                    &birth_base,
                    current_base,
                    &diff,
                    &mut stale_conflicts,
                );
            }
            diffs.push((fid.clone(), diff));
        }
        if !stale_conflicts.is_empty() {
            return Err(MergeError::Conflicts(stale_conflicts));
        }
        let plan = solve_nway(current_base, &diffs).map_err(MergeError::Conflicts)?;
        validate_projected_symlinks(current_base, &plan)?;
        let root_conflicts = verify_root_matches_base(&self.root, current_base, &plan)?;
        if !root_conflicts.is_empty() {
            return Err(MergeError::Conflicts(root_conflicts));
        }
        Ok(PreparedMerge {
            plan,
            fork_roots,
            unique_forks,
        })
    }

    /// Atomically merges non-conflicting deltas from `forks` into the base workspace.
    pub fn merge_atomic(&self, forks: &[ForkId]) -> Result<MergeReceipt, MergeError> {
        self.merge_atomic_with_options(forks, false, FaultMode::None)
    }

    /// Atomically merges `forks` with an injectable fault hook for rollback/recovery testing.
    pub fn merge_atomic_with_fault(
        &self,
        forks: &[ForkId],
        fault: FaultMode,
    ) -> Result<MergeReceipt, MergeError> {
        self.merge_atomic_with_options(forks, false, fault)
    }

    /// Atomically merges `forks` with configurable ephemera inclusion and fault injection.
    pub fn merge_atomic_with_options(
        &self,
        forks: &[ForkId],
        include_ephemera: bool,
        fault: FaultMode,
    ) -> Result<MergeReceipt, MergeError> {
        self.merge_atomic_with_plan_digest(forks, None, include_ephemera, fault)
    }

    /// Atomically merges `forks`, optionally requiring the live under-lock plan digest to equal
    /// `expected_plan_digest` (from a prior `plan_merge` report) to eliminate plan->merge TOCTOU.
    pub fn merge_atomic_with_plan_digest(
        &self,
        forks: &[ForkId],
        expected_plan_digest: Option<&str>,
        include_ephemera: bool,
        fault: FaultMode,
    ) -> Result<MergeReceipt, MergeError> {
        let lock = PoolLock::acquire_exclusive(&self.meta_dir.join("pool.lock"))?;
        let state_path = self.meta_dir.join("state.json");
        let mut state: PoolState = read_json(&state_path)?;
        let mut base = self.base_manifest()?;
        if self.strategy == CowStrategy::HardlinkCow {
            if let Err(CowError::HardlinkInPlaceViolation { path, base_ino }) =
                self.verify_hardlink_inodes_locked(&lock, &mut state, &base)
            {
                return Err(MergeError::Conflicts(vec![
                    MergeConflict::HardlinkInPlaceViolation { path, base_ino },
                ]));
            }
        }

        let PreparedMerge {
            plan,
            fork_roots,
            unique_forks,
        } = self.prepare_merge_plan_locked(&lock, &base, forks, include_ephemera)?;
        if let Some(expected_hex) = expected_plan_digest {
            let observed = compute_plan_digest(
                &hex_root(&base.merkle_root),
                include_ephemera,
                &fork_roots,
                &plan,
            );
            if observed != expected_hex {
                return Err(MergeError::Backend(CowError::CorruptedMetadata(format!(
                    "merge plan digest mismatch: expected `{expected_hex}`, observed `{observed}` (workspace or fork state drifted since planning)"
                ))));
            }
        }

        let old_base_snapshot = base.clone();
        let tx_id = format!("tx-{}-{}", std::process::id(), now_ns());
        let outcome = execute_atomic_plan(&self.root, &self.meta_dir, &tx_id, &plan, fault)?;

        self.finish_committed_plan_locked(
            &lock,
            &mut state,
            &old_base_snapshot,
            &plan,
            &mut base,
            &outcome.tx_dir,
        )?;

        Ok(MergeReceipt {
            tx_id,
            forks_merged: unique_forks,
            files_upserted: outcome.files_upserted,
            files_deleted: outcome.files_deleted,
            dirs_created: outcome.dirs_created,
            dirs_deleted: outcome.dirs_deleted,
            new_merkle_root: base.merkle_root,
        })
    }

    /// Computes a deterministic, host-independent canonical JSON diff report for `fork` under `LOCK_SH`.
    pub fn canonical_diff(
        &self,
        fork: &ForkId,
        include_ephemera: bool,
    ) -> Result<CanonicalDiffReport, CowError> {
        let lock = PoolLock::acquire_shared(&self.meta_dir.join("pool.lock"))?;
        let state = self.read_state_locked(&lock)?;
        let rec = state
            .forks
            .get(fork.as_str())
            .ok_or_else(|| CowError::ForkNotFound(fork.0.clone()))?;
        let birth_base = self.load_birth_base_for_record(rec)?;
        let (diff, fork_manifest, _) =
            self.diff_with_manifest_locked(&lock, fork, include_ephemera)?;
        export::build_canonical_diff_report(
            &birth_base.merkle_root,
            &fork_manifest.merkle_root,
            include_ephemera,
            &diff,
        )
    }

    /// Exports a fork's diff and quota status as a SARIF v2.1.0 log under `LOCK_SH`.
    pub fn diff_sarif(&self, fork: &ForkId, include_ephemera: bool) -> Result<SarifLog, CowError> {
        let lock = PoolLock::acquire_shared(&self.meta_dir.join("pool.lock"))?;
        let (diff, _) = self.diff_locked(&lock, fork, include_ephemera)?;
        let usage = self.check_quota_locked(&lock, fork)?;
        Ok(export::diff_to_sarif(&diff, Some(&usage)))
    }

    /// Exports a multi-workspace merge plan report as a SARIF v2.1.0 log under `LOCK_SH`.
    pub fn plan_sarif(
        &self,
        forks: &[ForkId],
        include_ephemera: bool,
    ) -> Result<SarifLog, CowError> {
        let lock = PoolLock::acquire_shared(&self.meta_dir.join("pool.lock"))?;
        let report =
            crate::merkle::planner::plan_merge_locked(self, &lock, forks, include_ephemera)?;
        Ok(export::plan_to_sarif(&report))
    }

    /// Exports a self-contained, tamper-evident patch bundle for `fork` into `out_dir` under `LOCK_SH`.
    pub fn export_patch_bundle(
        &self,
        fork: &ForkId,
        out_dir: &Path,
        include_ephemera: bool,
    ) -> Result<BundleReceipt, CowError> {
        let lock = PoolLock::acquire_shared(&self.meta_dir.join("pool.lock"))?;
        export::export_patch_bundle_locked(self, &lock, fork, out_dir, include_ephemera, None)
    }

    /// Exports a patch bundle with an additional keyed BLAKE3 MAC for origin authenticity.
    pub fn export_patch_bundle_keyed(
        &self,
        fork: &ForkId,
        out_dir: &Path,
        include_ephemera: bool,
        mac_key: &[u8; 32],
    ) -> Result<BundleReceipt, CowError> {
        let lock = PoolLock::acquire_shared(&self.meta_dir.join("pool.lock"))?;
        export::export_patch_bundle_locked(
            self,
            &lock,
            fork,
            out_dir,
            include_ephemera,
            Some(mac_key),
        )
    }

    /// Verifies ONCE via a held directory fd and atomically applies a patch bundle under `LOCK_EX`.
    pub fn apply_patch_bundle(
        &self,
        bundle_dir: &Path,
        expected_bundle_blake3: Option<&str>,
        strict_base: bool,
    ) -> Result<MergeReceipt, MergeError> {
        let lock = PoolLock::acquire_exclusive(&self.meta_dir.join("pool.lock"))?;
        export::apply_patch_bundle_locked(
            self,
            &lock,
            bundle_dir,
            expected_bundle_blake3,
            None,
            strict_base,
            FaultMode::None,
        )
    }

    /// Verifies a patch bundle with a keyed BLAKE3 MAC and atomically applies it under `LOCK_EX`.
    pub fn apply_patch_bundle_keyed(
        &self,
        bundle_dir: &Path,
        mac_key: &[u8; 32],
        expected_bundle_blake3: Option<&str>,
        strict_base: bool,
    ) -> Result<MergeReceipt, MergeError> {
        let lock = PoolLock::acquire_exclusive(&self.meta_dir.join("pool.lock"))?;
        export::apply_patch_bundle_locked(
            self,
            &lock,
            bundle_dir,
            expected_bundle_blake3,
            Some(mac_key),
            strict_base,
            FaultMode::None,
        )
    }

    pub(crate) fn finish_committed_plan_locked(
        &self,
        lock: &PoolLock,
        state: &mut PoolState,
        old_base_snapshot: &Manifest,
        plan: &MergePlan,
        base: &mut Manifest,
        tx_dir: &Path,
    ) -> Result<(), CowError> {
        // The workspace root commit has already succeeded; any failure while syncing base or
        // pool metadata leaves the Committed journal in `.cow-wt/tx/` for next-open recovery and
        // MUST surface as `PostCommitBaseSyncFailed` so callers know root mutations committed.
        let res = (|| -> Result<(), CowError> {
            // Pin retiring `.cow-wt/base/` inodes referenced by active birth bases into
            // `.cow-wt/retired/<dev>-<ino>` BEFORE `sync_base_after_commit` unlinks/replaces them
            // so the filesystem cannot recycle their inode numbers to newly created fork files.
            if self.strategy == CowStrategy::HardlinkCow && !state.forks.is_empty() {
                pin_retiring_base_inodes_for_plan(&self.meta_dir, state, old_base_snapshot, plan)?;
            }
            sync_base_after_commit(&self.root, &self.meta_dir, self.strategy, plan, base)?;
            store_base_snapshot(&self.meta_dir, base)?;
            if self.strategy == CowStrategy::HardlinkCow {
                record_retired_inodes_for_active_births(
                    &self.meta_dir,
                    state,
                    old_base_snapshot,
                    base,
                )?;
            }
            let post_ctime = probe_fs_ctime_ns(&self.meta_dir.join(".ctime-probe"))?;
            wait_past_fs_tick(&self.meta_dir.join(".ctime-probe"), post_ctime)?;
            self.advance_all_watermarks_locked(lock, state, post_ctime)?;
            self.write_state_locked(lock, state)?;
            // Remove Committed tx_dir ONLY after base manifest + state.json are durably persisted.
            backend::remove_tree_safe(tx_dir)?;
            let tx_root = self.meta_dir.join("tx");
            if let Ok(tx_root_fd) = open_dir_root_nofollow(&tx_root) {
                sync_dir_fd(tx_root_fd.as_fd(), &tx_root)?;
            }
            Ok(())
        })();
        res.map_err(|err| map_post_commit_error(&self.meta_dir, err))
    }
}

pub(crate) fn collect_stale_base_conflicts(
    fid: &ForkId,
    birth_base: &Manifest,
    current_base: &Manifest,
    diff: &WorkspaceDiff,
    out: &mut Vec<MergeConflict>,
) {
    for (path, new_meta) in &diff.added {
        if let Some(cur) = current_base.entries.get(path) {
            if cur.kind != new_meta.kind || cur.blake3 != new_meta.blake3 {
                out.push(MergeConflict::AddAddDivergent {
                    path: path.clone(),
                    forks: vec![
                        (ForkId("current-base".into()), cur.blake3),
                        (fid.clone(), new_meta.blake3),
                    ],
                });
            }
        }
    }
    for (path, new_meta) in &diff.modified {
        let birth_entry = birth_base.entries.get(path);
        let cur_entry = current_base.entries.get(path);
        match (birth_entry, cur_entry) {
            (Some(b), Some(c)) if b.kind == c.kind && b.blake3 == c.blake3 => {}
            (Some(b), Some(c)) => {
                if c.kind != new_meta.kind || c.blake3 != new_meta.blake3 {
                    out.push(MergeConflict::ModifyModify {
                        path: path.clone(),
                        base: Some(b.blake3),
                        ours: c.blake3,
                        theirs: new_meta.blake3,
                    });
                }
            }
            (Some(_), None) => {
                out.push(MergeConflict::ModifyDelete {
                    path: path.clone(),
                    modified_by: fid.clone(),
                    deleted_by: ForkId("current-base".into()),
                });
            }
            _ => {}
        }
    }
    for path in &diff.deleted {
        if let (Some(b), Some(c)) = (birth_base.entries.get(path), current_base.entries.get(path)) {
            if b.kind != c.kind || b.blake3 != c.blake3 {
                out.push(MergeConflict::ModifyDelete {
                    path: path.clone(),
                    modified_by: ForkId("current-base".into()),
                    deleted_by: fid.clone(),
                });
            }
        }
    }
}

pub(crate) fn sync_base_after_commit(
    root: &Path,
    meta_dir: &Path,
    strategy: CowStrategy,
    plan: &MergePlan,
    base: &mut Manifest,
) -> Result<(), CowError> {
    let root_fd = open_dir_root_nofollow(root)?;
    let base_fd = if strategy == CowStrategy::HardlinkCow {
        Some(open_dir_root_nofollow(&meta_dir.join("base"))?)
    } else {
        None
    };

    for del in &plan.pre_mkdir_deletes {
        if let Some(bfd) = base_fd.as_ref() {
            remove_non_dir_beneath_if_exists(bfd.as_fd(), del)?;
        }
        base.entries.remove(del);
    }

    for rel_dir in &plan.dirs_to_create {
        if let Some(bfd) = base_fd.as_ref() {
            let _ = mkdir_p_beneath_fd(bfd.as_fd(), rel_dir, 0o755)?;
        }
        let target_fd = base_fd.as_ref().unwrap_or(&root_fd);
        if let Some(stat) = fstatat_beneath_fd(target_fd.as_fd(), rel_dir)? {
            base.entries.insert(
                rel_dir.clone(),
                EntryMeta {
                    kind: EntryKind::Dir,
                    size: 0,
                    mtime_ns: stat.mtime_ns,
                    ctime_ns: stat.ctime_ns,
                    dev: stat.dev,
                    ino: stat.ino,
                    mode: stat.mode & 0o777,
                    blake3: hash_dir(),
                },
            );
        }
    }

    // Phase 3: deletes (run BEFORE directory removals and upserts so dir->non-dir flips succeed).
    for del in &plan.deletes {
        if let Some(bfd) = base_fd.as_ref() {
            remove_non_dir_beneath_if_exists(bfd.as_fd(), del)?;
        }
        base.entries.remove(del);
    }

    // Phase 4: dirs_to_delete ∪ pre_upsert_dir_removals (deepest-first).
    let mut all_dir_removals: Vec<PathBuf> = plan
        .dirs_to_delete
        .iter()
        .chain(plan.pre_upsert_dir_removals.iter())
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    all_dir_removals.sort_by(|a, b| {
        b.components()
            .count()
            .cmp(&a.components().count())
            .then_with(|| a.cmp(b))
    });
    for del_dir in &all_dir_removals {
        if let Some(bfd) = base_fd.as_ref() {
            remove_dir_beneath_if_exists(bfd.as_fd(), del_dir)?;
        }
        base.entries.remove(del_dir);
    }

    // Phase 5: upserts (including dir->file and dir->symlink replacements).
    for upsert in &plan.upserts {
        let tracked_stat = match &upsert.meta.kind {
            EntryKind::Regular { .. } => {
                if let Some(bfd) = base_fd.as_ref() {
                    copy_regular_beneath_verified(
                        root_fd.as_fd(),
                        bfd.as_fd(),
                        &upsert.path,
                        upsert.meta.blake3,
                        true,
                        true,
                    )?
                } else {
                    verify_regular_beneath_fd(root_fd.as_fd(), &upsert.path, upsert.meta.blake3)?
                }
            }
            EntryKind::Symlink { target } => {
                // Verify live symlink in root still points to the planned target before recording.
                let leaf = upsert
                    .path
                    .file_name()
                    .ok_or_else(|| CowError::InvalidPath(upsert.path.clone()))?;
                let parent = upsert.path.parent().unwrap_or_else(|| Path::new(""));
                let root_parent_fd = open_dir_beneath_fd(root_fd.as_fd(), parent)?;
                let live_target = readlinkat_fd(root_parent_fd.as_fd(), leaf, &upsert.path)?;
                if live_target.as_slice() != target.as_slice() {
                    return Err(CowError::PostCommitBaseSyncFailed {
                        path: upsert.path.clone(),
                        reason: "symlink target changed in workspace root after commit".to_string(),
                    });
                }
                if let Some(bfd) = base_fd.as_ref() {
                    let dst_parent_fd = mkdir_p_beneath_fd(bfd.as_fd(), parent, 0o755)?;
                    let _ = unlinkat_fd(dst_parent_fd.as_fd(), leaf, 0, &upsert.path);
                    symlinkat_fd(target.as_slice(), dst_parent_fd.as_fd(), leaf, &upsert.path)?;
                    sync_dir_fd(dst_parent_fd.as_fd(), parent)?;
                    fstatat_nofollow_fd(dst_parent_fd.as_fd(), leaf, &upsert.path)?
                } else {
                    fstatat_nofollow_fd(root_parent_fd.as_fd(), leaf, &upsert.path)?
                }
            }
            EntryKind::Dir => continue,
        };
        base.entries.insert(
            upsert.path.clone(),
            EntryMeta {
                kind: upsert.meta.kind.clone(),
                size: tracked_stat.size,
                mtime_ns: tracked_stat.mtime_ns,
                ctime_ns: tracked_stat.ctime_ns,
                dev: tracked_stat.dev,
                ino: tracked_stat.ino,
                mode: tracked_stat.mode & 0o777,
                blake3: upsert.meta.blake3,
            },
        );
    }

    base.merkle_root = compute_merkle_root(&base.entries);
    write_json_atomic(&meta_dir.join("base_manifest.json"), base)
}

fn remove_non_dir_beneath_if_exists(
    root_fd: std::os::fd::BorrowedFd<'_>,
    rel: &Path,
) -> Result<(), CowError> {
    let leaf = rel
        .file_name()
        .ok_or_else(|| CowError::InvalidPath(rel.to_path_buf()))?;
    let parent = rel.parent().unwrap_or_else(|| Path::new(""));
    let Ok(parent_fd) = open_dir_beneath_fd(root_fd, parent) else {
        return Ok(());
    };
    if fstatat_nofollow_fd(parent_fd.as_fd(), leaf, rel).is_ok() {
        let _ = unlinkat_fd(parent_fd.as_fd(), leaf, 0, rel);
    }
    Ok(())
}

fn remove_dir_beneath_if_exists(
    root_fd: std::os::fd::BorrowedFd<'_>,
    rel: &Path,
) -> Result<(), CowError> {
    let leaf = rel
        .file_name()
        .ok_or_else(|| CowError::InvalidPath(rel.to_path_buf()))?;
    let parent = rel.parent().unwrap_or_else(|| Path::new(""));
    let Ok(parent_fd) = open_dir_beneath_fd(root_fd, parent) else {
        return Ok(());
    };
    if let Ok(stat) = fstatat_nofollow_fd(parent_fd.as_fd(), leaf, rel) {
        if stat.is_dir() {
            let _ = unlinkat_fd(parent_fd.as_fd(), leaf, libc::AT_REMOVEDIR, rel);
        }
    }
    Ok(())
}

fn rebuild_base_and_manifest(
    root: &Path,
    meta_dir: &Path,
    strategy: CowStrategy,
    cfg: &PoolConfig,
) -> Result<Manifest, CowError> {
    let scan_root = if strategy == CowStrategy::HardlinkCow {
        let base_dir = meta_dir.join("base");
        hardlink::build_readonly_base_snapshot(
            root,
            &base_dir,
            cfg.special_file_policy,
            cfg.max_depth,
        )?;
        base_dir
    } else {
        root.to_path_buf()
    };
    let scan_cfg = ScanConfig {
        previous: None,
        strategy,
        fork_start_floor_ns: None,
        fork_end_ctime_ns: None,
        max_files: cfg.max_files,
        max_depth: cfg.max_depth,
        special_file_policy: cfg.special_file_policy,
        enforce_same_mount: false,
        extra_known_base_inodes: None,
        skip_vanished_entries: false,
    };
    let scan = Manifest::scan(&scan_root, &scan_cfg)?;
    store_base_snapshot(meta_dir, &scan.manifest)?;
    write_json_atomic(&meta_dir.join("base_manifest.json"), &scan.manifest)?;
    Ok(scan.manifest)
}

fn validate_birth_snapshot_key(key: &str) -> Result<(), CowError> {
    if key.is_empty()
        || key.len() > 128
        || !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(CowError::CorruptedMetadata(format!(
            "invalid birth snapshot key `{key}`"
        )));
    }
    Ok(())
}

fn load_birth_base_for_record(meta_dir: &Path, rec: &ForkRecord) -> Result<Manifest, CowError> {
    load_birth_base_from(meta_dir, &rec.birth_snapshot_id, &rec.birth_merkle_root)
}

fn load_birth_base_from(
    meta_dir: &Path,
    birth_snapshot_id: &str,
    birth_merkle_root: &str,
) -> Result<Manifest, CowError> {
    if !birth_snapshot_id.is_empty() {
        validate_birth_snapshot_key(birth_snapshot_id)?;
        let p = meta_dir
            .join("bases")
            .join(format!("{birth_snapshot_id}.json"));
        if p.is_file() {
            return read_json(&p);
        }
        return Err(CowError::CorruptedMetadata(format!(
            "missing physical birth base snapshot `{}`",
            p.display()
        )));
    }
    if !birth_merkle_root.is_empty() {
        validate_birth_snapshot_key(birth_merkle_root)?;
        let p = meta_dir
            .join("bases")
            .join(format!("{birth_merkle_root}.json"));
        if p.is_file() {
            return read_json(&p);
        }
    }
    read_json(&meta_dir.join("base_manifest.json"))
}

pub(crate) fn compute_physical_snapshot_id(manifest: &Manifest) -> String {
    let mut h = blake3::Hasher::new();
    h.update(b"cow-wt-phys-base-v1\0");
    h.update(&manifest.merkle_root);
    for (rel, meta) in &manifest.entries {
        let rel_bytes = rel.as_os_str().as_bytes();
        h.update(&(rel_bytes.len() as u64).to_le_bytes());
        h.update(rel_bytes);
        match &meta.kind {
            EntryKind::Regular { exec } => {
                h.update(&[1u8, u8::from(*exec)]);
            }
            EntryKind::Symlink { target } => {
                h.update(&[2u8]);
                h.update(&(target.len() as u64).to_le_bytes());
                h.update(target.as_slice());
            }
            EntryKind::Dir => {
                h.update(&[3u8]);
            }
        }
        h.update(&meta.dev.to_le_bytes());
        h.update(&meta.ino.to_le_bytes());
        h.update(&meta.size.to_le_bytes());
        h.update(&meta.mtime_ns.to_le_bytes());
        h.update(&meta.ctime_ns.to_le_bytes());
        h.update(&meta.mode.to_le_bytes());
        h.update(&meta.blake3);
    }
    format!("p-{}", hex_root(h.finalize().as_bytes()))
}

pub(crate) fn hex_root(root: &[u8; 32]) -> String {
    let mut s = String::with_capacity(64);
    for b in root {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn check_retired_inode_in_tree(
    tree_fd: std::os::fd::BorrowedFd<'_>,
    ret: &RetiredBaseInode,
    watermark_ns: i128,
) -> Result<(), CowError> {
    let Ok(mut file) = open_regular_beneath_fd(tree_fd, &ret.path) else {
        return Ok(());
    };
    let stat = fstat_fd(file.as_fd(), &ret.path)?;
    if stat.ino != ret.ino || (ret.dev != 0 && stat.dev != ret.dev) {
        return Ok(());
    }
    let writable = stat.is_writable();
    if writable
        || stat.size != ret.size
        || stat.mtime_ns != ret.mtime_ns
        || stat.ctime_ns > watermark_ns
    {
        let actual_hash = hash_open_regular_file(&mut file, &ret.path)?;
        if actual_hash != ret.blake3 || writable {
            return Err(CowError::HardlinkInPlaceViolation {
                path: ret.path.clone(),
                base_ino: ret.ino,
            });
        }
    }
    Ok(())
}

fn map_post_commit_error(default_path: &Path, err: CowError) -> CowError {
    match err {
        e @ CowError::PostCommitBaseSyncFailed { .. } => e,
        CowError::Io { path, source } => CowError::PostCommitBaseSyncFailed {
            path,
            reason: source.to_string(),
        },
        other => CowError::PostCommitBaseSyncFailed {
            path: default_path.to_path_buf(),
            reason: other.to_string(),
        },
    }
}

pub(crate) fn retired_pin_name(dev: u64, ino: u64) -> OsString {
    OsString::from(format!("{dev}-{ino}"))
}

struct ActiveBirthInodes {
    dev_inos: HashSet<(u64, u64)>,
    legacy_inos: HashSet<u64>,
    paths: BTreeSet<PathBuf>,
}

fn load_active_birth_manifest(
    meta_dir: &Path,
    birth_key: &str,
    snap_id: &str,
    merkle_root: &str,
    old_base: &Manifest,
    old_base_phys_id: &str,
    old_base_merkle_hex: &str,
) -> Result<Option<Manifest>, CowError> {
    validate_birth_snapshot_key(birth_key)?;
    let p = meta_dir.join("bases").join(format!("{birth_key}.json"));
    if p.is_file() {
        return read_json(&p).map(Some);
    }
    if (!snap_id.is_empty() && snap_id == old_base_phys_id)
        || (snap_id.is_empty() && merkle_root == old_base_merkle_hex)
    {
        return Ok(Some(old_base.clone()));
    }
    if !snap_id.is_empty() {
        return Err(CowError::CorruptedMetadata(format!(
            "missing physical birth base snapshot `{}`",
            p.display()
        )));
    }
    Ok(None)
}

fn collect_active_birth_inodes(
    meta_dir: &Path,
    state: &PoolState,
    old_base: &Manifest,
) -> Result<ActiveBirthInodes, CowError> {
    let mut active_births: BTreeMap<String, (&str, &str)> = BTreeMap::new();
    for f in state.forks.values() {
        let key = f.birth_key();
        if !key.is_empty() {
            active_births
                .entry(key.to_string())
                .or_insert((f.birth_snapshot_id.as_str(), f.birth_merkle_root.as_str()));
        }
    }
    let mut dev_inos: HashSet<(u64, u64)> = HashSet::new();
    let mut legacy_inos: HashSet<u64> = HashSet::new();
    let mut paths: BTreeSet<PathBuf> = BTreeSet::new();
    let old_base_phys_id = compute_physical_snapshot_id(old_base);
    let old_base_merkle_hex = hex_root(&old_base.merkle_root);

    for (birth_key, (snap_id, merkle_root)) in active_births {
        let Some(birth_manifest) = load_active_birth_manifest(
            meta_dir,
            &birth_key,
            snap_id,
            merkle_root,
            old_base,
            &old_base_phys_id,
            &old_base_merkle_hex,
        )?
        else {
            continue;
        };
        for (rel, meta) in &birth_manifest.entries {
            if matches!(meta.kind, EntryKind::Regular { .. }) {
                if meta.dev != 0 {
                    dev_inos.insert((meta.dev, meta.ino));
                } else {
                    legacy_inos.insert(meta.ino);
                }
                paths.insert(rel.clone());
            }
        }
    }
    Ok(ActiveBirthInodes {
        dev_inos,
        legacy_inos,
        paths,
    })
}

fn pin_base_entry_if_referenced(
    base_fd: BorrowedFd<'_>,
    retired_fd: BorrowedFd<'_>,
    retired_dir: &Path,
    rel: &Path,
    dev_inos: &HashSet<(u64, u64)>,
    legacy_inos: &HashSet<u64>,
) -> Result<bool, CowError> {
    let Some(leaf) = rel.file_name() else {
        return Ok(false);
    };
    let parent = rel.parent().unwrap_or_else(|| Path::new(""));
    let Ok(parent_fd) = open_dir_beneath_fd(base_fd, parent) else {
        return Ok(false);
    };
    let Ok(stat) = fstatat_nofollow_fd(parent_fd.as_fd(), leaf, rel) else {
        return Ok(false);
    };
    if !stat.is_regular() {
        return Ok(false);
    }
    if !dev_inos.contains(&(stat.dev, stat.ino)) && !legacy_inos.contains(&stat.ino) {
        return Ok(false);
    }
    let pin_name = retired_pin_name(stat.dev, stat.ino);
    if let Ok(existing) = fstatat_nofollow_fd(retired_fd, &pin_name, retired_dir) {
        if existing.is_regular() && existing.dev == stat.dev && existing.ino == stat.ino {
            return Ok(false);
        }
    }
    match linkat_beneath_fd(parent_fd.as_fd(), leaf, retired_fd, &pin_name, rel) {
        Ok(()) => Ok(true),
        Err(CowError::Io { ref source, .. })
            if source.kind() == std::io::ErrorKind::AlreadyExists =>
        {
            if let Ok(existing) = fstatat_nofollow_fd(retired_fd, &pin_name, retired_dir) {
                if existing.is_regular() && existing.dev == stat.dev && existing.ino == stat.ino {
                    return Ok(false);
                }
            }
            Err(CowError::CorruptedMetadata(format!(
                "retired pin collision for `{}` at `{}`",
                rel.display(),
                pin_name.to_string_lossy()
            )))
        }
        Err(e) => Err(e),
    }
}

fn pin_retiring_base_inodes_for_plan(
    meta_dir: &Path,
    state: &PoolState,
    old_base: &Manifest,
    plan: &MergePlan,
) -> Result<(), CowError> {
    if state.forks.is_empty() {
        return Ok(());
    }
    let active = collect_active_birth_inodes(meta_dir, state, old_base)?;
    if active.dev_inos.is_empty() && active.legacy_inos.is_empty() {
        return Ok(());
    }
    let base_dir = meta_dir.join("base");
    let Ok(base_fd) = open_dir_root_nofollow(&base_dir) else {
        return Ok(());
    };
    let retired_dir = meta_dir.join("retired");
    create_dir_0700(&retired_dir)?;
    let retired_fd = open_dir_root_nofollow(&retired_dir)?;

    let mut pinned_any = false;
    for rel in plan
        .pre_mkdir_deletes
        .iter()
        .chain(plan.deletes.iter())
        .chain(plan.upserts.iter().map(|u| &u.path))
    {
        if pin_base_entry_if_referenced(
            base_fd.as_fd(),
            retired_fd.as_fd(),
            &retired_dir,
            rel,
            &active.dev_inos,
            &active.legacy_inos,
        )? {
            pinned_any = true;
        }
    }
    if pinned_any {
        sync_dir_fd(retired_fd.as_fd(), &retired_dir)?;
    }
    Ok(())
}

fn pin_all_referenced_base_inodes(
    meta_dir: &Path,
    state: &PoolState,
    old_base: &Manifest,
) -> Result<(), CowError> {
    if state.forks.is_empty() {
        return Ok(());
    }
    let mut active = collect_active_birth_inodes(meta_dir, state, old_base)?;
    if active.dev_inos.is_empty() && active.legacy_inos.is_empty() {
        return Ok(());
    }
    for (rel, meta) in &old_base.entries {
        if matches!(meta.kind, EntryKind::Regular { .. }) {
            active.paths.insert(rel.clone());
        }
    }
    let base_dir = meta_dir.join("base");
    let Ok(base_fd) = open_dir_root_nofollow(&base_dir) else {
        return Ok(());
    };
    let retired_dir = meta_dir.join("retired");
    create_dir_0700(&retired_dir)?;
    let retired_fd = open_dir_root_nofollow(&retired_dir)?;

    let mut pinned_any = false;
    for rel in &active.paths {
        if pin_base_entry_if_referenced(
            base_fd.as_fd(),
            retired_fd.as_fd(),
            &retired_dir,
            rel,
            &active.dev_inos,
            &active.legacy_inos,
        )? {
            pinned_any = true;
        }
    }
    if pinned_any {
        sync_dir_fd(retired_fd.as_fd(), &retired_dir)?;
    }
    Ok(())
}

fn record_retired_inodes_for_active_births(
    meta_dir: &Path,
    state: &mut PoolState,
    old_base: &Manifest,
    new_base: &Manifest,
) -> Result<(), CowError> {
    let mut active_births: BTreeMap<String, (String, String)> = BTreeMap::new();
    for f in state.forks.values() {
        let key = f.birth_key();
        if !key.is_empty() {
            active_births
                .entry(key.to_string())
                .or_insert_with(|| (f.birth_snapshot_id.clone(), f.birth_merkle_root.clone()));
        }
    }
    if active_births.is_empty() {
        prune_unreferenced_retired_inodes(meta_dir, state);
        return Ok(());
    }
    let base_dir = meta_dir.join("base");
    let fallback_dev = open_dir_root_nofollow(&base_dir)
        .and_then(|fd| fstat_fd(fd.as_fd(), &base_dir))
        .map(|s| s.dev)
        .unwrap_or(0);
    let old_base_phys_id = compute_physical_snapshot_id(old_base);
    let old_base_merkle_hex = hex_root(&old_base.merkle_root);
    for (birth_key, (snap_id, merkle_root)) in active_births {
        let Some(birth_manifest) = load_active_birth_manifest(
            meta_dir,
            &birth_key,
            &snap_id,
            &merkle_root,
            old_base,
            &old_base_phys_id,
            &old_base_merkle_hex,
        )?
        else {
            continue;
        };
        record_retired_inodes_from_manifest(
            state,
            &birth_key,
            &snap_id,
            &merkle_root,
            &birth_manifest,
            new_base,
            fallback_dev,
        );
    }
    prune_unreferenced_retired_inodes(meta_dir, state);
    Ok(())
}

fn record_retired_inodes_from_manifest(
    state: &mut PoolState,
    birth_key: &str,
    birth_snapshot_id: &str,
    birth_merkle_root: &str,
    birth_manifest: &Manifest,
    new_base: &Manifest,
    fallback_dev: u64,
) {
    for (rel, old_meta) in &birth_manifest.entries {
        if !matches!(old_meta.kind, EntryKind::Regular { .. }) {
            continue;
        }
        let still_live_same_inode = new_base.entries.get(rel).is_some_and(|nm| {
            matches!(nm.kind, EntryKind::Regular { .. })
                && nm.ino == old_meta.ino
                && (old_meta.dev == 0 || nm.dev == old_meta.dev)
        });
        if !still_live_same_inode {
            let eff_dev = if old_meta.dev != 0 {
                old_meta.dev
            } else {
                fallback_dev
            };
            let already = state.retired_base_inodes.iter().any(|r| {
                r.birth_key() == birth_key
                    && r.path == *rel
                    && r.ino == old_meta.ino
                    && (r.dev == 0 || eff_dev == 0 || r.dev == eff_dev)
            });
            if !already {
                state.retired_base_inodes.push(RetiredBaseInode {
                    birth_merkle_root: birth_merkle_root.to_string(),
                    birth_snapshot_id: birth_snapshot_id.to_string(),
                    path: rel.clone(),
                    dev: eff_dev,
                    ino: old_meta.ino,
                    size: old_meta.size,
                    mtime_ns: old_meta.mtime_ns,
                    blake3: old_meta.blake3,
                });
            }
        }
    }
}

fn prune_unreferenced_retired_inodes(meta_dir: &Path, state: &mut PoolState) {
    let active_births: BTreeSet<&str> = state
        .forks
        .values()
        .map(ForkRecord::birth_key)
        .filter(|k| !k.is_empty())
        .collect();
    state
        .retired_base_inodes
        .retain(|r| active_births.contains(r.birth_key()));

    let retired_dir = meta_dir.join("retired");
    let Ok(retired_fd) = open_dir_root_nofollow(&retired_dir) else {
        return;
    };
    let still_pinned: HashSet<OsString> = state
        .retired_base_inodes
        .iter()
        .filter(|r| r.dev != 0)
        .map(|r| retired_pin_name(r.dev, r.ino))
        .collect();
    let Ok(names) = read_dir_fd_entries(retired_fd.as_fd(), &retired_dir) else {
        return;
    };
    let mut unlinked_any = false;
    for name in names {
        if !still_pinned.contains(&name)
            && unlinkat_fd(retired_fd.as_fd(), &name, 0, &retired_dir).is_ok()
        {
            unlinked_any = true;
        }
    }
    if unlinked_any {
        let _ = sync_dir_fd(retired_fd.as_fd(), &retired_dir);
    }
}

fn upgrade_v01_state(
    meta_dir: &Path,
    state: &mut PoolState,
    cur_base: &Manifest,
) -> Result<(), CowError> {
    state.format_version = POOL_FORMAT_VERSION;
    if state.base_ctime_watermark_ns == 0 {
        state.base_ctime_watermark_ns = state.last_link_ctime_ns;
    }
    for rec in state.forks.values_mut() {
        if rec.ctime_watermark_ns == 0 {
            rec.ctime_watermark_ns = rec.created_end_ctime_ns.max(state.last_link_ctime_ns);
        }
    }
    if state.strategy == CowStrategy::HardlinkCow {
        record_retired_inodes_for_active_births(meta_dir, state, cur_base, cur_base)?;
    } else {
        prune_unreferenced_retired_inodes(meta_dir, state);
    }
    Ok(())
}

fn store_base_snapshot(meta_dir: &Path, manifest: &Manifest) -> Result<String, CowError> {
    let bases_dir = meta_dir.join("bases");
    create_dir_0700(&bases_dir)?;
    let snap_id = compute_physical_snapshot_id(manifest);
    let path = bases_dir.join(format!("{snap_id}.json"));
    if !path.is_file() {
        write_json_atomic(&path, manifest)?;
    }
    Ok(snap_id)
}

pub(crate) fn validate_fork_label(label: &str) -> Result<(), CowError> {
    if label.is_empty()
        || label.len() > 64
        || label.starts_with('.')
        || label.starts_with('-')
        || !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(CowError::InvalidForkLabel(label.to_string()));
    }
    Ok(())
}

pub(crate) fn compile_ephemera_globs(patterns: &[String]) -> Result<GlobSet, CowError> {
    if patterns.len() > 64 {
        return Err(CowError::LimitExceeded(
            "ephemera glob count exceeded 64".to_string(),
        ));
    }
    let mut builder = GlobSetBuilder::new();
    for pat in patterns {
        let glob = Glob::new(pat).map_err(|e| CowError::InvalidGlob {
            pattern: pat.clone(),
            message: e.to_string(),
        })?;
        builder.add(glob);
    }
    builder.build().map_err(|e| CowError::InvalidGlob {
        pattern: patterns.join(","),
        message: e.to_string(),
    })
}

pub(crate) fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T, CowError> {
    let raw = fs::read(path).map_err(|e| CowError::io(path, e))?;
    serde_json::from_slice(&raw)
        .map_err(|e| CowError::CorruptedMetadata(format!("{}: {e}", path.display())))
}

pub(crate) fn write_json_atomic<T: Serialize>(path: &Path, value: &T) -> Result<(), CowError> {
    let bytes =
        serde_json::to_vec_pretty(value).map_err(|e| CowError::CorruptedMetadata(e.to_string()))?;
    backend::write_file_cow_mode(path, &bytes, 0o600, true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::merkle::PlannedUpsert;
    use tempfile::TempDir;

    #[test]
    fn sync_base_after_commit_rejects_tampered_root_without_poisoning_base() {
        let dir = TempDir::new().unwrap();
        fs::write(dir.path().join("app.txt"), b"original").unwrap();
        let cfg = PoolConfig::default().with_force_strategy(Some(CowStrategy::HardlinkCow));
        let pool = WorkspacePool::open_or_init(dir.path(), cfg).unwrap();

        let mut base = pool.base_manifest().unwrap();
        let expected_hash = *blake3::hash(b"file\0expected-v2").as_bytes();
        // Simulate concurrent tamper in root before sync_base_after_commit runs.
        fs::write(dir.path().join("app.txt"), b"tampered-v2").unwrap();
        let plan = MergePlan {
            upserts: vec![PlannedUpsert {
                path: PathBuf::from("app.txt"),
                source_fork: ForkId("agent-0".into()),
                meta: EntryMeta {
                    kind: EntryKind::Regular { exec: false },
                    size: 11,
                    mtime_ns: 0,
                    ctime_ns: 0,
                    dev: 0,
                    ino: 0,
                    mode: 0o644,
                    blake3: expected_hash,
                },
            }],
            ..MergePlan::default()
        };

        let err = sync_base_after_commit(
            pool.root(),
            pool.meta_dir(),
            CowStrategy::HardlinkCow,
            &plan,
            &mut base,
        )
        .unwrap_err();
        assert!(
            matches!(err, CowError::PostCommitBaseSyncFailed { .. }),
            "expected PostCommitBaseSyncFailed, got {err:?}"
        );
        // Base snapshot must NOT have been overwritten with tampered bytes.
        assert_eq!(
            fs::read(pool.meta_dir().join("base/app.txt")).unwrap(),
            b"original"
        );
    }
}
