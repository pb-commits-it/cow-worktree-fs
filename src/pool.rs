use crate::backend::{self, hardlink};
use crate::confinement::{
    copy_regular_beneath_verified, fstat_fd, fstatat_beneath_fd, fstatat_nofollow_fd,
    mkdir_p_beneath_fd, open_dir_beneath_fd, open_dir_root_nofollow, open_fork_root_fd,
    open_regular_beneath_fd, readlinkat_fd, symlinkat_fd, unlinkat_fd, validate_relative_path,
    verify_regular_beneath_fd, write_file_beneath,
};
use crate::error::{CowError, SpecialFilePolicy};
use crate::merkle::manifest::{
    compute_merkle_root, hash_dir, hash_open_regular_file, ExternalHardlinkFinding, Manifest,
    ScanConfig, META_DIR_NAME,
};
use crate::merkle::{
    compute_diff, compute_plan_digest, solve_nway, DiffStats, MergePlan, MultiWorkspaceMergeReport,
    WorkspaceDiff,
};
use crate::sys::{
    create_dir_0700, now_ns, probe_fs_ctime_ns, sync_dir_fd, wait_past_fs_tick, PoolLock,
    RACY_MTIME_MARGIN_NS,
};
use crate::tx::journal::{
    execute_atomic_plan, recover_pending_transactions, FaultMode, MergeError, MergeReceipt,
};
use crate::tx::verify_root::{validate_projected_symlinks, verify_root_matches_base};
use crate::{CowStrategy, EntryKind, EntryMeta, ForkId, MergeConflict};
use globset::{Glob, GlobSet, GlobSetBuilder};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::fd::AsFd;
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
}

pub(crate) struct PreparedMerge {
    pub plan: MergePlan,
    pub fork_roots: BTreeMap<ForkId, String>,
    pub unique_forks: Vec<ForkId>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct ForkRecord {
    pub id: ForkId,
    pub strategy: CowStrategy,
    pub created_start_ns: i128,
    pub created_end_ctime_ns: i128,
    #[serde(default)]
    pub birth_merkle_root: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct PoolState {
    pub strategy: CowStrategy,
    pub ephemera_globs: Vec<String>,
    #[serde(default)]
    pub last_link_ctime_ns: i128,
    pub forks: BTreeMap<String, ForkRecord>,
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

    /// Writes `data` to a relative path inside this fork via held-fd `openat` + atomic `renameat`
    /// copy-up, preventing symlink-swap TOCTOU races without acquiring `PoolLock`.
    pub fn write_cow(&self, rel: impl AsRef<Path>, data: &[u8]) -> Result<(), CowError> {
        let rel = rel.as_ref();
        validate_relative_path(rel)?;
        let fork_fd = open_fork_root_fd(&self.meta_dir, self.id.as_str())?;
        write_file_beneath(fork_fd.as_fd(), rel, data, 0o644, false)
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
        let _lock = PoolLock::acquire_exclusive(&meta_dir.join("pool.lock"))?;

        let state_path = meta_dir.join("state.json");
        let manifest_path = meta_dir.join("base_manifest.json");

        let (strategy, ephemera_globs) = if state_path.exists() && manifest_path.exists() {
            let state: PoolState = read_json(&state_path)?;
            let selected = cfg.force_strategy.unwrap_or(state.strategy);
            let recovered_committed = recover_pending_transactions(&root, &meta_dir)?;
            if recovered_committed {
                rebuild_base_and_manifest(&root, &meta_dir, selected, &cfg)?;
            }
            (selected, state.ephemera_globs)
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
            };
            let scan = Manifest::scan(&scan_root, &scan_cfg)?;
            store_base_snapshot(&meta_dir, &scan.manifest)?;
            write_json_atomic(&manifest_path, &scan.manifest)?;
            let init_ctime_ns = probe_fs_ctime_ns(&meta_dir.join(".ctime-probe"))?;
            wait_past_fs_tick(&meta_dir.join(".ctime-probe"), init_ctime_ns)?;
            let state = PoolState {
                strategy: selected,
                ephemera_globs: cfg.ephemera_globs.clone(),
                last_link_ctime_ns: init_ctime_ns,
                forks: BTreeMap::new(),
            };
            write_json_atomic(&state_path, &state)?;
            (selected, cfg.ephemera_globs.clone())
        };
        let ephemera_set = compile_ephemera_globs(&ephemera_globs)?;
        let mut cfg = cfg;
        cfg.ephemera_globs = ephemera_globs;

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
            self.verify_base_dir_against_watermark_locked(
                &lock,
                &cur_base,
                state.last_link_ctime_ns,
            )?;
        }

        let birth_manifest = if self.strategy == CowStrategy::HardlinkCow {
            let cur = self.base_manifest()?;
            store_base_snapshot(&self.meta_dir, &cur)?;
            cur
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
            };
            let live = Manifest::scan(&self.root, &scan_cfg)?.manifest;
            store_base_snapshot(&self.meta_dir, &live)?;
            live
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
        state.last_link_ctime_ns = state.last_link_ctime_ns.max(end_ctime_ns);
        for h in &handles {
            state.forks.insert(
                h.id.0.clone(),
                ForkRecord {
                    id: h.id.clone(),
                    strategy: self.strategy,
                    created_start_ns: start_ns,
                    created_end_ctime_ns: end_ctime_ns,
                    birth_merkle_root: birth_hex.clone(),
                },
            );
        }
        write_json_atomic(&state_path, &state)?;
        Ok(handles)
    }

    /// Registers forks whose directories were cloned in parallel by the benchmark harness.
    pub(crate) fn register_precloned_forks(&self, labels: &[String]) -> Result<(), CowError> {
        let _lock = PoolLock::acquire_exclusive(&self.meta_dir.join("pool.lock"))?;
        let state_path = self.meta_dir.join("state.json");
        let mut state: PoolState = read_json(&state_path)?;
        let base = self.base_manifest()?;
        let birth_hex = hex_root(&base.merkle_root);
        store_base_snapshot(&self.meta_dir, &base)?;
        let now = now_ns();
        let end_ctime_ns = probe_fs_ctime_ns(&self.meta_dir.join(".ctime-probe"))?;
        wait_past_fs_tick(&self.meta_dir.join(".ctime-probe"), end_ctime_ns)?;
        state.last_link_ctime_ns = state.last_link_ctime_ns.max(end_ctime_ns);
        for label in labels {
            state.forks.insert(
                label.clone(),
                ForkRecord {
                    id: ForkId(label.clone()),
                    strategy: self.strategy,
                    created_start_ns: now,
                    created_end_ctime_ns: end_ctime_ns,
                    birth_merkle_root: birth_hex.clone(),
                },
            );
        }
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
        let birth_base = self.load_birth_base(&rec.birth_merkle_root)?;
        let fork_dir = self.meta_dir.join("forks").join(fork.as_str());
        let fork_fd = open_fork_root_fd(&self.meta_dir, fork.as_str())?;
        let ctime_ceiling = if rec.strategy == CowStrategy::HardlinkCow {
            rec.created_end_ctime_ns.max(state.last_link_ctime_ns)
        } else {
            rec.created_end_ctime_ns
        };
        let scan_cfg = ScanConfig {
            previous: Some(&birth_base),
            strategy: rec.strategy,
            fork_start_floor_ns: Some(rec.created_start_ns),
            fork_end_ctime_ns: Some(ctime_ceiling),
            max_files: self.cfg.max_files,
            max_depth: self.cfg.max_depth,
            special_file_policy: self.cfg.special_file_policy,
            enforce_same_mount: !self.cfg.allow_submounts_in_forks,
            extra_known_base_inodes: None,
        };
        let scan = Manifest::scan_fd(fork_fd.as_fd(), &fork_dir, &scan_cfg)?;
        let violations = if rec.strategy == CowStrategy::HardlinkCow {
            self.verify_hardlink_integrity(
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

    pub(crate) fn load_birth_base_pub(&self, birth_hex: &str) -> Result<Manifest, CowError> {
        self.load_birth_base(birth_hex)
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

    fn load_birth_base(&self, birth_hex: &str) -> Result<Manifest, CowError> {
        if !birth_hex.is_empty() {
            let p = self
                .meta_dir
                .join("bases")
                .join(format!("{birth_hex}.json"));
            if p.is_file() {
                return read_json(&p);
            }
        }
        self.base_manifest()
    }

    pub(crate) fn verify_base_dir_against_watermark_locked(
        &self,
        _lock: &PoolLock,
        base: &Manifest,
        watermark_ctime_ns: i128,
    ) -> Result<(), CowError> {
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
                    || stat.ctime_ns > watermark_ctime_ns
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
        Ok(())
    }

    pub(crate) fn verify_hardlink_integrity(
        &self,
        base: &Manifest,
        fork: &Manifest,
        writable_regulars: &BTreeSet<PathBuf>,
        fork_start_ns: i128,
        ctime_ceiling_ns: i128,
    ) -> Result<Vec<MergeConflict>, CowError> {
        let base_dir = self.meta_dir.join("base");
        let base_fd = open_dir_root_nofollow(&base_dir)?;
        let racy_floor = fork_start_ns.saturating_sub(RACY_MTIME_MARGIN_NS);
        let mut violations = Vec::new();
        let mut flagged: BTreeSet<PathBuf> = BTreeSet::new();

        for (rel, base_meta) in &base.entries {
            if !matches!(base_meta.kind, EntryKind::Regular { .. }) {
                continue;
            }
            if let Some(fork_meta) = fork.entries.get(rel) {
                if fork_meta.ino == base_meta.ino {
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
            if let Ok(mut file) = open_regular_beneath_fd(base_fd.as_fd(), rel) {
                let stat = fstat_fd(file.as_fd(), rel)?;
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
        Ok(violations)
    }

    /// Discards an active fork, cleaning read-only hardlink trees and per-fork temp directories.
    pub fn discard(&self, fork: ForkId) -> Result<(), CowError> {
        self.discard_batch(&[fork])
    }

    /// Discards multiple active forks in parallel under a single exclusive pool lock update.
    pub fn discard_batch(&self, forks: &[ForkId]) -> Result<(), CowError> {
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
        if self.strategy == CowStrategy::HardlinkCow {
            let cur_base = self.base_manifest()?;
            self.verify_base_dir_against_watermark_locked(
                &lock,
                &cur_base,
                state.last_link_ctime_ns,
            )?;
        }
        let meta_dir = self.meta_dir.clone();
        forks
            .par_iter()
            .try_for_each(|fork| -> Result<(), CowError> {
                backend::remove_tree_safe(&meta_dir.join("forks").join(fork.as_str()))?;
                backend::remove_tree_safe(&meta_dir.join("tmp").join(fork.as_str()))?;
                Ok(())
            })?;
        for fork in forks {
            state.forks.remove(fork.as_str());
        }
        let post_ctime = probe_fs_ctime_ns(&self.meta_dir.join(".ctime-probe"))?;
        wait_past_fs_tick(&self.meta_dir.join(".ctime-probe"), post_ctime)?;
        state.last_link_ctime_ns = state.last_link_ctime_ns.max(post_ctime);
        write_json_atomic(&state_path, &state)?;
        Ok(())
    }

    /// Lists all active fork identifiers registered in this pool.
    pub fn list_forks(&self) -> Result<Vec<ForkId>, CowError> {
        let _lock = PoolLock::acquire_shared(&self.meta_dir.join("pool.lock"))?;
        let state: PoolState = read_json(&self.meta_dir.join("state.json"))?;
        Ok(state.forks.keys().cloned().map(ForkId).collect())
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
            if let Err(CowError::HardlinkInPlaceViolation { path, base_ino }) = self
                .verify_base_dir_against_watermark_locked(
                    &lock,
                    &current_base,
                    state.last_link_ctime_ns,
                )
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
            let birth_base = self.load_birth_base(&rec.birth_merkle_root)?;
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
            if let Err(CowError::HardlinkInPlaceViolation { path, base_ino }) = self
                .verify_base_dir_against_watermark_locked(&lock, &base, state.last_link_ctime_ns)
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

        let tx_id = format!("tx-{}-{}", std::process::id(), now_ns());
        let outcome = execute_atomic_plan(&self.root, &self.meta_dir, &tx_id, &plan, fault)?;

        // If post-commit base sync fails (e.g. concurrent root edit changed bytes after commit),
        // leave the Committed journal in `.cow-wt/tx/` so the next `open_or_init` rebuilds base.
        sync_base_after_commit(&self.root, &self.meta_dir, self.strategy, &plan, &mut base)?;
        store_base_snapshot(&self.meta_dir, &base)?;
        let post_ctime = probe_fs_ctime_ns(&self.meta_dir.join(".ctime-probe"))?;
        wait_past_fs_tick(&self.meta_dir.join(".ctime-probe"), post_ctime)?;
        state.last_link_ctime_ns = state.last_link_ctime_ns.max(post_ctime);
        write_json_atomic(&state_path, &state)?;
        // Remove Committed tx_dir ONLY after base manifest + state.json are durably persisted.
        backend::remove_tree_safe(&outcome.tx_dir)?;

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
    };
    let scan = Manifest::scan(&scan_root, &scan_cfg)?;
    store_base_snapshot(meta_dir, &scan.manifest)?;
    write_json_atomic(&meta_dir.join("base_manifest.json"), &scan.manifest)?;
    Ok(scan.manifest)
}

pub(crate) fn hex_root(root: &[u8; 32]) -> String {
    let mut s = String::with_capacity(64);
    for b in root {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn store_base_snapshot(meta_dir: &Path, manifest: &Manifest) -> Result<(), CowError> {
    let bases_dir = meta_dir.join("bases");
    create_dir_0700(&bases_dir)?;
    let path = bases_dir.join(format!("{}.json", hex_root(&manifest.merkle_root)));
    if !path.is_file() {
        write_json_atomic(&path, manifest)?;
    }
    Ok(())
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
