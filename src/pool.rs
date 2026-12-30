use crate::backend::{self, hardlink};
use crate::confinement::{open_regular_beneath, validate_relative_path};
use crate::error::{CowError, SpecialFilePolicy};
use crate::merkle::manifest::{
    compute_merkle_root, hash_dir, hash_regular_file_beneath, Manifest, ScanConfig, META_DIR_NAME,
};
use crate::merkle::{compute_diff, solve_nway, DiffStats, MergePlan, WorkspaceDiff};
use crate::sys::{
    create_dir_0700, metadata_timestamps_ns, now_ns, probe_fs_ctime_ns, wait_past_fs_tick,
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
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// Default ephemera globs excluded from diffs and merges unless `--include-ephemera` is passed.
pub const DEFAULT_EPHEMERA_GLOBS: &[&str] = &["target/**", "node_modules/**", ".venv/**"];

/// Configuration for initializing or opening a `WorkspacePool`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PoolConfig {
    pub ephemera_globs: Vec<String>,
    pub force_strategy: Option<CowStrategy>,
    pub special_file_policy: SpecialFilePolicy,
    pub max_files: usize,
    pub max_depth: usize,
    pub max_forks: usize,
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

    /// Writes `data` to a relative path inside this fork via atomic temp+rename copy-up.
    pub fn write_cow(&self, rel: impl AsRef<Path>, data: &[u8]) -> Result<(), CowError> {
        let rel = rel.as_ref();
        validate_relative_path(rel)?;
        let mut cursor = self.path.clone();
        if let Some(parent) = rel.parent() {
            for comp in parent.components() {
                if let std::path::Component::Normal(name) = comp {
                    cursor.push(name);
                    if let Ok(meta) = fs::symlink_metadata(&cursor) {
                        if meta.file_type().is_symlink() {
                            return Err(CowError::ConfinementViolation {
                                path: rel.to_path_buf(),
                                reason: "refusing write through symlinked directory".to_string(),
                            });
                        }
                    }
                }
            }
        }
        backend::write_file_cow(&self.path.join(rel), data, false)
    }
}

/// Manages `.cow-wt/` metadata, base manifests, and active Copy-on-Write forks.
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
        let _lock = PoolLock::acquire(&meta_dir.join("pool.lock"))?;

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

    /// Creates multiple isolated CoW forks in parallel under a single pool state update.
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
        let _lock = PoolLock::acquire(&self.meta_dir.join("pool.lock"))?;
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
            self.verify_base_dir_against_watermark(&cur_base, state.last_link_ctime_ns)?;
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
        let _lock = PoolLock::acquire(&self.meta_dir.join("pool.lock"))?;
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

    /// Resolves a `ForkHandle` for an existing registered fork.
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
        validate_fork_label(fork.as_str())?;
        let state: PoolState = read_json(&self.meta_dir.join("state.json"))?;
        let rec = state
            .forks
            .get(fork.as_str())
            .ok_or_else(|| CowError::ForkNotFound(fork.0.clone()))?;
        let birth_base = self.load_birth_base(&rec.birth_merkle_root)?;
        let fork_dir = self.meta_dir.join("forks").join(fork.as_str());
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
        };
        let scan = Manifest::scan(&fork_dir, &scan_cfg)?;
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
        Ok(compute_diff(
            &birth_base,
            &scan.manifest,
            ephemera,
            stats,
            violations,
        ))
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

    fn verify_base_dir_against_watermark(
        &self,
        base: &Manifest,
        watermark_ctime_ns: i128,
    ) -> Result<(), CowError> {
        let base_dir = self.meta_dir.join("base");
        for (rel, base_meta) in &base.entries {
            if !matches!(base_meta.kind, EntryKind::Regular { .. }) {
                continue;
            }
            if let Ok(file) = open_regular_beneath(&base_dir, rel) {
                let meta = file.metadata().map_err(|e| CowError::io(rel, e))?;
                let (mtime_ns, ctime_ns) = metadata_timestamps_ns(&meta);
                let writable = (meta.mode() & 0o222) != 0;
                if writable
                    || meta.size() != base_meta.size
                    || mtime_ns != base_meta.mtime_ns
                    || ctime_ns > watermark_ctime_ns
                {
                    let actual_hash = hash_regular_file_beneath(&base_dir, rel)?;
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
            if let Ok(file) = open_regular_beneath(&base_dir, rel) {
                let meta = file.metadata().map_err(|e| CowError::io(rel, e))?;
                let (mtime_ns, ctime_ns) = metadata_timestamps_ns(&meta);
                let writable = (meta.mode() & 0o222) != 0;
                let suspicious = writable
                    || meta.size() != base_meta.size
                    || mtime_ns != base_meta.mtime_ns
                    || mtime_ns >= racy_floor
                    || ctime_ns > ctime_ceiling_ns;
                if suspicious {
                    let actual_hash = hash_regular_file_beneath(&base_dir, rel)?;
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

    /// Discards multiple active forks in parallel under a single pool lock update.
    pub fn discard_batch(&self, forks: &[ForkId]) -> Result<(), CowError> {
        if forks.is_empty() {
            return Ok(());
        }
        for fork in forks {
            validate_fork_label(fork.as_str())?;
        }
        let _lock = PoolLock::acquire(&self.meta_dir.join("pool.lock"))?;
        let state_path = self.meta_dir.join("state.json");
        let mut state: PoolState = read_json(&state_path)?;
        for fork in forks {
            if !state.forks.contains_key(fork.as_str()) {
                return Err(CowError::ForkNotFound(fork.0.clone()));
            }
        }
        if self.strategy == CowStrategy::HardlinkCow {
            let cur_base = self.base_manifest()?;
            self.verify_base_dir_against_watermark(&cur_base, state.last_link_ctime_ns)?;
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
        let state: PoolState = read_json(&self.meta_dir.join("state.json"))?;
        Ok(state.forks.keys().cloned().map(ForkId).collect())
    }

    /// Computes a dry-run merge plan across `forks` without mutating the base workspace.
    pub fn merge_dry_run(
        &self,
        forks: &[ForkId],
        include_ephemera: bool,
    ) -> Result<MergePlan, MergeError> {
        let current_base = self.base_manifest()?;
        let (plan, _) = self.prepare_merge_plan(&current_base, forks, include_ephemera)?;
        Ok(plan)
    }

    fn prepare_merge_plan(
        &self,
        current_base: &Manifest,
        forks: &[ForkId],
        include_ephemera: bool,
    ) -> Result<(MergePlan, Vec<(ForkId, WorkspaceDiff)>), MergeError> {
        let state: PoolState = read_json(&self.meta_dir.join("state.json"))?;
        let mut diffs = Vec::with_capacity(forks.len());
        let mut stale_conflicts = Vec::new();
        for fid in forks {
            let rec = state
                .forks
                .get(fid.as_str())
                .ok_or_else(|| CowError::ForkNotFound(fid.0.clone()))?;
            let birth_base = self.load_birth_base(&rec.birth_merkle_root)?;
            let diff = self.diff_with_options(fid, include_ephemera)?;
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
        Ok((plan, diffs))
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
        let _lock = PoolLock::acquire(&self.meta_dir.join("pool.lock"))?;
        let state_path = self.meta_dir.join("state.json");
        let mut state: PoolState = read_json(&state_path)?;
        let mut base = self.base_manifest()?;
        if self.strategy == CowStrategy::HardlinkCow {
            if let Err(CowError::HardlinkInPlaceViolation { path, base_ino }) =
                self.verify_base_dir_against_watermark(&base, state.last_link_ctime_ns)
            {
                return Err(MergeError::Conflicts(vec![
                    MergeConflict::HardlinkInPlaceViolation { path, base_ino },
                ]));
            }
        }

        let (plan, _) = self.prepare_merge_plan(&base, forks, include_ephemera)?;
        let tx_id = format!("tx-{}-{}", std::process::id(), now_ns());
        let outcome = execute_atomic_plan(&self.root, &self.meta_dir, &tx_id, &plan, fault)?;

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
            forks_merged: forks.to_vec(),
            files_upserted: outcome.files_upserted,
            files_deleted: outcome.files_deleted,
            dirs_created: outcome.dirs_created,
            dirs_deleted: outcome.dirs_deleted,
            new_merkle_root: base.merkle_root,
        })
    }
}

fn collect_stale_base_conflicts(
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

fn sync_base_after_commit(
    root: &Path,
    meta_dir: &Path,
    strategy: CowStrategy,
    plan: &MergePlan,
    base: &mut Manifest,
) -> Result<(), CowError> {
    let base_dir = meta_dir.join("base");
    for del in &plan.pre_mkdir_deletes {
        if strategy == CowStrategy::HardlinkCow {
            let p = base_dir.join(del);
            let _ = fs::remove_file(&p);
        }
        base.entries.remove(del);
    }

    for rel_dir in &plan.dirs_to_create {
        if strategy == CowStrategy::HardlinkCow {
            fs::create_dir_all(base_dir.join(rel_dir))
                .map_err(|e| CowError::io(base_dir.join(rel_dir), e))?;
        }
        let target_dir = if strategy == CowStrategy::HardlinkCow {
            base_dir.join(rel_dir)
        } else {
            root.join(rel_dir)
        };
        if let Ok(meta) = fs::symlink_metadata(&target_dir) {
            let (mtime_ns, ctime_ns) = metadata_timestamps_ns(&meta);
            base.entries.insert(
                rel_dir.clone(),
                EntryMeta {
                    kind: EntryKind::Dir,
                    size: 0,
                    mtime_ns,
                    ctime_ns,
                    ino: meta.ino(),
                    mode: meta.mode() & 0o777,
                    blake3: hash_dir(),
                },
            );
        }
    }

    for upsert in &plan.upserts {
        let src_in_root = root.join(&upsert.path);
        let tracked_path = if strategy == CowStrategy::HardlinkCow {
            let dst_in_base = base_dir.join(&upsert.path);
            match &upsert.meta.kind {
                EntryKind::Regular { .. } => {
                    let root_meta = fs::symlink_metadata(&src_in_root)
                        .map_err(|e| CowError::io(&src_in_root, e))?;
                    hardlink::copy_single_readonly_file(&src_in_root, &dst_in_base, &root_meta)?;
                }
                EntryKind::Symlink { target } => {
                    if let Some(p) = dst_in_base.parent() {
                        fs::create_dir_all(p).map_err(|e| CowError::io(p, e))?;
                    }
                    let _ = fs::remove_file(&dst_in_base);
                    use std::os::unix::ffi::OsStrExt;
                    let os_t = std::ffi::OsStr::from_bytes(target.as_slice());
                    std::os::unix::fs::symlink(os_t, &dst_in_base)
                        .map_err(|e| CowError::io(&dst_in_base, e))?;
                }
                EntryKind::Dir => {}
            }
            dst_in_base
        } else {
            src_in_root
        };
        let meta =
            fs::symlink_metadata(&tracked_path).map_err(|e| CowError::io(&tracked_path, e))?;
        let (mtime_ns, ctime_ns) = metadata_timestamps_ns(&meta);
        base.entries.insert(
            upsert.path.clone(),
            EntryMeta {
                kind: upsert.meta.kind.clone(),
                size: meta.size(),
                mtime_ns,
                ctime_ns,
                ino: meta.ino(),
                mode: meta.mode() & 0o777,
                blake3: upsert.meta.blake3,
            },
        );
    }

    for del in &plan.deletes {
        if strategy == CowStrategy::HardlinkCow {
            let p = base_dir.join(del);
            if fs::symlink_metadata(&p).is_ok() {
                let _ = fs::remove_file(&p);
            }
        }
        base.entries.remove(del);
    }

    for del_dir in &plan.dirs_to_delete {
        if strategy == CowStrategy::HardlinkCow {
            let p = base_dir.join(del_dir);
            if p.is_dir() {
                let _ = fs::remove_dir(&p);
            }
        }
        base.entries.remove(del_dir);
    }

    base.merkle_root = compute_merkle_root(&base.entries);
    write_json_atomic(&meta_dir.join("base_manifest.json"), base)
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
    };
    let scan = Manifest::scan(&scan_root, &scan_cfg)?;
    store_base_snapshot(meta_dir, &scan.manifest)?;
    write_json_atomic(&meta_dir.join("base_manifest.json"), &scan.manifest)?;
    Ok(scan.manifest)
}

fn hex_root(root: &[u8; 32]) -> String {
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
