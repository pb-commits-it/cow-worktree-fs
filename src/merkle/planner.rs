use crate::confinement::validate_symlink_chains;
use crate::error::CowError;
use crate::merkle::{solve_nway, Manifest, MergePlan, WorkspaceDiff};
use crate::pool::{collect_stale_base_conflicts, hex_root};
use crate::sys::PoolLock;
use crate::tx::verify_root::{
    apply_plan_to_symlink_subgraph, extract_symlink_subgraph, RootVerifyCache,
};
use crate::{CowStrategy, EntryKind, EntryMeta, ForkId, MergeConflict, WorkspacePool};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;

/// Structured classification for every conflict or blocking condition detected during multi-fork planning.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ConflictKind {
    ModifyModify,
    ModifyDelete,
    AddAddDivergent,
    DirFileCollision,
    DirDeleteDescendantAdd,
    StaleBaseDrift,
    LiveRootDrift,
    SymlinkChainEscape,
    HardlinkInPlaceViolation,
    QuotaExceeded,
    ForkUnscannable,
}

/// Deterministic conflict diagnostic naming the path, classification, and all involved forks.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ConflictDiagnostic {
    pub kind: ConflictKind,
    pub path: PathBuf,
    pub involved_forks: Vec<ForkId>,
    pub detail: String,
}

/// One conflict-free wave of forks computed by the multi-workspace planner.
///
/// Wave 1 (`ready_to_apply == true`) is validated against live root, stale base, quotas,
/// and collaborative symlink chains and matches `clean_subset` / `clean_plan`.
/// Waves 2+ (`ready_to_apply == false`) are informational conflict-free groupings of remaining
/// healthy forks that must be re-planned after Wave 1 commits.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeWave {
    pub wave: usize,
    pub forks: Vec<ForkId>,
    pub ready_to_apply: bool,
}

/// Complete conflict matrix, wave schedule, and anti-TOCTOU digest produced by `plan_merge`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultiWorkspaceMergeReport {
    pub base_merkle_root: String,
    pub fork_merkle_roots: BTreeMap<ForkId, String>,
    pub clean_subset: Vec<ForkId>,
    pub clean_plan: MergePlan,
    pub waves: Vec<MergeWave>,
    pub conflicts: Vec<ConflictDiagnostic>,
    pub tainted_forks: BTreeMap<ForkId, Vec<ConflictKind>>,
    #[serde(default)]
    pub advisories: Vec<String>,
    pub report_blake3: String,
}

#[derive(Clone, Debug)]
enum DeltaOp<'a> {
    Add(&'a EntryMeta),
    Modify(&'a EntryMeta),
    Delete,
}

struct ScannedFork {
    id: ForkId,
    diff: WorkspaceDiff,
    manifest_root_hex: String,
}

/// Computes the deterministic anti-TOCTOU BLAKE3 digest pinning `base_merkle_root`,
/// `include_ephemera`, each clean fork's `(ForkId, merkle_root)`, and the exact `MergePlan`.
pub fn compute_plan_digest(
    base_merkle_root_hex: &str,
    include_ephemera: bool,
    clean_fork_roots: &BTreeMap<ForkId, String>,
    plan: &MergePlan,
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"cow-wt-merge-plan-v1\0");
    hasher.update(base_merkle_root_hex.as_bytes());
    hasher.update(&[u8::from(include_ephemera)]);
    hasher.update(&(clean_fork_roots.len() as u64).to_le_bytes());
    for (fid, root_hex) in clean_fork_roots {
        let fb = fid.as_str().as_bytes();
        hasher.update(&(fb.len() as u64).to_le_bytes());
        hasher.update(fb);
        hasher.update(root_hex.as_bytes());
    }
    hash_path_list(&mut hasher, &plan.pre_mkdir_deletes);
    hash_path_list(&mut hasher, &plan.dirs_to_create);
    hash_path_list(&mut hasher, &plan.deletes);
    hash_path_list(&mut hasher, &plan.dirs_to_delete);
    hash_path_list(&mut hasher, &plan.pre_upsert_dir_removals);
    hasher.update(&(plan.upserts.len() as u64).to_le_bytes());
    for u in &plan.upserts {
        let pb = u.path.as_os_str().as_bytes();
        hasher.update(&(pb.len() as u64).to_le_bytes());
        hasher.update(pb);
        let fb = u.source_fork.as_str().as_bytes();
        hasher.update(&(fb.len() as u64).to_le_bytes());
        hasher.update(fb);
        match &u.meta.kind {
            EntryKind::Regular { exec } => {
                hasher.update(&[1u8, u8::from(*exec)]);
            }
            EntryKind::Symlink { target } => {
                hasher.update(&[2u8]);
                hasher.update(&(target.len() as u64).to_le_bytes());
                hasher.update(target.as_slice());
            }
            EntryKind::Dir => {
                hasher.update(&[3u8]);
            }
        }
        hasher.update(&(u.meta.mode & 0o777).to_le_bytes());
        hasher.update(&u.meta.blake3);
    }
    hex_root(hasher.finalize().as_bytes())
}

fn hash_path_list(hasher: &mut blake3::Hasher, paths: &[PathBuf]) {
    hasher.update(&(paths.len() as u64).to_le_bytes());
    for p in paths {
        let b = p.as_os_str().as_bytes();
        hasher.update(&(b.len() as u64).to_le_bytes());
        hasher.update(b);
    }
}

fn taint_fork(
    tainted: &mut BTreeMap<ForkId, BTreeSet<ConflictKind>>,
    fid: &ForkId,
    kind: ConflictKind,
) {
    tainted.entry(fid.clone()).or_default().insert(kind);
}

fn is_per_fork_scan_taint(err: &CowError) -> bool {
    matches!(
        err,
        CowError::SymlinkEscape { .. }
            | CowError::UnsupportedSpecialFile { .. }
            | CowError::LimitExceeded(_)
            | CowError::ConfinementViolation { .. }
            | CowError::ExternalHardlink { .. }
            | CowError::Io { .. }
    )
}

/// Computes the commutative multi-workspace merge plan under an already-held `PoolLock`.
pub(crate) fn plan_merge_locked(
    pool: &WorkspacePool,
    lock: &PoolLock,
    forks: &[ForkId],
    include_ephemera: bool,
) -> Result<MultiWorkspaceMergeReport, CowError> {
    let state = pool.read_state_locked(lock)?;
    let current_base = pool.base_manifest()?;
    let base_root_hex = hex_root(&current_base.merkle_root);

    // Deduplicate & sort requested forks up front for strict commutativity.
    let mut unique_forks: BTreeSet<ForkId> = BTreeSet::new();
    for fid in forks {
        crate::pool::validate_fork_label(fid.as_str())?;
        if !state.forks.contains_key(fid.as_str()) {
            return Err(CowError::ForkNotFound(fid.0.clone()));
        }
        unique_forks.insert(fid.clone());
    }
    let ordered_forks: Vec<ForkId> = unique_forks.into_iter().collect();

    if ordered_forks.is_empty() {
        let clean_plan = MergePlan::default();
        let clean_roots = BTreeMap::new();
        let report_blake3 =
            compute_plan_digest(&base_root_hex, include_ephemera, &clean_roots, &clean_plan);
        return Ok(MultiWorkspaceMergeReport {
            base_merkle_root: base_root_hex,
            fork_merkle_roots: BTreeMap::new(),
            clean_subset: Vec::new(),
            clean_plan,
            waves: Vec::new(),
            conflicts: Vec::new(),
            tainted_forks: BTreeMap::new(),
            advisories: Vec::new(),
            report_blake3,
        });
    }

    let mut conflicts: Vec<ConflictDiagnostic> = Vec::new();
    let mut tainted_sets: BTreeMap<ForkId, BTreeSet<ConflictKind>> = BTreeMap::new();
    let mut fork_merkle_roots: BTreeMap<ForkId, String> = BTreeMap::new();

    // 1. Read-only HardlinkCow live + retired base inode verification: fail closed with empty clean_subset on tamper.
    if pool.probe_strategy() == CowStrategy::HardlinkCow {
        if let Err(CowError::HardlinkInPlaceViolation { path, base_ino }) =
            pool.verify_hardlink_inodes_readonly_locked(lock, &state, &current_base)
        {
            for fid in &ordered_forks {
                taint_fork(
                    &mut tainted_sets,
                    fid,
                    ConflictKind::HardlinkInPlaceViolation,
                );
            }
            conflicts.push(ConflictDiagnostic {
                kind: ConflictKind::HardlinkInPlaceViolation,
                path,
                involved_forks: ordered_forks.clone(),
                detail: format!("base hardlink inode {base_ino} mutated in place"),
            });
            let clean_plan = MergePlan::default();
            let report_blake3 = compute_plan_digest(
                &base_root_hex,
                include_ephemera,
                &BTreeMap::new(),
                &clean_plan,
            );
            return Ok(MultiWorkspaceMergeReport {
                base_merkle_root: base_root_hex,
                fork_merkle_roots,
                clean_subset: Vec::new(),
                clean_plan,
                waves: Vec::new(),
                conflicts,
                tainted_forks: finalize_tainted(tainted_sets),
                advisories: Vec::new(),
                report_blake3,
            });
        }
    }

    // 2. Per-fork scan + self-taint isolation (one hostile fork never aborts healthy forks).
    let mut scanned: Vec<ScannedFork> = Vec::with_capacity(ordered_forks.len());
    let mut self_tainted: BTreeSet<ForkId> = BTreeSet::new();

    for fid in &ordered_forks {
        let rec = state
            .forks
            .get(fid.as_str())
            .ok_or_else(|| CowError::ForkNotFound(fid.0.clone()))?;
        let birth_base = pool.load_birth_base_pub(&rec.birth_merkle_root)?;

        let (diff, manifest, ext_links) =
            match pool.diff_with_manifest_locked(lock, fid, include_ephemera) {
                Ok(tuple) => tuple,
                Err(err) if is_per_fork_scan_taint(&err) => {
                    taint_fork(&mut tainted_sets, fid, ConflictKind::ForkUnscannable);
                    self_tainted.insert(fid.clone());
                    let err_path = extract_error_path(&err);
                    conflicts.push(ConflictDiagnostic {
                        kind: ConflictKind::ForkUnscannable,
                        path: err_path,
                        involved_forks: vec![fid.clone()],
                        detail: err.to_string(),
                    });
                    continue;
                }
                Err(err) => return Err(err),
            };

        let root_hex = hex_root(&manifest.merkle_root);
        fork_merkle_roots.insert(fid.clone(), root_hex.clone());

        if let Err(err) = pool.enforce_external_hardlinks_pub(&ext_links, include_ephemera) {
            if is_per_fork_scan_taint(&err) {
                taint_fork(&mut tainted_sets, fid, ConflictKind::ForkUnscannable);
                self_tainted.insert(fid.clone());
                conflicts.push(ConflictDiagnostic {
                    kind: ConflictKind::ForkUnscannable,
                    path: extract_error_path(&err),
                    involved_forks: vec![fid.clone()],
                    detail: err.to_string(),
                });
                continue;
            }
            return Err(err);
        }

        // Check per-fork workspace quota under already-held PoolLock when bounded (O(1) when unbounded).
        match pool.check_quota_if_bounded_locked(lock, fid) {
            Ok(Some(usage)) => {
                if let Some(breach) = usage.breach {
                    taint_fork(&mut tainted_sets, fid, ConflictKind::QuotaExceeded);
                    self_tainted.insert(fid.clone());
                    conflicts.push(ConflictDiagnostic {
                        kind: ConflictKind::QuotaExceeded,
                        path: PathBuf::new(),
                        involved_forks: vec![fid.clone()],
                        detail: format!(
                            "quota exceeded ({:?}: observed {} > limit {})",
                            breach.resource, breach.observed, breach.limit
                        ),
                    });
                }
            }
            Ok(None) => {}
            Err(err) if is_per_fork_scan_taint(&err) => {
                taint_fork(&mut tainted_sets, fid, ConflictKind::ForkUnscannable);
                self_tainted.insert(fid.clone());
                conflicts.push(ConflictDiagnostic {
                    kind: ConflictKind::ForkUnscannable,
                    path: extract_error_path(&err),
                    involved_forks: vec![fid.clone()],
                    detail: err.to_string(),
                });
                continue;
            }
            Err(err) => return Err(err),
        }

        // Check per-fork hardlink integrity violations.
        if !diff.violations.is_empty() {
            taint_fork(
                &mut tainted_sets,
                fid,
                ConflictKind::HardlinkInPlaceViolation,
            );
            self_tainted.insert(fid.clone());
            for v in &diff.violations {
                if let MergeConflict::HardlinkInPlaceViolation { path, base_ino } = v {
                    conflicts.push(ConflictDiagnostic {
                        kind: ConflictKind::HardlinkInPlaceViolation,
                        path: path.clone(),
                        involved_forks: vec![fid.clone()],
                        detail: format!("hardlink base inode {base_ino} mutated in place"),
                    });
                }
            }
        }

        // Check stale-base drift against current_base.
        if birth_base.merkle_root != current_base.merkle_root {
            let mut stale = Vec::new();
            collect_stale_base_conflicts(fid, &birth_base, &current_base, &diff, &mut stale);
            if !stale.is_empty() {
                taint_fork(&mut tainted_sets, fid, ConflictKind::StaleBaseDrift);
                self_tainted.insert(fid.clone());
                for c in stale {
                    conflicts.push(ConflictDiagnostic {
                        kind: ConflictKind::StaleBaseDrift,
                        path: conflict_path(&c),
                        involved_forks: vec![fid.clone()],
                        detail: format!("fork birth base drifted from current base: {c:?}"),
                    });
                }
            }
        }

        scanned.push(ScannedFork {
            id: fid.clone(),
            diff,
            manifest_root_hex: root_hex,
        });
    }

    // 3. Memoized live-root verification per unique touched path (`O(P_touched)`).
    let mut root_cache = RootVerifyCache::open(pool.root())?;
    for sf in &scanned {
        if self_tainted.contains(&sf.id) {
            continue;
        }
        let single_slice = [(sf.id.clone(), sf.diff.clone())];
        match solve_nway(&current_base, &single_slice) {
            Ok(single_plan) => match root_cache.verify_plan(&current_base, &single_plan) {
                Ok(root_conflicts) if !root_conflicts.is_empty() => {
                    taint_fork(&mut tainted_sets, &sf.id, ConflictKind::LiveRootDrift);
                    self_tainted.insert(sf.id.clone());
                    for c in root_conflicts {
                        conflicts.push(ConflictDiagnostic {
                            kind: ConflictKind::LiveRootDrift,
                            path: conflict_path(&c),
                            involved_forks: vec![sf.id.clone()],
                            detail: format!("live workspace root diverged from base: {c:?}"),
                        });
                    }
                }
                Ok(_) => {}
                Err(err) if is_per_fork_scan_taint(&err) => {
                    taint_fork(&mut tainted_sets, &sf.id, ConflictKind::LiveRootDrift);
                    self_tainted.insert(sf.id.clone());
                    conflicts.push(ConflictDiagnostic {
                        kind: ConflictKind::LiveRootDrift,
                        path: extract_error_path(&err),
                        involved_forks: vec![sf.id.clone()],
                        detail: format!(
                            "live workspace root confinement/special-file error: {err}"
                        ),
                    });
                }
                Err(err) => return Err(err),
            },
            Err(single_conflicts) => {
                // Single-fork internal conflict (e.g., deleting a directory that still holds excluded ephemera).
                taint_fork(&mut tainted_sets, &sf.id, ConflictKind::DirFileCollision);
                self_tainted.insert(sf.id.clone());
                for c in single_conflicts {
                    conflicts.push(ConflictDiagnostic {
                        kind: ConflictKind::DirFileCollision,
                        path: conflict_path(&c),
                        involved_forks: vec![sf.id.clone()],
                        detail: format!("single-fork structural conflict: {c:?}"),
                    });
                }
            }
        }
    }

    // 4. Unified inter-fork conflict matrix with full `involved_forks` + rename advisories.
    let mut inter_fork_degree: BTreeMap<ForkId, usize> = BTreeMap::new();
    for sf in &scanned {
        inter_fork_degree.insert(sf.id.clone(), 0);
    }
    let (inter_conflicts, advisories) =
        detect_inter_fork_conflicts(&current_base, &scanned, &mut inter_fork_degree);
    conflicts.extend(inter_conflicts);

    // 5. Greedy Wave 1 (`clean_subset`) over non-self-tainted forks with incremental symlink subgraph.
    let mut candidates: Vec<&ScannedFork> = scanned
        .iter()
        .filter(|sf| !self_tainted.contains(&sf.id))
        .collect();
    // Deterministic commutative ordering: lowest inter-fork conflict degree first, tie-break by ForkId.
    candidates.sort_by(|a, b| {
        let da = inter_fork_degree.get(&a.id).copied().unwrap_or(0);
        let db = inter_fork_degree.get(&b.id).copied().unwrap_or(0);
        da.cmp(&db).then_with(|| a.id.cmp(&b.id))
    });

    let base_symlinks = extract_symlink_subgraph(&current_base);
    let mut wave1_forks: Vec<ForkId> = Vec::new();
    let mut wave1_diffs: Vec<(ForkId, WorkspaceDiff)> = Vec::new();
    let mut wave1_plan = MergePlan::default();
    let mut symlink_blocked: BTreeSet<ForkId> = BTreeSet::new();

    for cand in &candidates {
        let mut trial_diffs = wave1_diffs.clone();
        trial_diffs.push((cand.id.clone(), cand.diff.clone()));
        let Ok(trial_plan) = solve_nway(&current_base, &trial_diffs) else {
            continue;
        };
        let mut trial_symlinks = base_symlinks.clone();
        apply_plan_to_symlink_subgraph(&mut trial_symlinks, &trial_plan);
        if let Err(err) = validate_symlink_chains(&trial_symlinks) {
            let mut involved: Vec<ForkId> = wave1_forks.clone();
            involved.push(cand.id.clone());
            involved.sort();
            involved.dedup();
            taint_fork(
                &mut tainted_sets,
                &cand.id,
                ConflictKind::SymlinkChainEscape,
            );
            symlink_blocked.insert(cand.id.clone());
            let (path, detail) = match err {
                CowError::SymlinkEscape { path, target } => (
                    path,
                    format!("collaborative symlink chain escapes root via `{target}`"),
                ),
                other => (extract_error_path(&other), other.to_string()),
            };
            conflicts.push(ConflictDiagnostic {
                kind: ConflictKind::SymlinkChainEscape,
                path,
                involved_forks: involved,
                detail,
            });
            continue;
        }
        // Re-verify combined plan against memoized live-root cache (O(touched), zero extra disk I/O).
        match root_cache.verify_plan(&current_base, &trial_plan) {
            Ok(rc) if rc.is_empty() => {}
            _ => continue,
        }
        wave1_forks.push(cand.id.clone());
        wave1_diffs = trial_diffs;
        wave1_plan = trial_plan;
    }

    wave1_forks.sort();
    // Recompute wave1_plan on sorted clean_subset for exact canonical ordering.
    let wave1_set: BTreeSet<ForkId> = wave1_forks.iter().cloned().collect();
    let mut clean_roots: BTreeMap<ForkId, String> = BTreeMap::new();
    for sf in &scanned {
        if wave1_set.contains(&sf.id) {
            clean_roots.insert(sf.id.clone(), sf.manifest_root_hex.clone());
        }
    }

    let mut waves: Vec<MergeWave> = Vec::new();
    if !wave1_forks.is_empty() {
        waves.push(MergeWave {
            wave: 1,
            forks: wave1_forks.clone(),
            ready_to_apply: true,
        });
    }

    // 6. Informational Waves 2+ (`ready_to_apply: false`) over remaining non-self-tainted forks.
    let mut remaining: Vec<&ScannedFork> = candidates
        .into_iter()
        .filter(|sf| !wave1_set.contains(&sf.id) && !symlink_blocked.contains(&sf.id))
        .collect();
    remaining.sort_by(|a, b| a.id.cmp(&b.id));

    let mut next_wave_num = waves.len() + 1;
    while !remaining.is_empty() {
        let mut group_forks: Vec<ForkId> = Vec::new();
        let mut group_diffs: Vec<(ForkId, WorkspaceDiff)> = Vec::new();
        let mut leftover: Vec<&ScannedFork> = Vec::new();
        for sf in remaining {
            let mut trial = group_diffs.clone();
            trial.push((sf.id.clone(), sf.diff.clone()));
            if solve_nway(&current_base, &trial).is_ok() {
                group_forks.push(sf.id.clone());
                group_diffs = trial;
            } else {
                leftover.push(sf);
            }
        }
        if group_forks.is_empty() {
            break;
        }
        group_forks.sort();
        waves.push(MergeWave {
            wave: next_wave_num,
            forks: group_forks,
            ready_to_apply: false,
        });
        next_wave_num += 1;
        remaining = leftover;
    }

    conflicts.sort();
    conflicts.dedup();
    let mut advisories = advisories;
    advisories.sort();
    advisories.dedup();

    let report_blake3 =
        compute_plan_digest(&base_root_hex, include_ephemera, &clean_roots, &wave1_plan);

    Ok(MultiWorkspaceMergeReport {
        base_merkle_root: base_root_hex,
        fork_merkle_roots,
        clean_subset: wave1_forks,
        clean_plan: wave1_plan,
        waves,
        conflicts,
        tainted_forks: finalize_tainted(tainted_sets),
        advisories,
        report_blake3,
    })
}

fn detect_inter_fork_conflicts(
    base: &Manifest,
    scanned: &[ScannedFork],
    degree: &mut BTreeMap<ForkId, usize>,
) -> (Vec<ConflictDiagnostic>, Vec<String>) {
    let mut by_path: BTreeMap<PathBuf, BTreeMap<ForkId, DeltaOp<'_>>> = BTreeMap::new();
    let mut dir_deletes: BTreeMap<PathBuf, BTreeSet<ForkId>> = BTreeMap::new();
    let mut dir_needed: BTreeMap<PathBuf, BTreeSet<ForkId>> = BTreeMap::new();
    let mut non_dir_targets: BTreeMap<PathBuf, BTreeSet<ForkId>> = BTreeMap::new();

    for sf in scanned {
        for (p, m) in &sf.diff.added {
            by_path
                .entry(p.clone())
                .or_default()
                .insert(sf.id.clone(), DeltaOp::Add(m));
            record_path_roles(p, m, &sf.id, &mut dir_needed, &mut non_dir_targets);
        }
        for (p, m) in &sf.diff.modified {
            by_path
                .entry(p.clone())
                .or_default()
                .insert(sf.id.clone(), DeltaOp::Modify(m));
            record_path_roles(p, m, &sf.id, &mut dir_needed, &mut non_dir_targets);
        }
        for p in &sf.diff.deleted {
            by_path
                .entry(p.clone())
                .or_default()
                .insert(sf.id.clone(), DeltaOp::Delete);
            if matches!(base.entries.get(p).map(|m| &m.kind), Some(EntryKind::Dir)) {
                dir_deletes
                    .entry(p.clone())
                    .or_default()
                    .insert(sf.id.clone());
            }
        }
    }

    let mut out = Vec::new();
    let mut conflict_pairs: BTreeSet<(ForkId, ForkId)> = BTreeSet::new();

    let mut record_involved = |forks: &[ForkId]| {
        for i in 0..forks.len() {
            for j in (i + 1)..forks.len() {
                conflict_pairs.insert((forks[i].clone(), forks[j].clone()));
            }
        }
    };

    for (path, actions) in &by_path {
        let mut adds: Vec<(&ForkId, &EntryMeta)> = Vec::new();
        let mut mods: Vec<(&ForkId, &EntryMeta)> = Vec::new();
        let mut dels: Vec<&ForkId> = Vec::new();
        for (fid, op) in actions {
            match op {
                DeltaOp::Add(m) => adds.push((fid, m)),
                DeltaOp::Modify(m) => mods.push((fid, m)),
                DeltaOp::Delete => dels.push(fid),
            }
        }

        if !dels.is_empty() && (!mods.is_empty() || !adds.is_empty()) {
            let involved: Vec<ForkId> = actions.keys().cloned().collect();
            record_involved(&involved);
            out.push(ConflictDiagnostic {
                kind: ConflictKind::ModifyDelete,
                path: path.clone(),
                involved_forks: involved,
                detail: format!(
                    "{} fork(s) modified/added while {} fork(s) deleted",
                    mods.len() + adds.len(),
                    dels.len()
                ),
            });
            continue;
        }

        if adds.len() > 1 {
            let first = adds[0].1;
            if adds
                .iter()
                .any(|(_, m)| m.kind != first.kind || m.blake3 != first.blake3)
            {
                let involved: Vec<ForkId> = adds.iter().map(|(f, _)| (*f).clone()).collect();
                record_involved(&involved);
                out.push(ConflictDiagnostic {
                    kind: ConflictKind::AddAddDivergent,
                    path: path.clone(),
                    involved_forks: involved,
                    detail: format!("{} forks added divergent contents", adds.len()),
                });
            }
        }

        if mods.len() > 1 {
            let first = mods[0].1;
            if mods
                .iter()
                .any(|(_, m)| m.kind != first.kind || m.blake3 != first.blake3)
            {
                let involved: Vec<ForkId> = mods.iter().map(|(f, _)| (*f).clone()).collect();
                record_involved(&involved);
                out.push(ConflictDiagnostic {
                    kind: ConflictKind::ModifyModify,
                    path: path.clone(),
                    involved_forks: involved,
                    detail: format!("{} forks modified to divergent contents", mods.len()),
                });
            }
        }
    }

    // DirDeleteDescendantAdd: fork A deletes dir `d`, fork B creates `d` or a descendant beneath `d`.
    for (del_dir, del_forks) in &dir_deletes {
        if let Some(need_forks) = dir_needed.get(del_dir) {
            let mut involved_set: BTreeSet<ForkId> = del_forks.clone();
            involved_set.extend(need_forks.iter().cloned());
            if involved_set.len() > 1 {
                let involved: Vec<ForkId> = involved_set.into_iter().collect();
                record_involved(&involved);
                out.push(ConflictDiagnostic {
                    kind: ConflictKind::DirDeleteDescendantAdd,
                    path: del_dir.clone(),
                    involved_forks: involved,
                    detail: "directory deleted by one fork while another fork adds descendants"
                        .to_string(),
                });
            }
        }
    }

    // DirFileCollision: fork A places a non-dir at `p` while fork B needs `p` to be a directory.
    for (path, file_forks) in &non_dir_targets {
        if let Some(need_forks) = dir_needed.get(path) {
            let mut involved_set: BTreeSet<ForkId> = file_forks.clone();
            involved_set.extend(need_forks.iter().cloned());
            if involved_set.len() > 1 {
                let involved: Vec<ForkId> = involved_set.into_iter().collect();
                record_involved(&involved);
                out.push(ConflictDiagnostic {
                    kind: ConflictKind::DirFileCollision,
                    path: path.clone(),
                    involved_forks: involved,
                    detail: "non-directory entry collides with directory path in another fork"
                        .to_string(),
                });
            }
        }
    }

    for (a, b) in conflict_pairs {
        *degree.entry(a).or_insert(0) += 1;
        *degree.entry(b).or_insert(0) += 1;
    }

    // Advisory: detect independent rename/move duplication (2+ forks delete the same regular base
    // file and add identical content under distinct new paths).
    let mut advisories = Vec::new();
    let mut moves_by_base_path: BTreeMap<PathBuf, Vec<(ForkId, PathBuf)>> = BTreeMap::new();
    for sf in scanned {
        for del_path in &sf.diff.deleted {
            let Some(base_meta) = base.entries.get(del_path) else {
                continue;
            };
            if !matches!(base_meta.kind, EntryKind::Regular { .. }) {
                continue;
            }
            for (add_path, add_meta) in &sf.diff.added {
                if add_meta.kind == base_meta.kind && add_meta.blake3 == base_meta.blake3 {
                    moves_by_base_path
                        .entry(del_path.clone())
                        .or_default()
                        .push((sf.id.clone(), add_path.clone()));
                }
            }
        }
    }
    for (orig, moves) in moves_by_base_path {
        let distinct_targets: BTreeSet<&PathBuf> = moves.iter().map(|(_, p)| p).collect();
        if distinct_targets.len() > 1 {
            let desc: Vec<String> = moves
                .iter()
                .map(|(f, p)| format!("{} -> {}", f.as_str(), p.display()))
                .collect();
            advisories.push(format!(
                "potential rename duplication for `{}` across forks ({}); merging both creates duplicate copies",
                orig.display(),
                desc.join(", ")
            ));
        }
    }

    (out, advisories)
}

fn record_path_roles(
    path: &std::path::Path,
    meta: &EntryMeta,
    fid: &ForkId,
    dir_needed: &mut BTreeMap<PathBuf, BTreeSet<ForkId>>,
    non_dir_targets: &mut BTreeMap<PathBuf, BTreeSet<ForkId>>,
) {
    if matches!(meta.kind, EntryKind::Dir) {
        dir_needed
            .entry(path.to_path_buf())
            .or_default()
            .insert(fid.clone());
    } else {
        non_dir_targets
            .entry(path.to_path_buf())
            .or_default()
            .insert(fid.clone());
    }
    let mut cur = path.parent();
    while let Some(anc) = cur {
        if anc.as_os_str().is_empty() {
            break;
        }
        dir_needed
            .entry(anc.to_path_buf())
            .or_default()
            .insert(fid.clone());
        cur = anc.parent();
    }
}

fn finalize_tainted(
    sets: BTreeMap<ForkId, BTreeSet<ConflictKind>>,
) -> BTreeMap<ForkId, Vec<ConflictKind>> {
    sets.into_iter()
        .map(|(k, v)| (k, v.into_iter().collect()))
        .collect()
}

fn conflict_path(c: &MergeConflict) -> PathBuf {
    match c {
        MergeConflict::ModifyModify { path, .. }
        | MergeConflict::ModifyDelete { path, .. }
        | MergeConflict::AddAddDivergent { path, .. }
        | MergeConflict::HardlinkInPlaceViolation { path, .. } => path.clone(),
    }
}

fn extract_error_path(err: &CowError) -> PathBuf {
    match err {
        CowError::SymlinkEscape { path, .. }
        | CowError::UnsupportedSpecialFile { path, .. }
        | CowError::ConfinementViolation { path, .. }
        | CowError::ExternalHardlink { path, .. }
        | CowError::HardlinkInPlaceViolation { path, .. }
        | CowError::InvalidPath(path)
        | CowError::Io { path, .. } => path.clone(),
        _ => PathBuf::new(),
    }
}
