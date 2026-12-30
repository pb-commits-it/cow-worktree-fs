use crate::merkle::{Manifest, WorkspaceDiff};
use crate::{EntryKind, EntryMeta, ForkId, MergeConflict};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// One staged file or symlink write chosen by the N-way merge solver.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedUpsert {
    pub path: PathBuf,
    pub source_fork: ForkId,
    pub meta: EntryMeta,
}

/// Deterministic, conflict-free execution plan produced by `solve_nway`.
///
/// Applied in a strictly invertible 5-phase order:
/// 1. `pre_mkdir_deletes` (file/symlink targets becoming directories)
/// 2. `dirs_to_create` (shallowest-first)
/// 3. `deletes` (deleted regular files and symlinks, including descendants of dir->non-dir flips)
/// 4. `dirs_to_delete ∪ pre_upsert_dir_removals` (deepest-first)
/// 5. `upserts` (regular files and symlinks, including dir->non-dir replacements)
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergePlan {
    pub pre_mkdir_deletes: Vec<PathBuf>,
    pub dirs_to_create: Vec<PathBuf>,
    pub upserts: Vec<PlannedUpsert>,
    pub deletes: Vec<PathBuf>,
    pub dirs_to_delete: Vec<PathBuf>,
    /// Base directories being replaced by a regular file or symlink in `upserts`, removed in Phase 4
    /// before Phase 5 places the replacement entry.
    #[serde(default)]
    pub pre_upsert_dir_removals: Vec<PathBuf>,
}

#[derive(Clone, Debug)]
enum ForkDelta {
    Add(EntryMeta),
    Modify(EntryMeta),
    Delete,
}

/// Resolves an N-way three-way merge across `fork_diffs` relative to `base`.
///
/// Output is strictly commutative (invariant to fork slice ordering) and detects
/// `ModifyModify`, `ModifyDelete`, `AddAddDivergent`, `HardlinkInPlaceViolation`,
/// directory-delete vs descendant-add, and file-vs-directory (D/F) path collisions
/// before any workspace write occurs.
pub fn solve_nway(
    base: &Manifest,
    fork_diffs: &[(ForkId, WorkspaceDiff)],
) -> Result<MergePlan, Vec<MergeConflict>> {
    let mut violations_by_path: BTreeMap<PathBuf, MergeConflict> = BTreeMap::new();
    for (_, diff) in fork_diffs {
        for v in &diff.violations {
            if let MergeConflict::HardlinkInPlaceViolation { path, .. } = v {
                violations_by_path
                    .entry(path.clone())
                    .or_insert_with(|| v.clone());
            }
        }
    }
    if !violations_by_path.is_empty() {
        return Err(violations_by_path.into_values().collect());
    }

    let mut by_path: BTreeMap<PathBuf, BTreeMap<ForkId, ForkDelta>> = BTreeMap::new();
    for (fork_id, diff) in fork_diffs {
        for (p, m) in &diff.added {
            by_path
                .entry(p.clone())
                .or_default()
                .insert(fork_id.clone(), ForkDelta::Add(m.clone()));
        }
        for (p, m) in &diff.modified {
            by_path
                .entry(p.clone())
                .or_default()
                .insert(fork_id.clone(), ForkDelta::Modify(m.clone()));
        }
        for p in &diff.deleted {
            by_path
                .entry(p.clone())
                .or_default()
                .insert(fork_id.clone(), ForkDelta::Delete);
        }
    }

    let mut conflicts = Vec::new();
    let mut pre_mkdir_deletes: BTreeSet<PathBuf> = BTreeSet::new();
    let mut pre_upsert_dir_removals_set: BTreeSet<PathBuf> = BTreeSet::new();
    let mut dirs_create_set: BTreeSet<PathBuf> = BTreeSet::new();
    let mut dir_create_fork: BTreeMap<PathBuf, ForkId> = BTreeMap::new();
    let mut upserts: Vec<PlannedUpsert> = Vec::new();
    let mut deletes: Vec<PathBuf> = Vec::new();
    let mut dirs_delete_set: BTreeSet<PathBuf> = BTreeSet::new();
    let mut dir_delete_fork: BTreeMap<PathBuf, ForkId> = BTreeMap::new();

    for (path, actions) in &by_path {
        let mut adds: Vec<(&ForkId, &EntryMeta)> = Vec::new();
        let mut mods: Vec<(&ForkId, &EntryMeta)> = Vec::new();
        let mut dels: Vec<&ForkId> = Vec::new();
        for (fid, delta) in actions {
            match delta {
                ForkDelta::Add(m) => adds.push((fid, m)),
                ForkDelta::Modify(m) => mods.push((fid, m)),
                ForkDelta::Delete => dels.push(fid),
            }
        }

        if !dels.is_empty() && (!mods.is_empty() || !adds.is_empty()) {
            let modified_by = mods
                .first()
                .or_else(|| adds.first())
                .map(|(f, _)| (*f).clone())
                .unwrap();
            conflicts.push(MergeConflict::ModifyDelete {
                path: path.clone(),
                modified_by,
                deleted_by: dels[0].clone(),
            });
            continue;
        }

        if !dels.is_empty() {
            let was_dir = matches!(
                base.entries.get(path).map(|m| &m.kind),
                Some(EntryKind::Dir)
            );
            if was_dir {
                dirs_delete_set.insert(path.clone());
                dir_delete_fork
                    .entry(path.clone())
                    .or_insert_with(|| dels[0].clone());
            } else {
                deletes.push(path.clone());
            }
            continue;
        }

        if !adds.is_empty() {
            let (first_fid, first_meta) = adds[0];
            let all_same = adds
                .iter()
                .all(|(_, m)| m.kind == first_meta.kind && m.blake3 == first_meta.blake3);
            if !all_same {
                let forks = adds.iter().map(|(f, m)| ((*f).clone(), m.blake3)).collect();
                conflicts.push(MergeConflict::AddAddDivergent {
                    path: path.clone(),
                    forks,
                });
                continue;
            }
            record_upsert(
                base,
                path,
                first_fid,
                first_meta,
                &mut pre_mkdir_deletes,
                &mut pre_upsert_dir_removals_set,
                &mut dirs_create_set,
                &mut dir_create_fork,
                &mut upserts,
            );
            continue;
        }

        if !mods.is_empty() {
            let (first_fid, first_meta) = mods[0];
            let divergent = mods
                .iter()
                .find(|(_, m)| m.kind != first_meta.kind || m.blake3 != first_meta.blake3);
            if let Some((_, other_meta)) = divergent {
                conflicts.push(MergeConflict::ModifyModify {
                    path: path.clone(),
                    base: base.entries.get(path).map(|m| m.blake3),
                    ours: first_meta.blake3,
                    theirs: other_meta.blake3,
                });
                continue;
            }
            record_upsert(
                base,
                path,
                first_fid,
                first_meta,
                &mut pre_mkdir_deletes,
                &mut pre_upsert_dir_removals_set,
                &mut dirs_create_set,
                &mut dir_create_fork,
                &mut upserts,
            );
        }
    }

    // Detect directory delete vs descendant add/create conflicts (e.g. fork A deletes `d`, fork B adds `d/new`).
    for del_dir in &dirs_delete_set {
        if dirs_create_set.contains(del_dir) {
            let modified_by = dir_create_fork
                .get(del_dir)
                .cloned()
                .unwrap_or_else(|| ForkId("unknown".into()));
            let deleted_by = dir_delete_fork
                .get(del_dir)
                .cloned()
                .unwrap_or_else(|| ForkId("unknown".into()));
            conflicts.push(MergeConflict::ModifyDelete {
                path: del_dir.clone(),
                modified_by,
                deleted_by,
            });
        }
    }

    // Detect directory->non-dir replacement colliding with another fork creating that directory or a descendant.
    let mut df_flagged = BTreeSet::new();
    for flipped_dir in &pre_upsert_dir_removals_set {
        if dirs_create_set.contains(flipped_dir) && df_flagged.insert(flipped_dir.clone()) {
            let ours = upserts
                .iter()
                .find(|u| &u.path == flipped_dir)
                .map(|u| u.meta.blake3)
                .unwrap_or([0u8; 32]);
            conflicts.push(MergeConflict::ModifyModify {
                path: flipped_dir.clone(),
                base: base.entries.get(flipped_dir).map(|m| m.blake3),
                ours,
                theirs: crate::merkle::manifest::hash_dir(),
            });
        }
    }

    // Detect file-vs-directory (D/F) collisions in the projected merged tree.
    let mut projected: BTreeMap<PathBuf, (bool, [u8; 32])> = base
        .entries
        .iter()
        .map(|(p, m)| (p.clone(), (matches!(m.kind, EntryKind::Dir), m.blake3)))
        .collect();
    for p in &pre_mkdir_deletes {
        projected.remove(p);
    }
    for p in &deletes {
        projected.remove(p);
    }
    for d in &dirs_delete_set {
        projected.remove(d);
    }
    for d in &pre_upsert_dir_removals_set {
        projected.remove(d);
    }
    for d in &dirs_create_set {
        projected.insert(d.clone(), (true, crate::merkle::manifest::hash_dir()));
    }
    for u in &upserts {
        projected.insert(
            u.path.clone(),
            (matches!(u.meta.kind, EntryKind::Dir), u.meta.blake3),
        );
    }

    for (path, (_, child_hash)) in &projected {
        let mut cur = path.parent();
        while let Some(anc) = cur {
            if anc.as_os_str().is_empty() {
                break;
            }
            if let Some((is_dir, anc_hash)) = projected.get(anc) {
                if !is_dir && df_flagged.insert(anc.to_path_buf()) {
                    conflicts.push(MergeConflict::ModifyModify {
                        path: anc.to_path_buf(),
                        base: base.entries.get(anc).map(|m| m.blake3),
                        ours: *anc_hash,
                        theirs: *child_hash,
                    });
                }
            }
            cur = anc.parent();
        }
    }

    // Also verify no planned dir deletion still has surviving descendants in the projected tree
    // (e.g. fork A deletes `d` and `d/a`, while fork B keeps/adds a child or base still has another untouched child).
    for del_dir in dirs_delete_set
        .iter()
        .chain(pre_upsert_dir_removals_set.iter())
    {
        if df_flagged.contains(del_dir) {
            continue;
        }
        let has_surviving_child = projected
            .keys()
            .any(|p| p != del_dir && p.starts_with(del_dir));
        if has_surviving_child {
            df_flagged.insert(del_dir.clone());
            conflicts.push(MergeConflict::ModifyDelete {
                path: del_dir.clone(),
                modified_by: dir_create_fork
                    .get(del_dir)
                    .cloned()
                    .unwrap_or_else(|| ForkId("base".into())),
                deleted_by: dir_delete_fork
                    .get(del_dir)
                    .cloned()
                    .unwrap_or_else(|| ForkId("merge-plan".into())),
            });
        }
    }

    if !conflicts.is_empty() {
        return Err(conflicts);
    }

    let mut dirs_to_create: Vec<PathBuf> = dirs_create_set.into_iter().collect();
    dirs_to_create.sort_by_key(|p| (p.components().count(), p.clone()));
    let mut dirs_to_delete: Vec<PathBuf> = dirs_delete_set.into_iter().collect();
    dirs_to_delete.sort_by(|a, b| {
        b.components()
            .count()
            .cmp(&a.components().count())
            .then_with(|| a.cmp(b))
    });
    let mut pre_upsert_dir_removals: Vec<PathBuf> =
        pre_upsert_dir_removals_set.into_iter().collect();
    pre_upsert_dir_removals.sort_by(|a, b| {
        b.components()
            .count()
            .cmp(&a.components().count())
            .then_with(|| a.cmp(b))
    });

    Ok(MergePlan {
        pre_mkdir_deletes: pre_mkdir_deletes.into_iter().collect(),
        dirs_to_create,
        upserts,
        deletes,
        dirs_to_delete,
        pre_upsert_dir_removals,
    })
}

#[allow(clippy::too_many_arguments)]
fn record_upsert(
    base: &Manifest,
    path: &Path,
    fork_id: &ForkId,
    meta: &EntryMeta,
    pre_mkdir_deletes: &mut BTreeSet<PathBuf>,
    pre_upsert_dir_removals: &mut BTreeSet<PathBuf>,
    dirs_create: &mut BTreeSet<PathBuf>,
    dir_create_fork: &mut BTreeMap<PathBuf, ForkId>,
    upserts: &mut Vec<PlannedUpsert>,
) {
    if matches!(meta.kind, EntryKind::Dir) {
        if let Some(base_m) = base.entries.get(path) {
            if !matches!(base_m.kind, EntryKind::Dir) {
                pre_mkdir_deletes.insert(path.to_path_buf());
            }
        }
        dirs_create.insert(path.to_path_buf());
        dir_create_fork
            .entry(path.to_path_buf())
            .or_insert_with(|| fork_id.clone());
    } else {
        if let Some(base_m) = base.entries.get(path) {
            if matches!(base_m.kind, EntryKind::Dir) {
                pre_upsert_dir_removals.insert(path.to_path_buf());
            }
        }
        let mut cur = path.parent();
        while let Some(anc) = cur {
            if anc.as_os_str().is_empty() {
                break;
            }
            dirs_create.insert(anc.to_path_buf());
            dir_create_fork
                .entry(anc.to_path_buf())
                .or_insert_with(|| fork_id.clone());
            cur = anc.parent();
        }
        upserts.push(PlannedUpsert {
            path: path.to_path_buf(),
            source_fork: fork_id.clone(),
            meta: meta.clone(),
        });
    }
}
