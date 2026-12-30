use crate::confinement::{
    fstatat_beneath_fd, open_dir_beneath_fd, open_dir_root_nofollow, open_regular_beneath_fd,
    read_dir_fd_entries, readlinkat_fd, validate_symlink_chains, EntryStat,
};
use crate::error::CowError;
use crate::merkle::manifest::{hash_dir, hash_open_regular_file, hash_symlink_target};
use crate::merkle::{Manifest, MergePlan};
use crate::{EntryKind, ForkId, MergeConflict};
use bstr::BString;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::OsString;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};

/// Memoized snapshot of live workspace-root entries and directory listings so multi-fork
/// wave planning inspects each unique touched path at most once (`O(P_touched)`).
pub(crate) struct RootVerifyCache {
    root_fd: OwnedFd,
    entries: HashMap<PathBuf, Option<(EntryKind, [u8; 32])>>,
    dir_children: HashMap<PathBuf, Option<Vec<OsString>>>,
}

impl RootVerifyCache {
    pub(crate) fn open(root: &Path) -> Result<Self, CowError> {
        let root_fd = open_dir_root_nofollow(root)?;
        Ok(Self {
            root_fd,
            entries: HashMap::new(),
            dir_children: HashMap::new(),
        })
    }

    fn inspect_entry(
        &mut self,
        rel: &Path,
        pre_mkdir_set: &BTreeSet<&Path>,
    ) -> Result<Option<(EntryKind, [u8; 32])>, CowError> {
        let suppressed_by_pre_mkdir =
            is_under_non_dir_pre_mkdir(self.root_fd.as_fd(), rel, pre_mkdir_set)?;
        if suppressed_by_pre_mkdir {
            return Ok(None);
        }
        if let Some(cached) = self.entries.get(rel) {
            return Ok(cached.clone());
        }
        let val = match fstatat_beneath_fd(self.root_fd.as_fd(), rel)? {
            None => None,
            Some(stat) => Some(inspect_disk_entry_fd(self.root_fd.as_fd(), rel, stat)?),
        };
        self.entries.insert(rel.to_path_buf(), val.clone());
        Ok(val)
    }

    fn list_dir_children(&mut self, rel_dir: &Path) -> Result<Option<Vec<OsString>>, CowError> {
        if let Some(cached) = self.dir_children.get(rel_dir) {
            return Ok(cached.clone());
        }
        let val = match open_dir_beneath_fd(self.root_fd.as_fd(), rel_dir) {
            Ok(dir_fd) => Some(read_dir_fd_entries(dir_fd.as_fd(), rel_dir)?),
            Err(CowError::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound => {
                None
            }
            Err(CowError::ConfinementViolation { .. }) => None,
            Err(e) => return Err(e),
        };
        self.dir_children.insert(rel_dir.to_path_buf(), val.clone());
        Ok(val)
    }

    /// Verifies every target path and every directory removal in `plan` against `base` using
    /// memoized live-root observations.
    pub(crate) fn verify_plan(
        &mut self,
        base: &Manifest,
        plan: &MergePlan,
    ) -> Result<Vec<MergeConflict>, CowError> {
        let pre_mkdir_set: BTreeSet<&Path> = plan
            .pre_mkdir_deletes
            .iter()
            .map(PathBuf::as_path)
            .collect();
        let deletes_set: BTreeSet<&Path> = plan.deletes.iter().map(PathBuf::as_path).collect();
        let dirs_del_set: BTreeSet<&Path> =
            plan.dirs_to_delete.iter().map(PathBuf::as_path).collect();
        let pre_upsert_del_set: BTreeSet<&Path> = plan
            .pre_upsert_dir_removals
            .iter()
            .map(PathBuf::as_path)
            .collect();

        let mut touched: BTreeSet<PathBuf> = BTreeSet::new();
        for p in &plan.pre_mkdir_deletes {
            touched.insert(p.clone());
        }
        for u in &plan.upserts {
            touched.insert(u.path.clone());
        }
        for d in &plan.deletes {
            touched.insert(d.clone());
        }
        for d in &plan.dirs_to_delete {
            touched.insert(d.clone());
        }
        for d in &plan.pre_upsert_dir_removals {
            touched.insert(d.clone());
        }

        let mut conflicts = Vec::new();
        let mut reported_children: BTreeSet<PathBuf> = BTreeSet::new();

        for rel in touched {
            let expected = base.entries.get(&rel);
            let disk_entry = self.inspect_entry(&rel, &pre_mkdir_set)?;

            match (expected, disk_entry) {
                (None, None) => {}
                (None, Some((_, disk_hash))) => {
                    let planned_hash = plan
                        .upserts
                        .iter()
                        .find(|u| u.path == rel)
                        .map(|u| u.meta.blake3)
                        .unwrap_or([0u8; 32]);
                    if disk_hash != planned_hash {
                        conflicts.push(MergeConflict::AddAddDivergent {
                            path: rel,
                            forks: vec![
                                (ForkId("workspace-root".into()), disk_hash),
                                (ForkId("merge-plan".into()), planned_hash),
                            ],
                        });
                    }
                }
                (Some(_), None) => {
                    if !deletes_set.contains(rel.as_path()) && !dirs_del_set.contains(rel.as_path())
                    {
                        conflicts.push(MergeConflict::ModifyDelete {
                            path: rel,
                            modified_by: ForkId("merge-plan".into()),
                            deleted_by: ForkId("workspace-root".into()),
                        });
                    }
                }
                (Some(exp), Some((disk_kind, disk_hash))) => {
                    if disk_kind != exp.kind || disk_hash != exp.blake3 {
                        let planned_hash = plan
                            .upserts
                            .iter()
                            .find(|u| u.path == rel)
                            .map(|u| u.meta.blake3)
                            .unwrap_or([0u8; 32]);
                        if deletes_set.contains(rel.as_path())
                            || dirs_del_set.contains(rel.as_path())
                        {
                            conflicts.push(MergeConflict::ModifyDelete {
                                path: rel,
                                modified_by: ForkId("workspace-root".into()),
                                deleted_by: ForkId("merge-plan".into()),
                            });
                        } else {
                            conflicts.push(MergeConflict::ModifyModify {
                                path: rel,
                                base: Some(exp.blake3),
                                ours: disk_hash,
                                theirs: planned_hash,
                            });
                        }
                    }
                }
            }
        }

        // For every directory scheduled for removal (pure delete OR dir -> non-dir flip),
        // list live entries beneath `root_fd` and flag any untracked child not scheduled for
        // removal so `ENOTEMPTY` is caught upfront in `merge_dry_run`, `plan_merge`, and `merge_atomic`.
        for dir_rel in plan
            .dirs_to_delete
            .iter()
            .chain(plan.pre_upsert_dir_removals.iter())
        {
            if let Some(children) = self.list_dir_children(dir_rel)? {
                for name in children {
                    let child_rel = dir_rel.join(&name);
                    let scheduled = deletes_set.contains(child_rel.as_path())
                        || dirs_del_set.contains(child_rel.as_path())
                        || pre_upsert_del_set.contains(child_rel.as_path())
                        || pre_mkdir_set.contains(child_rel.as_path());
                    if !scheduled && reported_children.insert(child_rel.clone()) {
                        conflicts.push(MergeConflict::ModifyDelete {
                            path: child_rel,
                            modified_by: ForkId("workspace-root".into()),
                            deleted_by: ForkId("merge-plan".into()),
                        });
                    }
                }
            }
        }

        Ok(conflicts)
    }
}

/// Verifies that every path targeted by `plan` still matches `base` on disk in `root`.
///
/// Any user edit, deletion, newly created file at a merge target, or untracked child inside
/// a directory scheduled for deletion/replacement produces a structured `MergeConflict`
/// before any transaction bytes are written.
pub(crate) fn verify_root_matches_base(
    root: &Path,
    base: &Manifest,
    plan: &MergePlan,
) -> Result<Vec<MergeConflict>, CowError> {
    let mut cache = RootVerifyCache::open(root)?;
    cache.verify_plan(base, plan)
}

fn is_under_non_dir_pre_mkdir(
    root_fd: BorrowedFd<'_>,
    rel: &Path,
    pre_mkdir_set: &BTreeSet<&Path>,
) -> Result<bool, CowError> {
    for anc in rel.ancestors().skip(1) {
        if anc.as_os_str().is_empty() {
            break;
        }
        if pre_mkdir_set.contains(anc) {
            if let Some(anc_stat) = fstatat_beneath_fd(root_fd, anc)? {
                if !anc_stat.is_dir() {
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}

/// Extracts only symbolic links from `manifest` for fast `O(S_symlinks)` chain projection.
pub(crate) fn extract_symlink_subgraph(manifest: &Manifest) -> BTreeMap<PathBuf, EntryKind> {
    manifest
        .entries
        .iter()
        .filter(|(_, m)| matches!(m.kind, EntryKind::Symlink { .. }))
        .map(|(p, m)| (p.clone(), m.kind.clone()))
        .collect()
}

/// Applies `plan` onto an extracted symlink-only subgraph.
pub(crate) fn apply_plan_to_symlink_subgraph(
    symlinks: &mut BTreeMap<PathBuf, EntryKind>,
    plan: &MergePlan,
) {
    for p in &plan.pre_mkdir_deletes {
        symlinks.remove(p);
    }
    for p in &plan.deletes {
        symlinks.remove(p);
    }
    for d in &plan.dirs_to_delete {
        symlinks.remove(d);
    }
    for d in &plan.pre_upsert_dir_removals {
        symlinks.remove(d);
    }
    for d in &plan.dirs_to_create {
        symlinks.remove(d);
    }
    for u in &plan.upserts {
        if matches!(u.meta.kind, EntryKind::Symlink { .. }) {
            symlinks.insert(u.path.clone(), u.meta.kind.clone());
        } else {
            symlinks.remove(&u.path);
        }
    }
}

/// Validates symlink chains over the projected post-merge tree so multiple forks cannot
/// collaboratively assemble an escaping chain (e.g. `q -> .` in fork A and `p -> q/..` in fork B).
pub(crate) fn validate_projected_symlinks(
    base: &Manifest,
    plan: &MergePlan,
) -> Result<(), CowError> {
    let mut projected = extract_symlink_subgraph(base);
    apply_plan_to_symlink_subgraph(&mut projected, plan);
    validate_symlink_chains(&projected)
}

fn inspect_disk_entry_fd(
    root_fd: BorrowedFd<'_>,
    rel: &Path,
    stat: EntryStat,
) -> Result<(EntryKind, [u8; 32]), CowError> {
    if stat.is_dir() {
        Ok((EntryKind::Dir, hash_dir()))
    } else if stat.is_symlink() {
        let leaf = rel
            .file_name()
            .ok_or_else(|| CowError::InvalidPath(rel.to_path_buf()))?;
        let parent = rel.parent().unwrap_or_else(|| Path::new(""));
        let parent_fd = open_dir_beneath_fd(root_fd, parent)?;
        let bytes = readlinkat_fd(parent_fd.as_fd(), leaf, rel)?;
        let h = hash_symlink_target(&bytes);
        Ok((
            EntryKind::Symlink {
                target: BString::from(bytes),
            },
            h,
        ))
    } else if stat.is_regular() {
        let mut file = open_regular_beneath_fd(root_fd, rel)?;
        let h = hash_open_regular_file(&mut file, rel)?;
        Ok((
            EntryKind::Regular {
                exec: stat.is_exec(),
            },
            h,
        ))
    } else {
        Err(CowError::UnsupportedSpecialFile {
            path: rel.to_path_buf(),
            kind: crate::sys::classify_special_mode(stat.mode),
        })
    }
}
