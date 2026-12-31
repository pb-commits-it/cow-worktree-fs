use crate::confinement::{
    fstatat_beneath_fd, open_dir_beneath_fd, open_dir_root_nofollow, open_regular_beneath_fd,
    readlinkat_fd, validate_symlink_chains, EntryStat,
};
use crate::error::CowError;
use crate::merkle::manifest::{hash_dir, hash_open_regular_file, hash_symlink_target};
use crate::merkle::{Manifest, MergePlan};
use crate::{EntryKind, ForkId, MergeConflict};
use bstr::BString;
use std::collections::{BTreeMap, BTreeSet};
use std::os::fd::{AsFd, BorrowedFd};
use std::path::{Path, PathBuf};

/// Verifies that every path targeted by `plan` still matches `base` on disk in `root`.
///
/// Any user edit, deletion, or newly created file at a merge target produces a structured
/// `MergeConflict` before any transaction bytes are written.
pub(crate) fn verify_root_matches_base(
    root: &Path,
    base: &Manifest,
    plan: &MergePlan,
) -> Result<Vec<MergeConflict>, CowError> {
    let root_fd = open_dir_root_nofollow(root)?;
    let pre_mkdir_set: BTreeSet<&Path> = plan
        .pre_mkdir_deletes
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

    let mut conflicts = Vec::new();
    for rel in touched {
        let expected = base.entries.get(&rel);
        let disk_stat = stat_for_verify(root_fd.as_fd(), &rel, &pre_mkdir_set)?;

        match (expected, disk_stat) {
            (None, None) => {}
            (None, Some(stat)) => {
                let disk_hash = hash_disk_entry_fd(root_fd.as_fd(), &rel, stat)?;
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
            (Some(exp), None) => {
                if !plan.deletes.contains(&rel) && !plan.dirs_to_delete.contains(&rel) {
                    conflicts.push(MergeConflict::ModifyDelete {
                        path: rel,
                        modified_by: ForkId("merge-plan".into()),
                        deleted_by: ForkId("workspace-root".into()),
                    });
                } else {
                    let _ = exp;
                }
            }
            (Some(exp), Some(stat)) => {
                let (disk_kind, disk_hash) = inspect_disk_entry_fd(root_fd.as_fd(), &rel, stat)?;
                if disk_kind != exp.kind || disk_hash != exp.blake3 {
                    let planned_hash = plan
                        .upserts
                        .iter()
                        .find(|u| u.path == rel)
                        .map(|u| u.meta.blake3)
                        .unwrap_or([0u8; 32]);
                    if plan.deletes.contains(&rel) || plan.dirs_to_delete.contains(&rel) {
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
    Ok(conflicts)
}

fn stat_for_verify(
    root_fd: BorrowedFd<'_>,
    rel: &Path,
    pre_mkdir_set: &BTreeSet<&Path>,
) -> Result<Option<EntryStat>, CowError> {
    for anc in rel.ancestors().skip(1) {
        if anc.as_os_str().is_empty() {
            break;
        }
        if pre_mkdir_set.contains(anc) {
            if let Some(anc_stat) = fstatat_beneath_fd(root_fd, anc)? {
                if !anc_stat.is_dir() {
                    return Ok(None);
                }
            }
        }
    }
    fstatat_beneath_fd(root_fd, rel)
}

/// Validates symlink chains over the projected post-merge tree so multiple forks cannot
/// collaboratively assemble an escaping chain (e.g. `q -> .` in fork A and `p -> q/..` in fork B).
pub(crate) fn validate_projected_symlinks(
    base: &Manifest,
    plan: &MergePlan,
) -> Result<(), CowError> {
    let mut projected: BTreeMap<PathBuf, EntryKind> = base
        .entries
        .iter()
        .map(|(p, m)| (p.clone(), m.kind.clone()))
        .collect();
    for p in &plan.pre_mkdir_deletes {
        projected.remove(p);
    }
    for p in &plan.deletes {
        projected.remove(p);
    }
    for d in &plan.dirs_to_delete {
        projected.remove(d);
    }
    for d in &plan.dirs_to_create {
        projected.insert(d.clone(), EntryKind::Dir);
    }
    for u in &plan.upserts {
        projected.insert(u.path.clone(), u.meta.kind.clone());
    }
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

fn hash_disk_entry_fd(
    root_fd: BorrowedFd<'_>,
    rel: &Path,
    stat: EntryStat,
) -> Result<[u8; 32], CowError> {
    Ok(inspect_disk_entry_fd(root_fd, rel, stat)?.1)
}
