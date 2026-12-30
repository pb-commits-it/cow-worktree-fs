use crate::confinement::{open_regular_beneath, validate_symlink_chains};
use crate::error::CowError;
use crate::merkle::manifest::{hash_dir, hash_regular_file_beneath, hash_symlink_target};
use crate::merkle::{Manifest, MergePlan};
use crate::{EntryKind, ForkId, MergeConflict};
use bstr::BString;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::ffi::OsStrExt;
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
        let abs = root.join(&rel);
        let expected = base.entries.get(&rel);
        let disk_meta = match fs::symlink_metadata(&abs) {
            Ok(m) => Some(m),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e)
                if e.raw_os_error() == Some(libc::ENOTDIR)
                    && rel.ancestors().skip(1).any(|a| {
                        !a.as_os_str().is_empty() && plan.pre_mkdir_deletes.iter().any(|d| d == a)
                    }) =>
            {
                None
            }
            Err(e) => return Err(CowError::io(&abs, e)),
        };

        match (expected, disk_meta) {
            (None, None) => {}
            (None, Some(meta)) => {
                let disk_hash = hash_disk_entry(root, &rel, &meta)?;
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
            (Some(exp), Some(meta)) => {
                let (disk_kind, disk_hash) = inspect_disk_entry(root, &rel, &meta)?;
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

fn inspect_disk_entry(
    root: &Path,
    rel: &Path,
    meta: &fs::Metadata,
) -> Result<(EntryKind, [u8; 32]), CowError> {
    use std::os::unix::fs::MetadataExt;
    let ftype = meta.file_type();
    if ftype.is_dir() {
        Ok((EntryKind::Dir, hash_dir()))
    } else if ftype.is_symlink() {
        let target = fs::read_link(root.join(rel)).map_err(|e| CowError::io(rel, e))?;
        let bytes = target.as_os_str().as_bytes();
        let h = hash_symlink_target(bytes);
        Ok((
            EntryKind::Symlink {
                target: BString::from(bytes.to_vec()),
            },
            h,
        ))
    } else if ftype.is_file() {
        let _ = open_regular_beneath(root, rel)?;
        let h = hash_regular_file_beneath(root, rel)?;
        Ok((
            EntryKind::Regular {
                exec: (meta.mode() & 0o111) != 0,
            },
            h,
        ))
    } else {
        Err(CowError::UnsupportedSpecialFile {
            path: rel.to_path_buf(),
            kind: crate::sys::classify_special_mode(meta.mode()),
        })
    }
}

fn hash_disk_entry(root: &Path, rel: &Path, meta: &fs::Metadata) -> Result<[u8; 32], CowError> {
    Ok(inspect_disk_entry(root, rel, meta)?.1)
}
