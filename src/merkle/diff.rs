use crate::merkle::manifest::Manifest;
use crate::{EntryMeta, MergeConflict};
use globset::GlobSet;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

/// Stat-cache telemetry from a fork diff scan.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffStats {
    pub files_scanned: usize,
    pub files_rehashed: usize,
    pub cache_hits: usize,
}

/// Delta between the base workspace manifest and a fork manifest.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceDiff {
    pub added: BTreeMap<PathBuf, EntryMeta>,
    pub modified: BTreeMap<PathBuf, EntryMeta>,
    pub deleted: BTreeSet<PathBuf>,
    pub violations: Vec<MergeConflict>,
    pub stats: DiffStats,
}

impl WorkspaceDiff {
    /// Returns `true` when there are no additions, modifications, deletions, or violations.
    pub fn is_empty(&self) -> bool {
        self.added.is_empty()
            && self.modified.is_empty()
            && self.deleted.is_empty()
            && self.violations.is_empty()
    }
}

/// Computes the delta between `base` and `fork`, optionally filtering `ephemera` paths.
pub fn compute_diff(
    base: &Manifest,
    fork: &Manifest,
    ephemera: Option<&GlobSet>,
    stats: DiffStats,
    violations: Vec<MergeConflict>,
) -> WorkspaceDiff {
    let mut added = BTreeMap::new();
    let mut modified = BTreeMap::new();
    let mut deleted = BTreeSet::new();

    for (path, fork_meta) in &fork.entries {
        if let Some(globs) = ephemera {
            if globs.is_match(path) {
                continue;
            }
        }
        match base.entries.get(path) {
            None => {
                added.insert(path.clone(), fork_meta.clone());
            }
            Some(base_meta) => {
                if base_meta.kind != fork_meta.kind || base_meta.blake3 != fork_meta.blake3 {
                    modified.insert(path.clone(), fork_meta.clone());
                }
            }
        }
    }

    for path in base.entries.keys() {
        if let Some(globs) = ephemera {
            if globs.is_match(path) {
                continue;
            }
        }
        if !fork.entries.contains_key(path) {
            deleted.insert(path.clone());
        }
    }

    WorkspaceDiff {
        added,
        modified,
        deleted,
        violations,
        stats,
    }
}
