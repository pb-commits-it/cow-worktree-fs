//! Zero-FUSE, zero-daemon Copy-on-Write speculative workspace engine.

#![deny(unsafe_code)]

pub mod backend;
pub mod bench;
pub mod checkpoint;
pub mod confinement;
pub mod error;
pub mod export;
pub mod merkle;
pub mod pool;
pub mod quota;
pub mod runner;
pub(crate) mod sys;
pub mod tx;

pub use bench::{run_benchmark, BenchConfig, BenchReport};
pub use checkpoint::{
    validate_checkpoint_label, CheckpointFaultMode, CheckpointMeta, CheckpointRollbackReceipt,
    MAX_CHECKPOINTS_PER_FORK,
};
pub use error::{CowError, SpecialFileKind, SpecialFilePolicy};
pub use export::{
    build_canonical_diff_report, canonical_git_mode, diff_to_sarif, encode_sarif_relative_uri,
    plan_to_sarif, verify_patch_bundle, verify_patch_bundle_keyed, BundleLimits, BundleReceipt,
    CanonicalDiffReport, CanonicalEntry, DiffOutputFormat, PatchBundleManifest, PatchOp, SarifLog,
    VerifiedPatchBundle,
};
pub use merkle::{
    compute_plan_digest, ConflictDiagnostic, ConflictKind, DiffStats, ExternalHardlinkFinding,
    Manifest, MergePlan, MergeWave, MultiWorkspaceMergeReport, PlannedUpsert, WorkspaceDiff,
};
pub use pool::{
    ExternalHardlinkPolicy, ForkHandle, PoolConfig, WorkspacePool, DEFAULT_EPHEMERA_GLOBS,
};
pub use quota::{QuotaBreach, QuotaResource, QuotaUsage, WorkspaceQuota};
pub use runner::{
    parse_fork_selector, run_parallel_exec, ExecConfig, ExecResult, ExecTermination,
    DEFAULT_MAX_OUTPUT_BYTES, DEFAULT_PIPE_DRAIN_DEADLINE_MS, DEFAULT_QUOTA_POLL_MIN_MS,
};
pub use sys::PoolLock;
pub use tx::{FaultMode, MergeError, MergeReceipt};

use bstr::BString;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::PathBuf;

/// Copy-on-Write strategy selected for a workspace pool.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CowStrategy {
    /// macOS APFS `clonefile(2)` extent-tree clone.
    ApfsClonefile,
    /// Linux XFS / Btrfs / bcachefs `ioctl(FICLONE)` reflink clone.
    LinuxFiclone,
    /// Read-only (`0444`/`0555`) hardlink farm with inode integrity verification.
    HardlinkCow,
}

/// Filesystem entry classification recorded in manifests.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum EntryKind {
    /// Regular file with executable permission bit.
    Regular { exec: bool },
    /// Relative symbolic link stored verbatim without dereferencing.
    Symlink { target: BString },
    /// Directory node.
    Dir,
}

fn default_entry_mode() -> u32 {
    0o644
}

/// Stat-cached metadata and BLAKE3 digest for a workspace entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntryMeta {
    pub kind: EntryKind,
    pub size: u64,
    pub mtime_ns: i128,
    #[serde(default)]
    pub ctime_ns: i128,
    #[serde(default)]
    pub dev: u64,
    pub ino: u64,
    #[serde(default = "default_entry_mode")]
    pub mode: u32,
    pub blake3: [u8; 32],
}

/// Validated identifier for a workspace fork.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ForkId(pub String);

impl ForkId {
    /// Returns the string slice of this fork identifier.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ForkId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Conflicts produced by the N-way three-way merge solver or integrity checks.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum MergeConflict {
    /// Two or more forks modified the same existing path to different contents.
    ModifyModify {
        path: PathBuf,
        base: Option<[u8; 32]>,
        ours: [u8; 32],
        theirs: [u8; 32],
    },
    /// One fork modified a path while another fork deleted it.
    ModifyDelete {
        path: PathBuf,
        modified_by: ForkId,
        deleted_by: ForkId,
    },
    /// Two or more forks created the same new path with different contents.
    AddAddDivergent {
        path: PathBuf,
        forks: Vec<(ForkId, [u8; 32])>,
    },
    /// A read-only hardlink base inode was mutated in place without copy-up.
    HardlinkInPlaceViolation { path: PathBuf, base_ino: u64 },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fork_id_display_roundtrips() {
        let id = ForkId("agent-0".to_string());
        assert_eq!(id.as_str(), "agent-0");
        assert_eq!(id.to_string(), "agent-0");
    }
}
