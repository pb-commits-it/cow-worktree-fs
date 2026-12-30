use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use thiserror::Error;

/// Policy for non-regular special filesystem entries (FIFOs, sockets, devices).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum SpecialFilePolicy {
    /// Reject special files with `CowError::UnsupportedSpecialFile`.
    #[default]
    Reject,
    /// Skip special files without opening or cloning them.
    Skip,
}

/// Kind of unsupported special file encountered during traversal.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SpecialFileKind {
    Fifo,
    Socket,
    BlockDevice,
    CharDevice,
    Other,
}

/// Error type returned by workspace pool, backend, confinement, and journal operations.
#[non_exhaustive]
#[derive(Debug, Error)]
pub enum CowError {
    #[error("invalid fork label `{0}`: must be 1..=64 ASCII [A-Za-z0-9._-], not starting with '.' or '-'")]
    InvalidForkLabel(String),

    #[error("invalid relative path `{0}`")]
    InvalidPath(PathBuf),

    #[error("fork `{0}` already exists")]
    ForkAlreadyExists(String),

    #[error("fork `{0}` not found")]
    ForkNotFound(String),

    #[error("fork `{0}` is busy with an active exec lease (pass --force to override)")]
    ForkBusy(String),

    #[error("invalid checkpoint label `{0}`: must be 1..=64 ASCII [A-Za-z0-9._-], not starting with '.' or '-'")]
    InvalidCheckpointLabel(String),

    #[error("checkpoint `{label}` already exists on fork `{fork_id}`")]
    CheckpointAlreadyExists { fork_id: String, label: String },

    #[error("checkpoint `{label}` not found on fork `{fork_id}`")]
    CheckpointNotFound { fork_id: String, label: String },

    #[error("workspace quota exceeded on fork `{fork_id}` ({resource:?}: observed {observed} > limit {limit})")]
    QuotaExceeded {
        fork_id: String,
        resource: crate::quota::QuotaResource,
        limit: u64,
        observed: u64,
    },

    #[error("symlink `{path}` escapes workspace root via target `{target}`")]
    SymlinkEscape { path: PathBuf, target: String },

    #[error("unsupported special file `{path}` ({kind:?})")]
    UnsupportedSpecialFile {
        path: PathBuf,
        kind: SpecialFileKind,
    },

    #[error("path confinement violation at `{path}`: {reason}")]
    ConfinementViolation { path: PathBuf, reason: String },

    #[error("external hardlink rejected at `{path}` (ino={ino}, nlink={nlink}, in_fork_links={in_fork_links})")]
    ExternalHardlink {
        path: PathBuf,
        ino: u64,
        nlink: u64,
        in_fork_links: u64,
    },

    #[error("nested pool lock acquisition attempted on `{0}`")]
    LockReentrant(PathBuf),

    #[error("resource limit exceeded: {0}")]
    LimitExceeded(String),

    #[error("invalid ephemera glob `{pattern}`: {message}")]
    InvalidGlob { pattern: String, message: String },

    #[error("hardlink base inode {base_ino} mutated in place at `{path}`")]
    HardlinkInPlaceViolation { path: PathBuf, base_ino: u64 },

    #[error("requested strategy {0:?} is unsupported on this filesystem")]
    UnsupportedStrategy(crate::CowStrategy),

    #[error("workspace root `{0}` does not exist or is not a directory")]
    InvalidWorkspaceRoot(PathBuf),

    #[error("corrupted workspace metadata: {0}")]
    CorruptedMetadata(String),

    #[error("atomic transaction rollback triggered: {0}")]
    TransactionRolledBack(String),

    #[error("merge committed to workspace root, but post-commit base sync failed at `{path}` ({reason}); base will be rebuilt on next pool open")]
    PostCommitBaseSyncFailed { path: PathBuf, reason: String },

    #[error("I/O error at `{path}`: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

impl CowError {
    pub fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }
}
