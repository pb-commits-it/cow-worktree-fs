pub mod diff;
pub mod manifest;
pub mod merge3;
pub mod planner;

pub use diff::{compute_diff, DiffStats, WorkspaceDiff};
pub use manifest::{ExternalHardlinkFinding, Manifest, ScanConfig, ScanOutput};
pub use merge3::{solve_nway, MergePlan, PlannedUpsert};
pub use planner::{
    compute_plan_digest, ConflictDiagnostic, ConflictKind, MergeWave, MultiWorkspaceMergeReport,
};
