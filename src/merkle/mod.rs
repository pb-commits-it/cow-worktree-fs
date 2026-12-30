pub mod diff;
pub mod manifest;
pub mod merge3;

pub use diff::{compute_diff, DiffStats, WorkspaceDiff};
pub use manifest::{Manifest, ScanConfig, ScanOutput};
pub use merge3::{solve_nway, MergePlan, PlannedUpsert};
