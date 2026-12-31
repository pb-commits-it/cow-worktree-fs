use crate::confinement::{
    fstat_fd, fstatat_nofollow_fd, mkdir_at_fd, open_dir_at_fd, open_dir_root_nofollow,
    open_file_create_new_beneath_fd, open_file_read_at_fd, open_fork_root_fd,
    open_regular_beneath_fd, read_dir_fd_entries, validate_relative_path, validate_symlink_chains,
    validate_symlink_target,
};
use crate::error::CowError;
use crate::merkle::manifest::hash_dir;
use crate::merkle::planner::{ConflictKind, MultiWorkspaceMergeReport};
use crate::merkle::{solve_nway, Manifest, WorkspaceDiff};
use crate::pool::{hex_root, validate_fork_label};
use crate::quota::QuotaUsage;
use crate::sys::{sync_dir_fd, PoolLock};
use crate::tx::journal::{execute_atomic_plan_with_source, FaultMode, MergeError, MergeReceipt};
use crate::tx::stage::StageSource;
use crate::tx::verify_root::{validate_projected_symlinks, verify_root_matches_base};
use crate::{CowStrategy, EntryKind, EntryMeta, ForkId, MergeConflict, PoolConfig, WorkspacePool};
use bstr::BString;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Component, Path, PathBuf};

/// Schema version for deterministic canonical JSON diff reports.
pub const CANONICAL_DIFF_SCHEMA: &str = "cow-wt-diff/v1";
/// Schema version for patch bundle manifests.
pub const PATCH_BUNDLE_SCHEMA: &str = "cow-wt-patch-bundle/v1";
/// Schema version for patch bundle receipts.
pub const PATCH_BUNDLE_RECEIPT_SCHEMA: &str = "cow-wt-patch-bundle-receipt/v1";
/// SARIF v2.1.0 version identifier.
pub const SARIF_VERSION: &str = "2.1.0";
/// SARIF v2.1.0 schema URI.
pub const SARIF_SCHEMA_URI: &str = "https://json.schemastore.org/sarif-2.1.0.json";

/// Output format selector for `cow-wt diff` and `cow-wt plan`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DiffOutputFormat {
    #[default]
    Text,
    Json,
    CanonicalJson,
    Sarif,
}

/// Host-independent entry representation inside `CanonicalDiffReport`.
///
/// Strips `ino`, `dev`, `mtime_ns`, `ctime_ns`, and wall-clock timestamps, and normalizes
/// Unix modes git-style (`100644`, `100755`, `120000`, `040000`) so umask and read-only
/// `HardlinkCow` permissions never break cross-host byte-identity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalEntry {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path_hex: Option<String>,
    pub op: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blake3: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_hex: Option<String>,
}

/// Host-independent violation record inside `CanonicalDiffReport`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalViolation {
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path_hex: Option<String>,
}

#[derive(Serialize)]
struct CanonicalDiffPayload<'a> {
    schema_version: &'a str,
    base_merkle_root: &'a str,
    fork_merkle_root: &'a str,
    include_ephemera: bool,
    entries: &'a [CanonicalEntry],
    violations: &'a [CanonicalViolation],
}

/// Deterministic, host-independent canonical JSON diff report with pinned `report_blake3`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalDiffReport {
    pub schema_version: String,
    pub base_merkle_root: String,
    pub fork_merkle_root: String,
    pub include_ephemera: bool,
    pub entries: Vec<CanonicalEntry>,
    pub violations: Vec<CanonicalViolation>,
    pub report_blake3: String,
}

impl CanonicalDiffReport {
    /// Serializes this report into compact deterministic JSON bytes (zero insignificant whitespace).
    pub fn to_canonical_json_bytes(&self) -> Result<Vec<u8>, CowError> {
        serde_json::to_vec(self).map_err(|e| CowError::CorruptedMetadata(e.to_string()))
    }

    /// Serializes this report into a compact deterministic JSON string.
    pub fn to_canonical_json_string(&self) -> Result<String, CowError> {
        let bytes = self.to_canonical_json_bytes()?;
        String::from_utf8(bytes).map_err(|e| CowError::CorruptedMetadata(e.to_string()))
    }
}

/// Builds a deterministic, cross-host-identical `CanonicalDiffReport` from a fork diff.
pub fn build_canonical_diff_report(
    base_merkle_root: &[u8; 32],
    fork_merkle_root: &[u8; 32],
    include_ephemera: bool,
    diff: &WorkspaceDiff,
) -> Result<CanonicalDiffReport, CowError> {
    let base_hex = hex_root(base_merkle_root);
    let fork_hex = hex_root(fork_merkle_root);

    let mut rows: Vec<(Vec<u8>, u8, CanonicalEntry)> = Vec::new();
    for (p, m) in &diff.added {
        rows.push((
            p.as_os_str().as_bytes().to_vec(),
            0,
            canonical_entry_from_meta(p, "add", m),
        ));
    }
    for (p, m) in &diff.modified {
        rows.push((
            p.as_os_str().as_bytes().to_vec(),
            1,
            canonical_entry_from_meta(p, "modify", m),
        ));
    }
    for p in &diff.deleted {
        let (path, path_hex) = encode_canonical_path(p);
        rows.push((
            p.as_os_str().as_bytes().to_vec(),
            2,
            CanonicalEntry {
                path,
                path_hex,
                op: "delete".to_string(),
                kind: None,
                mode: None,
                size: None,
                blake3: None,
                target: None,
                target_hex: None,
            },
        ));
    }
    rows.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let entries: Vec<CanonicalEntry> = rows.into_iter().map(|(_, _, e)| e).collect();

    let mut vrows: Vec<(Vec<u8>, CanonicalViolation)> = Vec::new();
    for v in &diff.violations {
        let (kind_str, p) = match v {
            MergeConflict::HardlinkInPlaceViolation { path, .. } => {
                ("hardlink_in_place_violation", path)
            }
            MergeConflict::ModifyModify { path, .. } => ("modify_modify", path),
            MergeConflict::ModifyDelete { path, .. } => ("modify_delete", path),
            MergeConflict::AddAddDivergent { path, .. } => ("add_add_divergent", path),
        };
        let (path, path_hex) = encode_canonical_path(p);
        vrows.push((
            p.as_os_str().as_bytes().to_vec(),
            CanonicalViolation {
                kind: kind_str.to_string(),
                path,
                path_hex,
            },
        ));
    }
    vrows.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.kind.cmp(&b.1.kind)));
    let violations: Vec<CanonicalViolation> = vrows.into_iter().map(|(_, v)| v).collect();

    let payload = CanonicalDiffPayload {
        schema_version: CANONICAL_DIFF_SCHEMA,
        base_merkle_root: &base_hex,
        fork_merkle_root: &fork_hex,
        include_ephemera,
        entries: &entries,
        violations: &violations,
    };
    let payload_bytes =
        serde_json::to_vec(&payload).map_err(|e| CowError::CorruptedMetadata(e.to_string()))?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"cow-wt-canonical-diff-v1\0");
    hasher.update(&payload_bytes);
    let report_blake3 = hex_root(hasher.finalize().as_bytes());

    Ok(CanonicalDiffReport {
        schema_version: CANONICAL_DIFF_SCHEMA.to_string(),
        base_merkle_root: base_hex,
        fork_merkle_root: fork_hex,
        include_ephemera,
        entries,
        violations,
        report_blake3,
    })
}

fn canonical_entry_from_meta(path: &Path, op: &str, meta: &EntryMeta) -> CanonicalEntry {
    let (path_utf8, path_hex) = encode_canonical_path(path);
    let (kind, mode, size, target, target_hex) = match &meta.kind {
        EntryKind::Regular { exec } => (
            "regular",
            if *exec { "100755" } else { "100644" },
            Some(meta.size),
            None,
            None,
        ),
        EntryKind::Symlink { target } => {
            let bytes = target.as_slice();
            let t_utf8 = std::str::from_utf8(bytes).ok().map(str::to_string);
            let t_hex = Some(encode_hex(bytes));
            ("symlink", "120000", None, t_utf8, t_hex)
        }
        EntryKind::Dir => ("dir", "040000", None, None, None),
    };
    CanonicalEntry {
        path: path_utf8,
        path_hex,
        op: op.to_string(),
        kind: Some(kind.to_string()),
        mode: Some(mode.to_string()),
        size,
        blake3: Some(hex_root(&meta.blake3)),
        target,
        target_hex,
    }
}

/// Normalizes a filesystem entry kind into a git-style canonical mode string.
pub fn canonical_git_mode(kind: &EntryKind) -> &'static str {
    match kind {
        EntryKind::Regular { exec: false } => "100644",
        EntryKind::Regular { exec: true } => "100755",
        EntryKind::Symlink { .. } => "120000",
        EntryKind::Dir => "040000",
    }
}

fn encode_canonical_path(p: &Path) -> (Option<String>, Option<String>) {
    let raw = p.as_os_str().as_bytes();
    match std::str::from_utf8(raw) {
        Ok(s) => (Some(s.to_string()), None),
        Err(_) => (None, Some(encode_hex(raw))),
    }
}

pub(crate) fn encode_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn decode_hex_bytes(hex: &str, ctx: &str) -> Result<Vec<u8>, CowError> {
    if hex.len() % 2 != 0 {
        return Err(CowError::CorruptedMetadata(format!(
            "{ctx}: odd-length hex string"
        )));
    }
    let bytes = hex.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.chunks_exact(2) {
        let hi = hex_nibble(chunk[0]).ok_or_else(|| {
            CowError::CorruptedMetadata(format!("{ctx}: invalid hex byte `{}`", chunk[0] as char))
        })?;
        let lo = hex_nibble(chunk[1]).ok_or_else(|| {
            CowError::CorruptedMetadata(format!("{ctx}: invalid hex byte `{}`", chunk[1] as char))
        })?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn decode_hex_32(hex: &str, ctx: &str) -> Result<[u8; 32], CowError> {
    let raw = decode_hex_bytes(hex, ctx)?;
    if raw.len() != 32 {
        return Err(CowError::CorruptedMetadata(format!(
            "{ctx}: expected 32-byte (64-hex-char) BLAKE3 digest, got {} bytes",
            raw.len()
        )));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&raw);
    Ok(arr)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut acc = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        acc |= x ^ y;
    }
    acc == 0
}

// ---------------------------------------------------------------------------
// SARIF v2.1.0 Export (`COW001`..`COW014`)
// ---------------------------------------------------------------------------

struct SarifRuleDef {
    id: &'static str,
    name: &'static str,
    level: &'static str,
    short_desc: &'static str,
}

const SARIF_RULES: [SarifRuleDef; 14] = [
    SarifRuleDef {
        id: "COW001",
        name: "added-entry",
        level: "note",
        short_desc: "Workspace entry added in fork",
    },
    SarifRuleDef {
        id: "COW002",
        name: "modified-entry",
        level: "note",
        short_desc: "Workspace entry modified in fork",
    },
    SarifRuleDef {
        id: "COW003",
        name: "deleted-entry",
        level: "warning",
        short_desc: "Workspace entry deleted in fork",
    },
    SarifRuleDef {
        id: "COW004",
        name: "hardlink-in-place-violation",
        level: "error",
        short_desc: "Read-only hardlink base inode was mutated in place without copy-up",
    },
    SarifRuleDef {
        id: "COW005",
        name: "merge-conflict-modify-modify",
        level: "error",
        short_desc: "Two or more forks modified the same path to divergent contents",
    },
    SarifRuleDef {
        id: "COW006",
        name: "merge-conflict-modify-delete",
        level: "error",
        short_desc: "One fork modified or added a path while another deleted it",
    },
    SarifRuleDef {
        id: "COW007",
        name: "merge-conflict-add-add-divergent",
        level: "error",
        short_desc: "Two or more forks added the same path with divergent contents",
    },
    SarifRuleDef {
        id: "COW008",
        name: "quota-exceeded",
        level: "error",
        short_desc: "Fork exceeded configured workspace resource quota",
    },
    SarifRuleDef {
        id: "COW009",
        name: "merge-conflict-dir-file-collision",
        level: "error",
        short_desc: "Non-directory entry collides with directory path across forks",
    },
    SarifRuleDef {
        id: "COW010",
        name: "merge-conflict-dir-delete-descendant-add",
        level: "error",
        short_desc: "Directory deleted by one fork while another adds descendants",
    },
    SarifRuleDef {
        id: "COW011",
        name: "merge-conflict-stale-base-drift",
        level: "error",
        short_desc: "Fork birth base drifted from current workspace base on touched path",
    },
    SarifRuleDef {
        id: "COW012",
        name: "merge-conflict-live-root-drift",
        level: "error",
        short_desc: "Live workspace root diverged from recorded base manifest",
    },
    SarifRuleDef {
        id: "COW013",
        name: "symlink-chain-escape",
        level: "error",
        short_desc: "Symbolic link chain escapes workspace root or targets .cow-wt",
    },
    SarifRuleDef {
        id: "COW014",
        name: "confinement-or-scan-violation",
        level: "error",
        short_desc: "Fork failed containment, special-file, external-hardlink, or resource scan",
    },
];

/// SARIF v2.1.0 log envelope emitted by `diff_to_sarif` and `plan_to_sarif`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SarifLog {
    #[serde(rename = "$schema")]
    pub schema: String,
    pub version: String,
    pub runs: Vec<SarifRun>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SarifRun {
    pub tool: SarifTool,
    pub results: Vec<SarifResult>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SarifTool {
    pub driver: SarifDriver,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SarifDriver {
    pub name: String,
    pub version: String,
    pub rules: Vec<SarifRule>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SarifRule {
    pub id: String,
    pub name: String,
    #[serde(rename = "shortDescription")]
    pub short_description: SarifMessage,
    #[serde(rename = "defaultConfiguration")]
    pub default_configuration: SarifRuleConfig,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SarifRuleConfig {
    pub level: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SarifMessage {
    pub text: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SarifResult {
    #[serde(rename = "ruleId")]
    pub rule_id: String,
    #[serde(rename = "ruleIndex")]
    pub rule_index: usize,
    pub level: String,
    pub message: SarifMessage,
    pub locations: Vec<SarifLocation>,
    #[serde(rename = "partialFingerprints")]
    pub partial_fingerprints: BTreeMap<String, String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SarifLocation {
    #[serde(rename = "physicalLocation")]
    pub physical_location: SarifPhysicalLocation,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SarifPhysicalLocation {
    #[serde(rename = "artifactLocation")]
    pub artifact_location: SarifArtifactLocation,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SarifArtifactLocation {
    pub uri: String,
    #[serde(rename = "uriBaseId")]
    pub uri_base_id: String,
}

fn build_sarif_driver() -> SarifDriver {
    SarifDriver {
        name: "cow-worktree-fs".to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        rules: SARIF_RULES
            .iter()
            .map(|r| SarifRule {
                id: r.id.to_string(),
                name: r.name.to_string(),
                short_description: SarifMessage {
                    text: r.short_desc.to_string(),
                },
                default_configuration: SarifRuleConfig {
                    level: r.level.to_string(),
                },
            })
            .collect(),
    }
}

/// Encodes a relative workspace path into an RFC 3986 percent-encoded forward-slash URI.
pub fn encode_sarif_relative_uri(path: &Path) -> String {
    let raw = path.as_os_str().as_bytes();
    if raw.is_empty() {
        return ".".to_string();
    }
    let mut uri = String::with_capacity(raw.len());
    for &b in raw {
        let unreserved = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'/');
        if unreserved {
            uri.push(b as char);
        } else {
            use std::fmt::Write;
            let _ = write!(&mut uri, "%{b:02X}");
        }
    }
    uri
}

fn make_sarif_result(rule_index: usize, path: &Path, message: String) -> SarifResult {
    let def = &SARIF_RULES[rule_index];
    let uri = encode_sarif_relative_uri(path);
    let mut fp_hasher = blake3::Hasher::new();
    fp_hasher.update(b"cow-wt-sarif-fp-v1\0");
    fp_hasher.update(def.id.as_bytes());
    fp_hasher.update(b"\0");
    fp_hasher.update(path.as_os_str().as_bytes());
    fp_hasher.update(b"\0");
    fp_hasher.update(message.as_bytes());
    let fp = hex_root(fp_hasher.finalize().as_bytes());
    let mut partial_fingerprints = BTreeMap::new();
    partial_fingerprints.insert("cow-wt/blake3/v1".to_string(), fp);

    SarifResult {
        rule_id: def.id.to_string(),
        rule_index,
        level: def.level.to_string(),
        message: SarifMessage { text: message },
        locations: vec![SarifLocation {
            physical_location: SarifPhysicalLocation {
                artifact_location: SarifArtifactLocation {
                    uri,
                    uri_base_id: "%SRCROOT%".to_string(),
                },
            },
        }],
        partial_fingerprints,
    }
}

/// Converts a single fork's `WorkspaceDiff` (and optional `QuotaUsage`) into a SARIF v2.1.0 log.
pub fn diff_to_sarif(diff: &WorkspaceDiff, quota_usage: Option<&QuotaUsage>) -> SarifLog {
    let mut results = Vec::new();
    for (p, m) in &diff.added {
        results.push(make_sarif_result(
            0,
            p,
            format!(
                "added {} (mode={}, blake3={})",
                p.display(),
                canonical_git_mode(&m.kind),
                hex_root(&m.blake3)
            ),
        ));
    }
    for (p, m) in &diff.modified {
        results.push(make_sarif_result(
            1,
            p,
            format!(
                "modified {} (mode={}, blake3={})",
                p.display(),
                canonical_git_mode(&m.kind),
                hex_root(&m.blake3)
            ),
        ));
    }
    for p in &diff.deleted {
        results.push(make_sarif_result(2, p, format!("deleted {}", p.display())));
    }
    for v in &diff.violations {
        match v {
            MergeConflict::HardlinkInPlaceViolation { path, base_ino } => {
                results.push(make_sarif_result(
                    3,
                    path,
                    format!(
                        "hardlink base inode {base_ino} mutated in place at `{}`",
                        path.display()
                    ),
                ));
            }
            MergeConflict::ModifyModify { path, .. } => {
                results.push(make_sarif_result(
                    4,
                    path,
                    format!("divergent modifications at `{}`", path.display()),
                ));
            }
            MergeConflict::ModifyDelete { path, .. } => {
                results.push(make_sarif_result(
                    5,
                    path,
                    format!("modify/delete conflict at `{}`", path.display()),
                ));
            }
            MergeConflict::AddAddDivergent { path, .. } => {
                results.push(make_sarif_result(
                    6,
                    path,
                    format!("divergent additions at `{}`", path.display()),
                ));
            }
        }
    }
    if let Some(usage) = quota_usage {
        if let Some(breach) = &usage.breach {
            results.push(make_sarif_result(
                7,
                Path::new(""),
                format!(
                    "workspace quota exceeded ({:?}: observed {} > limit {})",
                    breach.resource, breach.observed, breach.limit
                ),
            ));
        }
    }
    SarifLog {
        schema: SARIF_SCHEMA_URI.to_string(),
        version: SARIF_VERSION.to_string(),
        runs: vec![SarifRun {
            tool: SarifTool {
                driver: build_sarif_driver(),
            },
            results,
        }],
    }
}

/// Converts a `MultiWorkspaceMergeReport` into a SARIF v2.1.0 log covering all `11` conflict kinds.
pub fn plan_to_sarif(report: &MultiWorkspaceMergeReport) -> SarifLog {
    let mut results = Vec::new();
    for diag in &report.conflicts {
        let rule_index = match diag.kind {
            ConflictKind::HardlinkInPlaceViolation => 3,
            ConflictKind::ModifyModify => 4,
            ConflictKind::ModifyDelete => 5,
            ConflictKind::AddAddDivergent => 6,
            ConflictKind::QuotaExceeded => 7,
            ConflictKind::DirFileCollision => 8,
            ConflictKind::DirDeleteDescendantAdd => 9,
            ConflictKind::StaleBaseDrift => 10,
            ConflictKind::LiveRootDrift => 11,
            ConflictKind::SymlinkChainEscape => 12,
            ConflictKind::ForkUnscannable => 13,
        };
        let forks_str: Vec<&str> = diag.involved_forks.iter().map(ForkId::as_str).collect();
        let text = format!(
            "{} [forks: {}]",
            if diag.detail.is_empty() {
                format!("{:?}", diag.kind)
            } else {
                diag.detail.clone()
            },
            forks_str.join(", ")
        );
        results.push(make_sarif_result(rule_index, &diag.path, text));
    }
    SarifLog {
        schema: SARIF_SCHEMA_URI.to_string(),
        version: SARIF_VERSION.to_string(),
        runs: vec![SarifRun {
            tool: SarifTool {
                driver: build_sarif_driver(),
            },
            results,
        }],
    }
}

// ---------------------------------------------------------------------------
// Verified Patch Bundles (DoS-Bounded, Single-FD Verify -> Apply)
// ---------------------------------------------------------------------------

/// Untrusted-bundle resource limits enforced BEFORE reading or hashing bundle payloads.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleLimits {
    pub max_manifest_bytes: u64,
    pub max_ops: usize,
    pub max_blobs: usize,
    pub max_blob_bytes: u64,
    pub max_total_payload_bytes: u64,
    pub max_path_bytes: usize,
    pub max_path_depth: usize,
}

impl Default for BundleLimits {
    fn default() -> Self {
        Self {
            max_manifest_bytes: 32 * 1024 * 1024,
            max_ops: 500_000,
            max_blobs: 500_000,
            max_blob_bytes: 256 * 1024 * 1024,
            max_total_payload_bytes: 1024 * 1024 * 1024,
            max_path_bytes: 4096,
            max_path_depth: 128,
        }
    }
}

impl BundleLimits {
    /// Derives bundle limits from `PoolConfig` bounds with safe byte defaults.
    pub fn from_pool_config(cfg: &PoolConfig) -> Self {
        Self {
            max_ops: cfg.max_files,
            max_blobs: cfg.max_files,
            max_path_depth: cfg.max_depth,
            ..Self::default()
        }
    }
}

/// Single deterministic operation recorded inside `PatchBundleManifest`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum PatchOp {
    AddRegular {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path_hex: Option<String>,
        mode: u32,
        canonical_mode: String,
        size: u64,
        blake3: String,
    },
    ModifyRegular {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path_hex: Option<String>,
        mode: u32,
        canonical_mode: String,
        size: u64,
        blake3: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        base_kind: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        base_blake3: Option<String>,
    },
    AddSymlink {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path_hex: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target: Option<String>,
        target_hex: String,
        blake3: String,
    },
    ModifySymlink {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path_hex: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target: Option<String>,
        target_hex: String,
        blake3: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        base_kind: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        base_blake3: Option<String>,
    },
    AddDir {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path_hex: Option<String>,
        mode: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        base_kind: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        base_blake3: Option<String>,
    },
    Delete {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path_hex: Option<String>,
        #[serde(default)]
        was_dir: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        base_kind: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        base_blake3: Option<String>,
    },
}

/// Self-contained patch bundle manifest stored in `<bundle_dir>/manifest.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatchBundleManifest {
    pub schema_version: String,
    pub base_merkle_root: String,
    pub fork_merkle_root: String,
    pub include_ephemera: bool,
    pub ops: Vec<PatchOp>,
}

/// Tamper-evident integrity receipt stored in `<bundle_dir>/receipt.json`.
///
/// Note on integrity vs authenticity: an unpinned `receipt.json` proves internal tamper-evident
/// **integrity**, not origin **authenticity** (an attacker with write access to the bundle directory
/// can regenerate both `manifest.json` and `receipt.json`). For authenticity, pin `bundle_blake3`
/// over a trusted channel (`--expect-blake3 <hex>`) or verify a shared-key MAC with
/// `verify_patch_bundle_keyed`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleReceipt {
    pub schema_version: String,
    pub base_merkle_root: String,
    pub fork_merkle_root: String,
    pub op_count: usize,
    pub blob_count: usize,
    pub total_payload_bytes: u64,
    pub manifest_blake3: String,
    pub bundle_blake3: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keyed_mac_blake3: Option<String>,
}

/// Handle to a fully verified patch bundle holding an open `O_DIRECTORY | O_NOFOLLOW` descriptor
/// so `apply_patch_bundle` reads blobs exclusively from the verified directory without path TOCTOU.
#[derive(Debug)]
pub struct VerifiedPatchBundle {
    pub(crate) bundle_fd: OwnedFd,
    pub manifest: PatchBundleManifest,
    pub receipt: BundleReceipt,
}

fn compute_manifest_blake3(manifest_bytes: &[u8]) -> String {
    let mut h = blake3::Hasher::new();
    h.update(b"cow-wt-bundle-manifest-v1\0");
    h.update(manifest_bytes);
    hex_root(h.finalize().as_bytes())
}

fn compute_bundle_blake3(manifest_blake3: &str, blobs: &BTreeMap<String, u64>) -> String {
    let mut h = blake3::Hasher::new();
    h.update(b"cow-wt-bundle-v1\0");
    h.update(manifest_blake3.as_bytes());
    h.update(b"\0");
    h.update(&(blobs.len() as u64).to_le_bytes());
    for (hex, size) in blobs {
        h.update(hex.as_bytes());
        h.update(&size.to_le_bytes());
    }
    hex_root(h.finalize().as_bytes())
}

fn compute_keyed_bundle_mac(key: &[u8; 32], bundle_blake3: &str) -> String {
    let mut h = blake3::Hasher::new_keyed(key);
    h.update(b"cow-wt-bundle-mac-v1\0");
    h.update(bundle_blake3.as_bytes());
    hex_root(h.finalize().as_bytes())
}

fn canonical_entry_kind(kind: &EntryKind) -> &'static str {
    match kind {
        EntryKind::Regular { exec: false } => "regular",
        EntryKind::Regular { exec: true } => "regular_exec",
        EntryKind::Symlink { .. } => "symlink",
        EntryKind::Dir => "dir",
    }
}

fn preimage_fields(birth_entry: Option<&EntryMeta>) -> (Option<String>, Option<String>) {
    match birth_entry {
        Some(bm) => (
            Some(canonical_entry_kind(&bm.kind).to_string()),
            Some(hex_root(&bm.blake3)),
        ),
        None => (None, None),
    }
}

fn validate_op_preimage<'a>(
    base_kind: &'a Option<String>,
    base_blake3: &'a Option<String>,
    rel: &Path,
) -> Result<Option<(&'a str, [u8; 32])>, CowError> {
    match (base_kind.as_deref(), base_blake3.as_deref()) {
        (None, None) => Ok(None),
        (Some(kind), Some(hex)) => {
            if !matches!(kind, "regular" | "regular_exec" | "symlink" | "dir") {
                return Err(CowError::CorruptedMetadata(format!(
                    "invalid patch op base_kind `{kind}` at `{}`",
                    rel.display()
                )));
            }
            if hex.to_ascii_lowercase() != hex {
                return Err(CowError::CorruptedMetadata(format!(
                    "non-canonical uppercase base_blake3 `{hex}` at `{}`",
                    rel.display()
                )));
            }
            let hash = decode_hex_32(hex, "patch op base_blake3")?;
            Ok(Some((kind, hash)))
        }
        _ => Err(CowError::CorruptedMetadata(format!(
            "incomplete patch op pre-image metadata at `{}` (base_kind and base_blake3 must both be present or both omitted)",
            rel.display()
        ))),
    }
}

fn resolve_op_path(
    path: &Option<String>,
    path_hex: &Option<String>,
    limits: &BundleLimits,
) -> Result<PathBuf, CowError> {
    let raw_bytes: Vec<u8> = match (path, path_hex) {
        (Some(s), Some(h)) => {
            let decoded = decode_hex_bytes(h, "patch op path_hex")?;
            if decoded != s.as_bytes() {
                return Err(CowError::CorruptedMetadata(
                    "patch op `path` and `path_hex` disagree".to_string(),
                ));
            }
            decoded
        }
        (Some(s), None) => s.as_bytes().to_vec(),
        (None, Some(h)) => decode_hex_bytes(h, "patch op path_hex")?,
        (None, None) => {
            return Err(CowError::CorruptedMetadata(
                "patch op missing both `path` and `path_hex`".to_string(),
            ));
        }
    };
    if raw_bytes.len() > limits.max_path_bytes {
        return Err(CowError::LimitExceeded(format!(
            "bundle path length {} exceeds max_path_bytes {}",
            raw_bytes.len(),
            limits.max_path_bytes
        )));
    }
    let pb = PathBuf::from(OsString::from_vec(raw_bytes));
    validate_relative_path(&pb)?;
    let depth = pb.components().count();
    if depth > limits.max_path_depth {
        return Err(CowError::LimitExceeded(format!(
            "bundle path depth {depth} exceeds max_path_depth {}",
            limits.max_path_depth
        )));
    }
    Ok(pb)
}

fn resolve_symlink_target(
    rel: &Path,
    target: &Option<String>,
    target_hex: &str,
) -> Result<Vec<u8>, CowError> {
    let decoded = decode_hex_bytes(target_hex, "patch op target_hex")?;
    if let Some(t_utf8) = target {
        if t_utf8.as_bytes() != decoded.as_slice() {
            return Err(CowError::CorruptedMetadata(format!(
                "symlink op `{}` `target` and `target_hex` disagree",
                rel.display()
            )));
        }
    }
    validate_symlink_target(rel, &decoded)?;
    Ok(decoded)
}

/// Verifies an untrusted patch bundle directory via a single held `O_DIRECTORY | O_NOFOLLOW` fd,
/// enforcing `BundleLimits` DoS bounds BEFORE reading or hashing payloads.
pub fn verify_patch_bundle(
    bundle_dir: &Path,
    limits: &BundleLimits,
) -> Result<VerifiedPatchBundle, CowError> {
    verify_patch_bundle_internal(bundle_dir, limits, None)
}

/// Verifies an untrusted patch bundle directory AND validates its keyed BLAKE3 MAC using `key`.
pub fn verify_patch_bundle_keyed(
    bundle_dir: &Path,
    limits: &BundleLimits,
    key: &[u8; 32],
) -> Result<VerifiedPatchBundle, CowError> {
    verify_patch_bundle_internal(bundle_dir, limits, Some(key))
}

fn verify_patch_bundle_internal(
    bundle_dir: &Path,
    limits: &BundleLimits,
    key: Option<&[u8; 32]>,
) -> Result<VerifiedPatchBundle, CowError> {
    // 1. Open `bundle_dir` ONCE with O_DIRECTORY | O_NOFOLLOW (rejects symlinked bundle_dir).
    let bundle_fd = open_dir_root_nofollow(bundle_dir)?;

    // 2. Inspect top-level entries: reject ANY unexpected entry or non-regular/symlink metadata file.
    let top_entries = read_dir_fd_entries(bundle_fd.as_fd(), bundle_dir)?;
    let mut has_manifest = false;
    let mut has_receipt = false;
    let mut has_blobs_dir = false;
    for name in &top_entries {
        let p = bundle_dir.join(name);
        let st = fstatat_nofollow_fd(bundle_fd.as_fd(), name, &p)?;
        if name == OsStr::new("manifest.json") {
            if !st.is_regular() {
                return Err(CowError::ConfinementViolation {
                    path: p,
                    reason: "bundle manifest.json is not a regular file".to_string(),
                });
            }
            has_manifest = true;
        } else if name == OsStr::new("receipt.json") {
            if !st.is_regular() {
                return Err(CowError::ConfinementViolation {
                    path: p,
                    reason: "bundle receipt.json is not a regular file".to_string(),
                });
            }
            has_receipt = true;
        } else if name == OsStr::new("blobs") {
            if !st.is_dir() {
                return Err(CowError::ConfinementViolation {
                    path: p,
                    reason: "bundle `blobs` entry is not a directory".to_string(),
                });
            }
            has_blobs_dir = true;
        } else {
            return Err(CowError::CorruptedMetadata(format!(
                "unexpected top-level entry `{}` in patch bundle",
                name.to_string_lossy()
            )));
        }
    }
    if !has_manifest || !has_receipt {
        return Err(CowError::CorruptedMetadata(
            "patch bundle missing required manifest.json or receipt.json".to_string(),
        ));
    }

    // 3. Bounded reads of manifest.json and receipt.json beneath `bundle_fd`.
    let manifest_bytes = read_bounded_regular_at(
        bundle_fd.as_fd(),
        OsStr::new("manifest.json"),
        &bundle_dir.join("manifest.json"),
        limits.max_manifest_bytes,
    )?;
    let receipt_bytes = read_bounded_regular_at(
        bundle_fd.as_fd(),
        OsStr::new("receipt.json"),
        &bundle_dir.join("receipt.json"),
        limits.max_manifest_bytes.min(1024 * 1024),
    )?;

    let manifest: PatchBundleManifest = serde_json::from_slice(&manifest_bytes)
        .map_err(|e| CowError::CorruptedMetadata(format!("invalid bundle manifest.json: {e}")))?;
    let receipt: BundleReceipt = serde_json::from_slice(&receipt_bytes)
        .map_err(|e| CowError::CorruptedMetadata(format!("invalid bundle receipt.json: {e}")))?;

    if manifest.schema_version != PATCH_BUNDLE_SCHEMA {
        return Err(CowError::CorruptedMetadata(format!(
            "unsupported bundle manifest schema `{}`",
            manifest.schema_version
        )));
    }
    if receipt.schema_version != PATCH_BUNDLE_RECEIPT_SCHEMA {
        return Err(CowError::CorruptedMetadata(format!(
            "unsupported bundle receipt schema `{}`",
            receipt.schema_version
        )));
    }
    if manifest.ops.len() > limits.max_ops {
        return Err(CowError::LimitExceeded(format!(
            "bundle op count {} exceeds max_ops {}",
            manifest.ops.len(),
            limits.max_ops
        )));
    }

    // 4. Verify manifest_blake3 early.
    let actual_manifest_blake3 = compute_manifest_blake3(&manifest_bytes);
    if actual_manifest_blake3 != receipt.manifest_blake3 {
        return Err(CowError::CorruptedMetadata(format!(
            "bundle manifest_blake3 mismatch: receipt=`{}`, actual=`{actual_manifest_blake3}`",
            receipt.manifest_blake3
        )));
    }
    if manifest.base_merkle_root != receipt.base_merkle_root
        || manifest.fork_merkle_root != receipt.fork_merkle_root
        || manifest.ops.len() != receipt.op_count
    {
        return Err(CowError::CorruptedMetadata(
            "bundle receipt metadata disagrees with manifest.json".to_string(),
        ));
    }

    // 5. Validate all ops: unique paths, D/F consistency, symlink chains, and declared blob bounds.
    let mut seen_paths: BTreeSet<PathBuf> = BTreeSet::new();
    let mut non_dir_paths: BTreeSet<PathBuf> = BTreeSet::new();
    let mut dir_needed_paths: BTreeSet<PathBuf> = BTreeSet::new();
    let mut deleted_dir_paths: BTreeSet<PathBuf> = BTreeSet::new();
    let mut symlink_kinds: BTreeMap<PathBuf, EntryKind> = BTreeMap::new();
    let mut expected_blobs: BTreeMap<String, u64> = BTreeMap::new();

    for op in &manifest.ops {
        match op {
            PatchOp::AddRegular {
                path,
                path_hex,
                size,
                blake3,
                ..
            } => {
                let rel = resolve_op_path(path, path_hex, limits)?;
                if !seen_paths.insert(rel.clone()) {
                    return Err(CowError::CorruptedMetadata(format!(
                        "duplicate patch op path `{}`",
                        rel.display()
                    )));
                }
                if *size > limits.max_blob_bytes {
                    return Err(CowError::LimitExceeded(format!(
                        "bundle blob `{}` declared size {} exceeds max_blob_bytes {}",
                        rel.display(),
                        size,
                        limits.max_blob_bytes
                    )));
                }
                let _ = decode_hex_32(blake3, "regular op blake3")?;
                let lower_hex = blake3.to_ascii_lowercase();
                if lower_hex != *blake3 {
                    return Err(CowError::CorruptedMetadata(format!(
                        "non-canonical uppercase blob digest `{blake3}`"
                    )));
                }
                if let Some(&prev_sz) = expected_blobs.get(&lower_hex) {
                    if prev_sz != *size {
                        return Err(CowError::CorruptedMetadata(format!(
                            "conflicting declared sizes for blob `{lower_hex}`"
                        )));
                    }
                } else {
                    expected_blobs.insert(lower_hex, *size);
                }
                non_dir_paths.insert(rel.clone());
                record_ancestors(&rel, &mut dir_needed_paths);
            }
            PatchOp::ModifyRegular {
                path,
                path_hex,
                size,
                blake3,
                base_kind,
                base_blake3,
                ..
            } => {
                let rel = resolve_op_path(path, path_hex, limits)?;
                let _ = validate_op_preimage(base_kind, base_blake3, &rel)?;
                if !seen_paths.insert(rel.clone()) {
                    return Err(CowError::CorruptedMetadata(format!(
                        "duplicate patch op path `{}`",
                        rel.display()
                    )));
                }
                if *size > limits.max_blob_bytes {
                    return Err(CowError::LimitExceeded(format!(
                        "bundle blob `{}` declared size {} exceeds max_blob_bytes {}",
                        rel.display(),
                        size,
                        limits.max_blob_bytes
                    )));
                }
                let _ = decode_hex_32(blake3, "regular op blake3")?;
                let lower_hex = blake3.to_ascii_lowercase();
                if lower_hex != *blake3 {
                    return Err(CowError::CorruptedMetadata(format!(
                        "non-canonical uppercase blob digest `{blake3}`"
                    )));
                }
                if let Some(&prev_sz) = expected_blobs.get(&lower_hex) {
                    if prev_sz != *size {
                        return Err(CowError::CorruptedMetadata(format!(
                            "conflicting declared sizes for blob `{lower_hex}`"
                        )));
                    }
                } else {
                    expected_blobs.insert(lower_hex, *size);
                }
                non_dir_paths.insert(rel.clone());
                record_ancestors(&rel, &mut dir_needed_paths);
            }
            PatchOp::AddSymlink {
                path,
                path_hex,
                target,
                target_hex,
                blake3,
            } => {
                let rel = resolve_op_path(path, path_hex, limits)?;
                if !seen_paths.insert(rel.clone()) {
                    return Err(CowError::CorruptedMetadata(format!(
                        "duplicate patch op path `{}`",
                        rel.display()
                    )));
                }
                let raw_target = resolve_symlink_target(&rel, target, target_hex)?;
                let exp_hash = crate::merkle::manifest::hash_symlink_target(&raw_target);
                let decl_hash = decode_hex_32(blake3, "symlink op blake3")?;
                if exp_hash != decl_hash {
                    return Err(CowError::CorruptedMetadata(format!(
                        "symlink op `{}` blake3 disagrees with target bytes",
                        rel.display()
                    )));
                }
                symlink_kinds.insert(
                    rel.clone(),
                    EntryKind::Symlink {
                        target: BString::from(raw_target),
                    },
                );
                non_dir_paths.insert(rel.clone());
                record_ancestors(&rel, &mut dir_needed_paths);
            }
            PatchOp::ModifySymlink {
                path,
                path_hex,
                target,
                target_hex,
                blake3,
                base_kind,
                base_blake3,
            } => {
                let rel = resolve_op_path(path, path_hex, limits)?;
                let _ = validate_op_preimage(base_kind, base_blake3, &rel)?;
                if !seen_paths.insert(rel.clone()) {
                    return Err(CowError::CorruptedMetadata(format!(
                        "duplicate patch op path `{}`",
                        rel.display()
                    )));
                }
                let raw_target = resolve_symlink_target(&rel, target, target_hex)?;
                let exp_hash = crate::merkle::manifest::hash_symlink_target(&raw_target);
                let decl_hash = decode_hex_32(blake3, "symlink op blake3")?;
                if exp_hash != decl_hash {
                    return Err(CowError::CorruptedMetadata(format!(
                        "symlink op `{}` blake3 disagrees with target bytes",
                        rel.display()
                    )));
                }
                symlink_kinds.insert(
                    rel.clone(),
                    EntryKind::Symlink {
                        target: BString::from(raw_target),
                    },
                );
                non_dir_paths.insert(rel.clone());
                record_ancestors(&rel, &mut dir_needed_paths);
            }
            PatchOp::AddDir {
                path,
                path_hex,
                base_kind,
                base_blake3,
                ..
            } => {
                let rel = resolve_op_path(path, path_hex, limits)?;
                let _ = validate_op_preimage(base_kind, base_blake3, &rel)?;
                if !seen_paths.insert(rel.clone()) {
                    return Err(CowError::CorruptedMetadata(format!(
                        "duplicate patch op path `{}`",
                        rel.display()
                    )));
                }
                dir_needed_paths.insert(rel.clone());
                record_ancestors(&rel, &mut dir_needed_paths);
            }
            PatchOp::Delete {
                path,
                path_hex,
                was_dir,
                base_kind,
                base_blake3,
            } => {
                let rel = resolve_op_path(path, path_hex, limits)?;
                let _ = validate_op_preimage(base_kind, base_blake3, &rel)?;
                if !seen_paths.insert(rel.clone()) {
                    return Err(CowError::CorruptedMetadata(format!(
                        "duplicate patch op path `{}`",
                        rel.display()
                    )));
                }
                if *was_dir {
                    deleted_dir_paths.insert(rel);
                }
            }
        }
    }

    // Reject D/F-inconsistent ops inside the bundle manifest before staging.
    for p in &non_dir_paths {
        if dir_needed_paths.contains(p) {
            return Err(CowError::CorruptedMetadata(format!(
                "D/F-inconsistent bundle ops at `{}` (both non-dir and required directory)",
                p.display()
            )));
        }
    }
    for d in &deleted_dir_paths {
        if dir_needed_paths.contains(d) {
            return Err(CowError::CorruptedMetadata(format!(
                "D/F-inconsistent bundle ops at `{}` (directory deleted while descendants added)",
                d.display()
            )));
        }
    }
    validate_symlink_chains(&symlink_kinds)?;

    if expected_blobs.len() > limits.max_blobs {
        return Err(CowError::LimitExceeded(format!(
            "bundle blob count {} exceeds max_blobs {}",
            expected_blobs.len(),
            limits.max_blobs
        )));
    }
    let mut declared_total_bytes = 0u64;
    for &sz in expected_blobs.values() {
        declared_total_bytes = declared_total_bytes.saturating_add(sz);
        if declared_total_bytes > limits.max_total_payload_bytes {
            return Err(CowError::LimitExceeded(format!(
                "bundle total payload bytes {} exceeds max_total_payload_bytes {}",
                declared_total_bytes, limits.max_total_payload_bytes
            )));
        }
    }

    // 6. Verify `blobs/` directory: reject stray/unreferenced or non-regular entries, check fstat
    //    sizes BEFORE streaming BLAKE3 on every expected blob.
    if has_blobs_dir {
        let blobs_fd = open_dir_at_fd(
            bundle_fd.as_fd(),
            OsStr::new("blobs"),
            &bundle_dir.join("blobs"),
        )?;
        let blob_names = read_dir_fd_entries(blobs_fd.as_fd(), &bundle_dir.join("blobs"))?;
        if blob_names.len() > limits.max_blobs {
            return Err(CowError::LimitExceeded(format!(
                "bundle blobs/ entry count {} exceeds max_blobs {}",
                blob_names.len(),
                limits.max_blobs
            )));
        }
        let mut on_disk_names: BTreeSet<String> = BTreeSet::new();
        for name in &blob_names {
            let bp = bundle_dir.join("blobs").join(name);
            let st = fstatat_nofollow_fd(blobs_fd.as_fd(), name, &bp)?;
            if !st.is_regular() {
                return Err(CowError::ConfinementViolation {
                    path: bp,
                    reason: "non-regular entry inside bundle blobs/".to_string(),
                });
            }
            let Some(name_str) = name.to_str() else {
                return Err(CowError::CorruptedMetadata(
                    "non-UTF-8 blob filename in bundle blobs/".to_string(),
                ));
            };
            if !expected_blobs.contains_key(name_str) {
                return Err(CowError::CorruptedMetadata(format!(
                    "stray unreferenced blob `{name_str}` in bundle blobs/"
                )));
            }
            on_disk_names.insert(name_str.to_string());
        }

        let mut hashed_total = 0u64;
        for (blob_hex, &declared_size) in &expected_blobs {
            if !on_disk_names.contains(blob_hex) {
                return Err(CowError::CorruptedMetadata(format!(
                    "missing referenced blob `blobs/{blob_hex}`"
                )));
            }
            let bp = bundle_dir.join("blobs").join(blob_hex);
            let mut file = open_file_read_at_fd(blobs_fd.as_fd(), OsStr::new(blob_hex), &bp)?;
            let st = fstat_fd(file.as_fd(), &bp)?;
            if st.size > limits.max_blob_bytes {
                return Err(CowError::LimitExceeded(format!(
                    "blob `blobs/{blob_hex}` size {} exceeds max_blob_bytes {}",
                    st.size, limits.max_blob_bytes
                )));
            }
            if st.size != declared_size {
                return Err(CowError::CorruptedMetadata(format!(
                    "blob `blobs/{blob_hex}` size {} disagrees with declared size {declared_size}",
                    st.size
                )));
            }
            hashed_total = hashed_total.saturating_add(st.size);
            if hashed_total > limits.max_total_payload_bytes {
                return Err(CowError::LimitExceeded(format!(
                    "bundle payload bytes {} exceeds max_total_payload_bytes {}",
                    hashed_total, limits.max_total_payload_bytes
                )));
            }
            let mut hasher = blake3::Hasher::new();
            hasher.update(b"file\0");
            let mut buf = [0u8; 64 * 1024];
            let mut read_bytes = 0u64;
            loop {
                let n = file.read(&mut buf).map_err(|e| CowError::io(&bp, e))?;
                if n == 0 {
                    break;
                }
                read_bytes = read_bytes.saturating_add(n as u64);
                if read_bytes > declared_size {
                    return Err(CowError::CorruptedMetadata(format!(
                        "blob `blobs/{blob_hex}` grew beyond declared size {declared_size}"
                    )));
                }
                hasher.update(&buf[..n]);
            }
            if read_bytes != declared_size {
                return Err(CowError::CorruptedMetadata(format!(
                    "blob `blobs/{blob_hex}` truncated ({read_bytes} != {declared_size})"
                )));
            }
            let actual_hex = hex_root(hasher.finalize().as_bytes());
            if actual_hex != *blob_hex {
                return Err(CowError::CorruptedMetadata(format!(
                    "blob `blobs/{blob_hex}` BLAKE3 mismatch (computed `{actual_hex}`)"
                )));
            }
        }
    } else if !expected_blobs.is_empty() {
        return Err(CowError::CorruptedMetadata(
            "patch bundle references blobs but `blobs/` directory is missing".to_string(),
        ));
    }

    // 7. Verify receipt counts, bundle_blake3, and optional keyed BLAKE3 MAC.
    if receipt.blob_count != expected_blobs.len()
        || receipt.total_payload_bytes != declared_total_bytes
    {
        return Err(CowError::CorruptedMetadata(
            "bundle receipt blob_count or total_payload_bytes disagrees with verified blobs"
                .to_string(),
        ));
    }
    let actual_bundle_blake3 = compute_bundle_blake3(&actual_manifest_blake3, &expected_blobs);
    if actual_bundle_blake3 != receipt.bundle_blake3 {
        return Err(CowError::CorruptedMetadata(format!(
            "bundle_blake3 mismatch: receipt=`{}`, actual=`{actual_bundle_blake3}`",
            receipt.bundle_blake3
        )));
    }
    if let Some(mac_key) = key {
        let Some(ref provided_mac) = receipt.keyed_mac_blake3 else {
            return Err(CowError::CorruptedMetadata(
                "keyed verification requested, but receipt.json has no `keyed_mac_blake3`"
                    .to_string(),
            ));
        };
        let expected_mac = compute_keyed_bundle_mac(mac_key, &actual_bundle_blake3);
        if !constant_time_eq(provided_mac.as_bytes(), expected_mac.as_bytes()) {
            return Err(CowError::CorruptedMetadata(
                "bundle keyed BLAKE3 MAC verification failed".to_string(),
            ));
        }
    }

    Ok(VerifiedPatchBundle {
        bundle_fd,
        manifest,
        receipt,
    })
}

fn read_bounded_regular_at(
    dir_fd: std::os::fd::BorrowedFd<'_>,
    name: &OsStr,
    ctx: &Path,
    max_bytes: u64,
) -> Result<Vec<u8>, CowError> {
    let file = open_file_read_at_fd(dir_fd, name, ctx)?;
    let st = fstat_fd(file.as_fd(), ctx)?;
    if st.size > max_bytes {
        return Err(CowError::LimitExceeded(format!(
            "`{}` size {} exceeds limit {max_bytes}",
            ctx.display(),
            st.size
        )));
    }
    let mut out = Vec::with_capacity(st.size as usize);
    let mut limited = file.take(max_bytes.saturating_add(1));
    limited
        .read_to_end(&mut out)
        .map_err(|e| CowError::io(ctx, e))?;
    if (out.len() as u64) > max_bytes {
        return Err(CowError::LimitExceeded(format!(
            "`{}` exceeded limit {max_bytes} while reading",
            ctx.display()
        )));
    }
    Ok(out)
}

fn record_ancestors(rel: &Path, out: &mut BTreeSet<PathBuf>) {
    let mut cur = rel.parent();
    while let Some(anc) = cur {
        if anc.as_os_str().is_empty() {
            break;
        }
        out.insert(anc.to_path_buf());
        cur = anc.parent();
    }
}

/// Validates that `out_dir` does NOT reside at or beneath `workspace_root` (protecting the
/// workspace root, active forks, and `.cow-wt/`) and creates `out_dir` atomically via
/// `mkdirat` + `openat(O_DIRECTORY | O_NOFOLLOW)`.
fn create_safe_out_dir(workspace_root: &Path, out_dir: &Path) -> Result<OwnedFd, CowError> {
    if out_dir.as_os_str().is_empty() {
        return Err(CowError::InvalidPath(out_dir.to_path_buf()));
    }
    let abs_out = if out_dir.is_absolute() {
        out_dir.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| CowError::io(out_dir, e))?
            .join(out_dir)
    };
    let parent = abs_out
        .parent()
        .ok_or_else(|| CowError::InvalidPath(out_dir.to_path_buf()))?;
    let leaf = abs_out
        .file_name()
        .ok_or_else(|| CowError::InvalidPath(out_dir.to_path_buf()))?;

    // Check literal normalized path and canonical existing parent against workspace_root.
    if abs_out == workspace_root || abs_out.starts_with(workspace_root) {
        return Err(CowError::ConfinementViolation {
            path: out_dir.to_path_buf(),
            reason: "refusing to export patch bundle inside workspace root".to_string(),
        });
    }

    // Ensure parent directory exists, then canonicalize parent and re-verify outside workspace_root.
    // Walk existing prefix of `parent` first so we never even create missing directories under `workspace_root`!
    let mut check = parent;
    while !check.exists() {
        match check.parent() {
            Some(p) => check = p,
            None => break,
        }
    }
    if check.exists() {
        let canon_existing = fs::canonicalize(check).map_err(|e| CowError::io(check, e))?;
        let remainder = parent.strip_prefix(check).unwrap_or_else(|_| Path::new(""));
        let projected_parent = normalize_lexical(&canon_existing.join(remainder));
        if projected_parent == workspace_root
            || projected_parent.starts_with(workspace_root)
            || projected_parent.join(leaf) == workspace_root
        {
            return Err(CowError::ConfinementViolation {
                path: out_dir.to_path_buf(),
                reason: "refusing to export patch bundle inside workspace root".to_string(),
            });
        }
    }

    fs::create_dir_all(parent).map_err(|e| CowError::io(parent, e))?;
    let canon_parent = fs::canonicalize(parent).map_err(|e| CowError::io(parent, e))?;
    if canon_parent == workspace_root
        || canon_parent.starts_with(workspace_root)
        || canon_parent.join(leaf) == workspace_root
    {
        return Err(CowError::ConfinementViolation {
            path: out_dir.to_path_buf(),
            reason: "refusing to export patch bundle inside workspace root".to_string(),
        });
    }

    let parent_fd = open_dir_root_nofollow(&canon_parent)?;
    // Atomically create brand-new `out_dir` (`EEXIST` if it already exists) and open with O_NOFOLLOW.
    mkdir_at_fd(parent_fd.as_fd(), leaf, 0o700, out_dir)?;
    let out_fd = open_dir_at_fd(parent_fd.as_fd(), leaf, out_dir)?;
    sync_dir_fd(parent_fd.as_fd(), &canon_parent)?;
    Ok(out_fd)
}

fn normalize_lexical(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in p.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Exports a self-contained, tamper-evident patch bundle from `fork` into `out_dir` under `LOCK_SH`.
pub(crate) fn export_patch_bundle_locked(
    pool: &WorkspacePool,
    lock: &PoolLock,
    fork: &ForkId,
    out_dir: &Path,
    include_ephemera: bool,
    mac_key: Option<&[u8; 32]>,
) -> Result<BundleReceipt, CowError> {
    validate_fork_label(fork.as_str())?;
    let state = pool.read_state_locked(lock)?;
    let rec = state
        .forks
        .get(fork.as_str())
        .ok_or_else(|| CowError::ForkNotFound(fork.0.clone()))?;
    let cur_base = pool.base_manifest()?;

    if pool.probe_strategy() == CowStrategy::HardlinkCow {
        pool.verify_hardlink_inodes_readonly_locked(lock, &state, &cur_base)?;
    }
    pool.enforce_quota_if_bounded_locked(lock, fork)?;

    let birth_base = pool.load_birth_base_pub(&rec.birth_merkle_root)?;
    let (diff, fork_manifest, ext_links) =
        pool.diff_with_manifest_locked(lock, fork, include_ephemera)?;
    if let Some(MergeConflict::HardlinkInPlaceViolation { path, base_ino }) = diff
        .violations
        .iter()
        .find(|v| matches!(v, MergeConflict::HardlinkInPlaceViolation { .. }))
    {
        return Err(CowError::HardlinkInPlaceViolation {
            path: path.clone(),
            base_ino: *base_ino,
        });
    }
    pool.enforce_external_hardlinks_pub(&ext_links, include_ephemera)?;

    // Refuse out_dir under workspace root and create atomically via mkdirat + openat(O_NOFOLLOW).
    let out_fd = create_safe_out_dir(pool.root(), out_dir)?;
    let res = write_bundle_contents(
        pool,
        fork,
        &birth_base,
        &fork_manifest,
        &diff,
        include_ephemera,
        out_fd.as_fd(),
        out_dir,
        mac_key,
    );
    if res.is_err() {
        let _ = crate::backend::remove_tree_safe(out_dir);
    }
    res
}

#[allow(clippy::too_many_arguments)]
fn write_bundle_contents(
    pool: &WorkspacePool,
    fork: &ForkId,
    birth_base: &Manifest,
    fork_manifest: &Manifest,
    diff: &WorkspaceDiff,
    include_ephemera: bool,
    out_fd: std::os::fd::BorrowedFd<'_>,
    out_dir: &Path,
    mac_key: Option<&[u8; 32]>,
) -> Result<BundleReceipt, CowError> {
    let fork_fd = open_fork_root_fd(pool.meta_dir(), fork.as_str())?;
    let blobs_ctx = out_dir.join("blobs");
    mkdir_at_fd(out_fd, OsStr::new("blobs"), 0o700, &blobs_ctx)?;
    let blobs_fd = open_dir_at_fd(out_fd, OsStr::new("blobs"), &blobs_ctx)?;

    let mut op_rows: Vec<(Vec<u8>, PatchOp)> = Vec::new();
    let mut written_blobs: BTreeMap<String, u64> = BTreeMap::new();

    for (rel, meta) in &diff.added {
        let op = build_patch_op(
            fork_fd.as_fd(),
            blobs_fd.as_fd(),
            rel,
            meta,
            true,
            None,
            &mut written_blobs,
        )?;
        op_rows.push((rel.as_os_str().as_bytes().to_vec(), op));
    }
    for (rel, meta) in &diff.modified {
        let op = build_patch_op(
            fork_fd.as_fd(),
            blobs_fd.as_fd(),
            rel,
            meta,
            false,
            birth_base.entries.get(rel),
            &mut written_blobs,
        )?;
        op_rows.push((rel.as_os_str().as_bytes().to_vec(), op));
    }
    for rel in &diff.deleted {
        let (path, path_hex) = encode_canonical_path(rel);
        let birth_entry = birth_base.entries.get(rel);
        let was_dir = matches!(birth_entry.map(|m| &m.kind), Some(EntryKind::Dir));
        let (base_kind, base_blake3) = preimage_fields(birth_entry);
        op_rows.push((
            rel.as_os_str().as_bytes().to_vec(),
            PatchOp::Delete {
                path,
                path_hex,
                was_dir,
                base_kind,
                base_blake3,
            },
        ));
    }
    op_rows.sort_by(|a, b| a.0.cmp(&b.0));
    let ops: Vec<PatchOp> = op_rows.into_iter().map(|(_, op)| op).collect();

    sync_dir_fd(blobs_fd.as_fd(), &blobs_ctx)?;

    let base_hex = hex_root(&birth_base.merkle_root);
    let fork_hex = hex_root(&fork_manifest.merkle_root);
    let manifest = PatchBundleManifest {
        schema_version: PATCH_BUNDLE_SCHEMA.to_string(),
        base_merkle_root: base_hex.clone(),
        fork_merkle_root: fork_hex.clone(),
        include_ephemera,
        ops,
    };
    let manifest_bytes =
        serde_json::to_vec(&manifest).map_err(|e| CowError::CorruptedMetadata(e.to_string()))?;
    let manifest_blake3 = compute_manifest_blake3(&manifest_bytes);
    let bundle_blake3 = compute_bundle_blake3(&manifest_blake3, &written_blobs);
    let keyed_mac_blake3 = mac_key.map(|k| compute_keyed_bundle_mac(k, &bundle_blake3));
    let total_payload_bytes: u64 = written_blobs.values().copied().sum();

    let receipt = BundleReceipt {
        schema_version: PATCH_BUNDLE_RECEIPT_SCHEMA.to_string(),
        base_merkle_root: base_hex,
        fork_merkle_root: fork_hex,
        op_count: manifest.ops.len(),
        blob_count: written_blobs.len(),
        total_payload_bytes,
        manifest_blake3,
        bundle_blake3,
        keyed_mac_blake3,
    };
    let receipt_bytes = serde_json::to_vec_pretty(&receipt)
        .map_err(|e| CowError::CorruptedMetadata(e.to_string()))?;

    let m_ctx = out_dir.join("manifest.json");
    let mut mf =
        open_file_create_new_beneath_fd(out_fd, OsStr::new("manifest.json"), 0o600, &m_ctx)?;
    mf.write_all(&manifest_bytes)
        .map_err(|e| CowError::io(&m_ctx, e))?;
    mf.sync_all().map_err(|e| CowError::io(&m_ctx, e))?;
    drop(mf);

    let r_ctx = out_dir.join("receipt.json");
    let mut rf =
        open_file_create_new_beneath_fd(out_fd, OsStr::new("receipt.json"), 0o600, &r_ctx)?;
    rf.write_all(&receipt_bytes)
        .map_err(|e| CowError::io(&r_ctx, e))?;
    rf.sync_all().map_err(|e| CowError::io(&r_ctx, e))?;
    drop(rf);

    sync_dir_fd(out_fd, out_dir)?;
    Ok(receipt)
}

fn build_patch_op(
    fork_fd: std::os::fd::BorrowedFd<'_>,
    blobs_fd: std::os::fd::BorrowedFd<'_>,
    rel: &Path,
    meta: &EntryMeta,
    is_add: bool,
    birth_entry: Option<&EntryMeta>,
    written_blobs: &mut BTreeMap<String, u64>,
) -> Result<PatchOp, CowError> {
    let (path, path_hex) = encode_canonical_path(rel);
    let (base_kind, base_blake3) = preimage_fields(birth_entry);
    match &meta.kind {
        EntryKind::Regular { .. } => {
            let blob_hex = hex_root(&meta.blake3);
            let actual_size = if let Some(&sz) = written_blobs.get(&blob_hex) {
                sz
            } else {
                let mut src = open_regular_beneath_fd(fork_fd, rel)?;
                let mut dst =
                    open_file_create_new_beneath_fd(blobs_fd, OsStr::new(&blob_hex), 0o600, rel)?;
                let mut hasher = blake3::Hasher::new();
                hasher.update(b"file\0");
                let mut buf = [0u8; 64 * 1024];
                let mut copied = 0u64;
                loop {
                    let n = src.read(&mut buf).map_err(|e| CowError::io(rel, e))?;
                    if n == 0 {
                        break;
                    }
                    copied = copied.saturating_add(n as u64);
                    hasher.update(&buf[..n]);
                    dst.write_all(&buf[..n]).map_err(|e| CowError::io(rel, e))?;
                }
                if *hasher.finalize().as_bytes() != meta.blake3 {
                    return Err(CowError::CorruptedMetadata(format!(
                        "file `{}` changed during patch bundle export",
                        rel.display()
                    )));
                }
                dst.sync_all().map_err(|e| CowError::io(rel, e))?;
                drop(dst);
                written_blobs.insert(blob_hex.clone(), copied);
                copied
            };
            let mode = meta.mode & 0o777;
            let canonical_mode = canonical_git_mode(&meta.kind).to_string();
            if is_add {
                Ok(PatchOp::AddRegular {
                    path,
                    path_hex,
                    mode,
                    canonical_mode,
                    size: actual_size,
                    blake3: blob_hex,
                })
            } else {
                Ok(PatchOp::ModifyRegular {
                    path,
                    path_hex,
                    mode,
                    canonical_mode,
                    size: actual_size,
                    blake3: blob_hex,
                    base_kind,
                    base_blake3,
                })
            }
        }
        EntryKind::Symlink { target } => {
            let bytes = target.as_slice();
            validate_symlink_target(rel, bytes)?;
            let t_utf8 = std::str::from_utf8(bytes).ok().map(str::to_string);
            let t_hex = encode_hex(bytes);
            let h_hex = hex_root(&meta.blake3);
            if is_add {
                Ok(PatchOp::AddSymlink {
                    path,
                    path_hex,
                    target: t_utf8,
                    target_hex: t_hex,
                    blake3: h_hex,
                })
            } else {
                Ok(PatchOp::ModifySymlink {
                    path,
                    path_hex,
                    target: t_utf8,
                    target_hex: t_hex,
                    blake3: h_hex,
                    base_kind,
                    base_blake3,
                })
            }
        }
        EntryKind::Dir => Ok(PatchOp::AddDir {
            path,
            path_hex,
            mode: meta.mode & 0o777,
            base_kind,
            base_blake3,
        }),
    }
}

/// Atomically verifies ONCE and applies a patch bundle via the held `bundle_fd` under `LOCK_EX`
/// (`StageSource::BundleFd`), reusing the 5-phase invertible WAL & rollback engine.
#[allow(clippy::too_many_arguments)]
pub(crate) fn apply_patch_bundle_locked(
    pool: &WorkspacePool,
    lock: &PoolLock,
    bundle_dir: &Path,
    expected_bundle_blake3: Option<&str>,
    mac_key: Option<&[u8; 32]>,
    strict_base: bool,
    fault: FaultMode,
) -> Result<MergeReceipt, MergeError> {
    let mut state = pool.read_state_locked(lock)?;
    let mut base = pool.base_manifest()?;
    if pool.probe_strategy() == CowStrategy::HardlinkCow {
        if let Err(CowError::HardlinkInPlaceViolation { path, base_ino }) =
            pool.verify_hardlink_inodes_locked(lock, &mut state, &base)
        {
            return Err(MergeError::Conflicts(vec![
                MergeConflict::HardlinkInPlaceViolation { path, base_ino },
            ]));
        }
    }

    let limits = BundleLimits::from_pool_config(pool.config());
    let verified = match mac_key {
        Some(k) => verify_patch_bundle_keyed(bundle_dir, &limits, k)?,
        None => verify_patch_bundle(bundle_dir, &limits)?,
    };

    if let Some(exp) = expected_bundle_blake3 {
        if !constant_time_eq(verified.receipt.bundle_blake3.as_bytes(), exp.as_bytes()) {
            return Err(MergeError::Backend(CowError::CorruptedMetadata(format!(
                "bundle_blake3 mismatch: expected `{exp}`, observed `{}`",
                verified.receipt.bundle_blake3
            ))));
        }
    }

    let cur_base_hex = hex_root(&base.merkle_root);
    let base_drifted = cur_base_hex != verified.manifest.base_merkle_root;
    if strict_base && base_drifted {
        return Err(MergeError::Backend(CowError::CorruptedMetadata(format!(
            "strict-base mismatch: pool base is `{cur_base_hex}`, bundle requires `{}`",
            verified.manifest.base_merkle_root
        ))));
    }

    // Build `WorkspaceDiff` directly from the already-verified in-memory `manifest` (zero re-parse),
    // enforcing 3-way per-op pre-image conflict checks against `base` so stale bundles never clobber
    // later merged work even when `--strict-base` is not set.
    let bundle_fid = ForkId("patch-bundle".into());
    let mut diff = WorkspaceDiff::default();
    let mut stale_conflicts: Vec<MergeConflict> = Vec::new();
    for op in &verified.manifest.ops {
        match op {
            PatchOp::AddRegular {
                path,
                path_hex,
                mode,
                canonical_mode,
                size,
                blake3,
            } => {
                let rel = resolve_op_path(path, path_hex, &limits)?;
                let hash = decode_hex_32(blake3, "apply regular blake3")?;
                let exec = canonical_mode == "100755" || (*mode & 0o111) != 0;
                let entry_meta = EntryMeta {
                    kind: EntryKind::Regular { exec },
                    size: *size,
                    mtime_ns: 0,
                    ctime_ns: 0,
                    dev: 0,
                    ino: 0,
                    mode: if *mode != 0 {
                        *mode & 0o777
                    } else if exec {
                        0o755
                    } else {
                        0o644
                    },
                    blake3: hash,
                };
                match base.entries.get(&rel) {
                    None => {
                        diff.added.insert(rel, entry_meta);
                    }
                    Some(cur) if cur.kind == entry_meta.kind && cur.blake3 == entry_meta.blake3 => {
                    }
                    Some(cur) => {
                        stale_conflicts.push(MergeConflict::AddAddDivergent {
                            path: rel,
                            forks: vec![
                                (ForkId("current-base".into()), cur.blake3),
                                (bundle_fid.clone(), entry_meta.blake3),
                            ],
                        });
                    }
                }
            }
            PatchOp::ModifyRegular {
                path,
                path_hex,
                mode,
                canonical_mode,
                size,
                blake3,
                base_kind,
                base_blake3,
            } => {
                let rel = resolve_op_path(path, path_hex, &limits)?;
                let pre = validate_op_preimage(base_kind, base_blake3, &rel)?;
                let hash = decode_hex_32(blake3, "apply regular blake3")?;
                let exec = canonical_mode == "100755" || (*mode & 0o111) != 0;
                let entry_meta = EntryMeta {
                    kind: EntryKind::Regular { exec },
                    size: *size,
                    mtime_ns: 0,
                    ctime_ns: 0,
                    dev: 0,
                    ino: 0,
                    mode: if *mode != 0 {
                        *mode & 0o777
                    } else if exec {
                        0o755
                    } else {
                        0o644
                    },
                    blake3: hash,
                };
                match (pre, base.entries.get(&rel)) {
                    (Some((pre_kind, pre_hash)), Some(cur))
                        if canonical_entry_kind(&cur.kind) == pre_kind
                            && cur.blake3 == pre_hash =>
                    {
                        diff.modified.insert(rel, entry_meta);
                    }
                    (Some(_), Some(cur))
                        if cur.kind == entry_meta.kind && cur.blake3 == entry_meta.blake3 => {}
                    (Some((_, pre_hash)), Some(cur)) => {
                        stale_conflicts.push(MergeConflict::ModifyModify {
                            path: rel,
                            base: Some(pre_hash),
                            ours: cur.blake3,
                            theirs: entry_meta.blake3,
                        });
                    }
                    (Some(_), None) => {
                        stale_conflicts.push(MergeConflict::ModifyDelete {
                            path: rel,
                            modified_by: bundle_fid.clone(),
                            deleted_by: ForkId("current-base".into()),
                        });
                    }
                    (None, Some(_)) if !base_drifted => {
                        diff.modified.insert(rel, entry_meta);
                    }
                    (None, None) if !base_drifted => {
                        diff.added.insert(rel, entry_meta);
                    }
                    (None, _) => {
                        return Err(MergeError::Backend(CowError::CorruptedMetadata(format!(
                            "patch bundle op at `{}` lacks base pre-image required to safely apply onto drifted workspace base",
                            rel.display()
                        ))));
                    }
                }
            }
            PatchOp::AddSymlink {
                path,
                path_hex,
                target,
                target_hex,
                blake3,
            } => {
                let rel = resolve_op_path(path, path_hex, &limits)?;
                let raw_target = resolve_symlink_target(&rel, target, target_hex)?;
                let hash = decode_hex_32(blake3, "apply symlink blake3")?;
                let entry_meta = EntryMeta {
                    kind: EntryKind::Symlink {
                        target: BString::from(raw_target),
                    },
                    size: 0,
                    mtime_ns: 0,
                    ctime_ns: 0,
                    dev: 0,
                    ino: 0,
                    mode: 0o777,
                    blake3: hash,
                };
                match base.entries.get(&rel) {
                    None => {
                        diff.added.insert(rel, entry_meta);
                    }
                    Some(cur) if cur.kind == entry_meta.kind && cur.blake3 == entry_meta.blake3 => {
                    }
                    Some(cur) => {
                        stale_conflicts.push(MergeConflict::AddAddDivergent {
                            path: rel,
                            forks: vec![
                                (ForkId("current-base".into()), cur.blake3),
                                (bundle_fid.clone(), entry_meta.blake3),
                            ],
                        });
                    }
                }
            }
            PatchOp::ModifySymlink {
                path,
                path_hex,
                target,
                target_hex,
                blake3,
                base_kind,
                base_blake3,
            } => {
                let rel = resolve_op_path(path, path_hex, &limits)?;
                let pre = validate_op_preimage(base_kind, base_blake3, &rel)?;
                let raw_target = resolve_symlink_target(&rel, target, target_hex)?;
                let hash = decode_hex_32(blake3, "apply symlink blake3")?;
                let entry_meta = EntryMeta {
                    kind: EntryKind::Symlink {
                        target: BString::from(raw_target),
                    },
                    size: 0,
                    mtime_ns: 0,
                    ctime_ns: 0,
                    dev: 0,
                    ino: 0,
                    mode: 0o777,
                    blake3: hash,
                };
                match (pre, base.entries.get(&rel)) {
                    (Some((pre_kind, pre_hash)), Some(cur))
                        if canonical_entry_kind(&cur.kind) == pre_kind
                            && cur.blake3 == pre_hash =>
                    {
                        diff.modified.insert(rel, entry_meta);
                    }
                    (Some(_), Some(cur))
                        if cur.kind == entry_meta.kind && cur.blake3 == entry_meta.blake3 => {}
                    (Some((_, pre_hash)), Some(cur)) => {
                        stale_conflicts.push(MergeConflict::ModifyModify {
                            path: rel,
                            base: Some(pre_hash),
                            ours: cur.blake3,
                            theirs: entry_meta.blake3,
                        });
                    }
                    (Some(_), None) => {
                        stale_conflicts.push(MergeConflict::ModifyDelete {
                            path: rel,
                            modified_by: bundle_fid.clone(),
                            deleted_by: ForkId("current-base".into()),
                        });
                    }
                    (None, Some(_)) if !base_drifted => {
                        diff.modified.insert(rel, entry_meta);
                    }
                    (None, None) if !base_drifted => {
                        diff.added.insert(rel, entry_meta);
                    }
                    (None, _) => {
                        return Err(MergeError::Backend(CowError::CorruptedMetadata(format!(
                            "patch bundle op at `{}` lacks base pre-image required to safely apply onto drifted workspace base",
                            rel.display()
                        ))));
                    }
                }
            }
            PatchOp::AddDir {
                path,
                path_hex,
                mode,
                base_kind,
                base_blake3,
            } => {
                let rel = resolve_op_path(path, path_hex, &limits)?;
                let pre = validate_op_preimage(base_kind, base_blake3, &rel)?;
                let entry_meta = EntryMeta {
                    kind: EntryKind::Dir,
                    size: 0,
                    mtime_ns: 0,
                    ctime_ns: 0,
                    dev: 0,
                    ino: 0,
                    mode: if *mode != 0 { *mode & 0o777 } else { 0o755 },
                    blake3: hash_dir(),
                };
                match (pre, base.entries.get(&rel)) {
                    (None, None) => {
                        diff.added.insert(rel, entry_meta);
                    }
                    (None, Some(cur)) if matches!(cur.kind, EntryKind::Dir) => {}
                    (None, Some(cur)) => {
                        stale_conflicts.push(MergeConflict::AddAddDivergent {
                            path: rel,
                            forks: vec![
                                (ForkId("current-base".into()), cur.blake3),
                                (bundle_fid.clone(), entry_meta.blake3),
                            ],
                        });
                    }
                    (Some((pre_kind, pre_hash)), Some(cur))
                        if canonical_entry_kind(&cur.kind) == pre_kind
                            && cur.blake3 == pre_hash =>
                    {
                        diff.modified.insert(rel, entry_meta);
                    }
                    (Some(_), Some(cur)) if matches!(cur.kind, EntryKind::Dir) => {}
                    (Some((_, pre_hash)), Some(cur)) => {
                        stale_conflicts.push(MergeConflict::ModifyModify {
                            path: rel,
                            base: Some(pre_hash),
                            ours: cur.blake3,
                            theirs: entry_meta.blake3,
                        });
                    }
                    (Some(_), None) => {
                        stale_conflicts.push(MergeConflict::ModifyDelete {
                            path: rel,
                            modified_by: bundle_fid.clone(),
                            deleted_by: ForkId("current-base".into()),
                        });
                    }
                }
            }
            PatchOp::Delete {
                path,
                path_hex,
                base_kind,
                base_blake3,
                ..
            } => {
                let rel = resolve_op_path(path, path_hex, &limits)?;
                let pre = validate_op_preimage(base_kind, base_blake3, &rel)?;
                match (pre, base.entries.get(&rel)) {
                    (Some(_), None) => {}
                    (Some((pre_kind, pre_hash)), Some(cur))
                        if canonical_entry_kind(&cur.kind) == pre_kind
                            && cur.blake3 == pre_hash =>
                    {
                        diff.deleted.insert(rel);
                    }
                    (Some(_), Some(_)) => {
                        stale_conflicts.push(MergeConflict::ModifyDelete {
                            path: rel,
                            modified_by: ForkId("current-base".into()),
                            deleted_by: bundle_fid.clone(),
                        });
                    }
                    (None, _) if !base_drifted => {
                        diff.deleted.insert(rel);
                    }
                    (None, _) => {
                        return Err(MergeError::Backend(CowError::CorruptedMetadata(format!(
                            "patch bundle delete at `{}` lacks base pre-image required to safely apply onto drifted workspace base",
                            rel.display()
                        ))));
                    }
                }
            }
        }
    }

    if !stale_conflicts.is_empty() {
        return Err(MergeError::Conflicts(stale_conflicts));
    }

    let plan = solve_nway(&base, &[(bundle_fid.clone(), diff)]).map_err(MergeError::Conflicts)?;
    validate_projected_symlinks(&base, &plan)?;
    let root_conflicts = verify_root_matches_base(pool.root(), &base, &plan)?;
    if !root_conflicts.is_empty() {
        return Err(MergeError::Conflicts(root_conflicts));
    }

    let old_base_snapshot = base.clone();
    let tx_id = format!("tx-bundle-{}-{}", std::process::id(), crate::sys::now_ns());
    let outcome = execute_atomic_plan_with_source(
        pool.root(),
        pool.meta_dir(),
        &tx_id,
        &plan,
        StageSource::BundleFd(verified.bundle_fd.as_fd()),
        fault,
    )?;

    pool.finish_committed_plan_locked(
        lock,
        &mut state,
        &old_base_snapshot,
        &plan,
        &mut base,
        &outcome.tx_dir,
    )?;

    Ok(MergeReceipt {
        tx_id,
        forks_merged: vec![bundle_fid],
        files_upserted: outcome.files_upserted,
        files_deleted: outcome.files_deleted,
        dirs_created: outcome.dirs_created,
        dirs_deleted: outcome.dirs_deleted,
        new_merkle_root: base.merkle_root,
    })
}
