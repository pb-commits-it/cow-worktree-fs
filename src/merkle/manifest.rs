use crate::confinement::{
    fstat_fd, fstatat_nofollow_fd, open_dir_at_fd, open_dir_root_nofollow, open_regular_beneath,
    open_regular_beneath_fd, read_dir_fd_entries, readlinkat_fd, validate_symlink_chains,
    validate_symlink_target, EntryStat,
};
use crate::error::{CowError, SpecialFilePolicy};
use crate::sys::{classify_special_mode, RACY_MTIME_MARGIN_NS};
use crate::{CowStrategy, EntryKind, EntryMeta};
use bstr::BString;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Read;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

/// Reserved workspace metadata directory excluded from manifests and forks.
pub const META_DIR_NAME: &str = ".cow-wt";

/// Complete Merkle manifest of a workspace or fork snapshot.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    pub entries: BTreeMap<PathBuf, EntryMeta>,
    pub merkle_root: [u8; 32],
}

/// Non-base regular file inside a fork whose inode link count exceeds its in-fork links.
///
/// External hardlinks indicate links to files outside the fork (such as `.cow-wt/state.json`,
/// sibling forks, or package-manager global stores). Ephemera paths are filtered before merge,
/// checkpoint, or export enforcement according to `ExternalHardlinkPolicy`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalHardlinkFinding {
    pub path: PathBuf,
    pub dev: u64,
    pub ino: u64,
    pub nlink: u64,
    pub in_fork_links: u64,
}

/// Configuration for scanning a directory tree into a stat-cached `Manifest`.
pub struct ScanConfig<'a> {
    pub previous: Option<&'a Manifest>,
    pub strategy: CowStrategy,
    pub fork_start_floor_ns: Option<i128>,
    pub fork_end_ctime_ns: Option<i128>,
    pub max_files: usize,
    pub max_depth: usize,
    pub special_file_policy: SpecialFilePolicy,
    /// When `true`, reject any entry whose `st_dev` differs from the scanned root's `st_dev`.
    pub enforce_same_mount: bool,
    /// Additional known birth-base `(dev, ino)` pairs (e.g. retired base inodes) that must not
    /// be classified as external hardlinks under `HardlinkCow`.
    pub extra_known_base_inodes: Option<&'a BTreeSet<(u64, u64)>>,
    /// When `true`, tolerate concurrent `ENOENT` on fleeting files (e.g. atomic temp+rename)
    /// during live self-checkpoint scans.
    pub skip_vanished_entries: bool,
}

impl Default for ScanConfig<'_> {
    fn default() -> Self {
        Self {
            previous: None,
            strategy: CowStrategy::HardlinkCow,
            fork_start_floor_ns: None,
            fork_end_ctime_ns: None,
            max_files: 500_000,
            max_depth: 128,
            special_file_policy: SpecialFilePolicy::Reject,
            enforce_same_mount: false,
            extra_known_base_inodes: None,
            skip_vanished_entries: false,
        }
    }
}

/// Result of a manifest scan including stat-cache hit accounting and external-hardlink findings.
#[derive(Clone, Debug)]
pub struct ScanOutput {
    pub manifest: Manifest,
    pub files_scanned: usize,
    pub files_rehashed: usize,
    pub cache_hits: usize,
    pub writable_regulars: BTreeSet<PathBuf>,
    pub external_hardlinks: Vec<ExternalHardlinkFinding>,
}

struct PendingEntry {
    rel: PathBuf,
    kind: EntryKind,
    size: u64,
    mtime_ns: i128,
    ctime_ns: i128,
    dev: u64,
    ino: u64,
    nlink: u64,
    mode: u32,
}

/// Computes a domain-separated BLAKE3 digest for a confined regular file beneath `root_fd`.
pub fn hash_regular_file_beneath_fd(
    root_fd: BorrowedFd<'_>,
    rel: &Path,
) -> Result<[u8; 32], CowError> {
    let mut file = open_regular_beneath_fd(root_fd, rel)?;
    hash_open_regular_file(&mut file, rel)
}

/// Opens a confined regular file beneath `root_fd`, hashes its exact bytes, and returns its
/// `fstat(2)` metadata from that same file descriptor so `(dev, ino, mode, size, blake3)` can
/// never tear across a concurrent atomic rename.
fn hash_and_stat_regular_file_beneath_fd(
    root_fd: BorrowedFd<'_>,
    rel: &Path,
) -> Result<([u8; 32], EntryStat, u64), CowError> {
    let mut file = open_regular_beneath_fd(root_fd, rel)?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"file\0");
    let mut buf = [0u8; 64 * 1024];
    let mut copied = 0u64;
    loop {
        let n = file.read(&mut buf).map_err(|e| CowError::io(rel, e))?;
        if n == 0 {
            break;
        }
        copied = copied.saturating_add(n as u64);
        hasher.update(&buf[..n]);
    }
    let stat = fstat_fd(file.as_fd(), rel)?;
    Ok((*hasher.finalize().as_bytes(), stat, copied))
}

/// Computes a domain-separated BLAKE3 digest for a confined regular file beneath `root`.
pub fn hash_regular_file_beneath(root: &Path, rel: &Path) -> Result<[u8; 32], CowError> {
    let mut file = open_regular_beneath(root, rel)?;
    hash_open_regular_file(&mut file, rel)
}

pub(crate) fn hash_open_regular_file<R: Read>(
    reader: &mut R,
    ctx: &Path,
) -> Result<[u8; 32], CowError> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"file\0");
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf).map_err(|e| CowError::io(ctx, e))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(*hasher.finalize().as_bytes())
}

/// Computes a domain-separated BLAKE3 digest for a symbolic link target.
pub fn hash_symlink_target(target: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"symlink\0");
    hasher.update(target);
    *hasher.finalize().as_bytes()
}

/// Computes a domain-separated BLAKE3 digest for a directory entry.
pub fn hash_dir() -> [u8; 32] {
    *blake3::hash(b"dir\0").as_bytes()
}

/// Computes the deterministic Merkle root over all sorted manifest entries.
pub fn compute_merkle_root(entries: &BTreeMap<PathBuf, EntryMeta>) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"cow-wt-merkle-v1\0");
    for (rel, meta) in entries {
        let rel_bytes = rel.as_os_str().as_bytes();
        hasher.update(&(rel_bytes.len() as u64).to_le_bytes());
        hasher.update(rel_bytes);
        match &meta.kind {
            EntryKind::Regular { exec } => {
                hasher.update(&[1u8, u8::from(*exec)]);
            }
            EntryKind::Symlink { target } => {
                hasher.update(&[2u8]);
                hasher.update(&(target.len() as u64).to_le_bytes());
                hasher.update(target.as_slice());
            }
            EntryKind::Dir => {
                hasher.update(&[3u8]);
            }
        }
        hasher.update(&meta.blake3);
    }
    *hasher.finalize().as_bytes()
}

struct ScannedRow {
    rel: PathBuf,
    meta: EntryMeta,
    nlink: u64,
    rehashed: bool,
    cache_hit: bool,
    writable: bool,
}

impl Manifest {
    /// Scans `root` recursively via held directory descriptors into a stat-cached `Manifest`.
    pub fn scan(root: &Path, cfg: &ScanConfig<'_>) -> Result<ScanOutput, CowError> {
        let root_fd = open_dir_root_nofollow(root)?;
        Self::scan_fd(root_fd.as_fd(), root, cfg)
    }

    /// Scans an already-opened directory root descriptor into a stat-cached `Manifest`.
    pub fn scan_fd(
        root_fd: BorrowedFd<'_>,
        ctx: &Path,
        cfg: &ScanConfig<'_>,
    ) -> Result<ScanOutput, CowError> {
        let root_stat = fstat_fd(root_fd, ctx)?;
        let mut pending = Vec::new();
        collect_entries_fd(root_fd, Path::new(""), root_stat.dev, 0, cfg, &mut pending)?;

        let racy_floor = cfg
            .fork_start_floor_ns
            .map(|t| t.saturating_sub(RACY_MTIME_MARGIN_NS));

        let computed: Result<Vec<Option<ScannedRow>>, CowError> = pending
            .into_par_iter()
            .map(|item| {
                let is_regular = matches!(item.kind, EntryKind::Regular { .. });
                let (meta, nlink, rehashed, cache_hit, writable) = match &item.kind {
                    EntryKind::Dir => (
                        EntryMeta {
                            kind: EntryKind::Dir,
                            size: item.size,
                            mtime_ns: item.mtime_ns,
                            ctime_ns: item.ctime_ns,
                            dev: item.dev,
                            ino: item.ino,
                            mode: item.mode & 0o777,
                            blake3: hash_dir(),
                        },
                        item.nlink,
                        false,
                        false,
                        false,
                    ),
                    EntryKind::Symlink { target } => (
                        EntryMeta {
                            kind: EntryKind::Symlink {
                                target: target.clone(),
                            },
                            size: item.size,
                            mtime_ns: item.mtime_ns,
                            ctime_ns: item.ctime_ns,
                            dev: item.dev,
                            ino: item.ino,
                            mode: item.mode & 0o777,
                            blake3: hash_symlink_target(target.as_slice()),
                        },
                        item.nlink,
                        false,
                        false,
                        false,
                    ),
                    EntryKind::Regular { .. } => {
                        let cached_hash = cfg
                            .previous
                            .and_then(|m| m.entries.get(&item.rel))
                            .filter(|prev| {
                                can_use_stat_cache(
                                    prev,
                                    &item,
                                    cfg.strategy,
                                    racy_floor,
                                    cfg.fork_end_ctime_ns,
                                )
                            })
                            .map(|prev| prev.blake3);

                        if let Some(hash) = cached_hash {
                            (
                                EntryMeta {
                                    kind: item.kind,
                                    size: item.size,
                                    mtime_ns: item.mtime_ns,
                                    ctime_ns: item.ctime_ns,
                                    dev: item.dev,
                                    ino: item.ino,
                                    mode: item.mode & 0o777,
                                    blake3: hash,
                                },
                                item.nlink,
                                false,
                                true,
                                (item.mode & 0o222) != 0,
                            )
                        } else {
                            let (hash, stat, copied) =
                                match hash_and_stat_regular_file_beneath_fd(root_fd, &item.rel) {
                                    Ok(v) => v,
                                    Err(CowError::Io { source, .. })
                                        if cfg.skip_vanished_entries
                                            && source.kind() == std::io::ErrorKind::NotFound =>
                                    {
                                        return Ok(None);
                                    }
                                    Err(e) => return Err(e),
                                };
                            if cfg.enforce_same_mount && stat.dev != root_stat.dev {
                                return Err(CowError::ConfinementViolation {
                                    path: item.rel,
                                    reason: format!(
                                        "submount boundary crossing inside fork (dev {} != root dev {})",
                                        stat.dev, root_stat.dev
                                    ),
                                });
                            }
                            (
                                EntryMeta {
                                    kind: EntryKind::Regular {
                                        exec: stat.is_exec(),
                                    },
                                    size: copied,
                                    mtime_ns: stat.mtime_ns,
                                    ctime_ns: stat.ctime_ns,
                                    dev: stat.dev,
                                    ino: stat.ino,
                                    mode: stat.mode & 0o777,
                                    blake3: hash,
                                },
                                stat.nlink,
                                true,
                                false,
                                stat.is_writable(),
                            )
                        }
                    }
                };
                Ok(Some(ScannedRow {
                    rel: item.rel,
                    meta,
                    nlink,
                    rehashed: is_regular && rehashed,
                    cache_hit: is_regular && cache_hit,
                    writable,
                }))
            })
            .collect();

        let rows: Vec<ScannedRow> = computed?.into_iter().flatten().collect();

        // Count in-fork regular links per (dev, ino) from the final post-hash metadata so
        // external-hardlink classification stays consistent with concurrent atomic renames.
        let mut in_tree_counts: HashMap<(u64, u64), u64> = HashMap::new();
        for row in &rows {
            if matches!(row.meta.kind, EntryKind::Regular { .. }) {
                *in_tree_counts
                    .entry((row.meta.dev, row.meta.ino))
                    .or_insert(0) += 1;
            }
        }

        let mut known_base_dev_ino: BTreeSet<(u64, u64)> = BTreeSet::new();
        let mut known_base_legacy_ino: BTreeSet<u64> = BTreeSet::new();
        if cfg.strategy == CowStrategy::HardlinkCow {
            if let Some(prev) = cfg.previous {
                for meta in prev.entries.values() {
                    if matches!(meta.kind, EntryKind::Regular { .. }) {
                        if meta.dev != 0 {
                            known_base_dev_ino.insert((meta.dev, meta.ino));
                        } else {
                            known_base_legacy_ino.insert(meta.ino);
                        }
                    }
                }
            }
            if let Some(extra) = cfg.extra_known_base_inodes {
                for &pair in extra {
                    if pair.0 != 0 {
                        known_base_dev_ino.insert(pair);
                    } else {
                        known_base_legacy_ino.insert(pair.1);
                    }
                }
            }
        }

        let mut external_hardlinks = Vec::new();
        let mut entries = BTreeMap::new();
        let mut files_scanned = 0usize;
        let mut files_rehashed = 0usize;
        let mut cache_hits = 0usize;
        let mut writable_regulars = BTreeSet::new();
        for row in rows {
            if matches!(row.meta.kind, EntryKind::Regular { .. }) {
                files_scanned += 1;
                let in_fork_links = in_tree_counts
                    .get(&(row.meta.dev, row.meta.ino))
                    .copied()
                    .unwrap_or(1);
                if row.nlink > in_fork_links {
                    let is_known_base = known_base_dev_ino.contains(&(row.meta.dev, row.meta.ino))
                        || known_base_legacy_ino.contains(&row.meta.ino);
                    if !is_known_base {
                        external_hardlinks.push(ExternalHardlinkFinding {
                            path: row.rel.clone(),
                            dev: row.meta.dev,
                            ino: row.meta.ino,
                            nlink: row.nlink,
                            in_fork_links,
                        });
                    }
                }
            }
            if row.rehashed {
                files_rehashed += 1;
            }
            if row.cache_hit {
                cache_hits += 1;
            }
            if row.writable {
                writable_regulars.insert(row.rel.clone());
            }
            entries.insert(row.rel, row.meta);
        }
        external_hardlinks.sort_by(|a, b| a.path.cmp(&b.path));
        let kind_map: BTreeMap<PathBuf, EntryKind> = entries
            .iter()
            .map(|(p, m)| (p.clone(), m.kind.clone()))
            .collect();
        validate_symlink_chains(&kind_map)?;
        let merkle_root = compute_merkle_root(&entries);
        Ok(ScanOutput {
            manifest: Manifest {
                entries,
                merkle_root,
            },
            files_scanned,
            files_rehashed,
            cache_hits,
            writable_regulars,
            external_hardlinks,
        })
    }
}

fn can_use_stat_cache(
    prev: &EntryMeta,
    cur: &PendingEntry,
    strategy: CowStrategy,
    racy_floor_ns: Option<i128>,
    fork_end_ctime_ns: Option<i128>,
) -> bool {
    if prev.kind != cur.kind || prev.size != cur.size || prev.mtime_ns != cur.mtime_ns {
        return false;
    }
    if prev.dev != 0 && prev.dev != cur.dev {
        return false;
    }
    if let Some(floor) = racy_floor_ns {
        if cur.mtime_ns >= floor {
            return false;
        }
    }
    match strategy {
        CowStrategy::HardlinkCow => {
            if cur.ino != prev.ino || (cur.mode & 0o222) != 0 {
                return false;
            }
            match fork_end_ctime_ns {
                Some(end_ctime) => cur.ctime_ns <= end_ctime,
                None => cur.ctime_ns == prev.ctime_ns,
            }
        }
        CowStrategy::ApfsClonefile | CowStrategy::LinuxFiclone => match fork_end_ctime_ns {
            Some(end_ctime) => cur.ctime_ns <= end_ctime,
            None => cur.ctime_ns == prev.ctime_ns,
        },
    }
}

fn collect_entries_fd(
    dir_fd: BorrowedFd<'_>,
    rel_dir: &Path,
    root_dev: u64,
    depth: usize,
    cfg: &ScanConfig<'_>,
    out: &mut Vec<PendingEntry>,
) -> Result<(), CowError> {
    if depth > cfg.max_depth {
        return Err(CowError::LimitExceeded(format!(
            "directory nesting depth exceeded {}",
            cfg.max_depth
        )));
    }
    let names = match read_dir_fd_entries(dir_fd, rel_dir) {
        Ok(n) => n,
        Err(CowError::Io { source, .. })
            if cfg.skip_vanished_entries && source.kind() == std::io::ErrorKind::NotFound =>
        {
            return Ok(());
        }
        Err(e) => return Err(e),
    };
    for name in names {
        if depth == 0 && name == META_DIR_NAME {
            continue;
        }
        if out.len() >= cfg.max_files {
            return Err(CowError::LimitExceeded(format!(
                "file count exceeded {}",
                cfg.max_files
            )));
        }
        let rel = if rel_dir.as_os_str().is_empty() {
            PathBuf::from(&name)
        } else {
            rel_dir.join(&name)
        };
        let stat = match fstatat_nofollow_fd(dir_fd, &name, &rel) {
            Ok(s) => s,
            Err(CowError::Io { source, .. })
                if cfg.skip_vanished_entries && source.kind() == std::io::ErrorKind::NotFound =>
            {
                continue;
            }
            Err(e) => return Err(e),
        };
        if cfg.enforce_same_mount && stat.dev != root_dev {
            return Err(CowError::ConfinementViolation {
                path: rel,
                reason: format!(
                    "submount boundary crossing inside fork (dev {} != root dev {})",
                    stat.dev, root_dev
                ),
            });
        }
        if stat.is_dir() {
            let child_fd = match open_dir_at_fd(dir_fd, &name, &rel) {
                Ok(fd) => fd,
                Err(CowError::Io { source, .. })
                    if cfg.skip_vanished_entries
                        && source.kind() == std::io::ErrorKind::NotFound =>
                {
                    continue;
                }
                Err(e) => return Err(e),
            };
            let child_stat = fstat_fd(child_fd.as_fd(), &rel)?;
            if cfg.enforce_same_mount && child_stat.dev != root_dev {
                return Err(CowError::ConfinementViolation {
                    path: rel,
                    reason: format!(
                        "submount boundary crossing inside fork (dev {} != root dev {})",
                        child_stat.dev, root_dev
                    ),
                });
            }
            out.push(PendingEntry {
                rel: rel.clone(),
                kind: EntryKind::Dir,
                size: 0,
                mtime_ns: child_stat.mtime_ns,
                ctime_ns: child_stat.ctime_ns,
                dev: child_stat.dev,
                ino: child_stat.ino,
                nlink: child_stat.nlink,
                mode: child_stat.mode,
            });
            collect_entries_fd(child_fd.as_fd(), &rel, root_dev, depth + 1, cfg, out)?;
        } else if stat.is_regular() {
            out.push(PendingEntry {
                rel,
                kind: EntryKind::Regular {
                    exec: stat.is_exec(),
                },
                size: stat.size,
                mtime_ns: stat.mtime_ns,
                ctime_ns: stat.ctime_ns,
                dev: stat.dev,
                ino: stat.ino,
                nlink: stat.nlink,
                mode: stat.mode,
            });
        } else if stat.is_symlink() {
            let target_bytes = match readlinkat_fd(dir_fd, &name, &rel) {
                Ok(b) => b,
                Err(CowError::Io { source, .. })
                    if cfg.skip_vanished_entries
                        && source.kind() == std::io::ErrorKind::NotFound =>
                {
                    continue;
                }
                Err(e) => return Err(e),
            };
            validate_symlink_target(&rel, &target_bytes)?;
            let bytes = BString::from(target_bytes);
            out.push(PendingEntry {
                rel,
                kind: EntryKind::Symlink { target: bytes },
                size: stat.size,
                mtime_ns: stat.mtime_ns,
                ctime_ns: stat.ctime_ns,
                dev: stat.dev,
                ino: stat.ino,
                nlink: stat.nlink,
                mode: stat.mode,
            });
        } else {
            match cfg.special_file_policy {
                SpecialFilePolicy::Reject => {
                    return Err(CowError::UnsupportedSpecialFile {
                        path: rel,
                        kind: classify_special_mode(stat.mode),
                    });
                }
                SpecialFilePolicy::Skip => {}
            }
        }
    }
    Ok(())
}
