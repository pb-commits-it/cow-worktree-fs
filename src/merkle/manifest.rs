use crate::confinement::{open_regular_beneath, validate_symlink_chains, validate_symlink_target};
use crate::error::{CowError, SpecialFilePolicy};
use crate::sys::{classify_special_mode, metadata_timestamps_ns, RACY_MTIME_MARGIN_NS};
use crate::{CowStrategy, EntryKind, EntryMeta};
use bstr::BString;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// Reserved workspace metadata directory excluded from manifests and forks.
pub const META_DIR_NAME: &str = ".cow-wt";

/// Complete Merkle manifest of a workspace or fork snapshot.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    pub entries: BTreeMap<PathBuf, EntryMeta>,
    pub merkle_root: [u8; 32],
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
        }
    }
}

/// Result of a manifest scan including stat-cache hit accounting.
#[derive(Clone, Debug)]
pub struct ScanOutput {
    pub manifest: Manifest,
    pub files_scanned: usize,
    pub files_rehashed: usize,
    pub cache_hits: usize,
    pub writable_regulars: BTreeSet<PathBuf>,
}

struct PendingEntry {
    rel: PathBuf,
    kind: EntryKind,
    size: u64,
    mtime_ns: i128,
    ctime_ns: i128,
    ino: u64,
    mode: u32,
}

/// Computes a domain-separated BLAKE3 digest for a confined regular file beneath `root`.
pub fn hash_regular_file_beneath(root: &Path, rel: &Path) -> Result<[u8; 32], CowError> {
    let mut file = open_regular_beneath(root, rel)?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"file\0");
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).map_err(|e| CowError::io(rel, e))?;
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
    rehashed: bool,
    cache_hit: bool,
    writable: bool,
}

impl Manifest {
    /// Scans `root` recursively into a stat-cached `Manifest` using parallel BLAKE3 hashing.
    pub fn scan(root: &Path, cfg: &ScanConfig<'_>) -> Result<ScanOutput, CowError> {
        let mut pending = Vec::new();
        collect_entries(root, Path::new(""), 0, cfg, &mut pending)?;

        let racy_floor = cfg
            .fork_start_floor_ns
            .map(|t| t.saturating_sub(RACY_MTIME_MARGIN_NS));

        let computed: Result<Vec<ScannedRow>, CowError> = pending
            .into_par_iter()
            .map(|item| {
                let is_regular = matches!(item.kind, EntryKind::Regular { .. });
                let is_writable = is_regular && (item.mode & 0o222) != 0;
                let (hash, rehashed, cache_hit) = match &item.kind {
                    EntryKind::Dir => (hash_dir(), false, false),
                    EntryKind::Symlink { target } => {
                        (hash_symlink_target(target.as_slice()), false, false)
                    }
                    EntryKind::Regular { .. } => {
                        if let Some(prev) = cfg.previous.and_then(|m| m.entries.get(&item.rel)) {
                            if can_use_stat_cache(
                                prev,
                                &item,
                                cfg.strategy,
                                racy_floor,
                                cfg.fork_end_ctime_ns,
                            ) {
                                (prev.blake3, false, true)
                            } else {
                                (hash_regular_file_beneath(root, &item.rel)?, true, false)
                            }
                        } else {
                            (hash_regular_file_beneath(root, &item.rel)?, true, false)
                        }
                    }
                };
                let meta = EntryMeta {
                    kind: item.kind,
                    size: item.size,
                    mtime_ns: item.mtime_ns,
                    ctime_ns: item.ctime_ns,
                    ino: item.ino,
                    mode: item.mode & 0o777,
                    blake3: hash,
                };
                Ok(ScannedRow {
                    rel: item.rel,
                    meta,
                    rehashed: is_regular && rehashed,
                    cache_hit: is_regular && cache_hit,
                    writable: is_writable,
                })
            })
            .collect();

        let rows = computed?;
        let mut entries = BTreeMap::new();
        let mut files_scanned = 0usize;
        let mut files_rehashed = 0usize;
        let mut cache_hits = 0usize;
        let mut writable_regulars = BTreeSet::new();
        for row in rows {
            if matches!(row.meta.kind, EntryKind::Regular { .. }) {
                files_scanned += 1;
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

fn collect_entries(
    root: &Path,
    rel_dir: &Path,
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
    let abs_dir = if rel_dir.as_os_str().is_empty() {
        root.to_path_buf()
    } else {
        root.join(rel_dir)
    };
    let read_dir = fs::read_dir(&abs_dir).map_err(|e| CowError::io(&abs_dir, e))?;
    for entry_res in read_dir {
        let entry = entry_res.map_err(|e| CowError::io(&abs_dir, e))?;
        let name = entry.file_name();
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
        let abs = abs_dir.join(&name);
        let meta = fs::symlink_metadata(&abs).map_err(|e| CowError::io(&abs, e))?;
        let (mtime_ns, ctime_ns) = metadata_timestamps_ns(&meta);
        let mode = meta.mode();
        let ftype = meta.file_type();
        if ftype.is_dir() {
            out.push(PendingEntry {
                rel: rel.clone(),
                kind: EntryKind::Dir,
                size: 0,
                mtime_ns,
                ctime_ns,
                ino: meta.ino(),
                mode,
            });
            collect_entries(root, &rel, depth + 1, cfg, out)?;
        } else if ftype.is_file() {
            out.push(PendingEntry {
                rel,
                kind: EntryKind::Regular {
                    exec: (mode & 0o111) != 0,
                },
                size: meta.size(),
                mtime_ns,
                ctime_ns,
                ino: meta.ino(),
                mode,
            });
        } else if ftype.is_symlink() {
            let target = fs::read_link(&abs).map_err(|e| CowError::io(&abs, e))?;
            let target_bytes = target.as_os_str().as_bytes();
            validate_symlink_target(&rel, target_bytes)?;
            let bytes = BString::from(target_bytes.to_vec());
            out.push(PendingEntry {
                rel,
                kind: EntryKind::Symlink { target: bytes },
                size: meta.size(),
                mtime_ns,
                ctime_ns,
                ino: meta.ino(),
                mode,
            });
        } else {
            match cfg.special_file_policy {
                SpecialFilePolicy::Reject => {
                    return Err(CowError::UnsupportedSpecialFile {
                        path: rel,
                        kind: classify_special_mode(mode),
                    });
                }
                SpecialFilePolicy::Skip => {}
            }
        }
    }
    Ok(())
}
