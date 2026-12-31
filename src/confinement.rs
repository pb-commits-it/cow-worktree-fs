#![allow(unsafe_code)]

use crate::error::CowError;
use crate::merkle::manifest::META_DIR_NAME;
use crate::sys::{classify_special_mode, os_to_cstring, set_fd_mtime_ns, sync_dir_fd};
use crate::EntryKind;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::ffi::{CStr, OsStr, OsString};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// Maximum permitted symbolic link target length in bytes.
pub const MAX_SYMLINK_TARGET_BYTES: usize = 4096;
/// Maximum symlink dereference depth when verifying multi-hop symlink chains.
pub const MAX_SYMLINK_HOPS: usize = 40;
/// Maximum path-component resolution steps allowed for a single symlink chain.
pub const MAX_SYMLINK_STEPS: usize = 4096;
/// Maximum cumulative path-component resolution steps across an entire scan.
pub const MAX_SCAN_SYMLINK_STEPS: usize = 65_536;

static CONFINED_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[cfg(target_os = "linux")]
#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

#[cfg(target_os = "linux")]
const RESOLVE_BENEATH: u64 = 0x08;
#[cfg(target_os = "linux")]
const RESOLVE_NO_SYMLINKS: u64 = 0x04;

/// Platform-normalized filesystem stat snapshot returned by `fstatat_nofollow_fd` / `fstat_fd`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EntryStat {
    pub dev: u64,
    pub ino: u64,
    pub nlink: u64,
    pub mode: u32,
    pub size: u64,
    pub blocks: u64,
    pub mtime_ns: i128,
    pub ctime_ns: i128,
}

impl EntryStat {
    #[allow(clippy::unnecessary_cast)]
    fn from_libc(st: libc::stat) -> Self {
        let mtime_ns = (st.st_mtime as i128) * 1_000_000_000 + (st.st_mtime_nsec as i128);
        let ctime_ns = (st.st_ctime as i128) * 1_000_000_000 + (st.st_ctime_nsec as i128);
        Self {
            dev: st.st_dev as u64,
            ino: st.st_ino as u64,
            nlink: st.st_nlink as u64,
            mode: st.st_mode as u32,
            size: st.st_size.max(0) as u64,
            blocks: st.st_blocks.max(0) as u64,
            mtime_ns,
            ctime_ns,
        }
    }

    #[allow(clippy::unnecessary_cast)]
    pub fn file_type_bits(&self) -> u32 {
        self.mode & (libc::S_IFMT as u32)
    }

    #[allow(clippy::unnecessary_cast)]
    pub fn is_dir(&self) -> bool {
        self.file_type_bits() == (libc::S_IFDIR as u32)
    }

    #[allow(clippy::unnecessary_cast)]
    pub fn is_regular(&self) -> bool {
        self.file_type_bits() == (libc::S_IFREG as u32)
    }

    #[allow(clippy::unnecessary_cast)]
    pub fn is_symlink(&self) -> bool {
        self.file_type_bits() == (libc::S_IFLNK as u32)
    }

    pub fn is_writable(&self) -> bool {
        (self.mode & 0o222) != 0
    }

    pub fn is_exec(&self) -> bool {
        (self.mode & 0o111) != 0
    }
}

/// Deterministic step-budget accounting returned by `validate_symlink_chains_with_stats`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SymlinkResolutionStats {
    pub links_checked: usize,
    pub total_steps: usize,
    pub max_chain_steps: usize,
}

/// Validates that `rel` is a non-empty, confined relative path outside `.cow-wt`.
pub fn validate_relative_path(rel: &Path) -> Result<(), CowError> {
    if rel.as_os_str().is_empty() || rel.is_absolute() {
        return Err(CowError::InvalidPath(rel.to_path_buf()));
    }
    if rel.as_os_str().as_bytes().contains(&0) {
        return Err(CowError::InvalidPath(rel.to_path_buf()));
    }
    let mut first = true;
    for comp in rel.components() {
        match comp {
            Component::Normal(name) => {
                if first && name == META_DIR_NAME {
                    return Err(CowError::ConfinementViolation {
                        path: rel.to_path_buf(),
                        reason: "access to reserved .cow-wt metadata directory".to_string(),
                    });
                }
                first = false;
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(CowError::ConfinementViolation {
                    path: rel.to_path_buf(),
                    reason: "path traversal component outside workspace root".to_string(),
                });
            }
            Component::CurDir => {
                return Err(CowError::InvalidPath(rel.to_path_buf()));
            }
        }
    }
    if first {
        return Err(CowError::InvalidPath(rel.to_path_buf()));
    }
    Ok(())
}

/// Validates that a symlink at `rel_link` has a relative target confined within workspace root
/// and does not point into `.cow-wt`.
pub fn validate_symlink_target(rel_link: &Path, target: &[u8]) -> Result<(), CowError> {
    let target_str = String::from_utf8_lossy(target).into_owned();
    if target.is_empty() || target.len() > MAX_SYMLINK_TARGET_BYTES || target.contains(&0) {
        return Err(CowError::SymlinkEscape {
            path: rel_link.to_path_buf(),
            target: target_str,
        });
    }
    if target.starts_with(b"/") {
        return Err(CowError::SymlinkEscape {
            path: rel_link.to_path_buf(),
            target: target_str,
        });
    }

    let mut stack: Vec<Vec<u8>> = Vec::new();
    if let Some(parent) = rel_link.parent() {
        for comp in parent.components() {
            if let Component::Normal(name) = comp {
                stack.push(name.as_bytes().to_vec());
            }
        }
    }

    for part in target.split(|&b| b == b'/') {
        if part.is_empty() || part == b"." {
            continue;
        }
        if part == b".." {
            if stack.pop().is_none() {
                return Err(CowError::SymlinkEscape {
                    path: rel_link.to_path_buf(),
                    target: target_str,
                });
            }
        } else {
            stack.push(part.to_vec());
            if stack.first().map(Vec::as_slice) == Some(META_DIR_NAME.as_bytes()) {
                return Err(CowError::SymlinkEscape {
                    path: rel_link.to_path_buf(),
                    target: target_str,
                });
            }
        }
    }

    if stack.first().map(Vec::as_slice) == Some(META_DIR_NAME.as_bytes()) {
        return Err(CowError::SymlinkEscape {
            path: rel_link.to_path_buf(),
            target: target_str,
        });
    }
    Ok(())
}

/// Physically resolves symlink chains across `entries`, rejecting cycles, `.cow-wt` targets,
/// hop overflows (`> MAX_SYMLINK_HOPS`), step-budget overflows, and multi-hop escapes such as
/// `q -> .` followed by `p -> q/..`.
pub fn validate_symlink_chains(entries: &BTreeMap<PathBuf, EntryKind>) -> Result<(), CowError> {
    let _ = validate_symlink_chains_with_stats(entries)?;
    Ok(())
}

/// Resolves symlink chains across `entries` with memoized caching and deterministic step counters.
pub fn validate_symlink_chains_with_stats(
    entries: &BTreeMap<PathBuf, EntryKind>,
) -> Result<SymlinkResolutionStats, CowError> {
    let mut cache: HashMap<PathBuf, (Vec<Vec<u8>>, usize)> = HashMap::new();
    let mut stats = SymlinkResolutionStats::default();
    let symlink_count = entries
        .values()
        .filter(|kind| matches!(kind, EntryKind::Symlink { .. }))
        .count();
    let scan_step_budget = MAX_SCAN_SYMLINK_STEPS.max(symlink_count.saturating_mul(64));

    for (link_path, kind) in entries {
        let EntryKind::Symlink { target } = kind else {
            continue;
        };
        validate_symlink_target(link_path, target.as_slice())?;
        let mut active = HashSet::new();
        let (_, _) = resolve_link_cached(
            link_path,
            target.as_slice(),
            entries,
            &mut cache,
            &mut active,
            &mut stats,
            scan_step_budget,
            1,
        )?;
        stats.links_checked += 1;
    }
    Ok(stats)
}

#[allow(clippy::too_many_arguments)]
fn resolve_link_cached(
    origin_link: &Path,
    initial_target: &[u8],
    entries: &BTreeMap<PathBuf, EntryKind>,
    cache: &mut HashMap<PathBuf, (Vec<Vec<u8>>, usize)>,
    active: &mut HashSet<PathBuf>,
    stats: &mut SymlinkResolutionStats,
    scan_step_budget: usize,
    depth: usize,
) -> Result<(Vec<Vec<u8>>, usize), CowError> {
    if depth > MAX_SYMLINK_HOPS {
        return Err(CowError::SymlinkEscape {
            path: origin_link.to_path_buf(),
            target: String::from_utf8_lossy(initial_target).into_owned(),
        });
    }
    if let Some(cached) = cache.get(origin_link) {
        return Ok(cached.clone());
    }
    let origin_str = String::from_utf8_lossy(initial_target).into_owned();
    if !active.insert(origin_link.to_path_buf()) {
        return Err(CowError::SymlinkEscape {
            path: origin_link.to_path_buf(),
            target: origin_str,
        });
    }

    let mut stack: Vec<Vec<u8>> = Vec::new();
    if let Some(parent) = origin_link.parent() {
        for comp in parent.components() {
            if let Component::Normal(name) = comp {
                stack.push(name.as_bytes().to_vec());
            }
        }
    }
    let mut remaining: VecDeque<Vec<u8>> = split_target_components(initial_target);
    let mut hops: usize = 1;
    let mut chain_steps: usize = 0;

    while let Some(part) = remaining.pop_front() {
        chain_steps += 1;
        stats.total_steps += 1;
        if chain_steps > MAX_SYMLINK_STEPS {
            active.remove(origin_link);
            return Err(CowError::LimitExceeded(format!(
                "symlink `{}` resolution exceeded per-chain step budget {MAX_SYMLINK_STEPS}",
                origin_link.display()
            )));
        }
        if stats.total_steps > scan_step_budget {
            active.remove(origin_link);
            return Err(CowError::LimitExceeded(format!(
                "symlink scan exceeded step budget {scan_step_budget} at `{}`",
                origin_link.display()
            )));
        }
        if part.is_empty() || part == b"." {
            continue;
        }
        if part == b".." {
            if stack.pop().is_none() {
                active.remove(origin_link);
                return Err(CowError::SymlinkEscape {
                    path: origin_link.to_path_buf(),
                    target: origin_str,
                });
            }
            continue;
        }
        stack.push(part);
        if stack.first().map(Vec::as_slice) == Some(META_DIR_NAME.as_bytes()) {
            active.remove(origin_link);
            return Err(CowError::SymlinkEscape {
                path: origin_link.to_path_buf(),
                target: origin_str,
            });
        }
        let cur_path = stack_to_pathbuf(&stack);
        if let Some(EntryKind::Symlink {
            target: next_target,
        }) = entries.get(&cur_path)
        {
            if active.contains(&cur_path) {
                active.remove(origin_link);
                return Err(CowError::SymlinkEscape {
                    path: origin_link.to_path_buf(),
                    target: origin_str,
                });
            }
            validate_symlink_target(&cur_path, next_target.as_slice())?;
            let (resolved_stack, sub_hops) = if let Some(cached) = cache.get(&cur_path) {
                cached.clone()
            } else {
                resolve_link_cached(
                    &cur_path,
                    next_target.as_slice(),
                    entries,
                    cache,
                    active,
                    stats,
                    scan_step_budget,
                    depth + 1,
                )?
            };
            hops = hops.saturating_add(sub_hops);
            if hops > MAX_SYMLINK_HOPS {
                active.remove(origin_link);
                return Err(CowError::SymlinkEscape {
                    path: origin_link.to_path_buf(),
                    target: origin_str,
                });
            }
            stack = resolved_stack;
            if stack.first().map(Vec::as_slice) == Some(META_DIR_NAME.as_bytes()) {
                active.remove(origin_link);
                return Err(CowError::SymlinkEscape {
                    path: origin_link.to_path_buf(),
                    target: origin_str,
                });
            }
        }
    }

    active.remove(origin_link);
    stats.max_chain_steps = stats.max_chain_steps.max(chain_steps);
    let result = (stack, hops);
    cache.insert(origin_link.to_path_buf(), result.clone());
    Ok(result)
}

fn split_target_components(target: &[u8]) -> VecDeque<Vec<u8>> {
    target
        .split(|&b| b == b'/')
        .filter(|p| !p.is_empty())
        .map(|p| p.to_vec())
        .collect()
}

fn stack_to_pathbuf(stack: &[Vec<u8>]) -> PathBuf {
    let mut pb = PathBuf::new();
    for seg in stack {
        pb.push(OsStr::from_bytes(seg));
    }
    pb
}

/// Opens a directory root descriptor (`O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`).
pub fn open_dir_root_nofollow(root: &Path) -> Result<OwnedFd, CowError> {
    let croot = os_to_cstring(root.as_os_str(), root)?;
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // SAFETY: `croot` is a valid NUL-terminated path string.
    let fd = unsafe { libc::open(croot.as_ptr(), flags) };
    if fd < 0 {
        return Err(map_confinement_error(root, io::Error::last_os_error()));
    }
    // SAFETY: `fd` is a newly opened descriptor owned exclusively here.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Opens a directory root descriptor without following a symlink at `root`.
pub fn open_dir_root(root: &Path) -> Result<OwnedFd, CowError> {
    open_dir_root_nofollow(root)
}

/// Opens a fork's root directory strictly beneath `<meta_dir>/forks` without following symlinks.
pub fn open_fork_root_fd(meta_dir: &Path, fork_id: &str) -> Result<OwnedFd, CowError> {
    crate::pool::validate_fork_label(fork_id)?;
    let forks_dir = meta_dir.join("forks");
    let forks_fd = open_dir_root_nofollow(&forks_dir)?;
    open_dir_beneath_fd(forks_fd.as_fd(), Path::new(fork_id))
}

/// Opens `rel` strictly beneath `root_fd` without traversing symlinks.
pub fn open_beneath_fd(
    root_fd: BorrowedFd<'_>,
    rel: &Path,
    extra_flags: i32,
) -> Result<OwnedFd, CowError> {
    validate_relative_path(rel)?;
    #[cfg(target_os = "linux")]
    {
        let crel = os_to_cstring(rel.as_os_str(), rel)?;
        let how = OpenHow {
            flags: (extra_flags | libc::O_NOFOLLOW | libc::O_CLOEXEC) as u64,
            mode: 0,
            resolve: RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS,
        };
        // SAFETY: `openat2` takes valid `root_fd`, NUL-terminated `crel`, and `OpenHow` struct.
        let fd = unsafe {
            libc::syscall(
                libc::SYS_openat2,
                root_fd.as_raw_fd(),
                crel.as_ptr(),
                &how as *const OpenHow,
                std::mem::size_of::<OpenHow>(),
            )
        };
        if fd >= 0 {
            // SAFETY: `fd` is a valid newly opened descriptor.
            return Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) });
        }
        let err = io::Error::last_os_error();
        if !matches!(err.raw_os_error(), Some(libc::ENOSYS) | Some(libc::EPERM)) {
            return Err(map_confinement_error(rel, err));
        }
    }
    open_beneath_stepwise(root_fd, rel, extra_flags)
}

/// Opens a directory strictly beneath `root_fd` without traversing symlinks.
/// If `rel` is empty, opens `.` relative to `root_fd`.
pub fn open_dir_beneath_fd(root_fd: BorrowedFd<'_>, rel: &Path) -> Result<OwnedFd, CowError> {
    if rel.as_os_str().is_empty() {
        let dot = os_to_cstring(OsStr::new("."), rel)?;
        let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC;
        // SAFETY: `root_fd` is an open directory fd and `dot` is `"."`.
        let fd = unsafe { libc::openat(root_fd.as_raw_fd(), dot.as_ptr(), flags) };
        if fd < 0 {
            return Err(CowError::io(rel, io::Error::last_os_error()));
        }
        // SAFETY: `fd` is a newly opened descriptor.
        return Ok(unsafe { OwnedFd::from_raw_fd(fd) });
    }
    open_beneath_fd(root_fd, rel, libc::O_RDONLY | libc::O_DIRECTORY)
}

/// Opens an immediate child directory `name` beneath `dir_fd` with `O_DIRECTORY | O_NOFOLLOW`.
pub fn open_dir_at_fd(
    dir_fd: BorrowedFd<'_>,
    name: &OsStr,
    ctx: &Path,
) -> Result<OwnedFd, CowError> {
    validate_single_component(name, ctx)?;
    let cname = os_to_cstring(name, ctx)?;
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // SAFETY: `dir_fd` is an open directory fd and `cname` is a single NUL-terminated component.
    let fd = unsafe { libc::openat(dir_fd.as_raw_fd(), cname.as_ptr(), flags) };
    if fd < 0 {
        return Err(map_confinement_error(ctx, io::Error::last_os_error()));
    }
    // SAFETY: `fd` is a newly opened descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Creates an immediate child directory `name` beneath `dir_fd` via `mkdirat`.
pub fn mkdir_at_fd(
    dir_fd: BorrowedFd<'_>,
    name: &OsStr,
    mode: u32,
    ctx: &Path,
) -> Result<(), CowError> {
    validate_single_component(name, ctx)?;
    let cname = os_to_cstring(name, ctx)?;
    // SAFETY: `dir_fd` is an open directory fd and `cname` is NUL-terminated.
    let rc = unsafe {
        libc::mkdirat(
            dir_fd.as_raw_fd(),
            cname.as_ptr(),
            (mode & 0o777) as libc::mode_t,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(CowError::io(ctx, io::Error::last_os_error()))
    }
}

/// Creates immediate child directory `name` beneath `dir_fd` if missing, then opens it with `O_NOFOLLOW | O_DIRECTORY`.
pub fn open_dir_or_create_at_fd(
    dir_fd: BorrowedFd<'_>,
    name: &OsStr,
    mode: u32,
    ctx: &Path,
) -> Result<OwnedFd, CowError> {
    match mkdir_at_fd(dir_fd, name, mode, ctx) {
        Ok(()) => {}
        Err(CowError::Io { source, .. }) if source.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    open_dir_at_fd(dir_fd, name, ctx)
}

/// Creates every missing component of `rel` strictly beneath `root_fd` via `mkdirat` + `openat(O_NOFOLLOW | O_DIRECTORY)`.
pub fn mkdir_p_beneath_fd(
    root_fd: BorrowedFd<'_>,
    rel: &Path,
    mode: u32,
) -> Result<OwnedFd, CowError> {
    if rel.as_os_str().is_empty() {
        return open_dir_beneath_fd(root_fd, rel);
    }
    validate_relative_path(rel)?;
    let mut cur_raw = root_fd.as_raw_fd();
    let mut held: Option<OwnedFd> = None;
    for comp in rel.components() {
        let Component::Normal(name) = comp else {
            return Err(CowError::InvalidPath(rel.to_path_buf()));
        };
        let cname = os_to_cstring(name, rel)?;
        // SAFETY: `cur_raw` is an open directory fd and `cname` is a single NUL-terminated component.
        let rc = unsafe { libc::mkdirat(cur_raw, cname.as_ptr(), (mode & 0o777) as libc::mode_t) };
        if rc != 0 {
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::AlreadyExists {
                return Err(map_confinement_error(rel, err));
            }
        }
        let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        // SAFETY: `cur_raw` is an open directory fd and `cname` is NUL-terminated.
        let next = unsafe { libc::openat(cur_raw, cname.as_ptr(), flags) };
        if next < 0 {
            return Err(map_confinement_error(rel, io::Error::last_os_error()));
        }
        // SAFETY: `next` is a newly opened directory descriptor.
        let owned = unsafe { OwnedFd::from_raw_fd(next) };
        cur_raw = owned.as_raw_fd();
        held = Some(owned);
    }
    held.ok_or_else(|| CowError::InvalidPath(rel.to_path_buf()))
}

/// Calls `fstat(2)` on an open file descriptor.
pub fn fstat_fd(fd: BorrowedFd<'_>, ctx: &Path) -> Result<EntryStat, CowError> {
    // SAFETY: `libc::stat` is a plain C POD struct initialized before `fstat` writes to it.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `fd` is a valid borrowed descriptor and `st` is valid writable memory.
    let rc = unsafe { libc::fstat(fd.as_raw_fd(), &mut st) };
    if rc != 0 {
        return Err(CowError::io(ctx, io::Error::last_os_error()));
    }
    Ok(EntryStat::from_libc(st))
}

/// Calls `fstatat(dir_fd, name, AT_SYMLINK_NOFOLLOW)` for a single component `name`.
pub fn fstatat_nofollow_fd(
    dir_fd: BorrowedFd<'_>,
    name: &OsStr,
    ctx: &Path,
) -> Result<EntryStat, CowError> {
    validate_single_component(name, ctx)?;
    let cname = os_to_cstring(name, ctx)?;
    // SAFETY: `libc::stat` is a plain C POD struct initialized before `fstatat` writes to it.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `dir_fd` is an open directory fd, `cname` is NUL-terminated, and `st` is writable.
    let rc = unsafe {
        libc::fstatat(
            dir_fd.as_raw_fd(),
            cname.as_ptr(),
            &mut st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc != 0 {
        return Err(CowError::io(ctx, io::Error::last_os_error()));
    }
    Ok(EntryStat::from_libc(st))
}

/// Stats `rel` strictly beneath `root_fd` without traversing symlinks, returning `Ok(None)` if missing.
pub fn fstatat_beneath_fd(
    root_fd: BorrowedFd<'_>,
    rel: &Path,
) -> Result<Option<EntryStat>, CowError> {
    validate_relative_path(rel)?;
    let leaf = rel
        .file_name()
        .ok_or_else(|| CowError::InvalidPath(rel.to_path_buf()))?;
    let parent = rel.parent().unwrap_or_else(|| Path::new(""));
    let parent_fd = match open_dir_beneath_fd(root_fd, parent) {
        Ok(fd) => fd,
        Err(CowError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
            return Ok(None);
        }
        Err(e) => return Err(e),
    };
    match fstatat_nofollow_fd(parent_fd.as_fd(), leaf, rel) {
        Ok(stat) => Ok(Some(stat)),
        Err(CowError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Reads a symbolic link target at single component `name` beneath `dir_fd`, rejecting truncation
/// beyond `MAX_SYMLINK_TARGET_BYTES`.
pub fn readlinkat_fd(
    dir_fd: BorrowedFd<'_>,
    name: &OsStr,
    ctx: &Path,
) -> Result<Vec<u8>, CowError> {
    validate_single_component(name, ctx)?;
    let cname = os_to_cstring(name, ctx)?;
    let mut buf = vec![0u8; MAX_SYMLINK_TARGET_BYTES + 1];
    // SAFETY: `dir_fd` is an open directory fd, `cname` is NUL-terminated, and `buf` is writable.
    let n = unsafe {
        libc::readlinkat(
            dir_fd.as_raw_fd(),
            cname.as_ptr(),
            buf.as_mut_ptr() as *mut libc::c_char,
            buf.len(),
        )
    };
    if n < 0 {
        return Err(CowError::io(ctx, io::Error::last_os_error()));
    }
    let len = n as usize;
    if len > MAX_SYMLINK_TARGET_BYTES {
        return Err(CowError::SymlinkEscape {
            path: ctx.to_path_buf(),
            target: "<symlink target exceeds 4096-byte limit>".to_string(),
        });
    }
    buf.truncate(len);
    Ok(buf)
}

#[cfg(target_os = "linux")]
unsafe fn errno_ptr() -> *mut libc::c_int {
    // SAFETY: `__errno_location` returns the current thread's errno storage pointer on Linux.
    unsafe { libc::__errno_location() }
}

#[cfg(target_os = "macos")]
unsafe fn errno_ptr() -> *mut libc::c_int {
    // SAFETY: `__error` returns the current thread's errno storage pointer on macOS.
    unsafe { libc::__error() }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
unsafe fn errno_ptr() -> *mut libc::c_int {
    compile_error!("unsupported Unix target for errno_ptr")
}

struct DirStreamGuard(*mut libc::DIR);

impl Drop for DirStreamGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was returned by `fdopendir` and is closed exactly once on drop.
            unsafe { libc::closedir(self.0) };
        }
    }
}

/// Lists immediate entry names (excluding `.` and `..`) of an open directory descriptor.
///
/// Duplicates `dir_fd` via `F_DUPFD_CLOEXEC`, resets `errno = 0` before every `readdir(3)` call so
/// mid-stream errors never masquerade as EOF, and closes `DIR*` before returning.
pub fn read_dir_fd_entries(dir_fd: BorrowedFd<'_>, ctx: &Path) -> Result<Vec<OsString>, CowError> {
    // SAFETY: `dir_fd` is a borrowed descriptor; `F_DUPFD_CLOEXEC` validates it and returns a new fd.
    let dup_fd = unsafe { libc::fcntl(dir_fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
    if dup_fd < 0 {
        return Err(CowError::io(ctx, io::Error::last_os_error()));
    }
    // SAFETY: `dup_fd` is exclusively owned and transferred to `fdopendir` on success.
    let dirp = unsafe { libc::fdopendir(dup_fd) };
    if dirp.is_null() {
        let err = io::Error::last_os_error();
        // SAFETY: `fdopendir` failed so `dup_fd` remains open and must be closed here.
        unsafe { libc::close(dup_fd) };
        return Err(CowError::io(ctx, err));
    }
    let _guard = DirStreamGuard(dirp);
    // SAFETY: `dirp` is a valid live `DIR*`; rewind ensures traversal starts from the first entry.
    unsafe { libc::rewinddir(dirp) };

    let mut entries = Vec::new();
    loop {
        // SAFETY: `errno_ptr()` returns valid thread-local writable storage.
        unsafe { *errno_ptr() = 0 };
        // SAFETY: `dirp` is an exclusively held live `DIR*` handle.
        let ent = unsafe { libc::readdir(dirp) };
        if ent.is_null() {
            // SAFETY: `errno_ptr()` returns valid thread-local storage set by `readdir` on failure.
            let err_code = unsafe { *errno_ptr() };
            if err_code != 0 {
                return Err(CowError::io(ctx, io::Error::from_raw_os_error(err_code)));
            }
            break;
        }
        // SAFETY: `(*ent).d_name` is a NUL-terminated C string within the `dirent` struct.
        let cname = unsafe { CStr::from_ptr((*ent).d_name.as_ptr()) };
        let bytes = cname.to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        entries.push(OsString::from_vec(bytes.to_vec()));
    }
    Ok(entries)
}

/// Opens an immediate regular file `name` beneath `dir_fd` with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`.
#[allow(clippy::unnecessary_cast)]
pub fn open_file_read_at_fd(
    dir_fd: BorrowedFd<'_>,
    name: &OsStr,
    ctx: &Path,
) -> Result<File, CowError> {
    validate_single_component(name, ctx)?;
    let cname = os_to_cstring(name, ctx)?;
    let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
    // SAFETY: `dir_fd` is an open directory fd and `cname` is a valid NUL-terminated filename.
    let raw = unsafe { libc::openat(dir_fd.as_raw_fd(), cname.as_ptr(), flags) };
    if raw < 0 {
        return Err(map_confinement_error(ctx, io::Error::last_os_error()));
    }
    // SAFETY: `raw` is a newly opened descriptor owned exclusively here.
    let owned = unsafe { OwnedFd::from_raw_fd(raw) };
    let file = File::from(owned);
    let meta = file.metadata().map_err(|e| CowError::io(ctx, e))?;
    if (meta.mode() & (libc::S_IFMT as u32)) != (libc::S_IFREG as u32) {
        return Err(CowError::UnsupportedSpecialFile {
            path: ctx.to_path_buf(),
            kind: classify_special_mode(meta.mode()),
        });
    }
    Ok(file)
}

/// Creates a brand-new regular file `name` beneath `dir_fd` with `O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC`.
pub fn open_file_create_new_beneath_fd(
    dir_fd: BorrowedFd<'_>,
    name: &OsStr,
    mode: u32,
    ctx: &Path,
) -> Result<File, CowError> {
    validate_single_component(name, ctx)?;
    let cname = os_to_cstring(name, ctx)?;
    let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let create_mode = (mode & 0o777) as libc::c_uint;
    // SAFETY: `dir_fd` is an open directory fd and `cname` is NUL-terminated; `O_CREAT` passes mode as `c_uint`.
    let raw = unsafe { libc::openat(dir_fd.as_raw_fd(), cname.as_ptr(), flags, create_mode) };
    if raw < 0 {
        return Err(map_confinement_error(ctx, io::Error::last_os_error()));
    }
    // SAFETY: `raw` is a newly opened descriptor owned exclusively here.
    let owned = unsafe { OwnedFd::from_raw_fd(raw) };
    // Apply explicit mode via `fchmod` so process umask cannot drop requested mode bits.
    // SAFETY: `owned` is an open file descriptor.
    let rc = unsafe { libc::fchmod(owned.as_raw_fd(), (mode & 0o777) as libc::mode_t) };
    if rc != 0 {
        return Err(CowError::io(ctx, io::Error::last_os_error()));
    }
    Ok(File::from(owned))
}

/// Creates a hardlink from `(old_dir, old_name)` to `(new_dir, new_name)` without following symlinks.
pub fn linkat_beneath_fd(
    old_dir: BorrowedFd<'_>,
    old_name: &OsStr,
    new_dir: BorrowedFd<'_>,
    new_name: &OsStr,
    ctx: &Path,
) -> Result<(), CowError> {
    validate_single_component(old_name, ctx)?;
    validate_single_component(new_name, ctx)?;
    let cold = os_to_cstring(old_name, ctx)?;
    let cnew = os_to_cstring(new_name, ctx)?;
    // SAFETY: both directory fds are open and both names are NUL-terminated single components.
    let rc = unsafe {
        libc::linkat(
            old_dir.as_raw_fd(),
            cold.as_ptr(),
            new_dir.as_raw_fd(),
            cnew.as_ptr(),
            0,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(CowError::io(ctx, io::Error::last_os_error()))
    }
}

/// Creates a symbolic link `new_name` beneath `new_dir` pointing to raw `target` bytes.
pub fn symlinkat_fd(
    target: &[u8],
    new_dir: BorrowedFd<'_>,
    new_name: &OsStr,
    ctx: &Path,
) -> Result<(), CowError> {
    validate_single_component(new_name, ctx)?;
    let ctarget = os_to_cstring(OsStr::from_bytes(target), ctx)?;
    let cnew = os_to_cstring(new_name, ctx)?;
    // SAFETY: `new_dir` is an open directory fd and `ctarget`/`cnew` are valid NUL-terminated strings.
    let rc = unsafe { libc::symlinkat(ctarget.as_ptr(), new_dir.as_raw_fd(), cnew.as_ptr()) };
    if rc == 0 {
        Ok(())
    } else {
        Err(CowError::io(ctx, io::Error::last_os_error()))
    }
}

/// Atomically renames `(old_dir, old_name)` to `(new_dir, new_name)` via `renameat(2)`.
pub fn renameat_fd(
    old_dir: BorrowedFd<'_>,
    old_name: &OsStr,
    new_dir: BorrowedFd<'_>,
    new_name: &OsStr,
    ctx: &Path,
) -> Result<(), CowError> {
    validate_single_component(old_name, ctx)?;
    validate_single_component(new_name, ctx)?;
    let cold = os_to_cstring(old_name, ctx)?;
    let cnew = os_to_cstring(new_name, ctx)?;
    // SAFETY: `old_dir` and `new_dir` are valid open directory fds; names are NUL-terminated.
    let rc = unsafe {
        libc::renameat(
            old_dir.as_raw_fd(),
            cold.as_ptr(),
            new_dir.as_raw_fd(),
            cnew.as_ptr(),
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(CowError::io(ctx, io::Error::last_os_error()))
    }
}

/// Atomically renames `(old_dir, old_name)` to `(new_dir, new_name)` without replacing an
/// existing destination entry (`renameat2(..., RENAME_NOREPLACE)` on Linux, with fallback).
pub fn renameat_noreplace_fd(
    old_dir: BorrowedFd<'_>,
    old_name: &OsStr,
    new_dir: BorrowedFd<'_>,
    new_name: &OsStr,
    ctx: &Path,
) -> Result<(), CowError> {
    validate_single_component(old_name, ctx)?;
    validate_single_component(new_name, ctx)?;
    #[cfg(target_os = "linux")]
    {
        let cold = os_to_cstring(old_name, ctx)?;
        let cnew = os_to_cstring(new_name, ctx)?;
        // SAFETY: `old_dir` and `new_dir` are valid open directory fds; names are NUL-terminated.
        let rc = unsafe {
            libc::renameat2(
                old_dir.as_raw_fd(),
                cold.as_ptr(),
                new_dir.as_raw_fd(),
                cnew.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        };
        if rc == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if !matches!(
            err.raw_os_error(),
            Some(libc::ENOSYS) | Some(libc::EINVAL) | Some(libc::EOPNOTSUPP)
        ) {
            return Err(CowError::io(ctx, err));
        }
    }
    if fstatat_nofollow_fd(new_dir, new_name, ctx).is_ok() {
        return Err(CowError::io(
            ctx,
            io::Error::from_raw_os_error(libc::EEXIST),
        ));
    }
    renameat_fd(old_dir, old_name, new_dir, new_name, ctx)
}

/// Unlinks `name` beneath `dir` via `unlinkat(2)` (`flags = 0` for non-dir, `AT_REMOVEDIR` for dir).
pub fn unlinkat_fd(
    dir: BorrowedFd<'_>,
    name: &OsStr,
    flags: i32,
    ctx: &Path,
) -> Result<(), CowError> {
    validate_single_component(name, ctx)?;
    let cname = os_to_cstring(name, ctx)?;
    // SAFETY: `dir` is an open directory fd and `cname` is a valid NUL-terminated filename.
    let rc = unsafe { libc::unlinkat(dir.as_raw_fd(), cname.as_ptr(), flags) };
    if rc == 0 {
        Ok(())
    } else {
        Err(CowError::io(ctx, io::Error::last_os_error()))
    }
}

/// Atomically writes `data` to `rel` strictly beneath `root_fd` via sibling `O_CREAT | O_EXCL | O_NOFOLLOW`
/// temp file and `renameat(2)`, preventing symlink-swap TOCTOU races.
pub fn write_file_beneath(
    root_fd: BorrowedFd<'_>,
    rel: &Path,
    data: &[u8],
    mode: u32,
    durable: bool,
) -> Result<(), CowError> {
    validate_relative_path(rel)?;
    let leaf = rel
        .file_name()
        .ok_or_else(|| CowError::InvalidPath(rel.to_path_buf()))?;
    let parent = rel.parent().unwrap_or_else(|| Path::new(""));
    let parent_fd = mkdir_p_beneath_fd(root_fd, parent, 0o755)?;

    let seq = CONFINED_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let tmp_name = OsString::from(format!(".cowtmp.{pid}.{seq}"));

    let mut tmp_file = open_file_create_new_beneath_fd(parent_fd.as_fd(), &tmp_name, mode, rel)?;
    if let Err(e) = tmp_file.write_all(data) {
        drop(tmp_file);
        let _ = unlinkat_fd(parent_fd.as_fd(), &tmp_name, 0, rel);
        return Err(CowError::io(rel, e));
    }
    if durable {
        if let Err(e) = tmp_file.sync_all() {
            drop(tmp_file);
            let _ = unlinkat_fd(parent_fd.as_fd(), &tmp_name, 0, rel);
            return Err(CowError::io(rel, e));
        }
    }
    drop(tmp_file);

    if let Err(e) = renameat_fd(parent_fd.as_fd(), &tmp_name, parent_fd.as_fd(), leaf, rel) {
        let _ = unlinkat_fd(parent_fd.as_fd(), &tmp_name, 0, rel);
        return Err(e);
    }
    if durable {
        sync_dir_fd(parent_fd.as_fd(), parent)?;
    }
    Ok(())
}

/// Copies regular file `rel` strictly from `src_root_fd` into `dst_root_fd`, verifying streaming
/// BLAKE3 (`"file\0" || bytes`) equals `expected_blake3` before atomically moving it into place.
pub fn copy_regular_beneath_verified(
    src_root_fd: BorrowedFd<'_>,
    dst_root_fd: BorrowedFd<'_>,
    rel: &Path,
    expected_blake3: [u8; 32],
    readonly: bool,
    durable: bool,
) -> Result<EntryStat, CowError> {
    validate_relative_path(rel)?;
    let leaf = rel
        .file_name()
        .ok_or_else(|| CowError::InvalidPath(rel.to_path_buf()))?;
    let parent = rel.parent().unwrap_or_else(|| Path::new(""));

    let mut src_file = open_regular_beneath_fd(src_root_fd, rel)?;
    let src_stat = fstat_fd(src_file.as_fd(), rel)?;
    let dst_parent_fd = mkdir_p_beneath_fd(dst_root_fd, parent, 0o755)?;

    let seq = CONFINED_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let tmp_name = OsString::from(format!(".cowbase.{pid}.{seq}"));

    let mut dst_file =
        open_file_create_new_beneath_fd(dst_parent_fd.as_fd(), &tmp_name, 0o600, rel)?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"file\0");
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = match src_file.read(&mut buf) {
            Ok(n) => n,
            Err(e) => {
                drop(dst_file);
                let _ = unlinkat_fd(dst_parent_fd.as_fd(), &tmp_name, 0, rel);
                return Err(CowError::io(rel, e));
            }
        };
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        if let Err(e) = dst_file.write_all(&buf[..n]) {
            drop(dst_file);
            let _ = unlinkat_fd(dst_parent_fd.as_fd(), &tmp_name, 0, rel);
            return Err(CowError::io(rel, e));
        }
    }
    let actual_hash = *hasher.finalize().as_bytes();
    if actual_hash != expected_blake3 {
        drop(dst_file);
        let _ = unlinkat_fd(dst_parent_fd.as_fd(), &tmp_name, 0, rel);
        return Err(CowError::PostCommitBaseSyncFailed {
            path: rel.to_path_buf(),
            reason: "BLAKE3 digest mismatch against committed plan".to_string(),
        });
    }

    if let Err(e) = set_fd_mtime_ns(&dst_file, src_stat.mtime_ns) {
        drop(dst_file);
        let _ = unlinkat_fd(dst_parent_fd.as_fd(), &tmp_name, 0, rel);
        return Err(CowError::io(rel, e));
    }
    let final_mode = if readonly {
        (src_stat.mode & 0o555) | 0o400
    } else {
        src_stat.mode & 0o777
    };
    // SAFETY: `dst_file` is a valid open file descriptor.
    let rc = unsafe { libc::fchmod(dst_file.as_raw_fd(), final_mode as libc::mode_t) };
    if rc != 0 {
        let err = io::Error::last_os_error();
        drop(dst_file);
        let _ = unlinkat_fd(dst_parent_fd.as_fd(), &tmp_name, 0, rel);
        return Err(CowError::io(rel, err));
    }
    if durable {
        if let Err(e) = dst_file.sync_all() {
            drop(dst_file);
            let _ = unlinkat_fd(dst_parent_fd.as_fd(), &tmp_name, 0, rel);
            return Err(CowError::io(rel, e));
        }
    }
    let dst_stat = fstat_fd(dst_file.as_fd(), rel)?;
    drop(dst_file);

    if let Err(e) = renameat_fd(
        dst_parent_fd.as_fd(),
        &tmp_name,
        dst_parent_fd.as_fd(),
        leaf,
        rel,
    ) {
        let _ = unlinkat_fd(dst_parent_fd.as_fd(), &tmp_name, 0, rel);
        return Err(e);
    }
    if durable {
        sync_dir_fd(dst_parent_fd.as_fd(), parent)?;
    }
    Ok(dst_stat)
}

/// Verifies regular file `rel` strictly beneath `root_fd` matches `expected_blake3` and returns its stat.
pub fn verify_regular_beneath_fd(
    root_fd: BorrowedFd<'_>,
    rel: &Path,
    expected_blake3: [u8; 32],
) -> Result<EntryStat, CowError> {
    let mut file = open_regular_beneath_fd(root_fd, rel)?;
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
    if *hasher.finalize().as_bytes() != expected_blake3 {
        return Err(CowError::PostCommitBaseSyncFailed {
            path: rel.to_path_buf(),
            reason: "BLAKE3 digest mismatch against committed plan".to_string(),
        });
    }
    fstat_fd(file.as_fd(), rel)
}

fn validate_single_component(name: &OsStr, ctx: &Path) -> Result<(), CowError> {
    let bytes = name.as_bytes();
    if bytes.is_empty()
        || bytes == b"."
        || bytes == b".."
        || bytes.contains(&b'/')
        || bytes.contains(&0)
    {
        return Err(CowError::InvalidPath(ctx.to_path_buf()));
    }
    Ok(())
}

fn open_beneath_stepwise(
    root_fd: BorrowedFd<'_>,
    rel: &Path,
    leaf_flags: i32,
) -> Result<OwnedFd, CowError> {
    let parts: Vec<&OsStr> = rel
        .components()
        .filter_map(|c| match c {
            Component::Normal(name) => Some(name),
            _ => None,
        })
        .collect();
    if parts.is_empty() {
        return Err(CowError::InvalidPath(rel.to_path_buf()));
    }
    let mut cur_raw = root_fd.as_raw_fd();
    let mut held: Option<OwnedFd> = None;
    for (idx, part) in parts.iter().enumerate() {
        let is_last = idx + 1 == parts.len();
        let cname = os_to_cstring(part, rel)?;
        let flags = if is_last {
            leaf_flags | libc::O_NOFOLLOW | libc::O_CLOEXEC
        } else {
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC
        };
        // SAFETY: `cur_raw` is an open directory fd and `cname` is NUL-terminated.
        let next = unsafe { libc::openat(cur_raw, cname.as_ptr(), flags) };
        if next < 0 {
            return Err(map_confinement_error(rel, io::Error::last_os_error()));
        }
        // SAFETY: `next` is a newly opened descriptor.
        let owned = unsafe { OwnedFd::from_raw_fd(next) };
        cur_raw = owned.as_raw_fd();
        held = Some(owned);
    }
    held.ok_or_else(|| CowError::InvalidPath(rel.to_path_buf()))
}

fn map_confinement_error(rel: &Path, err: io::Error) -> CowError {
    match err.raw_os_error() {
        Some(libc::ELOOP) | Some(libc::EXDEV) | Some(libc::ENOTDIR) => {
            CowError::ConfinementViolation {
                path: rel.to_path_buf(),
                reason: err.to_string(),
            }
        }
        _ => CowError::io(rel, err),
    }
}

/// Opens a regular file strictly beneath an open `root_fd` without following symlinks or blocking on FIFOs.
#[allow(clippy::unnecessary_cast)]
pub fn open_regular_beneath_fd(root_fd: BorrowedFd<'_>, rel: &Path) -> Result<File, CowError> {
    let fd = open_beneath_fd(root_fd, rel, libc::O_RDONLY | libc::O_NONBLOCK)?;
    let file = File::from(fd);
    let meta = file.metadata().map_err(|e| CowError::io(rel, e))?;
    if (meta.mode() & (libc::S_IFMT as u32)) != (libc::S_IFREG as u32) {
        return Err(CowError::UnsupportedSpecialFile {
            path: rel.to_path_buf(),
            kind: classify_special_mode(meta.mode()),
        });
    }
    Ok(file)
}

/// Opens a regular file strictly beneath `root` without following symlinks or blocking on FIFOs.
pub fn open_regular_beneath(root: &Path, rel: &Path) -> Result<File, CowError> {
    let root_fd = open_dir_root_nofollow(root)?;
    open_regular_beneath_fd(root_fd.as_fd(), rel)
}
