use crate::error::CowError;
use crate::merkle::manifest::META_DIR_NAME;
use crate::sys::{classify_special_mode, os_to_cstring};
use crate::EntryKind;
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

/// Maximum permitted symbolic link target length in bytes.
pub const MAX_SYMLINK_TARGET_BYTES: usize = 4096;
/// Maximum symlink dereference depth when verifying multi-hop symlink chains.
pub const MAX_SYMLINK_HOPS: usize = 40;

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
/// and multi-hop escapes such as `q -> .` followed by `p -> q/..`.
pub fn validate_symlink_chains(entries: &BTreeMap<PathBuf, EntryKind>) -> Result<(), CowError> {
    for (link_path, kind) in entries {
        let EntryKind::Symlink { target } = kind else {
            continue;
        };
        validate_symlink_target(link_path, target.as_slice())?;
        resolve_chain_from(link_path, target.as_slice(), entries)?;
    }
    Ok(())
}

fn resolve_chain_from(
    origin_link: &Path,
    initial_target: &[u8],
    entries: &BTreeMap<PathBuf, EntryKind>,
) -> Result<(), CowError> {
    let origin_str = String::from_utf8_lossy(initial_target).into_owned();
    let mut stack: Vec<Vec<u8>> = Vec::new();
    if let Some(parent) = origin_link.parent() {
        for comp in parent.components() {
            if let Component::Normal(name) = comp {
                stack.push(name.as_bytes().to_vec());
            }
        }
    }
    let mut remaining: Vec<Vec<u8>> = split_target_components(initial_target);
    let mut hops = 0usize;

    while !remaining.is_empty() {
        let part = remaining.remove(0);
        if part.is_empty() || part == b"." {
            continue;
        }
        if part == b".." {
            if stack.pop().is_none() {
                return Err(CowError::SymlinkEscape {
                    path: origin_link.to_path_buf(),
                    target: origin_str,
                });
            }
            continue;
        }
        stack.push(part);
        if stack.first().map(Vec::as_slice) == Some(META_DIR_NAME.as_bytes()) {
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
            hops += 1;
            if hops > MAX_SYMLINK_HOPS {
                return Err(CowError::SymlinkEscape {
                    path: origin_link.to_path_buf(),
                    target: origin_str,
                });
            }
            validate_symlink_target(&cur_path, next_target.as_slice())?;
            stack.pop();
            let mut next_parts = split_target_components(next_target.as_slice());
            next_parts.append(&mut remaining);
            remaining = next_parts;
        }
    }
    Ok(())
}

fn split_target_components(target: &[u8]) -> Vec<Vec<u8>> {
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

/// Opens a directory root descriptor (`O_RDONLY | O_DIRECTORY | O_CLOEXEC`).
pub fn open_dir_root(root: &Path) -> Result<OwnedFd, CowError> {
    let croot = os_to_cstring(root.as_os_str(), root)?;
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC;
    // SAFETY: `croot` is a valid NUL-terminated path string.
    let fd = unsafe { libc::open(croot.as_ptr(), flags) };
    if fd < 0 {
        return Err(CowError::io(root, io::Error::last_os_error()));
    }
    // SAFETY: `fd` is a newly opened descriptor owned exclusively here.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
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
/// If `rel` is empty, duplicates `root_fd` via `O_RDONLY | O_DIRECTORY | O_CLOEXEC`.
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

/// Opens a regular file strictly beneath `root` without following symlinks or blocking on FIFOs.
#[allow(clippy::unnecessary_cast)]
pub fn open_regular_beneath(root: &Path, rel: &Path) -> Result<File, CowError> {
    let root_fd = open_dir_root(root)?;
    let fd = open_beneath_fd(root_fd.as_fd(), rel, libc::O_RDONLY | libc::O_NONBLOCK)?;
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
