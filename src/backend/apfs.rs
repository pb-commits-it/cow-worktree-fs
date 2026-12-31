#![allow(unsafe_code)]

#[cfg(any(target_os = "macos", test))]
use crate::confinement::{
    fstatat_nofollow_fd, open_dir_at_fd, open_dir_or_create_at_fd, open_dir_root_nofollow,
    read_dir_fd_entries, readlinkat_fd, symlinkat_fd, validate_symlink_target,
};
use crate::error::{CowError, SpecialFilePolicy};
#[cfg(any(target_os = "macos", test))]
use crate::merkle::manifest::META_DIR_NAME;
#[cfg(any(target_os = "macos", test))]
use crate::sys::classify_special_mode;
#[cfg(any(target_os = "macos", test))]
use std::fs;
#[cfg(any(target_os = "macos", test))]
use std::io;
#[cfg(any(target_os = "macos", test))]
use std::os::fd::{AsFd, BorrowedFd};
use std::path::Path;
#[cfg(any(target_os = "macos", test))]
use std::path::PathBuf;

/// Injectable `clonefile(2)` operations so macOS orchestration and fallback logic are testable on Linux.
#[cfg(any(target_os = "macos", test))]
pub(crate) trait ApfsCloneOps {
    fn clonefile_nofollow(&self, src: &Path, dst: &Path) -> io::Result<()>;
}

#[cfg(target_os = "macos")]
struct NativeApfsOps;

#[cfg(target_os = "macos")]
impl ApfsCloneOps for NativeApfsOps {
    fn clonefile_nofollow(&self, src: &Path, dst: &Path) -> io::Result<()> {
        const CLONE_NOFOLLOW: u32 = 0x0001;
        extern "C" {
            fn clonefile(
                src: *const libc::c_char,
                dst: *const libc::c_char,
                flags: u32,
            ) -> libc::c_int;
        }
        let csrc = crate::sys::os_to_cstring(src.as_os_str(), src)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in src path"))?;
        let cdst = crate::sys::os_to_cstring(dst.as_os_str(), dst)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in dst path"))?;
        // SAFETY: `csrc` and `cdst` are valid NUL-terminated strings.
        let rc = unsafe { clonefile(csrc.as_ptr(), cdst.as_ptr(), CLONE_NOFOLLOW) };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
}

/// Probes whether `clonefile(2)` succeeds on a temporary file inside `probe_dir`.
#[cfg(target_os = "macos")]
pub fn probe_apfs_clonefile(probe_dir: &Path) -> bool {
    let _ = fs::create_dir_all(probe_dir);
    let src = probe_dir.join(".apfs-probe-src");
    let dst = probe_dir.join(".apfs-probe-dst");
    let _ = fs::remove_file(&dst);
    if fs::write(&src, b"cow-wt-apfs-probe").is_err() {
        return false;
    }
    let ok = NativeApfsOps.clonefile_nofollow(&src, &dst).is_ok();
    let _ = fs::remove_file(&src);
    let _ = fs::remove_file(&dst);
    ok
}

/// Clones top-level entries of `src_root` (excluding `.cow-wt`) via APFS `clonefile(2)`.
pub fn clone_apfs_workspace(
    src_root: &Path,
    dst_root: &Path,
    policy: SpecialFilePolicy,
    max_depth: usize,
) -> Result<(), CowError> {
    #[cfg(target_os = "macos")]
    {
        clone_apfs_with_ops(&NativeApfsOps, src_root, dst_root, policy, max_depth)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (src_root, dst_root, policy, max_depth);
        Err(CowError::UnsupportedStrategy(
            crate::CowStrategy::ApfsClonefile,
        ))
    }
}

/// Orchestrates top-level `clonefile(2)` with `.cow-wt` exclusion and `ENOTSUP` recursive fallback.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn clone_apfs_with_ops<O: ApfsCloneOps>(
    ops: &O,
    src_root: &Path,
    dst_root: &Path,
    policy: SpecialFilePolicy,
    max_depth: usize,
) -> Result<(), CowError> {
    fs::create_dir_all(dst_root).map_err(|e| CowError::io(dst_root, e))?;
    let src_root_fd = open_dir_root_nofollow(src_root)?;
    let dst_root_fd = open_dir_root_nofollow(dst_root)?;
    let names = read_dir_fd_entries(src_root_fd.as_fd(), src_root)?;
    for name in names {
        if name == META_DIR_NAME {
            continue;
        }
        let src = src_root.join(&name);
        let dst = dst_root.join(&name);
        let rel = PathBuf::from(&name);
        let stat = fstatat_nofollow_fd(src_root_fd.as_fd(), &name, &rel)?;
        if !stat.is_dir() && !stat.is_regular() && !stat.is_symlink() {
            handle_special(&rel, stat.mode, policy)?;
            continue;
        }
        if stat.is_symlink() {
            let target = readlinkat_fd(src_root_fd.as_fd(), &name, &rel)?;
            validate_symlink_target(&rel, &target)?;
        }
        match ops.clonefile_nofollow(&src, &dst) {
            Ok(()) => {
                if stat.is_dir() {
                    let cloned_fd = open_dir_at_fd(dst_root_fd.as_fd(), &name, &rel)?;
                    validate_cloned_dir_fd(cloned_fd.as_fd(), &rel, policy, 1, max_depth)?;
                }
            }
            Err(err) if stat.is_dir() && is_clonefile_fallback_err(&err) => {
                let child_src_fd = open_dir_at_fd(src_root_fd.as_fd(), &name, &rel)?;
                let child_dst_fd =
                    open_dir_or_create_at_fd(dst_root_fd.as_fd(), &name, 0o755, &rel)?;
                clone_dir_entry_by_entry_fd(
                    ops,
                    child_src_fd.as_fd(),
                    child_dst_fd.as_fd(),
                    &src,
                    &dst,
                    &rel,
                    policy,
                    1,
                    max_depth,
                )?;
            }
            Err(err) => return Err(CowError::io(&dst, err)),
        }
    }
    Ok(())
}

#[cfg(any(target_os = "macos", test))]
#[allow(clippy::too_many_arguments)]
fn clone_dir_entry_by_entry_fd<O: ApfsCloneOps>(
    ops: &O,
    src_dir_fd: BorrowedFd<'_>,
    dst_dir_fd: BorrowedFd<'_>,
    src_dir: &Path,
    dst_dir: &Path,
    rel_dir: &Path,
    policy: SpecialFilePolicy,
    depth: usize,
    max_depth: usize,
) -> Result<(), CowError> {
    if depth > max_depth {
        return Err(CowError::LimitExceeded(format!(
            "directory nesting depth exceeded {max_depth}"
        )));
    }
    let names = read_dir_fd_entries(src_dir_fd, rel_dir)?;
    for name in names {
        let src = src_dir.join(&name);
        let dst = dst_dir.join(&name);
        let rel = rel_dir.join(&name);
        let stat = fstatat_nofollow_fd(src_dir_fd, &name, &rel)?;
        if stat.is_dir() {
            match ops.clonefile_nofollow(&src, &dst) {
                Ok(()) => {
                    let cloned_fd = open_dir_at_fd(dst_dir_fd, &name, &rel)?;
                    validate_cloned_dir_fd(cloned_fd.as_fd(), &rel, policy, depth + 1, max_depth)?;
                }
                Err(err) if is_clonefile_fallback_err(&err) => {
                    let child_src_fd = open_dir_at_fd(src_dir_fd, &name, &rel)?;
                    let child_dst_fd = open_dir_or_create_at_fd(dst_dir_fd, &name, 0o755, &rel)?;
                    clone_dir_entry_by_entry_fd(
                        ops,
                        child_src_fd.as_fd(),
                        child_dst_fd.as_fd(),
                        &src,
                        &dst,
                        &rel,
                        policy,
                        depth + 1,
                        max_depth,
                    )?;
                }
                Err(err) => return Err(CowError::io(&dst, err)),
            }
        } else if stat.is_regular() {
            ops.clonefile_nofollow(&src, &dst)
                .map_err(|e| CowError::io(&dst, e))?;
        } else if stat.is_symlink() {
            let target = readlinkat_fd(src_dir_fd, &name, &rel)?;
            validate_symlink_target(&rel, &target)?;
            symlinkat_fd(&target, dst_dir_fd, &name, &rel)?;
        } else {
            handle_special(&rel, stat.mode, policy)?;
        }
    }
    Ok(())
}

#[cfg(any(target_os = "macos", test))]
fn validate_cloned_dir_fd(
    dir_fd: BorrowedFd<'_>,
    rel_dir: &Path,
    policy: SpecialFilePolicy,
    depth: usize,
    max_depth: usize,
) -> Result<(), CowError> {
    if depth > max_depth {
        return Err(CowError::LimitExceeded(format!(
            "directory nesting depth exceeded {max_depth}"
        )));
    }
    let names = read_dir_fd_entries(dir_fd, rel_dir)?;
    for name in names {
        let rel = rel_dir.join(&name);
        let stat = fstatat_nofollow_fd(dir_fd, &name, &rel)?;
        if stat.is_dir() {
            let child_fd = open_dir_at_fd(dir_fd, &name, &rel)?;
            validate_cloned_dir_fd(child_fd.as_fd(), &rel, policy, depth + 1, max_depth)?;
        } else if stat.is_symlink() {
            let target = readlinkat_fd(dir_fd, &name, &rel)?;
            validate_symlink_target(&rel, &target)?;
        } else if !stat.is_regular() {
            handle_special(&rel, stat.mode, policy)?;
        }
    }
    Ok(())
}

#[cfg(any(target_os = "macos", test))]
fn handle_special(path: &Path, mode: u32, policy: SpecialFilePolicy) -> Result<(), CowError> {
    match policy {
        SpecialFilePolicy::Reject => Err(CowError::UnsupportedSpecialFile {
            path: path.to_path_buf(),
            kind: classify_special_mode(mode),
        }),
        SpecialFilePolicy::Skip => Ok(()),
    }
}

#[cfg(any(target_os = "macos", test))]
fn is_clonefile_fallback_err(err: &io::Error) -> bool {
    err.raw_os_error()
        .is_some_and(|c| c == libc::ENOTSUP || c == libc::EOPNOTSUPP || c == libc::EINVAL)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use tempfile::TempDir;

    struct MockApfs {
        fail_dir_with_enotsup: bool,
        calls: Mutex<Vec<String>>,
    }

    impl ApfsCloneOps for MockApfs {
        fn clonefile_nofollow(&self, src: &Path, dst: &Path) -> io::Result<()> {
            self.calls
                .lock()
                .unwrap()
                .push(src.file_name().unwrap().to_string_lossy().into_owned());
            let meta = fs::symlink_metadata(src)?;
            if meta.file_type().is_dir() {
                if self.fail_dir_with_enotsup {
                    return Err(io::Error::from_raw_os_error(libc::ENOTSUP));
                }
                fs::create_dir_all(dst)?;
                return Ok(());
            }
            fs::copy(src, dst)?;
            Ok(())
        }
    }

    #[test]
    fn skips_cow_wt_and_falls_back_on_enotsup() {
        let root = TempDir::new().unwrap();
        fs::create_dir_all(root.path().join(".cow-wt/forks")).unwrap();
        fs::create_dir_all(root.path().join("src")).unwrap();
        fs::write(root.path().join("src/a.rs"), b"fn a() {}").unwrap();
        fs::write(root.path().join(".cow-wt/state.json"), b"{}").unwrap();

        let dst = root.path().join(".cow-wt/forks/f0");
        let ops = MockApfs {
            fail_dir_with_enotsup: true,
            calls: Mutex::new(Vec::new()),
        };
        clone_apfs_with_ops(&ops, root.path(), &dst, SpecialFilePolicy::Skip, 64).unwrap();

        assert!(dst.join("src/a.rs").exists());
        assert!(!dst.join(".cow-wt").exists());
        let calls = ops.calls.lock().unwrap();
        assert!(!calls.iter().any(|n| n == ".cow-wt"));
        assert!(calls.iter().any(|n| n == "a.rs"));
    }
}
