#[cfg(any(target_os = "macos", test))]
use crate::confinement::validate_symlink_target;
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
use std::os::unix::ffi::OsStrExt;
#[cfg(any(target_os = "macos", test))]
use std::os::unix::fs::{symlink, MetadataExt};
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
    for entry_res in fs::read_dir(src_root).map_err(|e| CowError::io(src_root, e))? {
        let entry = entry_res.map_err(|e| CowError::io(src_root, e))?;
        let name = entry.file_name();
        if name == META_DIR_NAME {
            continue;
        }
        let src = src_root.join(&name);
        let dst = dst_root.join(&name);
        let rel = PathBuf::from(&name);
        let meta = fs::symlink_metadata(&src).map_err(|e| CowError::io(&src, e))?;
        let ftype = meta.file_type();
        if !ftype.is_dir() && !ftype.is_file() && !ftype.is_symlink() {
            handle_special(&src, meta.mode(), policy)?;
            continue;
        }
        if ftype.is_symlink() {
            let target = fs::read_link(&src).map_err(|e| CowError::io(&src, e))?;
            validate_symlink_target(&rel, target.as_os_str().as_bytes())?;
        }
        match ops.clonefile_nofollow(&src, &dst) {
            Ok(()) => {
                if ftype.is_dir() {
                    validate_cloned_dir(&dst, &rel, policy, 1, max_depth)?;
                }
            }
            Err(err) if ftype.is_dir() && is_clonefile_fallback_err(&err) => {
                clone_dir_entry_by_entry(ops, &src, &dst, &rel, policy, 1, max_depth)?;
            }
            Err(err) => return Err(CowError::io(&dst, err)),
        }
    }
    Ok(())
}

#[cfg(any(target_os = "macos", test))]
fn clone_dir_entry_by_entry<O: ApfsCloneOps>(
    ops: &O,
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
    fs::create_dir_all(dst_dir).map_err(|e| CowError::io(dst_dir, e))?;
    for entry_res in fs::read_dir(src_dir).map_err(|e| CowError::io(src_dir, e))? {
        let entry = entry_res.map_err(|e| CowError::io(src_dir, e))?;
        let name = entry.file_name();
        let src = src_dir.join(&name);
        let dst = dst_dir.join(&name);
        let rel = rel_dir.join(&name);
        let meta = fs::symlink_metadata(&src).map_err(|e| CowError::io(&src, e))?;
        let ftype = meta.file_type();
        if ftype.is_dir() {
            match ops.clonefile_nofollow(&src, &dst) {
                Ok(()) => {}
                Err(err) if is_clonefile_fallback_err(&err) => {
                    clone_dir_entry_by_entry(ops, &src, &dst, &rel, policy, depth + 1, max_depth)?;
                }
                Err(err) => return Err(CowError::io(&dst, err)),
            }
        } else if ftype.is_file() {
            ops.clonefile_nofollow(&src, &dst)
                .map_err(|e| CowError::io(&dst, e))?;
        } else if ftype.is_symlink() {
            let target = fs::read_link(&src).map_err(|e| CowError::io(&src, e))?;
            validate_symlink_target(&rel, target.as_os_str().as_bytes())?;
            symlink(&target, &dst).map_err(|e| CowError::io(&dst, e))?;
        } else {
            handle_special(&src, meta.mode(), policy)?;
        }
    }
    Ok(())
}

#[cfg(any(target_os = "macos", test))]
fn validate_cloned_dir(
    dir: &Path,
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
    for entry_res in fs::read_dir(dir).map_err(|e| CowError::io(dir, e))? {
        let entry = entry_res.map_err(|e| CowError::io(dir, e))?;
        let name = entry.file_name();
        let abs = dir.join(&name);
        let rel = rel_dir.join(&name);
        let meta = fs::symlink_metadata(&abs).map_err(|e| CowError::io(&abs, e))?;
        let ftype = meta.file_type();
        if ftype.is_dir() {
            validate_cloned_dir(&abs, &rel, policy, depth + 1, max_depth)?;
        } else if ftype.is_symlink() {
            let target = fs::read_link(&abs).map_err(|e| CowError::io(&abs, e))?;
            validate_symlink_target(&rel, target.as_os_str().as_bytes())?;
        } else if !ftype.is_file() {
            handle_special(&abs, meta.mode(), policy)?;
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
