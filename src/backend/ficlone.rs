#![allow(unsafe_code)]

#[cfg(any(target_os = "linux", test))]
use crate::confinement::{
    fstat_fd, fstatat_nofollow_fd, open_dir_at_fd, open_dir_or_create_at_fd,
    open_dir_root_nofollow, open_file_create_new_beneath_fd, open_file_read_at_fd,
    read_dir_fd_entries, readlinkat_fd, symlinkat_fd, validate_symlink_target,
};
use crate::error::{CowError, SpecialFilePolicy};
#[cfg(any(target_os = "linux", test))]
use crate::merkle::manifest::META_DIR_NAME;
#[cfg(any(target_os = "linux", test))]
use crate::sys::{classify_special_mode, set_fd_mtime_ns};
#[cfg(target_os = "linux")]
use std::fs::OpenOptions;
#[cfg(any(target_os = "linux", test))]
use std::fs::{self, File};
#[cfg(any(target_os = "linux", test))]
use std::io;
#[cfg(any(target_os = "linux", test))]
use std::os::fd::{AsFd, BorrowedFd};
#[cfg(any(target_os = "linux", test))]
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
#[cfg(any(target_os = "linux", test))]
use std::path::PathBuf;

/// Linux `FICLONE` ioctl request code (`_IOW(0x94, 9, int)`).
#[cfg(target_os = "linux")]
pub const FICLONE: libc::c_ulong = 0x4004_9409;

/// Injectable `ioctl(FICLONE)` operations for deterministic unit testing on ext4 hosts.
#[cfg(any(target_os = "linux", test))]
pub(crate) trait FicloneOps {
    fn clone_fd(&self, src: &File, dst: &File) -> io::Result<()>;
}

#[cfg(target_os = "linux")]
struct NativeFicloneOps;

#[cfg(target_os = "linux")]
impl FicloneOps for NativeFicloneOps {
    fn clone_fd(&self, src: &File, dst: &File) -> io::Result<()> {
        use std::os::fd::AsRawFd;
        // SAFETY: `dst` and `src` are valid open file descriptors; `FICLONE` takes `c_int` src fd.
        let rc = unsafe { libc::ioctl(dst.as_raw_fd(), FICLONE as _, src.as_raw_fd()) };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
}

/// Probes whether the filesystem hosting `probe_dir` supports `ioctl(FICLONE)`.
#[cfg(target_os = "linux")]
pub fn probe_ficlone(probe_dir: &Path) -> bool {
    let _ = fs::create_dir_all(probe_dir);
    let src_path = probe_dir.join(".ficlone-probe-src");
    let dst_path = probe_dir.join(".ficlone-probe-dst");
    let _ = fs::remove_file(&dst_path);
    if fs::write(&src_path, vec![0x5Au8; 4096]).is_err() {
        return false;
    }
    let ok = (|| -> io::Result<()> {
        let src = File::open(&src_path)?;
        let dst = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&dst_path)?;
        NativeFicloneOps.clone_fd(&src, &dst)
    })()
    .is_ok();
    let _ = fs::remove_file(&src_path);
    let _ = fs::remove_file(&dst_path);
    ok
}

/// Clones `src_root` into `dst_root` using Linux `ioctl(FICLONE)`, skipping `.cow-wt`.
pub fn clone_ficlone_workspace(
    src_root: &Path,
    dst_root: &Path,
    policy: SpecialFilePolicy,
    max_depth: usize,
) -> Result<(), CowError> {
    #[cfg(target_os = "linux")]
    {
        clone_ficlone_with_ops(&NativeFicloneOps, src_root, dst_root, policy, max_depth)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (src_root, dst_root, policy, max_depth);
        Err(CowError::UnsupportedStrategy(
            crate::CowStrategy::LinuxFiclone,
        ))
    }
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn clone_ficlone_with_ops<O: FicloneOps>(
    ops: &O,
    src_root: &Path,
    dst_root: &Path,
    policy: SpecialFilePolicy,
    max_depth: usize,
) -> Result<(), CowError> {
    fs::create_dir_all(dst_root).map_err(|e| CowError::io(dst_root, e))?;
    let src_fd = open_dir_root_nofollow(src_root)?;
    let dst_fd = open_dir_root_nofollow(dst_root)?;
    clone_dir_recursive_fd(
        ops,
        src_fd.as_fd(),
        dst_fd.as_fd(),
        Path::new(""),
        policy,
        0,
        max_depth,
    )
}

#[cfg(any(target_os = "linux", test))]
fn clone_dir_recursive_fd<O: FicloneOps>(
    ops: &O,
    src_dir_fd: BorrowedFd<'_>,
    dst_dir_fd: BorrowedFd<'_>,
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
        if depth == 0 && name == META_DIR_NAME {
            continue;
        }
        let rel = if rel_dir.as_os_str().is_empty() {
            PathBuf::from(&name)
        } else {
            rel_dir.join(&name)
        };
        let stat = fstatat_nofollow_fd(src_dir_fd, &name, &rel)?;
        if stat.is_dir() {
            let child_src = open_dir_at_fd(src_dir_fd, &name, &rel)?;
            let child_dst = open_dir_or_create_at_fd(dst_dir_fd, &name, 0o755, &rel)?;
            clone_dir_recursive_fd(
                ops,
                child_src.as_fd(),
                child_dst.as_fd(),
                &rel,
                policy,
                depth + 1,
                max_depth,
            )?;
        } else if stat.is_regular() {
            let src_file = open_file_read_at_fd(src_dir_fd, &name, &rel)?;
            let src_stat = fstat_fd(src_file.as_fd(), &rel)?;
            let mode = src_stat.mode & 0o777;
            let dst_file = open_file_create_new_beneath_fd(dst_dir_fd, &name, mode, &rel)?;
            ops.clone_fd(&src_file, &dst_file)
                .map_err(|e| CowError::io(&rel, e))?;
            dst_file
                .set_permissions(fs::Permissions::from_mode(mode))
                .map_err(|e| CowError::io(&rel, e))?;
            set_fd_mtime_ns(&dst_file, src_stat.mtime_ns).map_err(|e| CowError::io(&rel, e))?;
        } else if stat.is_symlink() {
            let target = readlinkat_fd(src_dir_fd, &name, &rel)?;
            validate_symlink_target(&rel, &target)?;
            symlinkat_fd(&target, dst_dir_fd, &name, &rel)?;
        } else {
            match policy {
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Seek, SeekFrom, Write};
    use std::os::unix::fs::MetadataExt;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tempfile::TempDir;

    struct MockFiclone {
        clones: AtomicUsize,
    }

    impl FicloneOps for MockFiclone {
        fn clone_fd(&self, src: &File, dst: &File) -> io::Result<()> {
            self.clones.fetch_add(1, Ordering::SeqCst);
            let mut s = src.try_clone()?;
            let mut d = dst.try_clone()?;
            s.seek(SeekFrom::Start(0))?;
            let mut buf = Vec::new();
            s.read_to_end(&mut buf)?;
            d.write_all(&buf)?;
            Ok(())
        }
    }

    #[test]
    fn mock_ficlone_preserves_mtime_exec_and_skips_meta_dir() {
        let root = TempDir::new().unwrap();
        fs::create_dir_all(root.path().join(".cow-wt")).unwrap();
        fs::create_dir_all(root.path().join("bin")).unwrap();
        let script = root.path().join("bin/run.sh");
        fs::write(&script, b"#!/bin/sh\necho hi\n").unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();

        let dst = TempDir::new().unwrap();
        let ops = MockFiclone {
            clones: AtomicUsize::new(0),
        };
        clone_ficlone_with_ops(&ops, root.path(), dst.path(), SpecialFilePolicy::Reject, 64)
            .unwrap();

        assert_eq!(ops.clones.load(Ordering::SeqCst), 1);
        assert!(!dst.path().join(".cow-wt").exists());
        let cloned = dst.path().join("bin/run.sh");
        assert_eq!(fs::read(&cloned).unwrap(), b"#!/bin/sh\necho hi\n");
        assert_ne!(fs::metadata(&cloned).unwrap().mode() & 0o111, 0);
    }
}
