use cow_worktree_fs::{CowStrategy, ForkId, PoolConfig, WorkspacePool};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use tempfile::TempDir;

fn populate_sample_workspace(root: &std::path::Path) {
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("node_modules/pkg")).unwrap();
    fs::create_dir_all(root.join("target/debug")).unwrap();
    fs::write(
        root.join("src/main.rs"),
        b"fn main() { println!(\"v1\"); }\n",
    )
    .unwrap();
    fs::write(
        root.join("node_modules/pkg/index.js"),
        b"module.exports = 42;\n",
    )
    .unwrap();
    fs::write(root.join("target/debug/cache.bin"), vec![0xAB; 64 * 1024]).unwrap();
    std::os::unix::fs::symlink("../src/main.rs", root.join("node_modules/link_main.rs")).unwrap();
}

#[test]
fn hardlink_cow_zero_bleed_and_stat_cache() {
    let dir = TempDir::new().unwrap();
    populate_sample_workspace(dir.path());

    // Age mtimes into the past so untouched files hit the stat cache (past the racy-mtime window).
    let old_time = libc::timespec {
        tv_sec: 1_700_000_000,
        tv_nsec: 0,
    };
    for rel in [
        "src/main.rs",
        "node_modules/pkg/index.js",
        "target/debug/cache.bin",
    ] {
        let p = dir.path().join(rel);
        let cstr = std::ffi::CString::new(p.as_os_str().as_encoded_bytes()).unwrap();
        let times = [old_time, old_time];
        // SAFETY: valid C path and 2-element timespec array.
        let rc = unsafe { libc::utimensat(libc::AT_FDCWD, cstr.as_ptr(), times.as_ptr(), 0) };
        assert_eq!(rc, 0);
    }

    let cfg = PoolConfig::default().with_force_strategy(Some(CowStrategy::HardlinkCow));
    let pool = WorkspacePool::open_or_init(dir.path(), cfg).unwrap();
    assert_eq!(pool.probe_strategy(), CowStrategy::HardlinkCow);

    let fork_a = pool.fork("agent-a").unwrap();
    let fork_b = pool.fork("agent-b").unwrap();

    // Untouched hardlink files share base inode and are read-only (0444).
    let meta_a = fs::symlink_metadata(fork_a.path().join("src/main.rs")).unwrap();
    let meta_b = fs::symlink_metadata(fork_b.path().join("src/main.rs")).unwrap();
    assert_eq!(meta_a.ino(), meta_b.ino());
    assert_eq!(meta_a.mode() & 0o222, 0);

    // Direct O_WRONLY open fails on read-only hardlink farm (guarding against accidental bleed).
    assert!(fs::OpenOptions::new()
        .write(true)
        .open(fork_a.path().join("src/main.rs"))
        .is_err());

    // Copy-up write in fork A must not bleed to base or fork B.
    fork_a
        .write_cow("src/main.rs", b"fn main() { println!(\"v2-fork-a\"); }\n")
        .unwrap();
    fork_a
        .write_cow("target/debug/cache.bin", &[0xCD; 64 * 1024])
        .unwrap();

    assert_eq!(
        fs::read(dir.path().join("src/main.rs")).unwrap(),
        b"fn main() { println!(\"v1\"); }\n"
    );
    assert_eq!(
        fs::read(fork_b.path().join("src/main.rs")).unwrap(),
        b"fn main() { println!(\"v1\"); }\n"
    );

    // Diff excludes ephemera (`target/**`, `node_modules/**`) by default and hits stat cache.
    let diff_a = pool.diff(ForkId("agent-a".into())).unwrap();
    assert_eq!(diff_a.modified.len(), 1);
    assert!(diff_a.modified.contains_key(&PathBuf::from("src/main.rs")));
    assert!(diff_a.added.is_empty());
    assert!(diff_a.deleted.is_empty());
    assert!(diff_a.stats.cache_hits >= 1);

    // Including ephemera reveals the mutated cache file as well.
    let diff_a_all = pool
        .diff_with_options(&ForkId("agent-a".into()), true)
        .unwrap();
    assert!(diff_a_all
        .modified
        .contains_key(&PathBuf::from("target/debug/cache.bin")));

    // Fork B remains clean.
    let diff_b = pool.diff(ForkId("agent-b".into())).unwrap();
    assert!(diff_b.is_empty());

    // Clean discard removes read-only hardlink farms without error.
    pool.discard(ForkId("agent-a".into())).unwrap();
    pool.discard(ForkId("agent-b".into())).unwrap();
    assert!(!fork_a.path().exists());
    assert!(!fork_b.path().exists());
}

#[test]
fn racy_same_tick_same_size_overwrite_is_detected() {
    let dir = TempDir::new().unwrap();
    fs::write(dir.path().join("config.txt"), b"AAAA1111").unwrap();

    let pool = WorkspacePool::open_or_init(dir.path(), PoolConfig::default()).unwrap();
    let fork_a = pool.fork("racy-a").unwrap();

    // Immediately replace with identical byte length inside the coarse timestamp window.
    fork_a.write_cow("config.txt", b"BBBB2222").unwrap();

    let diff = pool.diff(ForkId("racy-a".into())).unwrap();
    assert!(
        diff.modified.contains_key(&PathBuf::from("config.txt")),
        "same-tick same-size edit must never be missed by stat cache"
    );
}

#[test]
fn tmpfs_hardlink_parity() {
    let shm = std::path::Path::new("/dev/shm");
    if !shm.is_dir() {
        return;
    }
    let dir = TempDir::new_in(shm).unwrap();
    populate_sample_workspace(dir.path());
    let pool = WorkspacePool::open_or_init(dir.path(), PoolConfig::default()).unwrap();
    let f1 = pool.fork("shm-1").unwrap();
    let f2 = pool.fork("shm-2").unwrap();
    f1.write_cow("src/main.rs", b"shm-mutated").unwrap();
    assert_eq!(
        fs::read(f2.path().join("src/main.rs")).unwrap(),
        b"fn main() { println!(\"v1\"); }\n"
    );
    pool.discard(ForkId("shm-1".into())).unwrap();
    pool.discard(ForkId("shm-2".into())).unwrap();
}

#[test]
fn live_reflink_or_apfs_parity_when_available() {
    let dir = if let Ok(reflink_root) = std::env::var("COW_TEST_REFLINK_DIR") {
        let p = PathBuf::from(reflink_root);
        if p.is_dir() {
            Some(TempDir::new_in(p).unwrap())
        } else {
            None
        }
    } else if cfg!(target_os = "macos") {
        Some(TempDir::new().unwrap())
    } else {
        None
    };

    let Some(dir) = dir else {
        // On ext4 hosts without a Btrfs/XFS mount, unit tests exercise FICLONE/APFS orchestration.
        return;
    };

    populate_sample_workspace(dir.path());
    let pool = WorkspacePool::open_or_init(dir.path(), PoolConfig::default()).unwrap();
    if cfg!(target_os = "macos") {
        assert_eq!(pool.probe_strategy(), CowStrategy::ApfsClonefile);
    } else {
        assert_eq!(pool.probe_strategy(), CowStrategy::LinuxFiclone);
    }

    let fork_a = pool.fork("cow-a").unwrap();
    let fork_b = pool.fork("cow-b").unwrap();

    // True CoW filesystems allow direct in-place mutation without bleeding to base or fork B.
    fs::write(fork_a.path().join("src/main.rs"), b"cow-direct-write").unwrap();
    assert_eq!(
        fs::read(dir.path().join("src/main.rs")).unwrap(),
        b"fn main() { println!(\"v1\"); }\n"
    );
    assert_eq!(
        fs::read(fork_b.path().join("src/main.rs")).unwrap(),
        b"fn main() { println!(\"v1\"); }\n"
    );

    let diff_a = pool.diff(ForkId("cow-a".into())).unwrap();
    assert!(diff_a.modified.contains_key(&PathBuf::from("src/main.rs")));
    let diff_b = pool.diff(ForkId("cow-b".into())).unwrap();
    assert!(diff_b.is_empty());

    pool.discard(ForkId("cow-a".into())).unwrap();
    pool.discard(ForkId("cow-b".into())).unwrap();
}
