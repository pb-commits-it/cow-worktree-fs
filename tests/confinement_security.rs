use cow_worktree_fs::confinement::{open_regular_beneath, validate_symlink_target};
use cow_worktree_fs::{
    CowError, CowStrategy, ForkId, MergeConflict, PoolConfig, SpecialFileKind, WorkspacePool,
};
use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

#[test]
fn rejects_escaping_symlink_in_base_and_fork() {
    let dir = TempDir::new().unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();
    symlink("../../etc/passwd", dir.path().join("src/escape")).unwrap();

    let err = WorkspacePool::open_or_init(dir.path(), PoolConfig::default()).unwrap_err();
    assert!(
        matches!(err, CowError::SymlinkEscape { .. }),
        "expected SymlinkEscape, got {err:?}"
    );

    // Safe workspace initialized cleanly, then fork injects an escaping symlink.
    let safe_dir = TempDir::new().unwrap();
    fs::create_dir_all(safe_dir.path().join("a/b")).unwrap();
    fs::write(safe_dir.path().join("a/b/ok.txt"), b"ok").unwrap();
    let pool = WorkspacePool::open_or_init(safe_dir.path(), PoolConfig::default()).unwrap();
    let f = pool.fork("sym-test").unwrap();
    symlink("../../../etc/hosts", f.path().join("a/b/bad")).unwrap();

    let diff_err = pool.diff(ForkId("sym-test".into())).unwrap_err();
    assert!(
        matches!(diff_err, CowError::SymlinkEscape { .. }),
        "expected SymlinkEscape on fork diff, got {diff_err:?}"
    );

    // Symlink pointing into reserved .cow-wt metadata dir is also rejected.
    assert!(matches!(
        validate_symlink_target(Path::new("a/link"), b"../.cow-wt/state.json"),
        Err(CowError::SymlinkEscape { .. })
    ));
    // Valid internal relative symlink is accepted.
    assert!(validate_symlink_target(Path::new("a/b/link"), b"../b/ok.txt").is_ok());
}

#[test]
fn blocks_directory_swap_toctou_with_resolve_beneath() {
    let outer = TempDir::new().unwrap();
    let ws = outer.path().join("ws");
    let secret_dir = outer.path().join("outside");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&secret_dir).unwrap();
    fs::write(secret_dir.join("secret.txt"), b"outside-secret").unwrap();

    // Simulate directory swap: `ws/sub` replaced with symlink to `outside`.
    symlink(&secret_dir, ws.join("sub")).unwrap();

    let err = open_regular_beneath(&ws, Path::new("sub/secret.txt")).unwrap_err();
    assert!(
        matches!(err, CowError::ConfinementViolation { .. }),
        "expected ConfinementViolation on directory-swap symlink, got {err:?}"
    );

    // Legitimate nested regular file opens cleanly.
    fs::create_dir_all(ws.join("real/nested")).unwrap();
    fs::write(ws.join("real/nested/data.txt"), b"inside").unwrap();
    let f = open_regular_beneath(&ws, Path::new("real/nested/data.txt")).unwrap();
    assert_eq!(f.metadata().unwrap().len(), 6);
}

#[test]
fn rejects_fifo_and_unix_socket_injection_without_blocking() {
    let dir = TempDir::new_in("/tmp").unwrap();
    fs::write(dir.path().join("legit.txt"), b"hello").unwrap();
    let pool = WorkspacePool::open_or_init(dir.path(), PoolConfig::default()).unwrap();

    // Inject FIFO into fork 1.
    let f1 = pool.fork("fifo-fork").unwrap();
    let fifo_path = f1.path().join("trap.fifo");
    let cpath = CString::new(fifo_path.as_os_str().as_bytes()).unwrap();
    // SAFETY: valid NUL-terminated path and mode.
    let rc = unsafe { libc::mkfifo(cpath.as_ptr(), 0o600) };
    assert_eq!(rc, 0);

    let err = pool.diff(ForkId("fifo-fork".into())).unwrap_err();
    assert!(
        matches!(
            err,
            CowError::UnsupportedSpecialFile {
                kind: SpecialFileKind::Fifo,
                ..
            }
        ),
        "expected FIFO rejection, got {err:?}"
    );

    // Inject Unix domain socket into fork 2.
    let f2 = pool.fork("sock-fork").unwrap();
    let sock_path = f2.path().join("trap.sock");
    let _listener = UnixListener::bind(&sock_path).unwrap();

    let err2 = pool.diff(ForkId("sock-fork".into())).unwrap_err();
    assert!(
        matches!(
            err2,
            CowError::UnsupportedSpecialFile {
                kind: SpecialFileKind::Socket,
                ..
            }
        ),
        "expected Socket rejection, got {err2:?}"
    );
}

#[test]
fn detects_hardlink_chmod_in_place_write_violation() {
    let dir = TempDir::new().unwrap();
    fs::write(dir.path().join("shared.txt"), b"original-payload-1234").unwrap();

    let cfg = PoolConfig::default().with_force_strategy(Some(CowStrategy::HardlinkCow));
    let pool = WorkspacePool::open_or_init(dir.path(), cfg).unwrap();

    let fork_a = pool.fork("rogue-a").unwrap();
    let _fork_b = pool.fork("innocent-b").unwrap();

    let shared_a = fork_a.path().join("shared.txt");
    let base_ino = fs::symlink_metadata(&shared_a).unwrap().ino();

    // Rogue process bypasses 0444 by running chmod u+w and mutating the hardlinked inode in place
    // with the exact same byte length.
    fs::set_permissions(&shared_a, fs::Permissions::from_mode(0o644)).unwrap();
    fs::write(&shared_a, b"CORRUPTD-payload-1234").unwrap();

    // Live user workspace root must remain untouched and intact.
    assert_eq!(
        fs::read(dir.path().join("shared.txt")).unwrap(),
        b"original-payload-1234"
    );

    // Diff on rogue fork must report HardlinkInPlaceViolation for base_ino.
    let diff_a = pool.diff(ForkId("rogue-a".into())).unwrap();
    assert!(
        diff_a.violations.iter().any(|v| matches!(
            v,
            MergeConflict::HardlinkInPlaceViolation { path, base_ino: ino }
            if path == &PathBuf::from("shared.txt") && *ino == base_ino
        )),
        "expected HardlinkInPlaceViolation in fork_a diff, got {:?}",
        diff_a.violations
    );

    // Even if rogue fork unlinks its entry afterward, inspecting innocent fork B detects the mutated base inode.
    fs::remove_file(&shared_a).unwrap();
    let diff_b = pool.diff(ForkId("innocent-b".into())).unwrap();
    assert!(
        diff_b.violations.iter().any(|v| matches!(
            v,
            MergeConflict::HardlinkInPlaceViolation { path, base_ino: ino }
            if path == &PathBuf::from("shared.txt") && *ino == base_ino
        )),
        "expected HardlinkInPlaceViolation in fork_b diff after unlink, got {:?}",
        diff_b.violations
    );

    // Reject invalid fork labels (traversal, flags, NUL, hidden).
    for bad in ["../pwn", "/etc", ".hidden", "-rf", "a/b", "", "a\0b"] {
        assert!(matches!(pool.fork(bad), Err(CowError::InvalidForkLabel(_))));
    }
}

#[test]
fn rejects_chained_symlink_escape_in_fork_and_collaborative_merge() {
    let dir = TempDir::new().unwrap();
    fs::write(dir.path().join("seed.txt"), b"ok").unwrap();
    let pool = WorkspacePool::open_or_init(dir.path(), PoolConfig::default()).unwrap();

    // Single fork chaining `q -> .` and `p -> q/..` escapes workspace root physically.
    let f1 = pool.fork("chain-single").unwrap();
    symlink(".", f1.path().join("q")).unwrap();
    symlink("q/..", f1.path().join("p")).unwrap();
    let err = pool.diff(ForkId("chain-single".into())).unwrap_err();
    assert!(
        matches!(err, CowError::SymlinkEscape { .. }),
        "expected SymlinkEscape for chained symlinks, got {err:?}"
    );

    // Two forks collaboratively creating `q -> .` (fork A) and `p -> q/..` (fork B) must be rejected at merge.
    let fa = pool.fork("chain-a").unwrap();
    let fb = pool.fork("chain-b").unwrap();
    symlink(".", fa.path().join("q")).unwrap();
    symlink("q/..", fb.path().join("p")).unwrap();
    let merge_err = pool
        .merge_atomic(&[ForkId("chain-a".into()), ForkId("chain-b".into())])
        .unwrap_err();
    assert!(
        matches!(
            merge_err,
            cow_worktree_fs::MergeError::Backend(CowError::SymlinkEscape { .. })
        ),
        "expected collaborative chained SymlinkEscape on merge, got {merge_err:?}"
    );
    assert!(!dir.path().join("q").exists());
    assert!(!dir.path().join("p").exists());
}

#[test]
fn hardlink_tamper_with_mtime_and_chmod_restore_caught_across_later_fork() {
    let dir = TempDir::new().unwrap();
    let file_path = dir.path().join("secret.txt");
    fs::write(&file_path, b"original-1234567").unwrap();

    let old_time = libc::timespec {
        tv_sec: 1_700_000_000,
        tv_nsec: 0,
    };
    let cpath = CString::new(file_path.as_os_str().as_bytes()).unwrap();
    let times = [old_time, old_time];
    // SAFETY: valid C path and timespec array.
    let rc = unsafe { libc::utimensat(libc::AT_FDCWD, cpath.as_ptr(), times.as_ptr(), 0) };
    assert_eq!(rc, 0);

    let cfg = PoolConfig::default().with_force_strategy(Some(CowStrategy::HardlinkCow));
    let pool = WorkspacePool::open_or_init(dir.path(), cfg).unwrap();
    let f1 = pool.fork("tamper-1").unwrap();

    // Rogue agent chmods +w, overwrites same length, restores old mtime, and restores 0444.
    let target = f1.path().join("secret.txt");
    fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
    fs::write(&target, b"CORRUPTD-1234567").unwrap();
    let ctgt = CString::new(target.as_os_str().as_bytes()).unwrap();
    // SAFETY: valid C path and timespec array.
    let rc = unsafe { libc::utimensat(libc::AT_FDCWD, ctgt.as_ptr(), times.as_ptr(), 0) };
    assert_eq!(rc, 0);
    fs::set_permissions(&target, fs::Permissions::from_mode(0o444)).unwrap();

    // Subsequent unrelated fork must catch the tamper BEFORE advancing last_link_ctime_ns.
    let err = pool.fork("later-fork").unwrap_err();
    assert!(
        matches!(err, CowError::HardlinkInPlaceViolation { .. }),
        "expected HardlinkInPlaceViolation on later fork, got {err:?}"
    );
}

#[test]
fn private_0600_file_permissions_not_widened_in_base_fork_or_merge() {
    let dir = TempDir::new().unwrap();
    let secret = dir.path().join("secret.env");
    fs::write(&secret, b"KEY=val1\n").unwrap();
    fs::set_permissions(&secret, fs::Permissions::from_mode(0o600)).unwrap();

    let cfg = PoolConfig::default().with_force_strategy(Some(CowStrategy::HardlinkCow));
    let pool = WorkspacePool::open_or_init(dir.path(), cfg).unwrap();

    // `.cow-wt` metadata directory must be 0700.
    let meta_mode = fs::metadata(dir.path().join(".cow-wt")).unwrap().mode() & 0o777;
    assert_eq!(meta_mode, 0o700);

    // Base snapshot and hardlinked fork must not widen group/other bits on 0600 files.
    let base_mode = fs::metadata(dir.path().join(".cow-wt/base/secret.env"))
        .unwrap()
        .mode()
        & 0o777;
    assert_eq!(base_mode & 0o077, 0);

    let f = pool.fork("priv-f").unwrap();
    let fork_secret = f.path().join("secret.env");
    let fork_mode = fs::metadata(&fork_secret).unwrap().mode() & 0o777;
    assert_eq!(fork_mode & 0o077, 0);

    // Replace in fork with 0600 and merge: root file must remain 0600 (never 0644).
    fs::remove_file(&fork_secret).unwrap();
    fs::write(&fork_secret, b"KEY=val2\n").unwrap();
    fs::set_permissions(&fork_secret, fs::Permissions::from_mode(0o600)).unwrap();

    pool.merge_atomic(&[ForkId("priv-f".into())]).unwrap();
    let merged_mode = fs::metadata(&secret).unwrap().mode() & 0o777;
    assert_eq!(merged_mode, 0o600);
}

#[test]
fn rejects_forged_journal_with_absolute_or_traversal_path_on_recovery() {
    let dir = TempDir::new().unwrap();
    let victim_dir = TempDir::new().unwrap();
    let victim = victim_dir.path().join("do-not-delete.txt");
    fs::write(&victim, b"precious").unwrap();

    fs::write(dir.path().join("ok.txt"), b"ok").unwrap();
    let _pool = WorkspacePool::open_or_init(dir.path(), PoolConfig::default()).unwrap();

    let forged_tx = dir.path().join(".cow-wt/tx/forged");
    fs::create_dir_all(forged_tx.join("stage")).unwrap();
    fs::create_dir_all(forged_tx.join("backup")).unwrap();
    let forged = serde_json::json!({
        "tx_id": "forged",
        "state": "Applying",
        "pre_mkdir_deletes": [],
        "dirs_to_create": [],
        "file_ops": [{
            "index": 0,
            "rel_path": victim.to_str().unwrap(),
            "is_delete": false,
            "had_original": false
        }],
        "dirs_to_delete": []
    });
    fs::write(
        forged_tx.join("journal.json"),
        serde_json::to_vec(&forged).unwrap(),
    )
    .unwrap();

    let err = WorkspacePool::open_or_init(dir.path(), PoolConfig::default()).unwrap_err();
    assert!(
        matches!(
            err,
            CowError::InvalidPath(_) | CowError::ConfinementViolation { .. }
        ),
        "expected path rejection on forged journal, got {err:?}"
    );
    assert!(
        victim.exists(),
        "forged journal recovery must never touch external files"
    );
}
