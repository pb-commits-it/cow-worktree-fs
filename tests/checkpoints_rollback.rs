use cow_worktree_fs::{
    CheckpointFaultMode, ConflictKind, CowError, CowStrategy, ExecConfig, ForkId, MergeConflict,
    PoolConfig, WorkspacePool, MAX_CHECKPOINTS_PER_FORK,
};
use serde_json::Value;
use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::process::Command;
use std::thread;
use std::time::Duration;
use tempfile::TempDir;

fn cow_wt_bin() -> &'static str {
    env!("CARGO_BIN_EXE_cow-wt")
}

fn set_old_mtime(path: &std::path::Path, sec: libc::time_t) {
    let old_time = libc::timespec {
        tv_sec: sec,
        tv_nsec: 0,
    };
    let cpath = CString::new(path.as_os_str().as_bytes()).unwrap();
    let times = [old_time, old_time];
    // SAFETY: valid NUL-terminated path and 2-element timespec array.
    let rc = unsafe { libc::utimensat(libc::AT_FDCWD, cpath.as_ptr(), times.as_ptr(), 0) };
    assert_eq!(rc, 0);
}

#[test]
fn post_merge_old_base_inode_stealth_tamper_survives_unrelated_discard_and_rollback() {
    let dir = TempDir::new().unwrap();
    let f_root = dir.path().join("f.txt");
    fs::write(&f_root, b"v0\n").unwrap();
    set_old_mtime(&f_root, 1_700_000_000);

    let cfg = PoolConfig::default().with_force_strategy(Some(CowStrategy::HardlinkCow));
    let pool = WorkspacePool::open_or_init(dir.path(), cfg).unwrap();

    let fa = pool.fork("a").unwrap();
    let fb = pool.fork("b").unwrap();
    let fc = pool.fork("c").unwrap();
    assert!(fb.path().join("f.txt").exists());

    // Create a checkpoint on `b` while `b` holds the original birth-base inode.
    pool.checkpoint_create(&ForkId("b".into()), "cp-b").unwrap();

    // Fork `c` modifies and merges `f.txt`, retiring the old inode from `.cow-wt/base/`.
    fc.write_cow("f.txt", b"v1\n").unwrap();
    pool.merge_atomic(&[ForkId("c".into())]).unwrap();

    // Fork `a` stealth-tampers the retired inode shared with `b` (and `b`'s checkpoint):
    // chmod +w, same-length write, utimensat restore, chmod 0444.
    let a_file = fa.path().join("f.txt");
    fs::set_permissions(&a_file, fs::Permissions::from_mode(0o644)).unwrap();
    fs::write(&a_file, b"x1\n").unwrap();
    set_old_mtime(&a_file, 1_700_000_000);
    fs::set_permissions(&a_file, fs::Permissions::from_mode(0o444)).unwrap();

    // 1. Unrelated `discard(c)` MUST fail closed with HardlinkInPlaceViolation (never advancing watermark).
    let disc_err = pool.discard(ForkId("c".into())).unwrap_err();
    assert!(
        matches!(disc_err, CowError::HardlinkInPlaceViolation { .. }),
        "expected HardlinkInPlaceViolation on unrelated discard(c), got {disc_err:?}"
    );

    // 2. `plan_merge` and `merge_dry_run` ALSO detect the retired-inode tamper fail-closed.
    let plan_rep = pool.plan_merge(&[ForkId("b".into())], false).unwrap();
    assert!(plan_rep.clean_subset.is_empty());
    assert!(plan_rep
        .conflicts
        .iter()
        .any(|d| d.kind == ConflictKind::HardlinkInPlaceViolation));

    // 3. `diff(a)` and `diff(b)` BOTH detect the violation (zero false stat-cache hits!).
    let da = pool.diff(ForkId("a".into())).unwrap();
    assert!(da
        .violations
        .iter()
        .any(|v| matches!(v, MergeConflict::HardlinkInPlaceViolation { .. })));
    let db = pool.diff(ForkId("b".into())).unwrap();
    assert!(db
        .violations
        .iter()
        .any(|v| matches!(v, MergeConflict::HardlinkInPlaceViolation { .. })));

    // 4. Even after `a` unlinks its copy (leaving the retired inode alive only in `b` + `cp-b`),
    //    `discard(c)`, `diff(a)`, `diff(b)`, and `checkpoint_rollback(b, "cp-b")` all detect it!
    fs::remove_file(&a_file).unwrap();
    assert!(matches!(
        pool.discard(ForkId("c".into())),
        Err(CowError::HardlinkInPlaceViolation { .. })
    ));
    assert!(!pool.diff(ForkId("a".into())).unwrap().violations.is_empty());
    assert!(!pool.diff(ForkId("b".into())).unwrap().violations.is_empty());
    assert!(matches!(
        pool.checkpoint_rollback(&ForkId("b".into()), "cp-b"),
        Err(CowError::HardlinkInPlaceViolation { .. })
    ));

    // 5. Force-discarding tainted forks `a` and `b` un-wedges the pool cleanly so `c` can be discarded.
    pool.discard_batch_with_options(&[ForkId("a".into()), ForkId("b".into())], true)
        .unwrap();
    pool.discard(ForkId("c".into())).unwrap();
}

#[test]
fn stackable_checkpoints_create_list_rollback_and_deduplicate_objects() {
    let dir = TempDir::new().unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();
    let keep = dir.path().join("src/keep.rs");
    let edit = dir.path().join("src/edit.rs");
    fs::write(&keep, b"pub const KEEP: u32 = 1;\n").unwrap();
    fs::write(&edit, b"pub const EDIT: u32 = 0;\n").unwrap();
    set_old_mtime(&keep, 1_700_000_000);
    set_old_mtime(&edit, 1_700_000_000);

    let cfg = PoolConfig::default().with_force_strategy(Some(CowStrategy::HardlinkCow));
    let pool = WorkspacePool::open_or_init(dir.path(), cfg).unwrap();
    let f = pool.fork("dev-0").unwrap();
    let fid = ForkId("dev-0".into());

    // Edit 1 + private 0600 file + executable 0755 script -> cp-1
    f.write_cow("src/edit.rs", b"pub const EDIT: u32 = 1;\n")
        .unwrap();
    let priv_path = f.path().join("secret.env");
    fs::write(&priv_path, b"TOKEN=abc\n").unwrap();
    fs::set_permissions(&priv_path, fs::Permissions::from_mode(0o600)).unwrap();
    let bin_path = f.path().join("run.sh");
    fs::write(&bin_path, b"#!/bin/sh\necho 1\n").unwrap();
    fs::set_permissions(&bin_path, fs::Permissions::from_mode(0o755)).unwrap();

    let cp1 = pool.checkpoint_create(&fid, "cp-1").unwrap();
    assert_eq!(cp1.seq, 1);
    assert_eq!(cp1.label, "cp-1");
    assert!(cp1.modified_from_base >= 3);

    // Count objects after cp-1, then create cp-2 with identical `secret.env` & `run.sh` and one extra file.
    let obj_dir = dir.path().join(".cow-wt/checkpoints/dev-0/objects");
    let obj_count_1 = fs::read_dir(&obj_dir).unwrap().count();
    assert_eq!(obj_count_1, 3);
    // Repeated identical payload across another file deduplicates to the exact same object!
    f.write_cow("src/dup_token.env", b"TOKEN=abc\n").unwrap();
    let cp2 = pool.checkpoint_create(&fid, "cp-2").unwrap();
    assert_eq!(cp2.seq, 2);
    let obj_count_2 = fs::read_dir(&obj_dir).unwrap().count();
    assert_eq!(
        obj_count_2, 3,
        "identical modified payload must deduplicate in objects/<blake3>"
    );

    // Edit 3 -> cp-3, then make further dirty edits.
    f.write_cow("src/edit.rs", b"pub const EDIT: u32 = 3;\n")
        .unwrap();
    let cp3 = pool.checkpoint_create(&fid, "cp-3").unwrap();
    assert_eq!(cp3.seq, 3);
    f.write_cow("src/dirty.rs", b"uncommitted").unwrap();

    let list = pool.checkpoint_list(&fid).unwrap();
    assert_eq!(list.len(), 3);
    assert_eq!(
        list.iter().map(|c| c.label.as_str()).collect::<Vec<_>>(),
        vec!["cp-1", "cp-2", "cp-3"]
    );

    // Roll back to cp-1: prunes cp-2 and cp-3, restores exact files & modes, keeps objects/ isolated.
    let receipt = pool.checkpoint_rollback(&fid, "cp-1").unwrap();
    assert_eq!(receipt.restored_label, "cp-1");
    assert_eq!(receipt.restored_seq, 1);
    assert_eq!(receipt.pruned_checkpoints, vec!["cp-2", "cp-3"]);
    assert_eq!(
        fs::read(f.path().join("src/edit.rs")).unwrap(),
        b"pub const EDIT: u32 = 1;\n"
    );
    assert!(!f.path().join("src/dup_token.env").exists());
    assert!(!f.path().join("src/dirty.rs").exists());
    assert_eq!(
        fs::symlink_metadata(f.path().join("secret.env"))
            .unwrap()
            .mode()
            & 0o777,
        0o600
    );
    assert_eq!(
        fs::symlink_metadata(f.path().join("run.sh"))
            .unwrap()
            .mode()
            & 0o777,
        0o755
    );
    // Modified file must be a fresh writable copy, NOT hardlinked to objects/!
    assert_eq!(
        fs::symlink_metadata(f.path().join("src/edit.rs"))
            .unwrap()
            .nlink(),
        1
    );

    // HardlinkCow warm diff still gets a stat-cache hit on untouched aged `src/keep.rs`.
    let diff = pool.diff(fid.clone()).unwrap();
    assert!(diff.stats.cache_hits >= 1);
    assert_eq!(pool.checkpoint_list(&fid).unwrap().len(), 1);
}

#[test]
fn checkpoint_rollback_survives_intervening_merge_of_sibling_fork() {
    let dir = TempDir::new().unwrap();
    fs::write(dir.path().join("a.txt"), b"base-a").unwrap();
    fs::write(dir.path().join("b.txt"), b"base-b").unwrap();

    let cfg = PoolConfig::default().with_force_strategy(Some(CowStrategy::HardlinkCow));
    let pool = WorkspacePool::open_or_init(dir.path(), cfg).unwrap();
    let fa = pool.fork("sib-a").unwrap();
    let fb = pool.fork("sib-b").unwrap();

    fa.write_cow("a.txt", b"a-v1").unwrap();
    pool.checkpoint_create(&ForkId("sib-a".into()), "before-v2")
        .unwrap();
    fa.write_cow("a.txt", b"a-v2-bad").unwrap();

    // Sibling fork `b` modifies & merges `b.txt` (retiring old `b.txt` base inode).
    fb.write_cow("b.txt", b"b-merged").unwrap();
    pool.merge_atomic(&[ForkId("sib-b".into())]).unwrap();

    // Rolling back `sib-a` to `before-v2` succeeds cleanly and preserves `a-v1` + birth `base-b`.
    let receipt = pool
        .checkpoint_rollback(&ForkId("sib-a".into()), "before-v2")
        .unwrap();
    assert_eq!(receipt.restored_label, "before-v2");
    assert_eq!(fs::read(fa.path().join("a.txt")).unwrap(), b"a-v1");
    assert_eq!(fs::read(fa.path().join("b.txt")).unwrap(), b"base-b");

    // Merging `sib-a` now succeeds cleanly without conflicting with `sib-b`'s earlier merge!
    pool.merge_atomic(&[ForkId("sib-a".into())]).unwrap();
    assert_eq!(fs::read(dir.path().join("a.txt")).unwrap(), b"a-v1");
    assert_eq!(fs::read(dir.path().join("b.txt")).unwrap(), b"b-merged");
}

#[test]
fn checkpoint_preserves_private_0600_mode_and_rejects_tainted_hardlink_fork() {
    let dir = TempDir::new().unwrap();
    let sec = dir.path().join("private.key");
    fs::write(&sec, b"SECRET-KEY-0001\n").unwrap();
    fs::set_permissions(&sec, fs::Permissions::from_mode(0o600)).unwrap();

    let cfg = PoolConfig::default().with_force_strategy(Some(CowStrategy::HardlinkCow));
    let pool = WorkspacePool::open_or_init(dir.path(), cfg).unwrap();
    let f = pool.fork("sec-f").unwrap();
    let fid = ForkId("sec-f".into());

    // Create modified 0600 file and checkpoint: objects/ and snaps/ must stay owner-only (0400).
    let local_sec = f.path().join("new_secret.key");
    fs::write(&local_sec, b"LOCAL-SECRET-99\n").unwrap();
    fs::set_permissions(&local_sec, fs::Permissions::from_mode(0o600)).unwrap();
    pool.checkpoint_create(&fid, "sec-cp").unwrap();

    let obj_dir = dir.path().join(".cow-wt/checkpoints/sec-f/objects");
    for entry in fs::read_dir(&obj_dir).unwrap() {
        let mode = entry.unwrap().metadata().unwrap().mode() & 0o777;
        assert_eq!(mode & 0o077, 0, "checkpoint object widened mode: {mode:#o}");
    }

    // Tamper hardlinked base inode in place -> checkpoint_create must fail closed!
    let shared = f.path().join("private.key");
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&shared, b"TAMPRD-KEY-0001\n").unwrap();
    let err = pool.checkpoint_create(&fid, "should-fail").unwrap_err();
    assert!(
        matches!(err, CowError::HardlinkInPlaceViolation { .. }),
        "expected HardlinkInPlaceViolation on tainted fork checkpoint, got {err:?}"
    );
}

#[test]
fn checkpoint_rejects_invalid_labels_duplicates_missing_and_depth_limit() {
    let dir = TempDir::new().unwrap();
    fs::write(dir.path().join("a.txt"), b"a").unwrap();
    let pool = WorkspacePool::open_or_init(dir.path(), PoolConfig::default()).unwrap();
    let _f = pool.fork("lim").unwrap();
    let fid = ForkId("lim".into());

    for bad in [
        "",
        ".dot",
        "-dash",
        "../esc",
        "a/b",
        "bad\0lbl",
        "has space",
    ] {
        assert!(matches!(
            pool.checkpoint_create(&fid, bad),
            Err(CowError::InvalidCheckpointLabel(_))
        ));
    }
    assert!(matches!(
        pool.checkpoint_rollback(&fid, "nonexistent"),
        Err(CowError::CheckpointNotFound { .. })
    ));
    assert!(matches!(
        pool.checkpoint_drop(&fid, "nonexistent"),
        Err(CowError::CheckpointNotFound { .. })
    ));

    pool.checkpoint_create(&fid, "dup").unwrap();
    assert!(matches!(
        pool.checkpoint_create(&fid, "dup"),
        Err(CowError::CheckpointAlreadyExists { .. })
    ));

    for i in 1..MAX_CHECKPOINTS_PER_FORK {
        pool.checkpoint_create(&fid, &format!("cp-{i}")).unwrap();
    }
    assert!(matches!(
        pool.checkpoint_create(&fid, "overflow"),
        Err(CowError::LimitExceeded(_))
    ));
}

#[test]
fn checkpoint_rollback_crash_injection_recovers_every_journal_state_and_gcs_orphans() {
    let faults = [
        (
            CheckpointFaultMode::CrashDuringStaging,
            b"v2-live".as_slice(),
            2usize,
        ),
        (
            CheckpointFaultMode::CrashBeforeSwap,
            b"v2-live".as_slice(),
            2usize,
        ),
        (
            CheckpointFaultMode::CrashAfterBackupMove,
            b"v2-live".as_slice(),
            2usize,
        ),
        (
            CheckpointFaultMode::CrashAfterSwapBeforeCommit,
            b"v1-cp".as_slice(),
            1usize,
        ),
        (
            CheckpointFaultMode::CrashAfterCommitBeforePrune,
            b"v1-cp".as_slice(),
            1usize,
        ),
    ];

    for (fault, expected_bytes, expected_cp_count) in faults {
        let dir = TempDir::new().unwrap();
        fs::write(dir.path().join("doc.txt"), b"v0").unwrap();
        let cfg = PoolConfig::default().with_force_strategy(Some(CowStrategy::HardlinkCow));
        let pool = WorkspacePool::open_or_init(dir.path(), cfg.clone()).unwrap();
        let f = pool.fork("crash-f").unwrap();
        let fid = ForkId("crash-f".into());

        f.write_cow("doc.txt", b"v1-cp").unwrap();
        pool.checkpoint_create(&fid, "cp1").unwrap();
        f.write_cow("doc.txt", b"v2-live").unwrap();
        pool.checkpoint_create(&fid, "cp2").unwrap();

        let err = pool
            .checkpoint_rollback_with_fault(&fid, "cp1", fault)
            .unwrap_err();
        assert!(
            matches!(err, CowError::TransactionRolledBack(_)),
            "fault {fault:?}: expected TransactionRolledBack, got {err:?}"
        );

        // Plant orphan artifacts to verify GC cleans them on reopen.
        let cp_dir = dir.path().join(".cow-wt/checkpoints/crash-f");
        fs::create_dir_all(cp_dir.join("snaps/.tmp-orphan")).unwrap();
        fs::create_dir_all(cp_dir.join("snaps/999-unreferenced")).unwrap();
        fs::write(cp_dir.join("objects/deadbeef0000"), b"orphan").unwrap();

        // Reopen pool triggers recovery + GC.
        let reopened = WorkspacePool::open_or_init(dir.path(), cfg).unwrap();
        assert_eq!(
            fs::read(f.path().join("doc.txt")).unwrap(),
            expected_bytes,
            "fault {fault:?}: wrong recovered content"
        );
        assert_eq!(
            reopened.checkpoint_list(&fid).unwrap().len(),
            expected_cp_count,
            "fault {fault:?}: wrong checkpoint count after recovery"
        );
        assert!(!cp_dir.join("snaps/.tmp-orphan").exists());
        assert!(!cp_dir.join("snaps/999-unreferenced").exists());
        assert!(!cp_dir.join("objects/deadbeef0000").exists());
        // Zero lingering rollback journals under .cow-wt/tx/.
        assert_eq!(
            fs::read_dir(dir.path().join(".cow-wt/tx")).unwrap().count(),
            0
        );
    }

    // Forged rollback.json with traversal is rejected fail-closed on reopen!
    {
        let dir = TempDir::new().unwrap();
        fs::write(dir.path().join("ok.txt"), b"ok").unwrap();
        let _pool = WorkspacePool::open_or_init(dir.path(), PoolConfig::default()).unwrap();
        let forged_dir = dir.path().join(".cow-wt/tx/ckpt-forged");
        fs::create_dir_all(&forged_dir).unwrap();
        let forged = serde_json::json!({
            "fork_id": "../escape",
            "target_seq": 1,
            "target_label": "cp1",
            "state": "Staging",
            "staged_name": ".rollback-x",
            "backup_name": ".backup-x",
            "original_dir_ino": 1,
            "staged_dir_ino": 2,
            "used_exchange": false
        });
        fs::write(
            forged_dir.join("rollback.json"),
            serde_json::to_vec(&forged).unwrap(),
        )
        .unwrap();
        let err = WorkspacePool::open_or_init(dir.path(), PoolConfig::default()).unwrap_err();
        assert!(matches!(
            err,
            CowError::InvalidForkLabel(_) | CowError::ConfinementViolation { .. }
        ));
    }

    // Corrupt `stack.json` MUST fail closed on GC (never deleting live checkpoints!).
    {
        let dir = TempDir::new().unwrap();
        fs::write(dir.path().join("ok.txt"), b"ok").unwrap();
        let pool = WorkspacePool::open_or_init(dir.path(), PoolConfig::default()).unwrap();
        let f = pool.fork("corrupt-gc").unwrap();
        f.write_cow("ok.txt", b"v2").unwrap();
        pool.checkpoint_create(&ForkId("corrupt-gc".into()), "live-cp")
            .unwrap();
        let snap = dir
            .path()
            .join(".cow-wt/checkpoints/corrupt-gc/snaps/1-live-cp");
        assert!(snap.is_dir());

        // Corrupt stack.json and reopen: must fail closed AND keep `1-live-cp` intact!
        fs::write(
            dir.path().join(".cow-wt/checkpoints/corrupt-gc/stack.json"),
            b"{not valid json",
        )
        .unwrap();
        let err = WorkspacePool::open_or_init(dir.path(), PoolConfig::default()).unwrap_err();
        assert!(matches!(err, CowError::CorruptedMetadata(_)));
        assert!(
            snap.is_dir(),
            "corrupt stack.json must NEVER delete live checkpoint snapshots during GC"
        );
    }
}

#[test]
fn active_exec_lease_blocks_rollback_and_discard_with_fork_busy_until_exit_or_force() {
    let dir = TempDir::new().unwrap();
    fs::write(dir.path().join("a.txt"), b"v0").unwrap();
    let pool = WorkspacePool::open_or_init(dir.path(), PoolConfig::default()).unwrap();
    let f = pool.fork("busy-0").unwrap();
    let fid = ForkId("busy-0".into());
    f.write_cow("a.txt", b"v1").unwrap();
    pool.checkpoint_create(&fid, "cp1").unwrap();

    let marker = dir.path().join("exec-started");
    let pool_bg = pool.clone();
    let marker_bg = marker.clone();
    let fid_bg = fid.clone();
    let exec_thread = thread::spawn(move || {
        let cmd = format!("touch '{}' && sleep 0.6", marker_bg.display());
        cow_worktree_fs::run_parallel_exec(
            &pool_bg,
            &[fid_bg],
            "sh",
            &["-c".to_string(), cmd],
            &ExecConfig::default(),
        )
    });

    // Wait until the exec child has actually started (so the shared ForkLease is held).
    for _ in 0..100 {
        if marker.exists() {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert!(marker.exists(), "background exec did not start in time");

    // Self-checkpointing (shared lease) succeeds while exec is running.
    pool.checkpoint_create(&fid, "self-cp").unwrap();

    // Exclusive mutators (`rollback`, `drop`, `discard`) MUST fail with ForkBusy (and CLI exit code 4).
    assert!(matches!(
        pool.checkpoint_rollback(&fid, "cp1"),
        Err(CowError::ForkBusy(_))
    ));
    assert!(matches!(
        pool.checkpoint_drop(&fid, "self-cp"),
        Err(CowError::ForkBusy(_))
    ));
    assert!(matches!(
        pool.discard(fid.clone()),
        Err(CowError::ForkBusy(_))
    ));

    let cli_busy = Command::new(cow_wt_bin())
        .args([
            "--root",
            dir.path().to_str().unwrap(),
            "checkpoint",
            "rollback",
            "busy-0",
            "cp1",
        ])
        .output()
        .unwrap();
    assert_eq!(cli_busy.status.code(), Some(4));

    // Wait for exec to exit -> lease is released automatically -> rollback & drop now succeed!
    let exec_res = exec_thread.join().unwrap().unwrap();
    assert_eq!(exec_res[0].exit_code, 0);
    pool.checkpoint_rollback(&fid, "cp1").unwrap();
    assert_eq!(pool.checkpoint_list(&fid).unwrap().len(), 1);

    // Also verify `--force` overrides an active exec lease.
    let marker2 = dir.path().join("exec-started-2");
    let pool_bg2 = pool.clone();
    let marker2_bg = marker2.clone();
    let fid_bg2 = fid.clone();
    let exec_thread2 = thread::spawn(move || {
        let cmd = format!("touch '{}' && sleep 0.4", marker2_bg.display());
        cow_worktree_fs::run_parallel_exec(
            &pool_bg2,
            &[fid_bg2],
            "sh",
            &["-c".to_string(), cmd],
            &ExecConfig::default(),
        )
    });
    for _ in 0..100 {
        if marker2.exists() {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    pool.checkpoint_drop_with_options(&fid, "cp1", true)
        .unwrap();
    let _ = exec_thread2.join().unwrap();
}

#[test]
fn discard_removes_checkpoint_store_objects_and_leases_cleanly() {
    let dir = TempDir::new().unwrap();
    fs::write(dir.path().join("a.txt"), b"v0").unwrap();
    let pool = WorkspacePool::open_or_init(dir.path(), PoolConfig::default()).unwrap();
    let f = pool.fork("clean-me").unwrap();
    f.write_cow("a.txt", b"v1").unwrap();
    pool.checkpoint_create(&ForkId("clean-me".into()), "cp1")
        .unwrap();

    let cp_dir = dir.path().join(".cow-wt/checkpoints/clean-me");
    let lease = dir.path().join(".cow-wt/leases/clean-me.lock");
    assert!(cp_dir.is_dir());
    assert!(lease.is_file());

    pool.discard(ForkId("clean-me".into())).unwrap();
    assert!(!cp_dir.exists());
    assert!(!lease.exists());
    assert!(!f.path().exists());
}

#[test]
fn cli_checkpoint_create_list_rollback_drop_json_end_to_end() {
    let dir = TempDir::new().unwrap();
    fs::write(dir.path().join("app.txt"), b"v0").unwrap();
    let root = dir.path().to_str().unwrap();

    assert!(Command::new(cow_wt_bin())
        .args(["--root", root, "init"])
        .status()
        .unwrap()
        .success());
    assert!(Command::new(cow_wt_bin())
        .args(["--root", root, "fork", "--count", "1", "--prefix", "ck"])
        .status()
        .unwrap()
        .success());

    let fork_file = dir.path().join(".cow-wt/forks/ck-0/app.txt");
    fs::remove_file(&fork_file).unwrap();
    fs::write(&fork_file, b"v1-saved").unwrap();

    let c1 = Command::new(cow_wt_bin())
        .args([
            "--root",
            root,
            "checkpoint",
            "create",
            "ck-0",
            "s1",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        c1.status.success(),
        "{}",
        String::from_utf8_lossy(&c1.stderr)
    );
    let c1_json: Value = serde_json::from_slice(&c1.stdout).unwrap();
    assert_eq!(c1_json["label"], "s1");
    assert_eq!(c1_json["seq"], 1);

    fs::write(&fork_file, b"v2-saved").unwrap();
    assert!(Command::new(cow_wt_bin())
        .args([
            "--root",
            root,
            "checkpoint",
            "create",
            "ck-0",
            "s2",
            "--json"
        ])
        .status()
        .unwrap()
        .success());

    let list = Command::new(cow_wt_bin())
        .args(["--root", root, "checkpoint", "list", "ck-0", "--json"])
        .output()
        .unwrap();
    assert!(list.status.success());
    let list_json: Value = serde_json::from_slice(&list.stdout).unwrap();
    assert_eq!(list_json.as_array().unwrap().len(), 2);

    fs::write(&fork_file, b"v3-dirty").unwrap();
    let rb = Command::new(cow_wt_bin())
        .args([
            "--root",
            root,
            "checkpoint",
            "rollback",
            "ck-0",
            "s1",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        rb.status.success(),
        "{}",
        String::from_utf8_lossy(&rb.stderr)
    );
    let rb_json: Value = serde_json::from_slice(&rb.stdout).unwrap();
    assert_eq!(rb_json["restored_label"], "s1");
    assert_eq!(fs::read(&fork_file).unwrap(), b"v1-saved");

    let drop_out = Command::new(cow_wt_bin())
        .args(["--root", root, "checkpoint", "drop", "ck-0", "s1", "--json"])
        .output()
        .unwrap();
    assert!(drop_out.status.success());

    let list2 = Command::new(cow_wt_bin())
        .args(["--root", root, "checkpoint", "list", "ck-0", "--json"])
        .output()
        .unwrap();
    let list2_json: Value = serde_json::from_slice(&list2.stdout).unwrap();
    assert_eq!(list2_json.as_array().unwrap().len(), 0);
}
