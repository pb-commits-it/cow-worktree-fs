use cow_worktree_fs::{
    CheckpointFaultMode, ConflictKind, CowError, CowStrategy, ExecConfig, ForkId, MergeConflict,
    PoolConfig, WorkspacePool, MAX_CHECKPOINTS_PER_FORK,
};
use serde_json::Value;
use std::ffi::CString;
use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};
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

struct ReleaseOnDrop(PathBuf);
impl Drop for ReleaseOnDrop {
    fn drop(&mut self) {
        let _ = fs::write(&self.0, b"release\n");
    }
}

fn wait_for_file(path: &Path, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if path.exists() {
            return true;
        }
        thread::sleep(Duration::from_millis(10));
    }
    path.exists()
}

#[test]
fn active_exec_lease_blocks_rollback_and_discard_with_fork_busy_until_exit_or_force() {
    let dir = TempDir::new().unwrap();
    let sync_dir = TempDir::new().unwrap();
    fs::write(dir.path().join("a.txt"), b"v0").unwrap();
    let pool = WorkspacePool::open_or_init(dir.path(), PoolConfig::default()).unwrap();
    let f = pool.fork("busy-0").unwrap();
    let fid = ForkId("busy-0".into());
    f.write_cow("a.txt", b"v1").unwrap();
    pool.checkpoint_create(&fid, "cp1").unwrap();

    let started = sync_dir.path().join("exec-started");
    let release = sync_dir.path().join("exec-release");
    let _guard1 = ReleaseOnDrop(release.clone());
    let pool_bg = pool.clone();
    let started_bg = started.clone();
    let release_bg = release.clone();
    let fid_bg = fid.clone();
    let exec_thread = thread::spawn(move || {
        let cmd = format!(
            "touch '{}' && i=0; while [ ! -f '{}' ] && [ \"$i\" -lt 3000 ]; do sleep 0.02; i=$((i + 1)); done",
            started_bg.display(),
            release_bg.display()
        );
        cow_worktree_fs::run_parallel_exec(
            &pool_bg,
            &[fid_bg],
            "sh",
            &["-c".to_string(), cmd],
            &ExecConfig::default(),
        )
    });

    // Wait for explicit handshake proving the child process (and shared ForkLease) is live.
    assert!(
        wait_for_file(&started, Duration::from_secs(30)),
        "background exec did not start in time"
    );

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
    assert!(
        !exec_thread.is_finished(),
        "exec thread must still hold the lease until released"
    );

    // Signal child to exit -> lease is released automatically -> rollback & drop now succeed!
    fs::write(&release, b"go\n").unwrap();
    let exec_res = exec_thread.join().unwrap().unwrap();
    assert_eq!(exec_res[0].exit_code, 0);
    pool.checkpoint_rollback(&fid, "cp1").unwrap();
    assert_eq!(pool.checkpoint_list(&fid).unwrap().len(), 1);

    // Also verify `--force` genuinely overrides a live exec lease.
    let started2 = sync_dir.path().join("exec-started-2");
    let release2 = sync_dir.path().join("exec-release-2");
    let _guard2 = ReleaseOnDrop(release2.clone());
    let pool_bg2 = pool.clone();
    let started2_bg = started2.clone();
    let release2_bg = release2.clone();
    let fid_bg2 = fid.clone();
    let exec_thread2 = thread::spawn(move || {
        let cmd = format!(
            "touch '{}' && i=0; while [ ! -f '{}' ] && [ \"$i\" -lt 3000 ]; do sleep 0.02; i=$((i + 1)); done",
            started2_bg.display(),
            release2_bg.display()
        );
        cow_worktree_fs::run_parallel_exec(
            &pool_bg2,
            &[fid_bg2],
            "sh",
            &["-c".to_string(), cmd],
            &ExecConfig::default(),
        )
    });
    assert!(
        wait_for_file(&started2, Duration::from_secs(30)),
        "second background exec did not start in time"
    );
    assert!(matches!(
        pool.checkpoint_drop(&fid, "cp1"),
        Err(CowError::ForkBusy(_))
    ));
    pool.checkpoint_drop_with_options(&fid, "cp1", true)
        .unwrap();
    assert!(
        !exec_thread2.is_finished(),
        "second exec must still be live when --force succeeds"
    );
    fs::write(&release2, b"go\n").unwrap();
    let exec_res2 = exec_thread2.join().unwrap().unwrap();
    assert_eq!(exec_res2[0].exit_code, 0);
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
    assert!(list2.status.success());
    let list2_json: Value = serde_json::from_slice(&list2.stdout).unwrap();
    assert_eq!(list2_json.as_array().unwrap().len(), 0);
}

fn stealth_tamper_in_place(path: &Path, replacement: &[u8]) {
    let orig_meta = fs::symlink_metadata(path).unwrap();
    let orig_mode = orig_meta.mode() & 0o7777;
    let atime = libc::timespec {
        tv_sec: orig_meta.atime() as libc::time_t,
        tv_nsec: orig_meta.atime_nsec() as libc::c_long,
    };
    let mtime = libc::timespec {
        tv_sec: orig_meta.mtime() as libc::time_t,
        tv_nsec: orig_meta.mtime_nsec() as libc::c_long,
    };
    fs::set_permissions(path, fs::Permissions::from_mode(0o644)).unwrap();
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .unwrap();
    file.seek(SeekFrom::Start(0)).unwrap();
    file.write_all(replacement).unwrap();
    file.sync_all().unwrap();
    drop(file);
    let cpath = CString::new(path.as_os_str().as_bytes()).unwrap();
    let times = [atime, mtime];
    // SAFETY: valid NUL-terminated path and 2-element timespec array.
    let rc = unsafe { libc::utimensat(libc::AT_FDCWD, cpath.as_ptr(), times.as_ptr(), 0) };
    assert_eq!(rc, 0);
    fs::set_permissions(path, fs::Permissions::from_mode(orig_mode)).unwrap();
}

#[test]
fn retired_inodes_tracked_across_second_merge_and_committed_recovery_rebuild() {
    // Part A: Four forks share initial birth base; two sequential merges retire f1 then f2.
    // Stealth-tampering f2's retired inode and discarding an unrelated fork MUST fail closed.
    {
        let dir = TempDir::new().unwrap();
        for (name, body) in [
            ("f1.txt", b"f1-base\n"),
            ("f2.txt", b"f2-base\n"),
            ("f3.txt", b"f3-base\n"),
        ] {
            let p = dir.path().join(name);
            fs::write(&p, body).unwrap();
            set_old_mtime(&p, 1_700_000_000);
        }
        let cfg = PoolConfig::default().with_force_strategy(Some(CowStrategy::HardlinkCow));
        let pool = WorkspacePool::open_or_init(dir.path(), cfg).unwrap();
        let handles = pool
            .fork_batch(&[
                "a-0".to_string(),
                "a-1".to_string(),
                "a-2".to_string(),
                "a-3".to_string(),
            ])
            .unwrap();

        // Merge 1 retires f1.txt (base0 -> base1).
        handles[2].write_cow("f1.txt", b"f1-new!\n").unwrap();
        pool.merge_atomic(&[ForkId("a-2".into())]).unwrap();

        // Merge 2 retires f2.txt (base1 -> base2); a-0 and a-1 still share f2.txt@base0!
        handles[3].write_cow("f2.txt", b"f2-new!\n").unwrap();
        pool.merge_atomic(&[ForkId("a-3".into())]).unwrap();

        // Stealth-tamper the inode retired by merge 2 through a-0.
        stealth_tamper_in_place(&handles[0].path().join("f2.txt"), b"EVIL");

        let d0 = pool.diff(ForkId("a-0".into())).unwrap();
        assert!(
            d0.violations
                .iter()
                .any(|v| matches!(v, MergeConflict::HardlinkInPlaceViolation { .. })),
            "diff(a-0) must report violation on second-merge retired inode: {:?}",
            d0.violations
        );

        // Unrelated discard MUST fail closed instead of advancing watermarks!
        let disc_err = pool.discard(ForkId("a-2".into())).unwrap_err();
        assert!(
            matches!(disc_err, CowError::HardlinkInPlaceViolation { .. }),
            "discard(a-2) must fail closed on tampered second-merge retired inode, got {disc_err:?}"
        );

        // Sibling a-1 and planner MUST STILL detect the tamper!
        let d1 = pool.diff(ForkId("a-1".into())).unwrap();
        assert!(
            d1.violations
                .iter()
                .any(|v| matches!(v, MergeConflict::HardlinkInPlaceViolation { .. })),
            "diff(a-1) must keep detecting tampered second-merge retired inode: {:?}",
            d1.violations
        );
        let plan = pool
            .plan_merge(&[ForkId("a-0".into()), ForkId("a-1".into())], false)
            .unwrap();
        assert!(plan.clean_subset.is_empty());
        assert!(plan
            .tainted_forks
            .get(&ForkId("a-1".into()))
            .is_some_and(|kinds| kinds.contains(&ConflictKind::HardlinkInPlaceViolation)));
    }

    // Part B: Same scenario after Committed-journal recovery triggers rebuild_base_and_manifest,
    // which replaces every inode in `.cow-wt/base/` while earlier-birth forks remain active.
    {
        let dir = TempDir::new().unwrap();
        for (name, body) in [
            ("f1.txt", b"f1-base\n"),
            ("f2.txt", b"f2-base\n"),
            ("f3.txt", b"f3-base\n"),
        ] {
            let p = dir.path().join(name);
            fs::write(&p, body).unwrap();
            set_old_mtime(&p, 1_700_000_000);
        }
        let cfg = PoolConfig::default().with_force_strategy(Some(CowStrategy::HardlinkCow));
        let pool = WorkspacePool::open_or_init(dir.path(), cfg.clone()).unwrap();
        let handles = pool
            .fork_batch(&["b-0".to_string(), "b-1".to_string(), "b-2".to_string()])
            .unwrap();

        // Merge 1 moves base base0 -> base1 while b-0/b-1 keep birth base0.
        handles[2].write_cow("f1.txt", b"f1-new!\n").unwrap();
        pool.merge_atomic(&[ForkId("b-2".into())]).unwrap();

        // Simulate a Committed journal left behind on disk (e.g. crash after root commit before base sync).
        fs::write(dir.path().join("f2.txt"), b"f2-cmtd\n").unwrap();
        let tx_dir = dir.path().join(".cow-wt/tx/tx-committed-sim");
        fs::create_dir_all(&tx_dir).unwrap();
        let committed_journal = serde_json::json!({
            "tx_id": "tx-committed-sim",
            "state": "Committed",
            "pre_mkdir_deletes": [],
            "dirs_to_create": [],
            "delete_ops": [],
            "dirs_to_delete": [],
            "upsert_ops": [],
            "ops": []
        });
        fs::write(
            tx_dir.join("journal.json"),
            serde_json::to_vec_pretty(&committed_journal).unwrap(),
        )
        .unwrap();

        // Reopening triggers Committed recovery -> full base rebuild -> MUST track all retired base0 inodes.
        let reopened = WorkspacePool::open_or_init(dir.path(), cfg).unwrap();
        stealth_tamper_in_place(&handles[0].path().join("f3.txt"), b"EVIL");

        let disc_err = reopened.discard(ForkId("b-2".into())).unwrap_err();
        assert!(
            matches!(disc_err, CowError::HardlinkInPlaceViolation { .. }),
            "discard after Committed base rebuild must fail closed on tampered base0 inode, got {disc_err:?}"
        );
        let d1 = reopened.diff(ForkId("b-1".into())).unwrap();
        assert!(d1
            .violations
            .iter()
            .any(|v| matches!(v, MergeConflict::HardlinkInPlaceViolation { .. })));
    }
}

#[test]
fn checkpoint_create_under_concurrent_writes_stays_immutable_and_restorable() {
    // Part A: 1,500-file fork under continuous atomic `mv -f` replacements during checkpoint create.
    {
        let dir = TempDir::new().unwrap();
        fs::create_dir_all(dir.path().join("src")).unwrap();
        for i in 0..1500usize {
            fs::write(
                dir.path().join(format!("src/f{i}.txt")),
                format!("base-content-{i:04}\n"),
            )
            .unwrap();
        }
        let cfg = PoolConfig::default().with_force_strategy(Some(CowStrategy::HardlinkCow));
        let pool = WorkspacePool::open_or_init(dir.path(), cfg).unwrap();
        let fork = pool.fork("c-0").unwrap();
        let fid = ForkId("c-0".into());

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let fork_root = fork.path().to_path_buf();
        let writer = thread::spawn(move || {
            let mut round = 0usize;
            while !stop_bg.load(Ordering::Relaxed) {
                for i in (0..1500usize).step_by(3) {
                    if stop_bg.load(Ordering::Relaxed) {
                        break;
                    }
                    let dst = fork_root.join(format!("src/f{i}.txt"));
                    let tmp = fork_root.join(format!("src/.tmp-f{i}-{round}"));
                    let payload = format!("live-writer-round-{round}-file-{i:04}\n");
                    if fs::write(&tmp, payload.as_bytes()).is_ok() {
                        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o644));
                        let _ = fs::rename(&tmp, &dst);
                    }
                }
                round += 1;
            }
        });

        // Give writer a brief head start so files are actively mutating mid-checkpoint.
        thread::sleep(Duration::from_millis(15));
        pool.checkpoint_create(&fid, "cp1").unwrap();
        pool.checkpoint_create(&fid, "cp2").unwrap();

        stop.store(true, Ordering::Relaxed);
        writer.join().unwrap();

        // Mutate live fork files in-place (for any writable fork inode) to prove snapshot is insulated.
        for i in 0..1500usize {
            let p = fork.path().join(format!("src/f{i}.txt"));
            if let Ok(meta) = fs::symlink_metadata(&p) {
                if (meta.mode() & 0o222) != 0 {
                    fs::write(&p, b"POST-CP-CORRUPT\n").unwrap();
                }
            }
        }

        // Rollback to cp1 MUST succeed with zero HardlinkInPlaceViolation and zero POST-CP-CORRUPT bytes.
        let receipt = pool.checkpoint_rollback(&fid, "cp1").unwrap();
        assert_eq!(receipt.restored_label, "cp1");
        for i in 0..1500usize {
            let bytes = fs::read(fork.path().join(format!("src/f{i}.txt"))).unwrap();
            assert_ne!(
                bytes, b"POST-CP-CORRUPT\n",
                "snapshot must never share a writable inode with the live fork (src/f{i}.txt)"
            );
        }
    }

    // Part B: Retired birth-base inodes replaced via `mv -f` concurrently during checkpoint create
    // (exercises the fork_fd linkat + post-link fstatat verification + objects/ fallback path).
    {
        let dir = TempDir::new().unwrap();
        fs::create_dir_all(dir.path().join("src")).unwrap();
        for i in 0..300usize {
            fs::write(
                dir.path().join(format!("src/r{i}.txt")),
                format!("orig-retired-{i:04}\n"),
            )
            .unwrap();
        }
        let cfg = PoolConfig::default().with_force_strategy(Some(CowStrategy::HardlinkCow));
        let pool = WorkspacePool::open_or_init(dir.path(), cfg).unwrap();
        let f0 = pool.fork("r-0").unwrap();
        let f1 = pool.fork("r-1").unwrap();
        let fid0 = ForkId("r-0".into());

        // Retire every `src/r*.txt` inode from `.cow-wt/base/` by merging `r-1`.
        for i in 0..300usize {
            f1.write_cow(
                format!("src/r{i}.txt"),
                format!("merged-v2-{i:04}\n").as_bytes(),
            )
            .unwrap();
        }
        pool.merge_atomic(&[ForkId("r-1".into())]).unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let fork_root = f0.path().to_path_buf();
        let writer = thread::spawn(move || {
            let mut round = 0usize;
            while !stop_bg.load(Ordering::Relaxed) {
                for i in 0..300usize {
                    if stop_bg.load(Ordering::Relaxed) {
                        break;
                    }
                    let dst = fork_root.join(format!("src/r{i}.txt"));
                    let tmp = fork_root.join(format!("src/.tmp-r{i}-{round}"));
                    let payload = format!("retired-concurrent-round-{round}-file-{i:04}\n");
                    if fs::write(&tmp, payload.as_bytes()).is_ok() {
                        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o644));
                        let _ = fs::rename(&tmp, &dst);
                    }
                }
                round += 1;
            }
        });

        thread::sleep(Duration::from_millis(10));
        pool.checkpoint_create(&fid0, "cp-retired").unwrap();

        stop.store(true, Ordering::Relaxed);
        writer.join().unwrap();

        for i in 0..300usize {
            let p = f0.path().join(format!("src/r{i}.txt"));
            if let Ok(meta) = fs::symlink_metadata(&p) {
                if (meta.mode() & 0o222) != 0 {
                    fs::write(&p, b"POST-CP-CORRUPT\n").unwrap();
                }
            }
        }

        let receipt = pool.checkpoint_rollback(&fid0, "cp-retired").unwrap();
        assert_eq!(receipt.restored_label, "cp-retired");
        for i in 0..300usize {
            let bytes = fs::read(f0.path().join(format!("src/r{i}.txt"))).unwrap();
            assert_ne!(
                bytes, b"POST-CP-CORRUPT\n",
                "retired-inode checkpoint must never share writable fork inodes (src/r{i}.txt)"
            );
        }
    }
}

#[test]
fn retired_base_inodes_pinned_against_reuse_across_atomic_editor_saves() {
    // Part A: Two-fork atomic editor-save workflow (Fork B edits & merges x.txt; Fork A repeatedly
    // saves x.txt via remove+recreate and temp+rename). Because the retired inode stays pinned in
    // `.cow-wt/retired/<dev>-<ino>`, ext4 cannot recycle its inode number to Fork A's new files,
    // so every CLI operation succeeds with exit 0 and `.cow-wt/retired/` drains cleanly on discard.
    {
        let dir = TempDir::new().unwrap();
        let ext_out = TempDir::new().unwrap();
        for (name, body) in [("x.txt", b"base-x\n"), ("y.txt", b"base-y\n")] {
            let p = dir.path().join(name);
            fs::write(&p, body).unwrap();
            set_old_mtime(&p, 1_700_000_000);
        }
        let cfg = PoolConfig::default().with_force_strategy(Some(CowStrategy::HardlinkCow));
        let pool = WorkspacePool::open_or_init(dir.path(), cfg).unwrap();
        let fa = pool.fork("fork-a").unwrap();
        let fb = pool.fork("fork-b").unwrap();

        let orig_x_meta = fs::symlink_metadata(fa.path().join("x.txt")).unwrap();
        let orig_dev = orig_x_meta.dev();
        let orig_ino = orig_x_meta.ino();

        // Fork B modifies x.txt and merges -> original birth inode is retired and MUST be pinned.
        fb.write_cow("x.txt", b"fork-b-merged\n").unwrap();
        pool.merge_atomic(&[ForkId("fork-b".into())]).unwrap();

        let pin_path = dir
            .path()
            .join(".cow-wt/retired")
            .join(format!("{orig_dev}-{orig_ino}"));
        assert!(
            pin_path.is_file(),
            "retired base inode must be pinned at {}",
            pin_path.display()
        );

        // Fork A performs repeated atomic editor saves (both `rm` + recreate and `tmp` + `rename`)
        // on x.txt and sibling files — the exact pattern that triggers ext4 inode recycling when unpinned.
        for iter in 0..16usize {
            let x_path = fa.path().join("x.txt");
            if iter % 2 == 0 {
                fs::remove_file(&x_path).unwrap();
                fs::write(&x_path, format!("editor-rm-write-{iter}\n")).unwrap();
                fs::set_permissions(&x_path, fs::Permissions::from_mode(0o644)).unwrap();
            } else {
                let tmp = fa.path().join(format!(".x.txt.swp.{iter}"));
                fs::write(&tmp, format!("editor-atomic-rename-{iter}\n")).unwrap();
                fs::set_permissions(&tmp, fs::Permissions::from_mode(0o644)).unwrap();
                fs::rename(&tmp, &x_path).unwrap();
            }
            let new_ino = fs::symlink_metadata(&x_path).unwrap().ino();
            assert_ne!(
                new_ino, orig_ino,
                "pinned retired inode {orig_ino} must never be recycled to Fork A's new file"
            );
            fa.write_cow(
                format!("z_{iter}.txt"),
                format!("sibling-payload-{iter}\n").as_bytes(),
            )
            .unwrap();
        }

        // Fork a clean third fork to exercise merge alongside Fork A's active retired birth base.
        let root = dir.path().to_str().unwrap();
        let bundle_dir = ext_out.path().join("fork-a-bundle");
        for args in [
            vec!["diff", "fork-a"],
            vec!["fork", "--count", "1", "--prefix", "extra"],
            vec!["checkpoint", "create", "fork-a", "cp-after-save"],
            vec!["checkpoint", "rollback", "fork-a", "cp-after-save"],
            vec!["export", "fork-a", "--out", bundle_dir.to_str().unwrap()],
        ] {
            let out = Command::new(cow_wt_bin())
                .arg("--root")
                .arg(root)
                .args(&args)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "cow-wt {:?} failed after atomic editor saves: stdout={} stderr={}",
                args,
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
        }

        fs::write(
            dir.path().join(".cow-wt/forks/extra-0/extra.txt"),
            b"extra-clean\n",
        )
        .unwrap();
        for args in [
            vec!["plan", "extra-0"],
            vec!["merge", "extra-0"],
            vec!["discard", "fork-a", "fork-b", "extra-0"],
        ] {
            let out = Command::new(cow_wt_bin())
                .arg("--root")
                .arg(root)
                .args(&args)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "cow-wt {:?} failed: stdout={} stderr={}",
                args,
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
        }

        // Once all forks referencing the retired birth base are discarded, `.cow-wt/retired/` MUST be empty.
        assert_eq!(
            fs::read_dir(dir.path().join(".cow-wt/retired"))
                .unwrap()
                .count(),
            0,
            ".cow-wt/retired/ must have zero leaked pin files after discarding all referencing forks"
        );
    }

    // Part B: Three-fork workflow — Fork A saves x.txt cleanly via atomic editor saves while Fork C
    // retains the original hardlink; a real stealth in-place tamper on Fork C MUST still fail closed
    // with exit 2 across diff and discard, and force-discarding all holders cleans `.cow-wt/retired/`.
    {
        let dir = TempDir::new().unwrap();
        for (name, body) in [("x.txt", b"orig-x!\n"), ("y.txt", b"orig-y!\n")] {
            let p = dir.path().join(name);
            fs::write(&p, body).unwrap();
            set_old_mtime(&p, 1_700_000_000);
        }
        let cfg = PoolConfig::default().with_force_strategy(Some(CowStrategy::HardlinkCow));
        let pool = WorkspacePool::open_or_init(dir.path(), cfg).unwrap();
        let handles = pool
            .fork_batch(&["fa".to_string(), "fb".to_string(), "fc".to_string()])
            .unwrap();

        handles[1].write_cow("x.txt", b"fb-new!\n").unwrap();
        pool.merge_atomic(&[ForkId("fb".into())]).unwrap();

        // Fork A does repeated atomic editor saves on x.txt without tripping any false violation.
        for iter in 0..8usize {
            let x_path = handles[0].path().join("x.txt");
            fs::remove_file(&x_path).unwrap();
            fs::write(&x_path, format!("fa-save-{iter}\n")).unwrap();
        }
        let d_a_clean = pool.diff(ForkId("fa".into())).unwrap();
        assert!(
            d_a_clean.violations.is_empty(),
            "Fork A atomic saves must produce zero false violations: {:?}",
            d_a_clean.violations
        );

        // Real stealth in-place tamper through surviving hardlink in Fork C MUST still fail closed!
        stealth_tamper_in_place(&handles[2].path().join("x.txt"), b"EVIL");

        let root = dir.path().to_str().unwrap();
        let diff_fc = Command::new(cow_wt_bin())
            .args(["--root", root, "diff", "fc"])
            .output()
            .unwrap();
        assert_eq!(diff_fc.status.code(), Some(2));

        let disc_fb = Command::new(cow_wt_bin())
            .args(["--root", root, "discard", "fb"])
            .output()
            .unwrap();
        assert_eq!(disc_fb.status.code(), Some(2));

        // Force-discarding all three forks recovers cleanly and drains `.cow-wt/retired/`.
        let disc_all = Command::new(cow_wt_bin())
            .args(["--root", root, "discard", "--force", "--all"])
            .output()
            .unwrap();
        assert!(
            disc_all.status.success(),
            "discard --force --all failed: {}",
            String::from_utf8_lossy(&disc_all.stderr)
        );
        assert_eq!(
            fs::read_dir(dir.path().join(".cow-wt/retired"))
                .unwrap()
                .count(),
            0
        );
    }
}

#[test]
fn committed_recovery_preserves_retry_marker_across_repeated_pin_failures() {
    let dir = TempDir::new().unwrap();
    let x_root = dir.path().join("x.txt");
    fs::write(&x_root, b"before\n").unwrap();
    set_old_mtime(&x_root, 1_700_000_000);

    let cfg = PoolConfig::default().with_force_strategy(Some(CowStrategy::HardlinkCow));
    let pool = WorkspacePool::open_or_init(dir.path(), cfg.clone()).unwrap();
    let a0 = pool.fork("a-0").unwrap();
    let a1 = pool.fork("a-1").unwrap();

    let orig_meta = fs::symlink_metadata(a0.path().join("x.txt")).unwrap();
    let orig_dev = orig_meta.dev();
    let orig_ino = orig_meta.ino();

    // Atomically replace a-1/x.txt with "after\n".
    let tmp_a1 = a1.path().join(".x.txt.new");
    fs::write(&tmp_a1, b"after\n").unwrap();
    fs::rename(&tmp_a1, a1.path().join("x.txt")).unwrap();

    // Inject a colliding directory at `.cow-wt/retired/<dev>-<ino>` (which `unlinkat(..., 0)`
    // cannot remove and `linkat` rejects with `EEXIST`) so retirement pinning fails during BOTH
    // the merge's post-commit base sync AND repeated recovery reopens.
    let pin_path = dir
        .path()
        .join(".cow-wt/retired")
        .join(format!("{orig_dev}-{orig_ino}"));
    fs::create_dir(&pin_path).unwrap();

    // 1. Merge commits root (`x.txt = after`), then fails during retirement pinning.
    let merge_err = pool.merge_atomic(&[ForkId("a-1".into())]).unwrap_err();
    assert!(
        matches!(
            merge_err,
            cow_worktree_fs::MergeError::Backend(CowError::PostCommitBaseSyncFailed { .. })
        ),
        "expected PostCommitBaseSyncFailed when retirement pin fails, got {merge_err:?}"
    );
    assert_eq!(fs::read(&x_root).unwrap(), b"after\n");
    assert_eq!(
        fs::read(dir.path().join(".cow-wt/base/x.txt")).unwrap(),
        b"before\n"
    );
    assert_eq!(
        fs::read_dir(dir.path().join(".cow-wt/tx")).unwrap().count(),
        1,
        "Committed journal must remain in .cow-wt/tx/ after post-commit pin failure"
    );

    // 2. First recovery reopen ALSO fails while pinning; Committed marker MUST stay intact!
    let reopen_err = WorkspacePool::open_or_init(dir.path(), cfg.clone()).unwrap_err();
    assert!(
        matches!(reopen_err, CowError::CorruptedMetadata(_)),
        "expected recovery pin failure on colliding pin path, got {reopen_err:?}"
    );
    assert_eq!(fs::read(&x_root).unwrap(), b"after\n");
    assert_eq!(
        fs::read(dir.path().join(".cow-wt/base/x.txt")).unwrap(),
        b"before\n"
    );
    assert_eq!(
        fs::read_dir(dir.path().join(".cow-wt/tx")).unwrap().count(),
        1,
        "Committed retry marker MUST NOT be consumed when recovery pinning fails"
    );

    // 3. Second failed recovery via CLI `cow-wt init` MUST still keep the Committed marker intact!
    let root_str = dir.path().to_str().unwrap();
    let cli_fail = Command::new(cow_wt_bin())
        .args(["--root", root_str, "init"])
        .output()
        .unwrap();
    assert_eq!(cli_fail.status.code(), Some(1));
    assert_eq!(
        fs::read_dir(dir.path().join(".cow-wt/tx")).unwrap().count(),
        1,
        "Committed retry marker MUST survive repeated recovery failures"
    );

    // 4. Remove the pin blocker and reopen fault-free: recovery pins old inode, rebuilds base,
    //    clears the Committed marker, and serves `after\n` to newly created forks!
    fs::remove_dir(&pin_path).unwrap();
    let recovered = WorkspacePool::open_or_init(dir.path(), cfg).unwrap();
    assert_eq!(
        fs::read_dir(dir.path().join(".cow-wt/tx")).unwrap().count(),
        0,
        "Committed journal must be removed once pinning, base rebuild, and state persist succeed"
    );
    assert_eq!(
        fs::read(dir.path().join(".cow-wt/base/x.txt")).unwrap(),
        b"after\n"
    );
    let pinned_meta = fs::symlink_metadata(&pin_path).unwrap();
    assert_eq!(pinned_meta.dev(), orig_dev);
    assert_eq!(pinned_meta.ino(), orig_ino);

    let fresh = recovered.fork("fresh-0").unwrap();
    assert_eq!(
        fs::read(fresh.path().join("x.txt")).unwrap(),
        b"after\n",
        "new fork after recovered commit MUST receive committed `after` contents, not stale `before`"
    );

    // Final discard drains `.cow-wt/retired/` to zero pins.
    recovered
        .discard_batch(&[
            ForkId("a-0".into()),
            ForkId("a-1".into()),
            ForkId("fresh-0".into()),
        ])
        .unwrap();
    assert_eq!(
        fs::read_dir(dir.path().join(".cow-wt/retired"))
            .unwrap()
            .count(),
        0
    );
}

#[test]
fn physical_birth_generations_survive_content_revert_a_b_a_c_with_concurrent_holders() {
    let dir = TempDir::new().unwrap();
    let x_root = dir.path().join("x.txt");
    fs::write(&x_root, b"a\n").unwrap();
    set_old_mtime(&x_root, 1_700_000_000);

    let cfg = PoolConfig::default().with_force_strategy(Some(CowStrategy::HardlinkCow));
    let pool = WorkspacePool::open_or_init(dir.path(), cfg).unwrap();

    // Generation 1 (`x = a`): keep `gen1-hold`, replace with `b` in `gen1-edit` and merge.
    let gen1_hold = pool.fork("gen1-hold").unwrap();
    let gen1_edit = pool.fork("gen1-edit").unwrap();
    let gen1_meta = fs::symlink_metadata(gen1_hold.path().join("x.txt")).unwrap();
    let (dev1, ino1) = (gen1_meta.dev(), gen1_meta.ino());

    gen1_edit.write_cow("x.txt", b"b\n").unwrap();
    pool.merge_atomic(&[ForkId("gen1-edit".into())]).unwrap();

    let pin1 = dir
        .path()
        .join(".cow-wt/retired")
        .join(format!("{dev1}-{ino1}"));
    assert!(
        pin1.is_file(),
        "generation-1 inode must be pinned after a -> b"
    );

    // Generation 2 (`x = b`): fork `gen2-revert`, revert content back to `a`, and merge (`b -> a`).
    let gen2_revert = pool.fork("gen2-revert").unwrap();
    gen2_revert.write_cow("x.txt", b"a\n").unwrap();
    pool.merge_atomic(&[ForkId("gen2-revert".into())]).unwrap();

    // Generation 3 (`x = a` again, but distinct physical inode!): create 3 forks, leave 2 untouched,
    // and merge `x = c` from the 3rd (`a -> c`) while `gen1-hold` STILL holds Generation 1.
    let gen3_hold_0 = pool.fork("gen3-hold-0").unwrap();
    let gen3_hold_1 = pool.fork("gen3-hold-1").unwrap();
    let gen3_edit = pool.fork("gen3-edit").unwrap();

    let gen3_meta = fs::symlink_metadata(gen3_hold_0.path().join("x.txt")).unwrap();
    let (dev3, ino3) = (gen3_meta.dev(), gen3_meta.ino());
    assert_eq!(
        fs::symlink_metadata(gen3_hold_1.path().join("x.txt"))
            .unwrap()
            .ino(),
        ino3
    );
    assert_ne!(
        ino3, ino1,
        "restored content `a` must occupy a distinct physical inode while generation-1 is pinned"
    );

    gen3_edit.write_cow("x.txt", b"c\n").unwrap();
    pool.merge_atomic(&[ForkId("gen3-edit".into())]).unwrap();

    // BOTH generation-1 and generation-3 physical inodes MUST be pinned in `.cow-wt/retired/`!
    let pin3 = dir
        .path()
        .join(".cow-wt/retired")
        .join(format!("{dev3}-{ino3}"));
    assert!(pin1.is_file(), "generation-1 pin must remain alive");
    assert!(
        pin3.is_file(),
        "generation-3 pin must be created even though its content Merkle root matched generation-1"
    );
    assert_eq!(
        fs::symlink_metadata(gen3_hold_0.path().join("x.txt"))
            .unwrap()
            .nlink(),
        3,
        "untouched gen3 forks + retired pin must hold nlink == 3"
    );

    // Diff and checkpoint create on BOTH generations' untouched forks MUST succeed with 0 modifications
    // and zero false external-hardlink rejections!
    for label in ["gen1-hold", "gen3-hold-0", "gen3-hold-1"] {
        let d = pool.diff(ForkId(label.into())).unwrap();
        assert!(d.added.is_empty() && d.modified.is_empty() && d.deleted.is_empty());
        assert!(d.violations.is_empty());
    }
    let cp_gen3 = pool
        .checkpoint_create(&ForkId("gen3-hold-0".into()), "cp-gen3")
        .unwrap();
    assert_eq!(
        cp_gen3.modified_from_base, 0,
        "untouched gen3 fork checkpoint must report modified_from_base == 0"
    );
    let cp_gen1 = pool
        .checkpoint_create(&ForkId("gen1-hold".into()), "cp-gen1")
        .unwrap();
    assert_eq!(
        cp_gen1.modified_from_base, 0,
        "untouched gen1 fork checkpoint must report modified_from_base == 0"
    );

    // Discard `gen3-hold-1` and `gen3-edit` so `gen3-hold-0` is the sole Gen-3 holder:
    // pin3 must stay alive and a fresh checkpoint must still see 0 modified files.
    pool.discard_batch(&[ForkId("gen3-hold-1".into()), ForkId("gen3-edit".into())])
        .unwrap();
    assert!(
        pin3.is_file(),
        "gen3 pin must persist while gen3-hold-0 lives"
    );
    let cp_solo = pool
        .checkpoint_create(&ForkId("gen3-hold-0".into()), "cp-gen3-solo")
        .unwrap();
    assert_eq!(cp_solo.modified_from_base, 0);

    // Discard all Generation-1 forks (`gen1-hold`, `gen1-edit`): pin1 MUST be pruned while
    // pin3 MUST stay alive!
    pool.discard_batch(&[ForkId("gen1-hold".into()), ForkId("gen1-edit".into())])
        .unwrap();
    assert!(
        !pin1.exists(),
        "generation-1 pin must be pruned once all generation-1 holders are discarded"
    );
    assert!(
        pin3.is_file(),
        "generation-3 pin must remain alive after generation-1 holders are pruned"
    );

    // Real stealth tamper on Generation-3's surviving hardlink MUST still fail closed!
    stealth_tamper_in_place(&gen3_hold_0.path().join("x.txt"), b"Z\n");
    assert!(matches!(
        pool.discard(ForkId("gen2-revert".into())),
        Err(CowError::HardlinkInPlaceViolation { .. })
    ));

    // Force-discarding all remaining forks drains `.cow-wt/retired/` cleanly to zero pins.
    pool.discard_batch_with_options(
        &[ForkId("gen2-revert".into()), ForkId("gen3-hold-0".into())],
        true,
    )
    .unwrap();
    assert_eq!(
        fs::read_dir(dir.path().join(".cow-wt/retired"))
            .unwrap()
            .count(),
        0,
        ".cow-wt/retired/ must have zero leaked pins after final discard"
    );
}
