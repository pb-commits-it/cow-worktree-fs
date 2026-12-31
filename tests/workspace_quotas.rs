use cow_worktree_fs::{
    run_parallel_exec, ConflictKind, CowError, CowStrategy, ExecConfig, ExecTermination, ForkId,
    MergeError, PoolConfig, QuotaResource, WorkspacePool, WorkspaceQuota,
};
use serde_json::Value;
use std::fs::{self, OpenOptions};
use std::os::unix::process::CommandExt;
use std::process::Command;
use std::time::{Duration, Instant};
use tempfile::TempDir;

fn cow_wt_bin() -> &'static str {
    env!("CARGO_BIN_EXE_cow-wt")
}

#[test]
fn write_cow_enforces_delta_total_file_and_inode_quotas_atomically() {
    let dir = TempDir::new().unwrap();
    fs::write(dir.path().join("base.txt"), b"0123456789").unwrap();

    // 1. Exact delta boundary: `limit` succeeds, `limit + 1` fails atomically leaving disk untouched.
    let quota = WorkspaceQuota {
        max_delta_bytes: Some(16),
        ..WorkspaceQuota::default()
    };
    let cfg = PoolConfig::default()
        .with_force_strategy(Some(CowStrategy::HardlinkCow))
        .with_default_quota(quota);
    let pool = WorkspacePool::open_or_init(dir.path(), cfg).unwrap();
    let f = pool.fork("q-delta").unwrap();

    f.write_cow("ok.txt", &[b'A'; 16]).unwrap();
    assert_eq!(fs::read(f.path().join("ok.txt")).unwrap().len(), 16);

    let err = f.write_cow("ok.txt", &[b'B'; 17]).unwrap_err();
    assert!(matches!(
        err,
        CowError::QuotaExceeded {
            resource: QuotaResource::DeltaBytes,
            limit: 16,
            observed: 17,
            ..
        }
    ));
    // Old bytes remain intact (atomic rejection before touching disk).
    assert_eq!(fs::read(f.path().join("ok.txt")).unwrap(), vec![b'A'; 16]);

    // 2. `max_delta_bytes = Some(0)` with separate `max_tmp_bytes` allows `$TMPDIR` scratch
    //    while rejecting any write inside the fork directory.
    let f_ro = pool.fork("q-ro").unwrap();
    let fid_ro = ForkId("q-ro".into());
    pool.set_fork_quota(
        &fid_ro,
        Some(WorkspaceQuota {
            max_delta_bytes: Some(0),
            max_tmp_bytes: Some(4096),
            ..WorkspaceQuota::default()
        }),
    )
    .unwrap();
    assert!(matches!(
        f_ro.write_cow("blocked.txt", b"x"),
        Err(CowError::QuotaExceeded {
            resource: QuotaResource::DeltaBytes,
            ..
        })
    ));
    // Writing inside `$TMPDIR` succeeds and stays within `max_tmp_bytes`.
    let exec_res = run_parallel_exec(
        &pool,
        std::slice::from_ref(&fid_ro),
        "sh",
        &[
            "-c".to_string(),
            "printf 'hello-tmp' > \"$TMPDIR/scratch.txt\"".to_string(),
        ],
        &ExecConfig::default(),
    )
    .unwrap();
    assert_eq!(exec_res[0].exit_code, 0);
    assert!(!exec_res[0].quota_exceeded);
    let u_ro = pool.check_quota(&fid_ro).unwrap();
    assert_eq!(u_ro.delta_bytes, 0);
    assert_eq!(u_ro.tmp_bytes, 9);

    // 3. `max_total_bytes`, `max_files`, and `max_inodes` enforcement on `write_cow`.
    let f_lim = pool.fork("q-limits").unwrap();
    let fid_lim = ForkId("q-limits".into());
    pool.set_fork_quota(
        &fid_lim,
        Some(WorkspaceQuota {
            max_total_bytes: Some(25),
            max_files: Some(2),
            max_inodes: Some(2),
            ..WorkspaceQuota::default()
        }),
    )
    .unwrap();
    // Base has 1 file (`base.txt`, 10 bytes). Adding 1 file of 15 bytes hits exact 25 bytes / 2 files / 2 inodes.
    f_lim.write_cow("second.txt", &[b'Z'; 15]).unwrap();
    // Adding a 3rd file fails on Files/Inodes/TotalBytes.
    assert!(matches!(
        f_lim.write_cow("third.txt", b"1"),
        Err(CowError::QuotaExceeded { .. })
    ));
    assert!(!f_lim.path().join("third.txt").exists());
}

#[test]
fn sparse_file_distinguishes_logical_bytes_from_allocated_block_bytes() {
    let dir = TempDir::new().unwrap();
    fs::write(dir.path().join("seed.txt"), b"seed").unwrap();
    let cfg = PoolConfig::default().with_force_strategy(Some(CowStrategy::HardlinkCow));
    let pool = WorkspacePool::open_or_init(dir.path(), cfg).unwrap();

    let f = pool.fork("sparse-f").unwrap();
    let fid = ForkId("sparse-f".into());

    // Create a 64 MiB sparse file with zero allocated data blocks via `set_len`.
    let sparse_path = f.path().join("huge.sparse");
    let sf = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&sparse_path)
        .unwrap();
    sf.set_len(64 * 1024 * 1024).unwrap();
    drop(sf);

    // Also add an intra-fork hardlink of a 4 KiB file to verify per-inode deduplication.
    f.write_cow("real.bin", &vec![0x5Au8; 4096]).unwrap();
    fs::hard_link(f.path().join("real.bin"), f.path().join("real_link.bin")).unwrap();

    // Limit `max_allocated_bytes` to 1 MiB (passes for sparse file!) while `max_total_bytes` is unbounded.
    pool.set_fork_quota(
        &fid,
        Some(WorkspaceQuota {
            max_allocated_bytes: Some(1024 * 1024),
            ..WorkspaceQuota::default()
        }),
    )
    .unwrap();
    let u_alloc = pool.check_quota(&fid).unwrap();
    assert!(u_alloc.total_bytes >= 64 * 1024 * 1024);
    assert!(
        u_alloc.allocated_bytes < 1024 * 1024,
        "sparse file allocated_bytes={} should be << 1 MiB",
        u_alloc.allocated_bytes
    );
    assert!(u_alloc.breach.is_none());
    // Intra-fork hardlink counts 4096 once, not twice: total_bytes == 4 (seed) + 64MiB + 4096.
    assert_eq!(u_alloc.total_bytes, 4 + 64 * 1024 * 1024 + 4096);
    assert_eq!(u_alloc.delta_bytes, 64 * 1024 * 1024 + 4096);
    // Files counts entries (4: seed, sparse, real, real_link), inodes counts distinct (dev, ino) (3).
    assert_eq!(u_alloc.files, 4);
    assert_eq!(u_alloc.inodes, 3);

    // Now set `max_total_bytes` to 1 MiB: logical size breaches TotalBytes!
    pool.set_fork_quota(
        &fid,
        Some(WorkspaceQuota {
            max_total_bytes: Some(1024 * 1024),
            ..WorkspaceQuota::default()
        }),
    )
    .unwrap();
    let u_total = pool.check_quota(&fid).unwrap();
    assert_eq!(
        u_total.breach.as_ref().map(|b| b.resource),
        Some(QuotaResource::TotalBytes)
    );
}

#[test]
fn quota_accounts_for_ephemera_tmpdir_and_checkpoint_objects() {
    let dir = TempDir::new().unwrap();
    fs::create_dir_all(dir.path().join("target/debug")).unwrap();
    fs::write(dir.path().join("src.rs"), b"v0").unwrap();
    let cfg = PoolConfig::default().with_force_strategy(Some(CowStrategy::HardlinkCow));
    let pool = WorkspacePool::open_or_init(dir.path(), cfg).unwrap();

    let f = pool.fork("acct-f").unwrap();
    let fid = ForkId("acct-f".into());

    // Ephemera file (`target/debug/blob.o`) counts toward delta_bytes!
    f.write_cow("target/debug/blob.o", &vec![b'E'; 2048])
        .unwrap();
    // `$TMPDIR` file counts toward tmp_bytes and total_bytes, NOT delta_bytes!
    fs::write(f.tmp_dir().join("scratch.dat"), vec![b'T'; 1024]).unwrap();

    let u1 = pool.check_quota(&fid).unwrap();
    assert_eq!(u1.delta_bytes, 2048);
    assert_eq!(u1.tmp_bytes, 1024);
    assert_eq!(u1.checkpoint_bytes, 0);

    // Checkpoint stores modified `blob.o` in `objects/<blake3>` -> counted in `checkpoint_bytes`.
    pool.checkpoint_create(&fid, "cp1").unwrap();
    let u2 = pool.check_quota(&fid).unwrap();
    assert_eq!(u2.checkpoint_bytes, 2048);

    // Tight `max_checkpoint_bytes` rejects creating a new checkpoint with an additional modified file
    // AND cleans up the rejected object so `checkpoint_bytes` stays unchanged.
    pool.set_fork_quota(
        &fid,
        Some(WorkspaceQuota {
            max_checkpoint_bytes: Some(2500),
            ..WorkspaceQuota::default()
        }),
    )
    .unwrap();
    f.write_cow("src.rs", &vec![b'M'; 1024]).unwrap();
    let cp_err = pool.checkpoint_create(&fid, "cp2").unwrap_err();
    assert!(matches!(
        cp_err,
        CowError::QuotaExceeded {
            resource: QuotaResource::CheckpointBytes,
            ..
        }
    ));
    let u3 = pool.check_quota(&fid).unwrap();
    assert_eq!(
        u3.checkpoint_bytes, 2048,
        "rejected checkpoint must roll back newly staged objects"
    );
}

#[test]
fn exec_kills_runaway_process_group_on_live_quota_breach_and_verifies_pgid_gone() {
    let dir = TempDir::new().unwrap();
    fs::write(dir.path().join("seed.txt"), b"seed").unwrap();
    let cfg = PoolConfig::default()
        .with_force_strategy(Some(CowStrategy::HardlinkCow))
        .with_default_quota(WorkspaceQuota {
            max_delta_bytes: Some(32 * 1024),
            ..WorkspaceQuota::default()
        });
    let pool = WorkspacePool::open_or_init(dir.path(), cfg).unwrap();
    let f = pool.fork("runaway").unwrap();
    let fid = ForkId("runaway".into());

    // Spawn a shell that records its PGID, spawns a background child in the same PGID,
    // writes 256 KiB (breaching 32 KiB quota), and loops forever.
    let script = r#"
echo "$$" > "$TMPDIR/leader.pid"
sleep 60 &
dd if=/dev/zero of=bloat.bin bs=4096 count=64 2>/dev/null
sleep 60
"#;
    let t0 = Instant::now();
    let res = run_parallel_exec(
        &pool,
        &[fid],
        "sh",
        &["-c".to_string(), script.to_string()],
        &ExecConfig {
            timeout_secs: Some(15),
            quota_poll_min_ms: 50,
            ..ExecConfig::default()
        },
    )
    .unwrap();
    let elapsed = t0.elapsed();

    assert_eq!(res.len(), 1);
    assert!(res[0].quota_exceeded);
    assert_eq!(res[0].termination, ExecTermination::QuotaExceeded);
    assert_eq!(res[0].exit_code, 137);
    assert_eq!(
        res[0].quota_breach.as_ref().map(|b| b.resource),
        Some(QuotaResource::DeltaBytes)
    );
    assert!(
        elapsed < Duration::from_secs(5),
        "live quota kill took too long: {elapsed:?}"
    );

    // Verify entire process group is dead (`killpg(pgid, 0) == ESRCH`).
    // Allow a brief grace window for PID 1 to reap the already-SIGKILLed `sleep 60` grandchild zombie.
    let pid_str = fs::read_to_string(f.tmp_dir().join("leader.pid")).unwrap();
    let pgid: libc::pid_t = pid_str.trim().parse().unwrap();
    let mut gone = false;
    for _ in 0..50 {
        // SAFETY: signal 0 only probes existence of `pgid`.
        let rc = unsafe { libc::killpg(pgid, 0) };
        let os_err = std::io::Error::last_os_error().raw_os_error();
        if rc == -1 && os_err == Some(libc::ESRCH) {
            gone = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(gone, "process group {pgid} still alive after quota SIGKILL");
}

#[test]
fn exec_timeout_with_setsid_pipe_holder_returns_promptly_and_reaps_subreaper() {
    struct PidCleanup(Option<libc::pid_t>);
    impl Drop for PidCleanup {
        fn drop(&mut self) {
            if let Some(pid) = self.0 {
                if pid > 1 {
                    // SAFETY: test-teardown cleanup of spawned `sleep` helper pid.
                    unsafe { libc::kill(pid, libc::SIGKILL) };
                }
            }
        }
    }

    let dir = TempDir::new().unwrap();
    fs::write(dir.path().join("seed.txt"), b"seed").unwrap();
    let pool = WorkspacePool::open_or_init(dir.path(), PoolConfig::default()).unwrap();
    let f_lib = pool.fork("esc-lib").unwrap();
    let f_cli = pool.fork("esc-cli").unwrap();

    // 1. Library `run_parallel_exec`: escaped `setsid sleep 4` holding stdout open must NOT hang
    //    until sleep finishes (must return in < 2.0 s vs 4.00 s baseline hang, setting `pipe_drain_timed_out`).
    let lib_script = "setsid sleep 4 & echo $! > \"$TMPDIR/esc.pid\"; sleep 30";
    let t0 = Instant::now();
    let lib_res = run_parallel_exec(
        &pool,
        &[ForkId("esc-lib".into())],
        "sh",
        &["-c".to_string(), lib_script.to_string()],
        &ExecConfig {
            timeout_secs: Some(1),
            pipe_drain_deadline_ms: 200,
            ..ExecConfig::default()
        },
    )
    .unwrap();
    let lib_elapsed = t0.elapsed();
    let lib_esc_pid: Option<libc::pid_t> = fs::read_to_string(f_lib.tmp_dir().join("esc.pid"))
        .ok()
        .and_then(|s| s.trim().parse().ok());
    let _lib_guard = PidCleanup(lib_esc_pid);

    assert!(lib_res[0].timed_out);
    assert_eq!(lib_res[0].termination, ExecTermination::TimedOut);
    assert_eq!(lib_res[0].exit_code, 124);
    assert!(
        lib_res[0].pipe_drain_timed_out,
        "expected pipe_drain_timed_out=true when setsid child holds stdout open"
    );
    assert!(
        lib_elapsed < Duration::from_secs(2),
        "library exec with setsid pipe holder hung: {lib_elapsed:?}"
    );

    // 2. CLI `cow-wt exec`: returns in < 2.0 s AND on Linux subreaper reaps the escaped `setsid` child!
    let t1 = Instant::now();
    let cli_out = Command::new(cow_wt_bin())
        .args([
            "--root",
            dir.path().to_str().unwrap(),
            "exec",
            "--forks",
            "esc-cli",
            "--timeout-secs",
            "1",
            "--json",
            "--",
            "sh",
            "-c",
            "setsid sleep 4 & echo $! > \"$TMPDIR/esc.pid\"; sleep 30",
        ])
        .output()
        .unwrap();
    let cli_elapsed = t1.elapsed();
    let cli_esc_pid: Option<libc::pid_t> = fs::read_to_string(f_cli.tmp_dir().join("esc.pid"))
        .ok()
        .and_then(|s| s.trim().parse().ok());
    let _cli_guard = PidCleanup(cli_esc_pid);

    assert_eq!(cli_out.status.code(), Some(1));
    let cli_json: Value = serde_json::from_slice(&cli_out.stdout).unwrap();
    assert_eq!(cli_json[0]["timed_out"], true);
    assert_eq!(cli_json[0]["pipe_drain_timed_out"], true);
    assert!(
        cli_elapsed < Duration::from_secs(2),
        "CLI exec with setsid pipe holder hung: {cli_elapsed:?}"
    );

    #[cfg(target_os = "linux")]
    if let Some(pid) = cli_esc_pid {
        // Subreaper must have terminated and reaped the escaped `setsid` descendant before CLI exit.
        // SAFETY: signal 0 only checks process existence.
        let rc = unsafe { libc::kill(pid, 0) };
        let err = std::io::Error::last_os_error().raw_os_error();
        assert_eq!(
            (rc, err),
            (-1, Some(libc::ESRCH)),
            "Linux CLI subreaper should have killed escaped setsid pid {pid}"
        );
    }
}

#[test]
fn exec_treats_max_files_breach_as_quota_kill_and_skips_concurrent_enoent() {
    let dir = TempDir::new().unwrap();
    fs::write(dir.path().join("seed.txt"), b"seed").unwrap();
    let cfg = PoolConfig::default()
        .with_force_strategy(Some(CowStrategy::HardlinkCow))
        .with_default_quota(WorkspaceQuota {
            max_files: Some(25),
            ..WorkspaceQuota::default()
        });
    let pool = WorkspacePool::open_or_init(dir.path(), cfg).unwrap();

    // 1. Concurrent create+unlink churn staying below max_files must skip benign ENOENT and succeed.
    let _f_churn = pool.fork("churn-ok").unwrap();
    let churn_script = r#"
i=0
while [ "$i" -lt 40 ]; do
  touch "tmp_$i"
  rm -f "tmp_$i"
  i=$((i + 1))
done
"#;
    let ok_res = run_parallel_exec(
        &pool,
        &[ForkId("churn-ok".into())],
        "sh",
        &["-c".to_string(), churn_script.to_string()],
        &ExecConfig {
            quota_poll_min_ms: 50,
            ..ExecConfig::default()
        },
    )
    .unwrap();
    assert_eq!(ok_res[0].exit_code, 0);
    assert!(!ok_res[0].quota_exceeded);

    // 2. Exceeding `max_files` during live exec counts as QuotaExceeded (kills PGID, does not abort exec with Err).
    let _f_many = pool.fork("many-files").unwrap();
    let many_script = r#"
i=0
while [ "$i" -lt 60 ]; do
  : > "f_$i"
  i=$((i + 1))
done
sleep 10
"#;
    let breach_res = run_parallel_exec(
        &pool,
        &[ForkId("many-files".into())],
        "sh",
        &["-c".to_string(), many_script.to_string()],
        &ExecConfig {
            timeout_secs: Some(10),
            quota_poll_min_ms: 50,
            ..ExecConfig::default()
        },
    )
    .unwrap();
    assert!(breach_res[0].quota_exceeded);
    assert_eq!(breach_res[0].termination, ExecTermination::QuotaExceeded);
    assert_eq!(
        breach_res[0].quota_breach.as_ref().map(|b| b.resource),
        Some(QuotaResource::Files)
    );
}

#[test]
fn over_quota_fork_blocked_from_merge_checkpoint_and_planner_clean_subset() {
    let dir = TempDir::new().unwrap();
    fs::write(dir.path().join("seed.txt"), b"seed").unwrap();
    let cfg = PoolConfig::default()
        .with_force_strategy(Some(CowStrategy::HardlinkCow))
        .with_default_quota(WorkspaceQuota {
            max_delta_bytes: Some(100),
            ..WorkspaceQuota::default()
        });
    let pool = WorkspacePool::open_or_init(dir.path(), cfg).unwrap();

    let f_ok = pool.fork("ok-f").unwrap();
    let f_over = pool.fork("over-f").unwrap();

    f_ok.write_cow("small.txt", b"tiny").unwrap();
    // Bypass write_cow directly on disk (simulating a runaway agent) to put `over-f` over quota.
    fs::write(f_over.path().join("huge.txt"), vec![b'X'; 512]).unwrap();

    // 1. Planner isolates `over-f` as `ConflictKind::QuotaExceeded` and keeps `ok-f` in `clean_subset` (no deadlock!).
    let report = pool
        .plan_merge(&[ForkId("ok-f".into()), ForkId("over-f".into())], false)
        .unwrap();
    assert_eq!(report.clean_subset, vec![ForkId("ok-f".into())]);
    assert!(report
        .tainted_forks
        .get(&ForkId("over-f".into()))
        .unwrap()
        .contains(&ConflictKind::QuotaExceeded));

    // 2. Direct `merge_atomic` on `over-f` fails closed with `QuotaExceeded` (zero PoolLock re-entrancy deadlock!).
    let merge_err = pool.merge_atomic(&[ForkId("over-f".into())]).unwrap_err();
    assert!(matches!(
        merge_err,
        MergeError::Backend(CowError::QuotaExceeded {
            resource: QuotaResource::DeltaBytes,
            ..
        })
    ));

    // 3. `checkpoint_create` on `over-f` fails closed with `QuotaExceeded` (zero PoolLock re-entrancy deadlock!).
    let cp_err = pool
        .checkpoint_create(&ForkId("over-f".into()), "cp-fail")
        .unwrap_err();
    assert!(matches!(
        cp_err,
        CowError::QuotaExceeded {
            resource: QuotaResource::DeltaBytes,
            ..
        }
    ));

    // 4. Clean subset (`ok-f`) merges cleanly!
    let receipt = pool.merge_atomic(&report.clean_subset).unwrap();
    assert_eq!(receipt.files_upserted, 1);
    assert_eq!(fs::read(dir.path().join("small.txt")).unwrap(), b"tiny");
    assert!(!dir.path().join("huge.txt").exists());
}

#[test]
fn per_fork_quota_override_and_v01_state_compat_persist_across_reopen() {
    let dir = TempDir::new().unwrap();
    fs::write(dir.path().join("seed.txt"), b"seed").unwrap();

    // Initialize pool with default quota and a per-fork override, then reopen.
    let pool = WorkspacePool::open_or_init(
        dir.path(),
        PoolConfig::default().with_default_quota(WorkspaceQuota {
            max_delta_bytes: Some(128),
            ..WorkspaceQuota::default()
        }),
    )
    .unwrap();
    let _f1 = pool.fork("f1").unwrap();
    let _f2 = pool.fork("f2").unwrap();
    pool.set_fork_quota(
        &ForkId("f2".into()),
        Some(WorkspaceQuota {
            max_delta_bytes: Some(4096),
            ..WorkspaceQuota::default()
        }),
    )
    .unwrap();
    drop(pool);

    // Reopen with default PoolConfig: persisted pool default and fork override must remain intact!
    let reopened = WorkspacePool::open_or_init(dir.path(), PoolConfig::default()).unwrap();
    assert_eq!(
        reopened
            .effective_quota(&ForkId("f1".into()))
            .unwrap()
            .max_delta_bytes,
        Some(128)
    );
    assert_eq!(
        reopened
            .effective_quota(&ForkId("f2".into()))
            .unwrap()
            .max_delta_bytes,
        Some(4096)
    );

    // Simulate a legacy v0.1 `state.json` (missing `format_version`, `default_quota`, `quota_override`,
    // `retired_base_inodes`, `ctime_watermark_ns`) and verify clean upgrade on reopen.
    let v01_dir = TempDir::new().unwrap();
    fs::write(v01_dir.path().join("a.txt"), b"v0").unwrap();
    let p_v01 = WorkspacePool::open_or_init(
        v01_dir.path(),
        PoolConfig::default().with_force_strategy(Some(CowStrategy::HardlinkCow)),
    )
    .unwrap();
    let _ = p_v01.fork("legacy-f").unwrap();
    let state_path = v01_dir.path().join(".cow-wt/state.json");
    let mut raw: Value = serde_json::from_slice(&fs::read(&state_path).unwrap()).unwrap();
    let obj = raw.as_object_mut().unwrap();
    obj.remove("format_version");
    obj.remove("base_ctime_watermark_ns");
    obj.remove("retired_base_inodes");
    obj.remove("default_quota");
    if let Some(fobj) = obj
        .get_mut("forks")
        .and_then(|v| v.as_object_mut())
        .and_then(|m| m.get_mut("legacy-f"))
        .and_then(|v| v.as_object_mut())
    {
        fobj.remove("ctime_watermark_ns");
        fobj.remove("quota_override");
    }
    fs::write(&state_path, serde_json::to_vec_pretty(&raw).unwrap()).unwrap();

    let upgraded = WorkspacePool::open_or_init(v01_dir.path(), PoolConfig::default()).unwrap();
    assert!(upgraded
        .effective_quota(&ForkId("legacy-f".into()))
        .unwrap()
        .is_unbounded());
    let after: Value = serde_json::from_slice(&fs::read(&state_path).unwrap()).unwrap();
    assert_eq!(after["format_version"], 2);
}

#[test]
fn cli_init_quota_show_set_and_exit_code_3_end_to_end() {
    let dir = TempDir::new().unwrap();
    fs::write(dir.path().join("seed.txt"), b"seed").unwrap();
    let root = dir.path().to_str().unwrap();

    // 1. `cow-wt init --max-delta-bytes 64 --json`
    let init_out = Command::new(cow_wt_bin())
        .args(["--root", root, "init", "--max-delta-bytes", "64", "--json"])
        .output()
        .unwrap();
    assert!(
        init_out.status.success(),
        "{}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    let init_json: Value = serde_json::from_slice(&init_out.stdout).unwrap();
    assert_eq!(init_json["default_quota"]["max_delta_bytes"], 64);

    assert!(Command::new(cow_wt_bin())
        .args(["--root", root, "fork", "--count", "1", "--prefix", "q"])
        .status()
        .unwrap()
        .success());

    // 2. Clean `cow-wt quota show q-0 --json` exits 0.
    let show_ok = Command::new(cow_wt_bin())
        .args(["--root", root, "quota", "show", "q-0", "--json"])
        .output()
        .unwrap();
    assert_eq!(show_ok.status.code(), Some(0));

    // 3. Exec writing 256 bytes (fast post-exit breach preserving exit_code=0 in JSON, CLI exit 3!).
    let exec_breach = Command::new(cow_wt_bin())
        .args([
            "--root",
            root,
            "exec",
            "--forks",
            "q-0",
            "--json",
            "--",
            "sh",
            "-c",
            "dd if=/dev/zero of=big.bin bs=256 count=1 2>/dev/null",
        ])
        .output()
        .unwrap();
    assert_eq!(exec_breach.status.code(), Some(3));
    let exec_json: Value = serde_json::from_slice(&exec_breach.stdout).unwrap();
    assert_eq!(exec_json[0]["quota_exceeded"], true);
    assert_eq!(exec_json[0]["termination"], "QuotaExceeded");

    // 4. `quota show`, `merge`, and `checkpoint create` all return exit code 3 while over quota!
    assert_eq!(
        Command::new(cow_wt_bin())
            .args(["--root", root, "quota", "show", "q-0"])
            .status()
            .unwrap()
            .code(),
        Some(3)
    );
    assert_eq!(
        Command::new(cow_wt_bin())
            .args(["--root", root, "merge", "q-0"])
            .status()
            .unwrap()
            .code(),
        Some(3)
    );
    assert_eq!(
        Command::new(cow_wt_bin())
            .args(["--root", root, "checkpoint", "create", "q-0", "cp1"])
            .status()
            .unwrap()
            .code(),
        Some(3)
    );

    // 5. Raise fork override with `cow-wt quota set --fork q-0 --max-delta-bytes 1024 --json` -> exit 0!
    let set_out = Command::new(cow_wt_bin())
        .args([
            "--root",
            root,
            "quota",
            "set",
            "--fork",
            "q-0",
            "--max-delta-bytes",
            "1024",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(set_out.status.code(), Some(0));
    assert_eq!(
        Command::new(cow_wt_bin())
            .args(["--root", root, "quota", "show", "q-0"])
            .status()
            .unwrap()
            .code(),
        Some(0)
    );
    assert_eq!(
        Command::new(cow_wt_bin())
            .args(["--root", root, "merge", "q-0"])
            .status()
            .unwrap()
            .code(),
        Some(0)
    );
}

fn run_cow_wt_with_nofile(root: &str, args: &[&str], nofile_soft: u64) -> std::process::Output {
    let mut cmd = Command::new(cow_wt_bin());
    cmd.arg("--root").arg(root).args(args);
    // SAFETY: `pre_exec` invokes only async-signal-safe `getrlimit`/`setrlimit` in the child
    // right before `execve`, isolating the lowered FD limit strictly to the spawned `cow-wt` process.
    unsafe {
        cmd.pre_exec(move || {
            let mut rl = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            if libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            let target = (nofile_soft as libc::rlim_t).min(rl.rlim_max);
            rl.rlim_cur = target;
            if libc::setrlimit(libc::RLIMIT_NOFILE, &rl) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    cmd.output().unwrap()
}

#[test]
fn wide_tree_1000_subdirs_succeeds_under_rlimit_nofile_256() {
    let dir = TempDir::new().unwrap();
    let ext_out = TempDir::new().unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();
    fs::write(dir.path().join("src/main.txt"), b"main\n").unwrap();
    let nm = dir.path().join("node_modules");
    fs::create_dir_all(&nm).unwrap();
    for i in 0..1000usize {
        let pkg = nm.join(format!("pkg{i}"));
        fs::create_dir(&pkg).unwrap();
        fs::write(pkg.join("index.js"), format!("module.exports = {i};\n")).unwrap();
    }

    let root = dir.path().to_str().unwrap();
    let init_out = run_cow_wt_with_nofile(root, &["init"], 256);
    assert!(
        init_out.status.success(),
        "init under RLIMIT_NOFILE=256 failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    let fork_out = run_cow_wt_with_nofile(root, &["fork", "--count", "2", "--prefix", "w"], 256);
    assert!(
        fork_out.status.success(),
        "fork under RLIMIT_NOFILE=256 failed: {}",
        String::from_utf8_lossy(&fork_out.stderr)
    );

    let w0_file = dir.path().join(".cow-wt/forks/w-0/src/main.txt");
    fs::remove_file(&w0_file).unwrap();
    fs::write(&w0_file, b"changed-0\n").unwrap();

    // Unbounded pool: diff, plan, quota show, checkpoint create/rollback, export, and merge MUST all succeed.
    let bundle_0 = ext_out.path().join("wide-bundle-0");
    for args in [
        vec!["diff", "w-0"],
        vec!["plan", "w-0"],
        vec!["quota", "show", "w-0"],
        vec!["checkpoint", "create", "w-0", "cp1"],
        vec!["checkpoint", "rollback", "w-0", "cp1"],
        vec!["export", "w-0", "--out", bundle_0.to_str().unwrap()],
        vec!["merge", "w-0"],
    ] {
        let out = run_cow_wt_with_nofile(root, &args, 256);
        assert!(
            out.status.success(),
            "cow-wt {:?} failed under RLIMIT_NOFILE=256: stdout={} stderr={}",
            args,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
    assert_eq!(
        fs::read(dir.path().join("src/main.txt")).unwrap(),
        b"changed-0\n"
    );

    // Bounded quota active: verify DFS quota walk also stays strictly O(depth) under RLIMIT_NOFILE=256.
    let qset = run_cow_wt_with_nofile(root, &["quota", "set", "--max-delta-bytes", "1048576"], 256);
    assert!(qset.status.success());

    let w1_file = dir.path().join(".cow-wt/forks/w-1/src/extra.txt");
    fs::write(&w1_file, b"extra-1\n").unwrap();
    let bundle_1 = ext_out.path().join("wide-bundle-1");
    for args in [
        vec!["quota", "show", "w-1"],
        vec!["plan", "w-1"],
        vec!["checkpoint", "create", "w-1", "cp-bounded"],
        vec!["export", "w-1", "--out", bundle_1.to_str().unwrap()],
        vec!["merge", "w-1"],
    ] {
        let out = run_cow_wt_with_nofile(root, &args, 256);
        assert!(
            out.status.success(),
            "bounded cow-wt {:?} failed under RLIMIT_NOFILE=256: stdout={} stderr={}",
            args,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
    assert_eq!(
        fs::read(dir.path().join("src/extra.txt")).unwrap(),
        b"extra-1\n"
    );
}
