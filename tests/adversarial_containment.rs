use bstr::BString;
use cow_worktree_fs::confinement::{
    copy_regular_beneath_verified, open_dir_root_nofollow, open_fork_root_fd, open_regular_beneath,
    read_dir_fd_entries, readlinkat_fd, validate_relative_path, validate_symlink_chains,
    validate_symlink_chains_with_stats, validate_symlink_target, verify_regular_beneath_fd,
    MAX_SCAN_SYMLINK_STEPS, MAX_SYMLINK_HOPS, MAX_SYMLINK_STEPS, MAX_SYMLINK_TARGET_BYTES,
};
use cow_worktree_fs::merkle::{Manifest, ScanConfig};
use cow_worktree_fs::{
    CowError, CowStrategy, EntryKind, ExternalHardlinkPolicy, ForkId, MergeError, PoolConfig,
    PoolLock, SpecialFileKind, SpecialFilePolicy, WorkspacePool,
};
use std::collections::BTreeMap;
use std::ffi::{CString, OsStr};
use std::fs::{self, File};
use std::os::fd::AsFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::TempDir;

#[test]
fn concurrent_directory_swap_toctou_race_zero_decoy_access_via_inotify() {
    let outer = TempDir::new().unwrap();
    let ws = outer.path().join("ws");
    let decoy = outer.path().join("decoy");
    let control = outer.path().join("control");
    fs::create_dir_all(ws.join("sub")).unwrap();
    fs::write(ws.join("sub/data.txt"), b"inside-initial").unwrap();
    fs::create_dir_all(&decoy).unwrap();
    fs::write(decoy.join("data.txt"), b"decoy-secret").unwrap();
    fs::create_dir_all(&control).unwrap();
    fs::write(control.join("data.txt"), b"control-secret").unwrap();

    let cfg = PoolConfig::default().with_force_strategy(Some(CowStrategy::HardlinkCow));
    let pool = WorkspacePool::open_or_init(&ws, cfg).unwrap();
    let fork = pool.fork("race-f").unwrap();

    #[cfg(target_os = "linux")]
    let (inotify_fd, wd_decoy, wd_control) = {
        // SAFETY: valid inotify_init1 flags.
        let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
        assert!(fd >= 0, "inotify_init1 failed");
        let cdecoy = CString::new(decoy.as_os_str().as_bytes()).unwrap();
        let ccontrol = CString::new(control.as_os_str().as_bytes()).unwrap();
        let mask = libc::IN_OPEN | libc::IN_CREATE | libc::IN_MODIFY | libc::IN_MOVED_TO;
        // SAFETY: valid inotify fd and NUL-terminated path.
        let wd_d = unsafe { libc::inotify_add_watch(fd, cdecoy.as_ptr(), mask) };
        assert!(wd_d >= 0, "inotify_add_watch(decoy) failed");
        // SAFETY: valid inotify fd and NUL-terminated path for untouched sibling control dir.
        let wd_c = unsafe { libc::inotify_add_watch(fd, ccontrol.as_ptr(), mask) };
        assert!(wd_c >= 0, "inotify_add_watch(control) failed");
        (fd, wd_d, wd_c)
    };

    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let fork_sub = fork.path().join("sub");
    let decoy_bg = decoy.clone();
    let racer = thread::spawn(move || {
        let mut iter = 0usize;
        while !stop_bg.load(Ordering::Relaxed) && iter < 400 {
            let tmp_link = fork_sub.with_extension(format!("lnk{iter}"));
            let _ = fs::remove_file(&tmp_link);
            let _ = symlink(&decoy_bg, &tmp_link);
            let _ = fs::remove_dir_all(&fork_sub);
            let _ = fs::rename(&tmp_link, &fork_sub);

            let _ = fs::remove_file(&fork_sub);
            let _ = fs::create_dir_all(&fork_sub);
            let _ = fs::write(fork_sub.join("data.txt"), b"inside-swapped");
            iter += 1;
        }
    });

    for i in 0..200 {
        let payload = format!("write-{i}");
        let _ = fork.write_cow("sub/data.txt", payload.as_bytes());
        let _ = open_regular_beneath(fork.path(), Path::new("sub/data.txt"));
        let _ = pool.diff(ForkId("race-f".into()));
    }
    stop.store(true, Ordering::Relaxed);
    racer.join().unwrap();

    #[cfg(target_os = "linux")]
    {
        let mut decoy_counts: BTreeMap<(u32, Vec<u8>), usize> = BTreeMap::new();
        let mut control_counts: BTreeMap<(u32, Vec<u8>), usize> = BTreeMap::new();
        let mut write_events: Vec<(u32, String)> = Vec::new();
        let write_mask = libc::IN_CREATE | libc::IN_MODIFY | libc::IN_MOVED_TO;
        let hdr_size = std::mem::size_of::<libc::inotify_event>();
        let mut buf = [0u8; 4096];

        loop {
            // SAFETY: `inotify_fd` is a valid non-blocking fd and `buf` is writable.
            let n =
                unsafe { libc::read(inotify_fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
            if n <= 0 {
                break;
            }
            let total = n as usize;
            let mut offset = 0usize;
            while offset + hdr_size <= total {
                // SAFETY: `offset + hdr_size <= total` and `read_unaligned` handles arbitrary offsets.
                let ev = unsafe {
                    std::ptr::read_unaligned(buf.as_ptr().add(offset) as *const libc::inotify_event)
                };
                let name_start = offset + hdr_size;
                let name_end = (name_start + ev.len as usize).min(total);
                let raw_name = &buf[name_start..name_end];
                let nul_pos = raw_name
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(raw_name.len());
                let name = raw_name[..nul_pos].to_vec();
                offset = name_end;

                if ev.wd == wd_decoy {
                    if (ev.mask & write_mask) != 0 {
                        write_events.push((ev.mask, String::from_utf8_lossy(&name).into_owned()));
                    }
                    *decoy_counts.entry((ev.mask, name)).or_insert(0) += 1;
                } else if ev.wd == wd_control {
                    *control_counts.entry((ev.mask, name)).or_insert(0) += 1;
                }
            }
        }
        // SAFETY: close our owned inotify fd.
        unsafe { libc::close(inotify_fd) };

        assert!(
            write_events.is_empty(),
            "decoy external directory received write-class inotify events: {write_events:?}"
        );
        // Any event on `decoy` not mirrored identically on the untouched sibling `control`
        // directory indicates access from our test/engine rather than an unrelated host temp scanner.
        for (key, &d_cnt) in &decoy_counts {
            let c_cnt = control_counts.get(key).copied().unwrap_or(0);
            assert!(
                d_cnt <= c_cnt,
                "decoy received unmatched inotify event (mask={:#x}, name={:?}): decoy_count={d_cnt} > control_count={c_cnt}; decoy={decoy_counts:?}, control={control_counts:?}",
                key.0,
                String::from_utf8_lossy(&key.1)
            );
        }
    }

    assert_eq!(fs::read(decoy.join("data.txt")).unwrap(), b"decoy-secret");
    assert_eq!(fs::read_dir(&decoy).unwrap().count(), 1);
    assert_eq!(
        fs::read(control.join("data.txt")).unwrap(),
        b"control-secret"
    );
}

#[test]
fn symlink_hop_boundary_40_41_cycles_truncation_and_bomb_step_budget() {
    // 1. Exact 40-hop chain is valid (link_00 -> link_01 -> ... -> link_39 -> target.txt).
    let mut entries_40: BTreeMap<PathBuf, EntryKind> = BTreeMap::new();
    entries_40.insert(
        PathBuf::from("target.txt"),
        EntryKind::Regular { exec: false },
    );
    for i in 0..MAX_SYMLINK_HOPS {
        let next = if i + 1 == MAX_SYMLINK_HOPS {
            "target.txt".to_string()
        } else {
            format!("link_{:02}", i + 1)
        };
        entries_40.insert(
            PathBuf::from(format!("link_{i:02}")),
            EntryKind::Symlink {
                target: BString::from(next),
            },
        );
    }
    let stats_40 = validate_symlink_chains_with_stats(&entries_40).unwrap();
    assert_eq!(stats_40.links_checked, MAX_SYMLINK_HOPS);
    assert!(stats_40.max_chain_steps <= MAX_SYMLINK_STEPS);
    assert!(stats_40.total_steps <= MAX_SCAN_SYMLINK_STEPS);

    // 2. 41-hop chain is rejected fail-closed.
    let mut entries_41 = entries_40.clone();
    entries_41.insert(
        PathBuf::from("link_top"),
        EntryKind::Symlink {
            target: BString::from("link_00"),
        },
    );
    assert!(matches!(
        validate_symlink_chains(&entries_41),
        Err(CowError::SymlinkEscape { .. })
    ));

    // 3. Direct cycle and self-cycle rejected.
    let mut cycle = BTreeMap::new();
    cycle.insert(
        PathBuf::from("a"),
        EntryKind::Symlink {
            target: BString::from("b"),
        },
    );
    cycle.insert(
        PathBuf::from("b"),
        EntryKind::Symlink {
            target: BString::from("a"),
        },
    );
    assert!(matches!(
        validate_symlink_chains(&cycle),
        Err(CowError::SymlinkEscape { .. })
    ));

    // 4. Trailing slashes, .cow-wt indirect chains, and non-UTF-8 targets.
    assert!(validate_symlink_target(Path::new("a/link"), b"../b/dir/").is_ok());
    assert!(validate_symlink_target(Path::new("a/link"), b"sub/\xff/ok.txt").is_ok());
    assert!(matches!(
        validate_symlink_target(Path::new("a/link"), b"../../\xff"),
        Err(CowError::SymlinkEscape { .. })
    ));
    let mut cow_chain = BTreeMap::new();
    cow_chain.insert(
        PathBuf::from("a"),
        EntryKind::Symlink {
            target: BString::from("sub"),
        },
    );
    cow_chain.insert(
        PathBuf::from("sub/b"),
        EntryKind::Symlink {
            target: BString::from("../.cow-wt/state.json"),
        },
    );
    cow_chain.insert(
        PathBuf::from("c"),
        EntryKind::Symlink {
            target: BString::from("a/b"),
        },
    );
    assert!(matches!(
        validate_symlink_chains(&cow_chain),
        Err(CowError::SymlinkEscape { .. })
    ));

    // 5. Oversize target (> MAX_SYMLINK_TARGET_BYTES) rejected; valid long readlinkat succeeds.
    let oversize = vec![b'a'; MAX_SYMLINK_TARGET_BYTES + 1];
    assert!(matches!(
        validate_symlink_target(Path::new("long"), &oversize),
        Err(CowError::SymlinkEscape { .. })
    ));
    let tmp = TempDir::new().unwrap();
    let long_rel = "a/".repeat(200) + "file.txt";
    symlink(&long_rel, tmp.path().join("longlink")).unwrap();
    let dir_fd = open_dir_root_nofollow(tmp.path()).unwrap();
    let got = readlinkat_fd(
        dir_fd.as_fd(),
        OsStr::new("longlink"),
        Path::new("longlink"),
    )
    .unwrap();
    assert_eq!(got, long_rel.as_bytes());

    // 6. 12-level geometric symlink bomb is caught deterministically within step budgets.
    let mut bomb: BTreeMap<PathBuf, EntryKind> = BTreeMap::new();
    bomb.insert(
        PathBuf::from("b0"),
        EntryKind::Symlink {
            target: BString::from("sub"),
        },
    );
    for lvl in 1..=12 {
        bomb.insert(
            PathBuf::from(format!("b{lvl}")),
            EntryKind::Symlink {
                target: BString::from(format!("b{}/../b{}", lvl - 1, lvl - 1)),
            },
        );
    }
    assert!(matches!(
        validate_symlink_chains_with_stats(&bomb),
        Err(CowError::SymlinkEscape { .. })
    ));

    // 7. Single-link step budget overflow (`> MAX_SYMLINK_STEPS` components in one target).
    let mut many_dots = BTreeMap::new();
    let mut deep_target = Vec::new();
    for _ in 0..=MAX_SYMLINK_STEPS {
        deep_target.extend_from_slice(b"./");
    }
    deep_target.push(b'x');
    many_dots.insert(
        PathBuf::from("dots"),
        EntryKind::Symlink {
            target: BString::from(deep_target),
        },
    );
    assert!(matches!(
        validate_symlink_chains_with_stats(&many_dots),
        Err(CowError::SymlinkEscape { .. })
    ));
}

#[test]
fn external_hardlink_policy_blocks_non_ephemera_smuggling_allows_pnpm_ephemera_and_intrafork() {
    let parent = TempDir::new().unwrap();
    let outside_file = parent.path().join("outside.txt");
    fs::write(&outside_file, b"external-store-payload").unwrap();

    let ws = parent.path().join("ws");
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::create_dir_all(ws.join("node_modules/pkg")).unwrap();
    fs::write(ws.join("src/base.rs"), b"pub const X: u32 = 1;\n").unwrap();

    let cfg = PoolConfig::default().with_force_strategy(Some(CowStrategy::HardlinkCow));
    let pool = WorkspacePool::open_or_init(&ws, cfg).unwrap();

    // 1. External hardlink into ephemera (`node_modules/**`, like pnpm) + intra-fork hardlink
    //    succeeds on both diff and merge under default Reject policy.
    let f_ok = pool.fork("pnpm-ok").unwrap();
    fs::hard_link(&outside_file, f_ok.path().join("node_modules/pkg/store.js")).unwrap();
    f_ok.write_cow("src/new_a.rs", b"pub fn a() {}\n").unwrap();
    fs::hard_link(
        f_ok.path().join("src/new_a.rs"),
        f_ok.path().join("src/new_b.rs"),
    )
    .unwrap();
    let d_ok = pool.diff(ForkId("pnpm-ok".into())).unwrap();
    assert_eq!(d_ok.added.len(), 2);
    pool.merge_atomic(&[ForkId("pnpm-ok".into())]).unwrap();
    assert_eq!(
        fs::read(ws.join("src/new_b.rs")).unwrap(),
        b"pub fn a() {}\n"
    );

    // 2. External hardlink to `outside.txt` at non-ephemera path is rejected on merge under Reject,
    //    while `diff` still succeeds without failing.
    let f_ext = pool.fork("ext-smuggle").unwrap();
    fs::hard_link(&outside_file, f_ext.path().join("src/leaked.txt")).unwrap();
    assert!(pool.diff(ForkId("ext-smuggle".into())).is_ok());
    let err = pool
        .merge_atomic(&[ForkId("ext-smuggle".into())])
        .unwrap_err();
    assert!(
        matches!(err, MergeError::Backend(CowError::ExternalHardlink { .. })),
        "expected ExternalHardlink rejection, got {err:?}"
    );
    assert!(!ws.join("src/leaked.txt").exists());

    // 3. External hardlink to `.cow-wt/state.json` is rejected under Reject...
    let f_state = pool.fork("state-smuggle").unwrap();
    fs::hard_link(
        ws.join(".cow-wt/state.json"),
        f_state.path().join("src/state_leak.json"),
    )
    .unwrap();
    let err_state = pool
        .merge_atomic(&[ForkId("state-smuggle".into())])
        .unwrap_err();
    assert!(
        matches!(
            err_state,
            MergeError::Backend(CowError::ExternalHardlink { .. })
        ),
        "expected ExternalHardlink on .cow-wt/state.json smuggling, got {err_state:?}"
    );

    // 4. ...and allowed when pool is opened with ExternalHardlinkPolicy::Allow.
    let pool_allow = WorkspacePool::open_or_init(
        &ws,
        PoolConfig::default()
            .with_force_strategy(Some(CowStrategy::HardlinkCow))
            .with_external_hardlink_policy(ExternalHardlinkPolicy::Allow),
    )
    .unwrap();
    pool_allow
        .merge_atomic(&[ForkId("ext-smuggle".into())])
        .unwrap();
    assert_eq!(
        fs::read(ws.join("src/leaked.txt")).unwrap(),
        b"external-store-payload"
    );
}

#[test]
fn pool_lock_reentrancy_returns_error_and_shared_locks_allow_concurrent_readers() {
    let dir = TempDir::new().unwrap();
    let lock_path = dir.path().join("pool.lock");

    // 1. Nested acquisition on the same thread immediately returns LockReentrant instead of deadlocking.
    {
        let _ex = PoolLock::acquire_exclusive(&lock_path).unwrap();
        let err_ex = PoolLock::acquire_exclusive(&lock_path).err().unwrap();
        assert!(matches!(err_ex, CowError::LockReentrant(_)));
        let err_sh = PoolLock::acquire_shared(&lock_path).err().unwrap();
        assert!(matches!(err_sh, CowError::LockReentrant(_)));
    }
    // After dropping the guard, re-acquiring succeeds.
    {
        let _sh = PoolLock::acquire_shared(&lock_path).unwrap();
        let err_nested = PoolLock::acquire_shared(&lock_path).err().unwrap();
        assert!(matches!(err_nested, CowError::LockReentrant(_)));
    }

    // 2. Two shared locks coexist across threads while blocking an exclusive waiter until release.
    let barrier = Arc::new(Barrier::new(3));
    let ex_acquired = Arc::new(AtomicBool::new(false));
    let p1 = lock_path.clone();
    let p2 = lock_path.clone();
    let p3 = lock_path.clone();
    let b1 = Arc::clone(&barrier);
    let b2 = Arc::clone(&barrier);
    let ex_flag_read = Arc::clone(&ex_acquired);
    let ex_flag_write = Arc::clone(&ex_acquired);

    let r1 = thread::spawn(move || {
        let _g = PoolLock::acquire_shared(&p1).unwrap();
        b1.wait();
        thread::sleep(Duration::from_millis(80));
        assert!(
            !ex_flag_read.load(Ordering::SeqCst),
            "exclusive lock must not enter while shared readers hold LOCK_SH"
        );
    });
    let r2 = thread::spawn(move || {
        let _g = PoolLock::acquire_shared(&p2).unwrap();
        b2.wait();
        thread::sleep(Duration::from_millis(80));
    });

    // Wait until BOTH shared readers hold LOCK_SH before spawning the exclusive waiter.
    barrier.wait();
    let w = thread::spawn(move || {
        let _g = PoolLock::acquire_exclusive(&p3).unwrap();
        ex_flag_write.store(true, Ordering::SeqCst);
    });

    r1.join().unwrap();
    r2.join().unwrap();
    w.join().unwrap();
    assert!(ex_acquired.load(Ordering::SeqCst));
}

#[test]
fn sync_base_after_commit_detects_concurrent_root_tamper_via_blake3() {
    let dir = TempDir::new().unwrap();
    let src_dir = dir.path().join("root");
    let dst_dir = dir.path().join("base");
    fs::create_dir_all(src_dir.join("src")).unwrap();
    fs::create_dir_all(dst_dir.join("src")).unwrap();
    fs::write(src_dir.join("src/app.rs"), b"actual-live-bytes").unwrap();
    fs::set_permissions(
        src_dir.join("src/app.rs"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    fs::write(dst_dir.join("src/app.rs"), b"previous-base").unwrap();

    let src_fd = open_dir_root_nofollow(&src_dir).unwrap();
    let dst_fd = open_dir_root_nofollow(&dst_dir).unwrap();

    // 1. Mismatched expected digest fails closed and never poisons dst_dir or leaves temp files.
    let wrong_hash = *blake3::hash(b"file\0expected-different").as_bytes();
    let err = copy_regular_beneath_verified(
        src_fd.as_fd(),
        dst_fd.as_fd(),
        Path::new("src/app.rs"),
        wrong_hash,
        true,
        true,
    )
    .unwrap_err();
    assert!(
        matches!(err, CowError::PostCommitBaseSyncFailed { .. }),
        "expected PostCommitBaseSyncFailed, got {err:?}"
    );
    assert_eq!(
        fs::read(dst_dir.join("src/app.rs")).unwrap(),
        b"previous-base"
    );
    assert_eq!(fs::read_dir(dst_dir.join("src")).unwrap().count(), 1);

    // Also verify verify_regular_beneath_fd fails closed on mismatch.
    assert!(matches!(
        verify_regular_beneath_fd(src_fd.as_fd(), Path::new("src/app.rs"), wrong_hash),
        Err(CowError::PostCommitBaseSyncFailed { .. })
    ));

    // 2. Exact digest succeeds, preserves owner-only bits as 0400, and replaces atomically.
    let right_hash = *blake3::hash(b"file\0actual-live-bytes").as_bytes();
    let st = copy_regular_beneath_verified(
        src_fd.as_fd(),
        dst_fd.as_fd(),
        Path::new("src/app.rs"),
        right_hash,
        true,
        true,
    )
    .unwrap();
    assert_eq!(st.mode & 0o777, 0o400);
    assert_eq!(
        fs::read(dst_dir.join("src/app.rs")).unwrap(),
        b"actual-live-bytes"
    );
}

#[test]
fn path_traversal_and_forged_journal_matrix_rejected_fail_closed() {
    // 1. Path validator matrix (NUL, absolute, '.', '..', '.cow-wt').
    for bad in [
        Path::new(""),
        Path::new("/etc/passwd"),
        Path::new("."),
        Path::new("./a"),
        Path::new("../escape"),
        Path::new("a/../b"),
        Path::new(".cow-wt"),
        Path::new(".cow-wt/state.json"),
    ] {
        assert!(
            validate_relative_path(bad).is_err(),
            "expected rejection for path {:?}",
            bad
        );
    }
    let nul_path = Path::new(OsStr::from_bytes(b"a\0b"));
    assert!(validate_relative_path(nul_path).is_err());

    // 2. Forged journal.json matrix across dirs_to_create, dirs_to_delete, pre_mkdir_deletes, file_ops.
    let victim_dir = TempDir::new().unwrap();
    let victim = victim_dir.path().join("untouched.txt");
    fs::write(&victim, b"precious").unwrap();

    let forged_cases = vec![
        serde_json::json!({
            "tx_id": "f1", "state": "Applying",
            "pre_mkdir_deletes": [], "dirs_to_create": ["../pwn"], "file_ops": [], "dirs_to_delete": []
        }),
        serde_json::json!({
            "tx_id": "f2", "state": "Applying",
            "pre_mkdir_deletes": [], "dirs_to_create": [], "file_ops": [], "dirs_to_delete": [".cow-wt/forks"]
        }),
        serde_json::json!({
            "tx_id": "f3", "state": "Applying",
            "pre_mkdir_deletes": [{ "index": 0, "rel_path": "../pwn", "is_delete": true, "had_original": true }],
            "dirs_to_create": [], "file_ops": [], "dirs_to_delete": []
        }),
        serde_json::json!({
            "tx_id": "f4", "state": "Applying",
            "pre_mkdir_deletes": [], "dirs_to_create": [],
            "file_ops": [{ "index": 0, "rel_path": victim.to_str().unwrap(), "is_delete": true, "had_original": true }],
            "dirs_to_delete": []
        }),
    ];

    for (idx, payload) in forged_cases.into_iter().enumerate() {
        let dir = TempDir::new().unwrap();
        fs::write(dir.path().join("ok.txt"), b"ok").unwrap();
        let _pool = WorkspacePool::open_or_init(dir.path(), PoolConfig::default()).unwrap();
        let tx = dir.path().join(format!(".cow-wt/tx/forged-{idx}"));
        fs::create_dir_all(tx.join("stage")).unwrap();
        fs::create_dir_all(tx.join("backup")).unwrap();
        fs::write(
            tx.join("journal.json"),
            serde_json::to_vec(&payload).unwrap(),
        )
        .unwrap();

        let err = WorkspacePool::open_or_init(dir.path(), PoolConfig::default()).unwrap_err();
        assert!(
            matches!(
                err,
                CowError::InvalidPath(_) | CowError::ConfinementViolation { .. }
            ),
            "case {idx}: expected path rejection, got {err:?}"
        );
    }
    assert_eq!(fs::read(&victim).unwrap(), b"precious");

    // 3. Invalid fork labels rejected by open_fork_root_fd.
    let dir = TempDir::new().unwrap();
    let pool = WorkspacePool::open_or_init(dir.path(), PoolConfig::default()).unwrap();
    for bad_label in ["../escape", ".hidden", "-flag", "a/b", "", "bad\0id"] {
        assert!(matches!(
            open_fork_root_fd(pool.meta_dir(), bad_label),
            Err(CowError::InvalidForkLabel(_))
        ));
    }
}

#[test]
fn nonblocking_special_file_traps_during_fd_scan_and_clone() {
    let dir = TempDir::new_in("/tmp").unwrap();
    fs::write(dir.path().join("legit.txt"), b"hello").unwrap();

    let fifo_path = dir.path().join("trap.fifo");
    let cpath = CString::new(fifo_path.as_os_str().as_bytes()).unwrap();
    // SAFETY: valid NUL-terminated path and mode.
    let rc = unsafe { libc::mkfifo(cpath.as_ptr(), 0o600) };
    assert_eq!(rc, 0);

    let sock_path = dir.path().join("trap.sock");
    let _listener = UnixListener::bind(&sock_path).unwrap();

    let t0 = Instant::now();
    // Reject policy catches special file without blocking.
    let err = Manifest::scan(dir.path(), &ScanConfig::default()).unwrap_err();
    assert!(matches!(
        err,
        CowError::UnsupportedSpecialFile {
            kind: SpecialFileKind::Fifo | SpecialFileKind::Socket,
            ..
        }
    ));

    // Skip policy scans and clones cleanly without hanging.
    let skip_cfg = PoolConfig {
        special_file_policy: SpecialFilePolicy::Skip,
        ..PoolConfig::default()
    };
    let pool = WorkspacePool::open_or_init(dir.path(), skip_cfg).unwrap();
    let fork = pool.fork("skip-special").unwrap();
    assert!(fork.path().join("legit.txt").exists());
    assert!(!fork.path().join("trap.fifo").exists());
    assert!(!fork.path().join("trap.sock").exists());
    assert!(
        t0.elapsed() < Duration::from_secs(5),
        "special-file scan/clone took unexpectedly long: {:?}",
        t0.elapsed()
    );
}

#[test]
fn fork_submount_policy_and_readdir_errno_discipline_unit_coverage() {
    // 1. Passing a non-directory fd to read_dir_fd_entries returns Err (never silent empty Vec).
    let dir = TempDir::new().unwrap();
    let reg = dir.path().join("not_a_dir.txt");
    fs::write(&reg, b"data").unwrap();
    let file = File::open(&reg).unwrap();
    let err = read_dir_fd_entries(file.as_fd(), &reg).unwrap_err();
    assert!(
        matches!(err, CowError::Io { .. }),
        "expected Io error from read_dir_fd_entries on non-dir fd, got {err:?}"
    );

    // 2. EntryMeta.dev deserializes cleanly with default 0 from v0.1 JSON manifests.
    let zero_hash = [0u8; 32];
    let v01_json = serde_json::json!({
        "entries": {
            "a.txt": {
                "kind": { "Regular": { "exec": false } },
                "size": 5,
                "mtime_ns": 1700000000000000000i64,
                "ctime_ns": 1700000000000000000i64,
                "ino": 42,
                "mode": 420,
                "blake3": zero_hash
            }
        },
        "merkle_root": zero_hash
    });
    let manifest: Manifest = serde_json::from_value(v01_json).unwrap();
    let entry = manifest.entries.get(&PathBuf::from("a.txt")).unwrap();
    assert_eq!(entry.dev, 0);
    assert_eq!(entry.ino, 42);

    // 3. Same-mount scan succeeds with enforce_same_mount = true on a normal directory,
    //    and records real non-zero st_dev on scanned entries.
    let scan = Manifest::scan(
        dir.path(),
        &ScanConfig {
            enforce_same_mount: true,
            ..ScanConfig::default()
        },
    )
    .unwrap();
    let scanned_entry = scan
        .manifest
        .entries
        .get(&PathBuf::from("not_a_dir.txt"))
        .unwrap();
    assert_ne!(scanned_entry.dev, 0);

    // 4. PoolConfig allow_submounts_in_forks defaults to false and toggles cleanly.
    let default_cfg = PoolConfig::default();
    assert!(!default_cfg.allow_submounts_in_forks);
    assert_eq!(
        default_cfg.external_hardlink_policy,
        ExternalHardlinkPolicy::Reject
    );
    let custom_cfg = default_cfg
        .with_allow_submounts_in_forks(true)
        .with_external_hardlink_policy(ExternalHardlinkPolicy::Warn);
    assert!(custom_cfg.allow_submounts_in_forks);
    assert_eq!(
        custom_cfg.external_hardlink_policy,
        ExternalHardlinkPolicy::Warn
    );
}

#[test]
fn large_pnpm_style_symlink_tree_scales_step_budget() {
    let mut entries: BTreeMap<PathBuf, EntryKind> = BTreeMap::new();
    for i in 0..25_000usize {
        entries.insert(
            PathBuf::from(format!("node_modules/.bin/c{i}")),
            EntryKind::Symlink {
                target: BString::from(format!("../.store/p{i}/cli.js")),
            },
        );
    }
    let stats = validate_symlink_chains_with_stats(&entries).unwrap();
    assert_eq!(stats.links_checked, 25_000);
    assert!(stats.total_steps > MAX_SCAN_SYMLINK_STEPS);
}
