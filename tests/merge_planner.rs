use cow_worktree_fs::{
    ConflictKind, CowStrategy, FaultMode, ForkId, MergeConflict, MergeError, PoolConfig,
    WorkspacePool,
};
use proptest::prelude::*;
use serde_json::Value;
use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::PathBuf;
use std::process::Command;
use tempfile::TempDir;

fn cow_wt_bin() -> &'static str {
    env!("CARGO_BIN_EXE_cow-wt")
}

#[test]
fn type_flip_matrix_dir_file_symlink_dry_run_matches_real_merge_and_rollback() {
    // 1. dir -> regular file (exact baseline bug regression) + FaultMode rollback with mode check.
    {
        let dir = TempDir::new().unwrap();
        fs::create_dir_all(dir.path().join("d/nested")).unwrap();
        fs::set_permissions(dir.path().join("d"), fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(dir.path().join("d/a.txt"), b"inside-a").unwrap();
        fs::write(dir.path().join("d/nested/b.txt"), b"inside-b").unwrap();
        fs::write(dir.path().join("keep.txt"), b"keep").unwrap();

        let cfg = PoolConfig::default().with_force_strategy(Some(CowStrategy::HardlinkCow));
        let pool = WorkspacePool::open_or_init(dir.path(), cfg).unwrap();

        let f = pool.fork("flip-file").unwrap();
        fs::remove_dir_all(f.path().join("d")).unwrap();
        f.write_cow("d", b"now-a-regular-file").unwrap();

        let plan = pool
            .merge_dry_run(&[ForkId("flip-file".into())], false)
            .unwrap();
        assert_eq!(plan.pre_upsert_dir_removals, vec![PathBuf::from("d")]);
        assert!(plan
            .upserts
            .iter()
            .any(|u| u.path == std::path::Path::new("d")));

        // Inject FaultMode::FailAtOp(2) right before Phase 5 upsert of `d` (after Phase 3 deletes + Phase 4 rmdir!).
        let rb_err = pool
            .merge_atomic_with_fault(&[ForkId("flip-file".into())], FaultMode::FailAtOp(2))
            .unwrap_err();
        assert!(matches!(rb_err, MergeError::Backend(_)));
        // Rollback must restore directory `d` with original 0700 mode and both deleted children!
        assert!(dir.path().join("d").is_dir());
        assert_eq!(
            fs::symlink_metadata(dir.path().join("d")).unwrap().mode() & 0o777,
            0o700
        );
        assert_eq!(fs::read(dir.path().join("d/a.txt")).unwrap(), b"inside-a");
        assert_eq!(
            fs::read(dir.path().join("d/nested/b.txt")).unwrap(),
            b"inside-b"
        );

        // Untracked live-root child inside `d` must be caught upfront by BOTH merge_dry_run and plan_merge.
        fs::write(dir.path().join("d/untracked.txt"), b"user-local").unwrap();
        let drift_dry = pool
            .merge_dry_run(&[ForkId("flip-file".into())], false)
            .unwrap_err();
        assert!(
            matches!(drift_dry, MergeError::Conflicts(ref v) if v.iter().any(|c| matches!(
                c,
                MergeConflict::ModifyDelete { path, .. } if path == &PathBuf::from("d/untracked.txt")
            ))),
            "expected ModifyDelete for untracked child in replaced dir, got {drift_dry:?}"
        );
        let drift_plan = pool
            .plan_merge(&[ForkId("flip-file".into())], false)
            .unwrap();
        assert!(drift_plan.clean_subset.is_empty());
        assert!(drift_plan
            .tainted_forks
            .get(&ForkId("flip-file".into()))
            .unwrap()
            .contains(&ConflictKind::LiveRootDrift));
        fs::remove_file(dir.path().join("d/untracked.txt")).unwrap();

        // Real atomic merge now succeeds and updates both root and `.cow-wt/base/`.
        let receipt = pool.merge_atomic(&[ForkId("flip-file".into())]).unwrap();
        assert_eq!(receipt.files_upserted, 1);
        assert!(dir.path().join("d").is_file());
        assert_eq!(
            fs::read(dir.path().join("d")).unwrap(),
            b"now-a-regular-file"
        );
        assert_eq!(
            fs::read(dir.path().join(".cow-wt/base/d")).unwrap(),
            b"now-a-regular-file"
        );
    }

    // 2. dir -> symlink, file -> dir, symlink -> dir, file -> symlink, symlink -> file.
    {
        let dir = TempDir::new().unwrap();
        fs::create_dir_all(dir.path().join("d_to_sym")).unwrap();
        fs::write(dir.path().join("d_to_sym/c.txt"), b"child").unwrap();
        fs::write(dir.path().join("f_to_dir"), b"was-file").unwrap();
        fs::write(dir.path().join("target.txt"), b"target").unwrap();
        symlink("target.txt", dir.path().join("sym_to_dir")).unwrap();
        fs::write(dir.path().join("f_to_sym"), b"file-before-sym").unwrap();
        symlink("target.txt", dir.path().join("sym_to_f")).unwrap();

        let cfg = PoolConfig::default().with_force_strategy(Some(CowStrategy::HardlinkCow));
        let pool = WorkspacePool::open_or_init(dir.path(), cfg).unwrap();

        let f = pool.fork("flip-all").unwrap();
        fs::remove_dir_all(f.path().join("d_to_sym")).unwrap();
        symlink("target.txt", f.path().join("d_to_sym")).unwrap();

        fs::remove_file(f.path().join("f_to_dir")).unwrap();
        f.write_cow("f_to_dir/leaf.txt", b"inside-new-dir").unwrap();

        fs::remove_file(f.path().join("sym_to_dir")).unwrap();
        f.write_cow("sym_to_dir/leaf.txt", b"was-sym-now-dir")
            .unwrap();

        fs::remove_file(f.path().join("f_to_sym")).unwrap();
        symlink("target.txt", f.path().join("f_to_sym")).unwrap();

        fs::remove_file(f.path().join("sym_to_f")).unwrap();
        f.write_cow("sym_to_f", b"was-sym-now-file").unwrap();

        let dry = pool
            .merge_dry_run(&[ForkId("flip-all".into())], false)
            .unwrap();
        assert_eq!(dry.pre_upsert_dir_removals, vec![PathBuf::from("d_to_sym")]);

        let receipt = pool.merge_atomic(&[ForkId("flip-all".into())]).unwrap();
        assert_eq!(receipt.files_upserted, dry.upserts.len());

        assert!(fs::symlink_metadata(dir.path().join("d_to_sym"))
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(
            fs::read(dir.path().join("f_to_dir/leaf.txt")).unwrap(),
            b"inside-new-dir"
        );
        assert_eq!(
            fs::read(dir.path().join("sym_to_dir/leaf.txt")).unwrap(),
            b"was-sym-now-dir"
        );
        assert!(fs::symlink_metadata(dir.path().join("f_to_sym"))
            .unwrap()
            .file_type()
            .is_symlink());
        assert!(fs::symlink_metadata(dir.path().join("sym_to_f"))
            .unwrap()
            .file_type()
            .is_file());
        assert_eq!(
            fs::read(dir.path().join("sym_to_f")).unwrap(),
            b"was-sym-now-file"
        );
    }
}

#[test]
fn planner_identifies_clean_subset_and_waves_across_16_mixed_forks() {
    let dir = TempDir::new().unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();
    fs::write(dir.path().join("src/shared.rs"), b"v0").unwrap();
    fs::write(dir.path().join("src/movable.rs"), b"move-payload").unwrap();

    let pool = WorkspacePool::open_or_init(dir.path(), PoolConfig::default()).unwrap();
    let labels: Vec<String> = (0..16).map(|i| format!("agent-{i:02}")).collect();
    let handles = pool.fork_batch(&labels).unwrap();

    // Forks 0..10: disjoint additions (all clean).
    for (i, h) in handles.iter().enumerate().take(10) {
        h.write_cow(
            format!("src/mod_{i:02}.rs"),
            format!("pub fn f{i}() {{}}").as_bytes(),
        )
        .unwrap();
    }
    // Forks 10..12: independent renames of `src/movable.rs` -> clean + advisory.
    fs::remove_file(handles[10].path().join("src/movable.rs")).unwrap();
    handles[10]
        .write_cow("src/moved_a.rs", b"move-payload")
        .unwrap();
    fs::remove_file(handles[11].path().join("src/movable.rs")).unwrap();
    handles[11]
        .write_cow("src/moved_b.rs", b"move-payload")
        .unwrap();
    // Forks 12..16: 4-way ModifyModify conflict on `src/shared.rs` -> 1 in Wave 1, rest in Waves 2..4.
    for (i, h) in handles.iter().enumerate().skip(12) {
        h.write_cow("src/shared.rs", format!("v-from-{i}").as_bytes())
            .unwrap();
    }

    let ids: Vec<ForkId> = labels.into_iter().map(ForkId).collect();
    let report = pool.plan_merge(&ids, false).unwrap();

    // 10 disjoint + 2 movers + 1 winner of the 4-way conflict = 13 in Wave 1.
    assert_eq!(report.clean_subset.len(), 13);
    assert_eq!(report.waves.len(), 4);
    assert!(report.waves[0].ready_to_apply);
    assert_eq!(report.waves[0].forks, report.clean_subset);
    assert!(report.waves[1..].iter().all(|w| !w.ready_to_apply));
    assert!(!report.advisories.is_empty());

    // Wave 1 applies via real merge_atomic matching clean_plan!
    let receipt = pool.merge_atomic(&report.clean_subset).unwrap();
    assert_eq!(receipt.files_upserted, report.clean_plan.upserts.len());
    assert_eq!(receipt.files_deleted, report.clean_plan.deletes.len());
}

#[test]
fn planner_reports_all_conflict_kinds_including_3way_modify_and_df_collision() {
    let dir = TempDir::new().unwrap();
    fs::create_dir_all(dir.path().join("del_dir")).unwrap();
    fs::write(dir.path().join("del_dir/old.txt"), b"old").unwrap();
    fs::write(dir.path().join("m.txt"), b"base-m").unwrap();
    fs::write(dir.path().join("md.txt"), b"base-md").unwrap();

    let pool = WorkspacePool::open_or_init(dir.path(), PoolConfig::default()).unwrap();
    let fa = pool.fork("fa").unwrap();
    let fb = pool.fork("fb").unwrap();
    let fc = pool.fork("fc").unwrap();

    // 3-way ModifyModify on m.txt
    fa.write_cow("m.txt", b"a").unwrap();
    fb.write_cow("m.txt", b"b").unwrap();
    fc.write_cow("m.txt", b"c").unwrap();
    // ModifyDelete on md.txt
    fa.write_cow("md.txt", b"mod-a").unwrap();
    fs::remove_file(fb.path().join("md.txt")).unwrap();
    // AddAddDivergent on new.txt
    fa.write_cow("new.txt", b"new-a").unwrap();
    fb.write_cow("new.txt", b"new-b").unwrap();
    // DirFileCollision on pkg
    fa.write_cow("pkg", b"file-pkg").unwrap();
    fb.write_cow("pkg/index.js", b"dir-pkg").unwrap();
    // DirDeleteDescendantAdd on del_dir
    fs::remove_file(fa.path().join("del_dir/old.txt")).unwrap();
    fs::remove_dir(fa.path().join("del_dir")).unwrap();
    fb.write_cow("del_dir/added.txt", b"child").unwrap();

    let ids = vec![
        ForkId("fa".into()),
        ForkId("fb".into()),
        ForkId("fc".into()),
    ];
    let report = pool.plan_merge(&ids, false).unwrap();

    let has_kind = |k: ConflictKind, p: &str, min_forks: usize| {
        report.conflicts.iter().any(|d| {
            d.kind == k && d.path == std::path::Path::new(p) && d.involved_forks.len() >= min_forks
        })
    };
    assert!(has_kind(ConflictKind::ModifyModify, "m.txt", 3));
    assert!(has_kind(ConflictKind::ModifyDelete, "md.txt", 2));
    assert!(has_kind(ConflictKind::AddAddDivergent, "new.txt", 2));
    assert!(has_kind(ConflictKind::DirFileCollision, "pkg", 2));
    assert!(has_kind(ConflictKind::DirDeleteDescendantAdd, "del_dir", 2));
}

#[test]
fn planner_blocks_collaborative_3fork_symlink_chain_and_isolates_hostile_unscannable_fork() {
    let parent = TempDir::new().unwrap();
    let outside = parent.path().join("outside.txt");
    fs::write(&outside, b"outside").unwrap();

    let ws = parent.path().join("ws");
    fs::create_dir_all(ws.join("sub")).unwrap();
    fs::write(ws.join("sub/ok.txt"), b"ok").unwrap();

    let cfg = PoolConfig::default().with_force_strategy(Some(CowStrategy::HardlinkCow));
    let pool = WorkspacePool::open_or_init(&ws, cfg).unwrap();

    let fa = pool.fork("sym-a").unwrap();
    let fb = pool.fork("sym-b").unwrap();
    let fc = pool.fork("sym-c").unwrap();
    let f_fifo = pool.fork("hostile-fifo").unwrap();
    let f_ext = pool.fork("hostile-ext").unwrap();
    let f_ok = pool.fork("healthy").unwrap();

    // 3-fork collaborative symlink escape: `a -> sub`, `sub/b -> ..`, `c -> a/b/..`.
    symlink("sub", fa.path().join("a")).unwrap();
    symlink("..", fb.path().join("sub/b")).unwrap();
    symlink("a/b/..", fc.path().join("c")).unwrap();

    // Hostile fork 1: FIFO trap.
    let fifo = f_fifo.path().join("trap.fifo");
    let cpath = CString::new(fifo.as_os_str().as_bytes()).unwrap();
    // SAFETY: valid NUL-terminated path and mode.
    let rc = unsafe { libc::mkfifo(cpath.as_ptr(), 0o600) };
    assert_eq!(rc, 0);

    // Hostile fork 2: non-ephemera external hardlink.
    fs::hard_link(&outside, f_ext.path().join("smuggled.txt")).unwrap();

    // Healthy fork.
    f_ok.write_cow("good.txt", b"healthy-edit").unwrap();

    let ids = vec![
        ForkId("sym-c".into()),
        ForkId("hostile-fifo".into()),
        ForkId("sym-a".into()),
        ForkId("hostile-ext".into()),
        ForkId("healthy".into()),
        ForkId("sym-b".into()),
    ];
    let report = pool.plan_merge(&ids, false).unwrap();

    // Hostile forks are isolated with ForkUnscannable without aborting planning for healthy forks!
    assert!(report
        .tainted_forks
        .get(&ForkId("hostile-fifo".into()))
        .unwrap()
        .contains(&ConflictKind::ForkUnscannable));
    assert!(report
        .tainted_forks
        .get(&ForkId("hostile-ext".into()))
        .unwrap()
        .contains(&ConflictKind::ForkUnscannable));
    assert!(!report.clean_subset.contains(&ForkId("hostile-fifo".into())));
    assert!(!report.clean_subset.contains(&ForkId("hostile-ext".into())));

    // 3-fork symlink chain is caught and never admitted together into clean_subset!
    assert!(report.conflicts.iter().any(|d| {
        d.kind == ConflictKind::SymlinkChainEscape
            && d.involved_forks.contains(&ForkId("sym-a".into()))
            && d.involved_forks.contains(&ForkId("sym-b".into()))
            && d.involved_forks.contains(&ForkId("sym-c".into()))
    }));
    let all_three = report.clean_subset.contains(&ForkId("sym-a".into()))
        && report.clean_subset.contains(&ForkId("sym-b".into()))
        && report.clean_subset.contains(&ForkId("sym-c".into()));
    assert!(!all_three);
    assert!(report.clean_subset.contains(&ForkId("healthy".into())));

    // Clean subset applies cleanly via real merge_atomic!
    pool.merge_atomic(&report.clean_subset).unwrap();
    assert_eq!(fs::read(ws.join("good.txt")).unwrap(), b"healthy-edit");
}

#[test]
fn planner_detects_stale_base_drift_live_root_drift_and_hardlink_tamper_together() {
    let dir = TempDir::new().unwrap();
    fs::write(dir.path().join("stale.txt"), b"v1").unwrap();
    fs::write(dir.path().join("live.txt"), b"v1").unwrap();
    fs::write(dir.path().join("hl.txt"), b"orig-hl").unwrap();
    fs::write(dir.path().join("clean.txt"), b"v1").unwrap();

    let cfg = PoolConfig::default().with_force_strategy(Some(CowStrategy::HardlinkCow));
    let pool = WorkspacePool::open_or_init(dir.path(), cfg).unwrap();

    let f_merger = pool.fork("merger").unwrap();
    let f_stale = pool.fork("stale-fork").unwrap();
    let f_live = pool.fork("live-fork").unwrap();
    let f_clean = pool.fork("clean-fork").unwrap();

    f_merger.write_cow("stale.txt", b"v2-merged").unwrap();
    pool.merge_atomic(&[ForkId("merger".into())]).unwrap();

    f_stale.write_cow("stale.txt", b"v2-stale").unwrap();
    f_live.write_cow("live.txt", b"v2-agent").unwrap();
    f_clean.write_cow("clean.txt", b"v2-clean").unwrap();

    // User manually edits live root file `live.txt`.
    fs::write(dir.path().join("live.txt"), b"v2-user-manual").unwrap();

    let report = pool
        .plan_merge(
            &[
                ForkId("stale-fork".into()),
                ForkId("live-fork".into()),
                ForkId("clean-fork".into()),
            ],
            false,
        )
        .unwrap();
    assert!(report
        .tainted_forks
        .get(&ForkId("stale-fork".into()))
        .unwrap()
        .contains(&ConflictKind::StaleBaseDrift));
    assert!(report
        .tainted_forks
        .get(&ForkId("live-fork".into()))
        .unwrap()
        .contains(&ConflictKind::LiveRootDrift));
    assert_eq!(report.clean_subset, vec![ForkId("clean-fork".into())]);

    // Now corrupt a hardlinked base inode in place: pool-level verification taints all forks & returns empty clean_subset.
    let f_hl = pool.fork("hl-tamper").unwrap();
    let target = f_hl.path().join("hl.txt");
    fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
    fs::write(&target, b"EVIL-hl").unwrap();

    let hl_report = pool
        .plan_merge(
            &[ForkId("clean-fork".into()), ForkId("hl-tamper".into())],
            false,
        )
        .unwrap();
    assert!(hl_report.clean_subset.is_empty());
    assert!(hl_report
        .conflicts
        .iter()
        .any(|d| d.kind == ConflictKind::HardlinkInPlaceViolation));
}

#[test]
fn expect_plan_digest_commits_unchanged_forks_and_rejects_post_plan_drift() {
    let dir = TempDir::new().unwrap();
    fs::write(dir.path().join("base.txt"), b"v0").unwrap();
    let pool = WorkspacePool::open_or_init(dir.path(), PoolConfig::default()).unwrap();

    let fa = pool.fork("fa").unwrap();
    let fb = pool.fork("fb").unwrap();
    fa.write_cow("a.txt", b"v1-a").unwrap();
    fb.write_cow("b.txt", b"v1-b").unwrap();

    let report = pool
        .plan_merge(&[ForkId("fa".into()), ForkId("fb".into())], false)
        .unwrap();
    assert_eq!(report.clean_subset.len(), 2);

    // Mutate fork `fb` AFTER planning -> pinned digest MUST reject fail-closed!
    fb.write_cow("b.txt", b"v2-drifted-after-plan").unwrap();
    let drift_err = pool
        .merge_atomic_with_plan_digest(
            &report.clean_subset,
            Some(&report.report_blake3),
            false,
            FaultMode::None,
        )
        .unwrap_err();
    assert!(
        matches!(drift_err, MergeError::Backend(_)),
        "expected digest mismatch rejection, got {drift_err:?}"
    );
    assert!(!dir.path().join("a.txt").exists());
    assert!(!dir.path().join("b.txt").exists());

    // Re-plan and merge with exact digest -> commits cleanly!
    let fresh_report = pool
        .plan_merge(&[ForkId("fa".into()), ForkId("fb".into())], false)
        .unwrap();
    let receipt = pool
        .merge_atomic_with_plan_digest(
            &fresh_report.clean_subset,
            Some(&fresh_report.report_blake3),
            false,
            FaultMode::None,
        )
        .unwrap();
    assert_eq!(receipt.files_upserted, 2);
    assert_eq!(
        fs::read(dir.path().join("b.txt")).unwrap(),
        b"v2-drifted-after-plan"
    );
}

#[test]
fn cli_plan_json_and_unified_exit_codes_0_2_64() {
    // 1. --help and --version remain exit 0; invalid CLI usage exits 64 (never 2).
    let help_status = Command::new(cow_wt_bin()).arg("--help").status().unwrap();
    assert_eq!(help_status.code(), Some(0));
    let ver_status = Command::new(cow_wt_bin())
        .arg("--version")
        .status()
        .unwrap();
    assert_eq!(ver_status.code(), Some(0));
    let bad_usage = Command::new(cow_wt_bin())
        .args(["plan", "--definitely-not-a-flag"])
        .output()
        .unwrap();
    assert_eq!(bad_usage.status.code(), Some(64));

    // 2. Clean plan exits 0, conflicting plan exits 2, merge --expect-plan commits Wave 1 cleanly.
    let dir = TempDir::new().unwrap();
    fs::write(dir.path().join("shared.txt"), b"v0").unwrap();
    let root = dir.path().to_str().unwrap();

    assert!(Command::new(cow_wt_bin())
        .args(["--root", root, "init"])
        .status()
        .unwrap()
        .success());
    assert!(Command::new(cow_wt_bin())
        .args(["--root", root, "fork", "--count", "2", "--prefix", "p"])
        .status()
        .unwrap()
        .success());

    // Disjoint edit -> clean plan exits 0.
    fs::write(dir.path().join(".cow-wt/forks/p-0/only0.txt"), b"0").unwrap();
    fs::write(dir.path().join(".cow-wt/forks/p-1/only1.txt"), b"1").unwrap();
    let clean_out = Command::new(cow_wt_bin())
        .args(["--root", root, "plan", "--all", "--json"])
        .output()
        .unwrap();
    assert_eq!(clean_out.status.code(), Some(0));
    let clean_json: Value = serde_json::from_slice(&clean_out.stdout).unwrap();
    let plan_digest = clean_json["report_blake3"].as_str().unwrap().to_string();
    assert_eq!(clean_json["clean_subset"].as_array().unwrap().len(), 2);

    // Introduce conflict -> plan exits 2.
    fs::remove_file(dir.path().join(".cow-wt/forks/p-0/shared.txt")).unwrap();
    fs::write(dir.path().join(".cow-wt/forks/p-0/shared.txt"), b"c0").unwrap();
    fs::remove_file(dir.path().join(".cow-wt/forks/p-1/shared.txt")).unwrap();
    fs::write(dir.path().join(".cow-wt/forks/p-1/shared.txt"), b"c1").unwrap();
    let conf_out = Command::new(cow_wt_bin())
        .args(["--root", root, "plan", "p-0", "p-1", "--json"])
        .output()
        .unwrap();
    assert_eq!(conf_out.status.code(), Some(2));
    let conf_json: Value = serde_json::from_slice(&conf_out.stdout).unwrap();
    assert!(!conf_json["conflicts"].as_array().unwrap().is_empty());

    // Stale digest fails closed on merge --expect-plan!
    let stale_merge = Command::new(cow_wt_bin())
        .args([
            "--root",
            root,
            "merge",
            "--expect-plan",
            &plan_digest,
            "p-0",
        ])
        .output()
        .unwrap();
    assert_eq!(stale_merge.status.code(), Some(1));

    // Exact Wave 1 digest commits cleanly!
    let w1_digest = conf_json["report_blake3"].as_str().unwrap();
    let w1_fork = conf_json["clean_subset"][0].as_str().unwrap();
    let good_merge = Command::new(cow_wt_bin())
        .args([
            "--root",
            root,
            "merge",
            "--expect-plan",
            w1_digest,
            w1_fork,
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(good_merge.status.code(), Some(0));
}

#[test]
fn legacy_v01_applying_journal_recovery_restores_backups_cleanly() {
    let dir = TempDir::new().unwrap();
    fs::write(dir.path().join("orig.txt"), b"new-overwritten-v2").unwrap();
    fs::write(dir.path().join("added.txt"), b"partial-new-file").unwrap();

    let _pool = WorkspacePool::open_or_init(dir.path(), PoolConfig::default()).unwrap();

    // Synthesize an exact v0.1-format `Applying` journal (no `version`, `delete_ops`, or `upsert_ops`).
    let tx_dir = dir.path().join(".cow-wt/tx/legacy-v01");
    fs::create_dir_all(tx_dir.join("stage")).unwrap();
    fs::create_dir_all(tx_dir.join("backup")).unwrap();
    // op-0: replaced `orig.txt` (original moved to backup/op-0, stage/op-0 already moved into root)
    fs::write(tx_dir.join("backup/op-0"), b"original-v1").unwrap();
    // op-1: added `added.txt` (stage/op-1 already moved into root, no backup)
    // op-2: deleted `deleted.txt` (original moved to backup/op-2)
    fs::write(tx_dir.join("backup/op-2"), b"restored-deleted-v1").unwrap();

    let legacy_json = serde_json::json!({
        "tx_id": "legacy-v01",
        "state": "Applying",
        "pre_mkdir_deletes": [],
        "dirs_to_create": [],
        "file_ops": [
            { "index": 0, "rel_path": "orig.txt", "is_delete": false, "had_original": true },
            { "index": 1, "rel_path": "added.txt", "is_delete": false, "had_original": false },
            { "index": 2, "rel_path": "deleted.txt", "is_delete": true, "had_original": true }
        ],
        "dirs_to_delete": []
    });
    fs::write(
        tx_dir.join("journal.json"),
        serde_json::to_vec_pretty(&legacy_json).unwrap(),
    )
    .unwrap();

    // Reopening pool must replay the legacy v0.1 journal, restoring backups and unlinking partial add.
    let _reopened = WorkspacePool::open_or_init(dir.path(), PoolConfig::default()).unwrap();
    assert_eq!(
        fs::read(dir.path().join("orig.txt")).unwrap(),
        b"original-v1"
    );
    assert!(!dir.path().join("added.txt").exists());
    assert_eq!(
        fs::read(dir.path().join("deleted.txt")).unwrap(),
        b"restored-deleted-v1"
    );
    assert!(!tx_dir.exists());
}

#[test]
fn planner_taints_unreadable_chmod_000_fork_without_aborting_healthy_siblings() {
    let dir = TempDir::new().unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();
    fs::write(dir.path().join("src/seed.txt"), b"seed\n").unwrap();
    let cfg = PoolConfig::default().with_force_strategy(Some(CowStrategy::HardlinkCow));
    let pool = WorkspacePool::open_or_init(dir.path(), cfg).unwrap();

    let good = pool.fork("good-0").unwrap();
    let bad = pool.fork("bad-0").unwrap();
    good.write_cow("src/good.txt", b"healthy-edit\n").unwrap();

    let unreadable = bad.path().join("src/secret.txt");
    fs::write(&unreadable, b"locked-down\n").unwrap();
    fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o000)).unwrap();

    let report_res = pool.plan_merge(&[ForkId("good-0".into()), ForkId("bad-0".into())], false);

    // Restore permissions unconditionally so TempDir cleanup succeeds.
    let _ = fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o644));

    let report =
        report_res.expect("one unreadable fork must not abort plan_merge for healthy siblings");
    assert_eq!(report.clean_subset, vec![ForkId("good-0".into())]);
    assert!(report
        .tainted_forks
        .get(&ForkId("bad-0".into()))
        .is_some_and(|kinds| kinds.contains(&ConflictKind::ForkUnscannable)));
}

#[test]
fn planner_wave1_taints_collaborative_symlink_step_budget_overflow() {
    let dir = TempDir::new().unwrap();
    fs::write(dir.path().join("a.txt"), b"a\n").unwrap();
    fs::write(dir.path().join("b.txt"), b"b\n").unwrap();
    let cfg = PoolConfig::default().with_force_strategy(Some(CowStrategy::HardlinkCow));
    let pool = WorkspacePool::open_or_init(dir.path(), cfg).unwrap();

    let f0 = pool.fork("s-0").unwrap();
    let f1 = pool.fork("s-1").unwrap();

    // Each fork alone has 20 symlinks * 2,001 components = 40,020 steps (<= 65,536 base budget),
    // so both pass per-fork scans. Combined, 40 symlinks total 80,040 steps (> 65,536 budget),
    // tripping LimitExceeded during the wave-1 combined symlink check.
    let target_a = format!("{}a.txt", "./".repeat(2000));
    let target_b = format!("{}b.txt", "./".repeat(2000));
    for i in 0..20usize {
        symlink(&target_a, f0.path().join(format!("a_{i:02}"))).unwrap();
        symlink(&target_b, f1.path().join(format!("b_{i:02}"))).unwrap();
    }

    let report = pool
        .plan_merge(&[ForkId("s-0".into()), ForkId("s-1".into())], false)
        .unwrap();
    assert_eq!(report.clean_subset, vec![ForkId("s-0".into())]);
    assert!(report
        .tainted_forks
        .get(&ForkId("s-1".into()))
        .is_some_and(|kinds| kinds.contains(&ConflictKind::SymlinkChainEscape)));

    // Wave 1 clean_subset MUST execute cleanly via real merge_atomic.
    let receipt = pool.merge_atomic(&report.clean_subset).unwrap();
    assert_eq!(receipt.files_upserted, 20);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn planner_is_commutative_and_idempotent_across_permutations(
        ops in proptest::collection::vec((0usize..4, 0usize..4, 0u8..4), 1..12)
    ) {
        let dir = TempDir::new().unwrap();
        for p in 0..3 {
            fs::write(dir.path().join(format!("f{p}.txt")), format!("base-{p}")).unwrap();
        }
        let cfg = PoolConfig::default().with_force_strategy(Some(CowStrategy::HardlinkCow));
        let pool = WorkspacePool::open_or_init(dir.path(), cfg).unwrap();
        let labels: Vec<String> = (0..4).map(|i| format!("pf-{i}")).collect();
        let handles = pool.fork_batch(&labels).unwrap();

        for (fork_idx, path_idx, action) in ops {
            let rel = format!("f{path_idx}.txt");
            let full = handles[fork_idx].path().join(&rel);
            match action {
                0 => {
                    let _ = fs::remove_file(&full);
                }
                1 => {
                    handles[fork_idx].write_cow(&rel, b"val-A").unwrap();
                }
                2 => {
                    handles[fork_idx].write_cow(&rel, b"val-B").unwrap();
                }
                _ => {
                    handles[fork_idx]
                        .write_cow(&rel, format!("uniq-{fork_idx}").as_bytes())
                        .unwrap();
                }
            }
        }

        let fwd_ids: Vec<ForkId> = labels.iter().cloned().map(ForkId).collect();
        let mut rev_ids = fwd_ids.clone();
        rev_ids.reverse();
        let mut dup_ids = fwd_ids.clone();
        dup_ids.push(fwd_ids[0].clone());

        let r_fwd = pool.plan_merge(&fwd_ids, false).unwrap();
        let r_rev = pool.plan_merge(&rev_ids, false).unwrap();
        let r_dup = pool.plan_merge(&dup_ids, false).unwrap();

        prop_assert_eq!(&r_fwd, &r_rev);
        prop_assert_eq!(&r_fwd, &r_dup);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    #[test]
    fn planner_clean_subset_executes_real_merge_atomic_soundly(
        ops in proptest::collection::vec((0usize..3, 0usize..4, 0u8..6), 1..10)
    ) {
        let dir = TempDir::new().unwrap();
        fs::create_dir_all(dir.path().join("d0")).unwrap();
        fs::write(dir.path().join("d0/c.txt"), b"d0-child").unwrap();
        fs::write(dir.path().join("f1.txt"), b"base-f1").unwrap();
        fs::write(dir.path().join("anchor.txt"), b"anchor").unwrap();

        let cfg = PoolConfig::default().with_force_strategy(Some(CowStrategy::HardlinkCow));
        let pool = WorkspacePool::open_or_init(dir.path(), cfg).unwrap();
        let labels: Vec<String> = (0..3).map(|i| format!("s-{i}")).collect();
        let handles = pool.fork_batch(&labels).unwrap();

        let slot_names = ["d0", "f1.txt", "n2", "n3"];
        for (fork_idx, slot_idx, action) in ops {
            let slot = slot_names[slot_idx];
            let full = handles[fork_idx].path().join(slot);
            let remove_existing = || {
                if let Ok(m) = fs::symlink_metadata(&full) {
                    if m.file_type().is_dir() {
                        let _ = fs::remove_dir_all(&full);
                    } else {
                        let _ = fs::remove_file(&full);
                    }
                }
            };
            match action {
                0 => {
                    // Delete slot (file, symlink, or dir).
                    remove_existing();
                }
                1 => {
                    // Replace slot with regular file (including dir -> file flip!).
                    remove_existing();
                    handles[fork_idx]
                        .write_cow(slot, format!("reg-{fork_idx}").as_bytes())
                        .unwrap();
                }
                2 => {
                    // Replace slot with shared regular file (identical across forks).
                    remove_existing();
                    handles[fork_idx].write_cow(slot, b"same-reg").unwrap();
                }
                3 => {
                    // Replace slot with valid internal symlink (including dir -> symlink flip!).
                    remove_existing();
                    let _ = symlink("anchor.txt", &full);
                }
                4 => {
                    // Replace slot with directory containing a file (including file -> dir flip!).
                    remove_existing();
                    handles[fork_idx]
                        .write_cow(format!("{slot}/leaf.txt"), format!("dir-{fork_idx}").as_bytes())
                        .unwrap();
                }
                _ => {
                    // If slot is a directory, write a child inside it.
                    if let Ok(m) = fs::symlink_metadata(&full) {
                        if m.file_type().is_dir() {
                            handles[fork_idx]
                                .write_cow(format!("{slot}/extra_{fork_idx}.txt"), b"extra")
                                .unwrap();
                        }
                    }
                }
            }
        }

        let ids: Vec<ForkId> = labels.into_iter().map(ForkId).collect();
        let report = pool.plan_merge(&ids, false).unwrap();
        let receipt = pool
            .merge_atomic_with_options(&report.clean_subset, false, FaultMode::None)
            .expect("planner clean_subset MUST always apply cleanly via real merge_atomic");
        prop_assert_eq!(receipt.files_upserted, report.clean_plan.upserts.len());
        prop_assert_eq!(
            receipt.files_deleted,
            report.clean_plan.deletes.len() + report.clean_plan.pre_mkdir_deletes.len()
        );
    }
}
