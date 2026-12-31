use cow_worktree_fs::merkle::merge3::solve_nway;
use cow_worktree_fs::tx::journal::FaultMode;
use cow_worktree_fs::{
    CowStrategy, EntryKind, EntryMeta, ForkId, Manifest, MergeConflict, MergeError, PoolConfig,
    WorkspaceDiff, WorkspacePool,
};
use proptest::prelude::*;
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use tempfile::TempDir;

fn synthetic_meta(tag: &[u8]) -> EntryMeta {
    let hash = *blake3::hash(tag).as_bytes();
    EntryMeta {
        kind: EntryKind::Regular { exec: false },
        size: tag.len() as u64,
        mtime_ns: 1_700_000_000_000_000_000,
        ctime_ns: 1_700_000_000_000_000_000,
        dev: 0,
        ino: 1,
        mode: 0o644,
        blake3: hash,
    }
}

#[test]
fn disjoint_16_fork_atomic_merge_and_ephemera_exclusion() {
    let dir = TempDir::new().unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();
    fs::create_dir_all(dir.path().join("target/debug")).unwrap();
    fs::write(
        dir.path().join("src/base.rs"),
        b"pub const BASE: u32 = 1;\n",
    )
    .unwrap();
    fs::write(dir.path().join("target/debug/old.o"), b"old-cache").unwrap();

    let pool = WorkspacePool::open_or_init(dir.path(), PoolConfig::default()).unwrap();
    let mut fork_ids = Vec::new();
    for i in 0..16 {
        let label = format!("agent-{i}");
        let f = pool.fork(&label).unwrap();
        f.write_cow(
            format!("src/mod_{i}.rs"),
            format!("pub fn f_{i}() -> usize {{ {i} }}\n").as_bytes(),
        )
        .unwrap();
        // Each fork also mutates ephemera `target/` differently — must be ignored on merge.
        f.write_cow("target/debug/old.o", format!("fork-{i}-obj").as_bytes())
            .unwrap();
        fork_ids.push(ForkId(label));
    }

    let receipt = pool.merge_atomic(&fork_ids).unwrap();
    assert_eq!(receipt.files_upserted, 16);
    assert_eq!(receipt.forks_merged.len(), 16);
    for i in 0..16 {
        let got = fs::read_to_string(dir.path().join(format!("src/mod_{i}.rs"))).unwrap();
        assert_eq!(got, format!("pub fn f_{i}() -> usize {{ {i} }}\n"));
    }
    // Ephemera file in root stays untouched.
    assert_eq!(
        fs::read(dir.path().join("target/debug/old.o")).unwrap(),
        b"old-cache"
    );
}

#[test]
fn detects_modify_modify_modify_delete_add_add_and_hardlink_conflicts() {
    let dir = TempDir::new().unwrap();
    fs::write(dir.path().join("a.txt"), b"base-a").unwrap();
    fs::write(dir.path().join("b.txt"), b"base-b").unwrap();

    let cfg = PoolConfig::default().with_force_strategy(Some(CowStrategy::HardlinkCow));
    let pool = WorkspacePool::open_or_init(dir.path(), cfg).unwrap();

    let f1 = pool.fork("f1").unwrap();
    let f2 = pool.fork("f2").unwrap();

    // ModifyModify on a.txt
    f1.write_cow("a.txt", b"ours-a").unwrap();
    f2.write_cow("a.txt", b"theirs-a").unwrap();
    // ModifyDelete on b.txt
    f1.write_cow("b.txt", b"mod-b").unwrap();
    fs::remove_file(f2.path().join("b.txt")).unwrap();
    // AddAddDivergent on c.txt
    f1.write_cow("c.txt", b"new-1").unwrap();
    f2.write_cow("c.txt", b"new-2").unwrap();

    let err = pool
        .merge_atomic(&[ForkId("f1".into()), ForkId("f2".into())])
        .unwrap_err();
    let MergeError::Conflicts(conflicts) = err else {
        panic!("expected Conflicts, got {err:?}");
    };
    assert!(conflicts.iter().any(
        |c| matches!(c, MergeConflict::ModifyModify { path, .. } if path == &PathBuf::from("a.txt"))
    ));
    assert!(conflicts.iter().any(
        |c| matches!(c, MergeConflict::ModifyDelete { path, .. } if path == &PathBuf::from("b.txt"))
    ));
    assert!(conflicts
        .iter()
        .any(|c| matches!(c, MergeConflict::AddAddDivergent { path, .. } if path == &PathBuf::from("c.txt"))));

    // Root must remain 100% untouched on conflict.
    assert_eq!(fs::read(dir.path().join("a.txt")).unwrap(), b"base-a");
    assert_eq!(fs::read(dir.path().join("b.txt")).unwrap(), b"base-b");
    assert!(!dir.path().join("c.txt").exists());

    // HardlinkInPlaceViolation also blocks merge_atomic.
    let f3 = pool.fork("f3").unwrap();
    let target = f3.path().join("a.txt");
    fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
    fs::write(&target, b"evil-a").unwrap();
    let hl_err = pool.merge_atomic(&[ForkId("f3".into())]).unwrap_err();
    assert!(matches!(
        hl_err,
        MergeError::Conflicts(ref v) if v.iter().any(|c| matches!(c, MergeConflict::HardlinkInPlaceViolation { .. }))
    ));
}

#[test]
fn mid_apply_failure_and_simulated_crash_rollback_exact() {
    let dir = TempDir::new().unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();
    fs::write(dir.path().join("src/keep.txt"), b"keep-v1").unwrap();
    fs::write(dir.path().join("src/modify.txt"), b"mod-v1").unwrap();
    fs::write(dir.path().join("src/remove.txt"), b"rm-v1").unwrap();

    let pool = WorkspacePool::open_or_init(dir.path(), PoolConfig::default()).unwrap();
    let base_before = pool.base_manifest().unwrap();

    let f1 = pool.fork("tx-f1").unwrap();
    f1.write_cow("src/modify.txt", b"mod-v2").unwrap();
    f1.write_cow("src/new_dir/added.txt", b"added-v2").unwrap();
    fs::remove_file(f1.path().join("src/remove.txt")).unwrap();

    // 1. Immediate rollback when fault hits mid-apply (step 1).
    let err = pool
        .merge_atomic_with_fault(&[ForkId("tx-f1".into())], FaultMode::FailAtOp(1))
        .unwrap_err();
    assert!(matches!(err, MergeError::Backend(_)));
    assert_eq!(
        fs::read(dir.path().join("src/modify.txt")).unwrap(),
        b"mod-v1"
    );
    assert_eq!(
        fs::read(dir.path().join("src/remove.txt")).unwrap(),
        b"rm-v1"
    );
    assert!(!dir.path().join("src/new_dir/added.txt").exists());
    assert!(!dir.path().join("src/new_dir").exists());

    // 2. Simulated crash mid-apply (leaves journal in Applying state); reopen recovers base byte-for-byte.
    let crash_err = pool
        .merge_atomic_with_fault(&[ForkId("tx-f1".into())], FaultMode::CrashAtOp(1))
        .unwrap_err();
    assert!(matches!(crash_err, MergeError::Backend(_)));

    let reopened = WorkspacePool::open_or_init(dir.path(), PoolConfig::default()).unwrap();
    assert_eq!(
        fs::read(dir.path().join("src/keep.txt")).unwrap(),
        b"keep-v1"
    );
    assert_eq!(
        fs::read(dir.path().join("src/modify.txt")).unwrap(),
        b"mod-v1"
    );
    assert_eq!(
        fs::read(dir.path().join("src/remove.txt")).unwrap(),
        b"rm-v1"
    );
    assert!(!dir.path().join("src/new_dir/added.txt").exists());
    assert_eq!(
        reopened.base_manifest().unwrap().merkle_root,
        base_before.merkle_root
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn nway_solver_is_commutative_across_fork_permutations(
        ops in proptest::collection::vec((0usize..4, 0usize..5, 0u8..4), 1..20)
    ) {
        let mut base_entries = BTreeMap::new();
        for p in 0..3 {
            base_entries.insert(PathBuf::from(format!("f{p}.txt")), synthetic_meta(b"base"));
        }
        let base = Manifest { entries: base_entries, merkle_root: [0u8; 32] };

        let mut per_fork: Vec<(ForkId, WorkspaceDiff)> = (0..4)
            .map(|i| (ForkId(format!("fork-{i}")), WorkspaceDiff::default()))
            .collect();

        for (fork_idx, path_idx, action) in ops {
            let path = PathBuf::from(format!("f{path_idx}.txt"));
            let diff = &mut per_fork[fork_idx].1;
            diff.added.remove(&path);
            diff.modified.remove(&path);
            diff.deleted.remove(&path);
            let in_base = base.entries.contains_key(&path);
            match action {
                0 => {
                    if in_base {
                        diff.deleted.insert(path);
                    }
                }
                1 => {
                    let meta = synthetic_meta(b"val-A");
                    if in_base { diff.modified.insert(path, meta); } else { diff.added.insert(path, meta); }
                }
                2 => {
                    let meta = synthetic_meta(b"val-B");
                    if in_base { diff.modified.insert(path, meta); } else { diff.added.insert(path, meta); }
                }
                _ => {
                    let tag = format!("unique-{fork_idx}");
                    let meta = synthetic_meta(tag.as_bytes());
                    if in_base { diff.modified.insert(path, meta); } else { diff.added.insert(path, meta); }
                }
            }
        }

        let fwd = solve_nway(&base, &per_fork);
        let mut rev_forks = per_fork.clone();
        rev_forks.reverse();
        let rev = solve_nway(&base, &rev_forks);

        prop_assert_eq!(fwd, rev);
    }
}

#[test]
fn detects_file_vs_directory_collision_before_disk_write() {
    let dir = TempDir::new().unwrap();
    fs::write(dir.path().join("seed.txt"), b"seed").unwrap();
    let pool = WorkspacePool::open_or_init(dir.path(), PoolConfig::default()).unwrap();

    let f1 = pool.fork("df-file").unwrap();
    let f2 = pool.fork("df-dir").unwrap();
    f1.write_cow("pkg", b"regular file").unwrap();
    f2.write_cow("pkg/index.js", b"file inside dir").unwrap();

    let err = pool
        .merge_atomic(&[ForkId("df-file".into()), ForkId("df-dir".into())])
        .unwrap_err();
    assert!(matches!(err, MergeError::Conflicts(ref v) if !v.is_empty()));
    assert!(!dir.path().join("pkg").exists());
}

#[test]
fn sequential_merges_preserve_earlier_merges_and_conflict_on_overlap() {
    let dir = TempDir::new().unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();
    fs::write(dir.path().join("src/a.rs"), b"v1-a").unwrap();
    fs::write(dir.path().join("src/b.rs"), b"v1-b").unwrap();

    let pool = WorkspacePool::open_or_init(dir.path(), PoolConfig::default()).unwrap();
    let fa = pool.fork("seq-a").unwrap();
    let fb = pool.fork("seq-b").unwrap();
    let fc = pool.fork("seq-c").unwrap();

    fa.write_cow("src/a.rs", b"v2-from-a").unwrap();
    fa.write_cow("src/only_a.rs", b"added-by-a").unwrap();
    fb.write_cow("src/b.rs", b"v2-from-b").unwrap();
    fc.write_cow("src/a.rs", b"v2-from-c").unwrap();

    // First merge A, then sequentially merge disjoint B: A's changes must survive intact.
    pool.merge_atomic(&[ForkId("seq-a".into())]).unwrap();
    pool.merge_atomic(&[ForkId("seq-b".into())]).unwrap();

    assert_eq!(fs::read(dir.path().join("src/a.rs")).unwrap(), b"v2-from-a");
    assert_eq!(
        fs::read(dir.path().join("src/only_a.rs")).unwrap(),
        b"added-by-a"
    );
    assert_eq!(fs::read(dir.path().join("src/b.rs")).unwrap(), b"v2-from-b");

    // Merging stale overlapping fork C must conflict instead of overwriting A.
    let err = pool.merge_atomic(&[ForkId("seq-c".into())]).unwrap_err();
    assert!(
        matches!(err, MergeError::Conflicts(ref v) if v.iter().any(|c| matches!(c, MergeConflict::ModifyModify { path, .. } if path == &PathBuf::from("src/a.rs")))),
        "expected ModifyModify conflict for stale overlapping fork, got {err:?}"
    );
    assert_eq!(fs::read(dir.path().join("src/a.rs")).unwrap(), b"v2-from-a");
}

#[test]
fn live_workspace_root_drift_aborts_merge_without_overwriting_user_edit() {
    let dir = TempDir::new().unwrap();
    fs::write(dir.path().join("app.rs"), b"v1").unwrap();

    let pool = WorkspacePool::open_or_init(dir.path(), PoolConfig::default()).unwrap();
    let f = pool.fork("agent-0").unwrap();
    f.write_cow("app.rs", b"agent-edit").unwrap();

    // User directly edits live workspace root while the fork is active.
    fs::write(dir.path().join("app.rs"), b"manual-user-edit").unwrap();

    let err = pool.merge_atomic(&[ForkId("agent-0".into())]).unwrap_err();
    assert!(
        matches!(err, MergeError::Conflicts(ref v) if !v.is_empty()),
        "expected root drift conflict, got {err:?}"
    );
    assert_eq!(
        fs::read(dir.path().join("app.rs")).unwrap(),
        b"manual-user-edit"
    );
}

#[test]
fn dir_delete_vs_descendant_add_conflicts_and_file_to_dir_replacement_applies() {
    let dir = TempDir::new().unwrap();
    fs::create_dir_all(dir.path().join("old_dir")).unwrap();
    fs::write(dir.path().join("old_dir/f.txt"), b"x").unwrap();
    fs::write(dir.path().join("morph"), b"was-file").unwrap();

    let pool = WorkspacePool::open_or_init(dir.path(), PoolConfig::default()).unwrap();
    let f_del = pool.fork("del-dir").unwrap();
    let f_add = pool.fork("add-child").unwrap();
    fs::remove_file(f_del.path().join("old_dir/f.txt")).unwrap();
    fs::remove_dir(f_del.path().join("old_dir")).unwrap();
    f_add.write_cow("old_dir/new.txt", b"child").unwrap();

    let err = pool
        .merge_atomic(&[ForkId("del-dir".into()), ForkId("add-child".into())])
        .unwrap_err();
    assert!(matches!(err, MergeError::Conflicts(ref v) if !v.is_empty()));

    // Single fork replacing a file with a directory succeeds atomically.
    let f_morph = pool.fork("morph-dir").unwrap();
    fs::remove_file(f_morph.path().join("morph")).unwrap();
    f_morph.write_cow("morph/inside.txt", b"now-dir").unwrap();
    pool.merge_atomic(&[ForkId("morph-dir".into())]).unwrap();
    assert!(dir.path().join("morph").is_dir());
    assert_eq!(
        fs::read(dir.path().join("morph/inside.txt")).unwrap(),
        b"now-dir"
    );
}
