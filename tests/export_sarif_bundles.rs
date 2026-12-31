use cow_worktree_fs::{
    diff_to_sarif, encode_sarif_relative_uri, plan_to_sarif, verify_patch_bundle,
    verify_patch_bundle_keyed, BundleLimits, ConflictDiagnostic, ConflictKind, CowError,
    CowStrategy, ForkId, MergeError, MultiWorkspaceMergeReport, PoolConfig, QuotaBreach,
    QuotaResource, QuotaUsage, WorkspacePool, WorkspaceQuota,
};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{CString, OsStr};
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use tempfile::TempDir;

fn cow_wt_bin() -> &'static str {
    env!("CARGO_BIN_EXE_cow-wt")
}

#[test]
fn canonical_diff_json_is_byte_identical_across_pools_umasks_and_inodes() {
    let dir1 = TempDir::new().unwrap();
    let dir2 = TempDir::new().unwrap();

    for (idx, d) in [dir1.path(), dir2.path()].iter().enumerate() {
        fs::create_dir_all(d.join("src")).unwrap();
        fs::write(d.join("src/base.rs"), b"pub const V: u32 = 1;\n").unwrap();
        fs::write(d.join("src/del.rs"), b"delete-me\n").unwrap();
        // Deliberately use different non-exec umask permissions (`0600` vs `0644`) across the two pools!
        let mode = if idx == 0 { 0o600 } else { 0o644 };
        fs::set_permissions(d.join("src/base.rs"), fs::Permissions::from_mode(mode)).unwrap();
    }

    let p1 = WorkspacePool::open_or_init(
        dir1.path(),
        PoolConfig::default().with_force_strategy(Some(CowStrategy::HardlinkCow)),
    )
    .unwrap();
    let p2 = WorkspacePool::open_or_init(
        dir2.path(),
        PoolConfig::default().with_force_strategy(Some(CowStrategy::HardlinkCow)),
    )
    .unwrap();

    let f1 = p1.fork("pool-one").unwrap();
    let f2 = p2.fork("pool-two").unwrap();

    for (idx, f) in [&f1, &f2].iter().enumerate() {
        f.write_cow("src/base.rs", b"pub const V: u32 = 2;\n")
            .unwrap();
        let mode = if idx == 0 { 0o600 } else { 0o664 };
        fs::set_permissions(
            f.path().join("src/base.rs"),
            fs::Permissions::from_mode(mode),
        )
        .unwrap();
        f.write_cow("src/run.sh", b"#!/bin/sh\necho ok\n").unwrap();
        let exec_mode = if idx == 0 { 0o700 } else { 0o755 };
        fs::set_permissions(
            f.path().join("src/run.sh"),
            fs::Permissions::from_mode(exec_mode),
        )
        .unwrap();
        symlink("base.rs", f.path().join("src/alias.rs")).unwrap();
        fs::remove_file(f.path().join("src/del.rs")).unwrap();
    }

    // Inodes across the two separate TempDirs differ, and permissions differed,
    // yet canonical JSON bytes and `report_blake3` MUST be 100% byte-identical!
    assert_ne!(
        fs::symlink_metadata(f1.path().join("src/base.rs"))
            .unwrap()
            .ino(),
        fs::symlink_metadata(f2.path().join("src/base.rs"))
            .unwrap()
            .ino()
    );

    let r1 = p1
        .canonical_diff(&ForkId("pool-one".into()), false)
        .unwrap();
    let r2 = p2
        .canonical_diff(&ForkId("pool-two".into()), false)
        .unwrap();
    assert_eq!(r1.report_blake3, r2.report_blake3);
    assert_eq!(
        r1.to_canonical_json_bytes().unwrap(),
        r2.to_canonical_json_bytes().unwrap()
    );

    // Check git-style normalized modes (`100644`, `100755`, `120000`) and zero insignificant whitespace.
    let raw_str = r1.to_canonical_json_string().unwrap();
    assert!(!raw_str.contains('\n'));
    assert!(r1
        .entries
        .iter()
        .any(|e| e.path.as_deref() == Some("src/base.rs") && e.mode.as_deref() == Some("100644")));
    assert!(r1
        .entries
        .iter()
        .any(|e| e.path.as_deref() == Some("src/run.sh") && e.mode.as_deref() == Some("100755")));
    assert!(r1
        .entries
        .iter()
        .any(|e| e.path.as_deref() == Some("src/alias.rs") && e.mode.as_deref() == Some("120000")));
}

#[test]
fn sarif_v210_covers_all_14_rules_with_rule_index_uri_encoding_and_fingerprints() {
    // 1. Diff SARIF emits COW001..COW004 + COW008.
    let dir = TempDir::new().unwrap();
    fs::write(dir.path().join("mod.txt"), b"v0").unwrap();
    fs::write(dir.path().join("del.txt"), b"del").unwrap();
    let pool = WorkspacePool::open_or_init(dir.path(), PoolConfig::default()).unwrap();
    let f = pool.fork("sarif-f").unwrap();
    f.write_cow("add file.txt", b"new").unwrap();
    f.write_cow("mod.txt", b"v1").unwrap();
    fs::remove_file(f.path().join("del.txt")).unwrap();

    let mut diff = pool.diff(ForkId("sarif-f".into())).unwrap();
    diff.violations
        .push(cow_worktree_fs::MergeConflict::HardlinkInPlaceViolation {
            path: PathBuf::from("mod.txt"),
            base_ino: 42,
        });
    let quota_usage = QuotaUsage {
        breach: Some(QuotaBreach {
            resource: QuotaResource::DeltaBytes,
            limit: 10,
            observed: 20,
        }),
        ..QuotaUsage::default()
    };
    let diff_log = diff_to_sarif(&diff, Some(&quota_usage));

    // 2. Plan SARIF emits all 11 ConflictKinds (`COW004`..`COW014`).
    let all_kinds = [
        ConflictKind::HardlinkInPlaceViolation,
        ConflictKind::ModifyModify,
        ConflictKind::ModifyDelete,
        ConflictKind::AddAddDivergent,
        ConflictKind::QuotaExceeded,
        ConflictKind::DirFileCollision,
        ConflictKind::DirDeleteDescendantAdd,
        ConflictKind::StaleBaseDrift,
        ConflictKind::LiveRootDrift,
        ConflictKind::SymlinkChainEscape,
        ConflictKind::ForkUnscannable,
    ];
    let non_utf8_path = PathBuf::from(OsStr::from_bytes(b"dir/bad \xff name?.txt"));
    let report = MultiWorkspaceMergeReport {
        base_merkle_root: "00".repeat(32),
        fork_merkle_roots: BTreeMap::new(),
        clean_subset: Vec::new(),
        clean_plan: Default::default(),
        waves: Vec::new(),
        conflicts: all_kinds
            .iter()
            .enumerate()
            .map(|(i, &k)| ConflictDiagnostic {
                kind: k,
                path: if i == 0 {
                    non_utf8_path.clone()
                } else {
                    PathBuf::from(format!("src/file_{i}.rs"))
                },
                involved_forks: vec![ForkId("f1".into())],
                detail: format!("synthetic diagnostic for {k:?}"),
            })
            .collect(),
        tainted_forks: BTreeMap::new(),
        advisories: Vec::new(),
        report_blake3: "11".repeat(32),
    };
    let plan_log = plan_to_sarif(&report);

    let mut seen_rule_ids: BTreeSet<String> = BTreeSet::new();
    for log in [&diff_log, &plan_log] {
        assert_eq!(log.version, "2.1.0");
        assert_eq!(log.runs.len(), 1);
        let run = &log.runs[0];
        assert_eq!(run.tool.driver.rules.len(), 14);
        for (idx, rule) in run.tool.driver.rules.iter().enumerate() {
            assert_eq!(rule.id, format!("COW{:03}", idx + 1));
        }
        for res in &run.results {
            assert_eq!(run.tool.driver.rules[res.rule_index].id, res.rule_id);
            assert!(!res.message.text.is_empty());
            assert_eq!(res.locations.len(), 1);
            let loc = &res.locations[0].physical_location.artifact_location;
            assert_eq!(loc.uri_base_id, "%SRCROOT%");
            assert!(!loc.uri.starts_with('/'));
            assert!(res.partial_fingerprints.contains_key("cow-wt/blake3/v1"));
            assert_eq!(res.partial_fingerprints["cow-wt/blake3/v1"].len(), 64);
            seen_rule_ids.insert(res.rule_id.clone());
        }
    }

    // Together diff_log + plan_log exercised ALL 14 rules `COW001..COW014`!
    assert_eq!(seen_rule_ids.len(), 14);
    for i in 1..=14 {
        assert!(seen_rule_ids.contains(&format!("COW{i:03}")));
    }

    // RFC 3986 percent-encoding of spaces, `?`, and non-UTF-8 byte 0xFF.
    assert_eq!(
        encode_sarif_relative_uri(&non_utf8_path),
        "dir/bad%20%FF%20name%3F.txt"
    );
}

#[test]
fn patch_bundle_export_verify_expect_blake3_and_atomic_apply_across_pools() {
    let src_dir = TempDir::new().unwrap();
    let dst_dir = TempDir::new().unwrap();
    let bundle_parent = TempDir::new().unwrap();

    for d in [src_dir.path(), dst_dir.path()] {
        fs::create_dir_all(d.join("flip_dir")).unwrap();
        fs::write(d.join("flip_dir/old.txt"), b"inside-dir").unwrap();
        fs::write(d.join("keep.txt"), b"keep-v1").unwrap();
        fs::write(d.join("remove_me.txt"), b"bye").unwrap();
    }

    let cfg = PoolConfig::default().with_force_strategy(Some(CowStrategy::HardlinkCow));
    let src_pool = WorkspacePool::open_or_init(src_dir.path(), cfg.clone()).unwrap();
    let dst_pool = WorkspacePool::open_or_init(dst_dir.path(), cfg).unwrap();

    let f = src_pool.fork("producer").unwrap();
    // dir -> regular file flip + 0755 executable + 0600 private file + symlink + deletion!
    fs::remove_dir_all(f.path().join("flip_dir")).unwrap();
    f.write_cow("flip_dir", b"now-regular-file").unwrap();

    let bin = f.path().join("run.sh");
    fs::write(&bin, b"#!/bin/sh\necho hi\n").unwrap();
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();

    let sec = f.path().join("secret.env");
    fs::write(&sec, b"SECRET=1\n").unwrap();
    fs::set_permissions(&sec, fs::Permissions::from_mode(0o600)).unwrap();

    symlink("keep.txt", f.path().join("link_keep")).unwrap();
    fs::remove_file(f.path().join("remove_me.txt")).unwrap();

    // Export keyed bundle (proves both standard verification and keyed BLAKE3 MAC!).
    let mac_key = [0x42u8; 32];
    let wrong_key = [0x24u8; 32];
    let bundle_dir = bundle_parent.path().join("bundle-out");
    let receipt = src_pool
        .export_patch_bundle_keyed(&ForkId("producer".into()), &bundle_dir, false, &mac_key)
        .unwrap();
    assert!(receipt.keyed_mac_blake3.is_some());

    // Standard verify + keyed verify pass; wrong key rejected fail-closed!
    let verified = verify_patch_bundle(&bundle_dir, &BundleLimits::default()).unwrap();
    assert_eq!(verified.receipt.bundle_blake3, receipt.bundle_blake3);
    verify_patch_bundle_keyed(&bundle_dir, &BundleLimits::default(), &mac_key).unwrap();
    assert!(matches!(
        verify_patch_bundle_keyed(&bundle_dir, &BundleLimits::default(), &wrong_key),
        Err(CowError::CorruptedMetadata(_))
    ));

    // Applying with wrong `--expect-blake3` fails closed without modifying dst_dir.
    let bad_pin = "00".repeat(32);
    assert!(matches!(
        dst_pool.apply_patch_bundle(&bundle_dir, Some(&bad_pin), true),
        Err(MergeError::Backend(CowError::CorruptedMetadata(_)))
    ));
    assert!(dst_dir.path().join("flip_dir").is_dir());
    assert!(dst_dir.path().join("remove_me.txt").exists());

    // Applying with exact pinned `bundle_blake3` + `strict_base = true` + keyed MAC succeeds atomically!
    let merge_receipt = dst_pool
        .apply_patch_bundle_keyed(&bundle_dir, &mac_key, Some(&receipt.bundle_blake3), true)
        .unwrap();
    assert_eq!(merge_receipt.files_upserted, 4);

    assert_eq!(
        fs::read(dst_dir.path().join("flip_dir")).unwrap(),
        b"now-regular-file"
    );
    assert_eq!(
        fs::symlink_metadata(dst_dir.path().join("run.sh"))
            .unwrap()
            .mode()
            & 0o777,
        0o755
    );
    assert_eq!(
        fs::symlink_metadata(dst_dir.path().join("secret.env"))
            .unwrap()
            .mode()
            & 0o777,
        0o600
    );
    assert!(fs::symlink_metadata(dst_dir.path().join("link_keep"))
        .unwrap()
        .file_type()
        .is_symlink());
    assert!(!dst_dir.path().join("remove_me.txt").exists());
}

#[test]
fn verify_patch_bundle_rejects_tampered_entries_stray_top_level_and_duplicate_df_ops() {
    let ws = TempDir::new().unwrap();
    fs::write(ws.path().join("a.txt"), b"v0").unwrap();
    let pool = WorkspacePool::open_or_init(ws.path(), PoolConfig::default()).unwrap();
    let f = pool.fork("p").unwrap();
    f.write_cow("a.txt", b"v1-payload").unwrap();

    // 1. Stray top-level entry rejected.
    let out1 = TempDir::new().unwrap();
    let b1 = out1.path().join("b1");
    pool.export_patch_bundle(&ForkId("p".into()), &b1, false)
        .unwrap();
    fs::write(b1.join("stray.txt"), b"sneaky").unwrap();
    assert!(matches!(
        verify_patch_bundle(&b1, &BundleLimits::default()),
        Err(CowError::CorruptedMetadata(_))
    ));

    // 2. Stray unreferenced blob inside blobs/ rejected.
    let out2 = TempDir::new().unwrap();
    let b2 = out2.path().join("b2");
    pool.export_patch_bundle(&ForkId("p".into()), &b2, false)
        .unwrap();
    fs::write(b2.join("blobs").join("aa".repeat(32)), b"stray-blob").unwrap();
    assert!(matches!(
        verify_patch_bundle(&b2, &BundleLimits::default()),
        Err(CowError::CorruptedMetadata(_))
    ));

    // 3. Tampered blob bytes rejected.
    let out3 = TempDir::new().unwrap();
    let b3 = out3.path().join("b3");
    pool.export_patch_bundle(&ForkId("p".into()), &b3, false)
        .unwrap();
    let blob_entry = fs::read_dir(b3.join("blobs"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap();
    fs::write(blob_entry.path(), b"XX-payload").unwrap();
    assert!(matches!(
        verify_patch_bundle(&b3, &BundleLimits::default()),
        Err(CowError::CorruptedMetadata(_))
    ));

    // 4. Duplicate path ops and D/F-inconsistent ops rejected even with matching regenerated receipt!
    let out4 = TempDir::new().unwrap();
    let b4 = out4.path().join("b4");
    fs::create_dir_all(b4.join("blobs")).unwrap();
    let dup_manifest = serde_json::json!({
        "schema_version": "cow-wt-patch-bundle/v1",
        "base_merkle_root": "00".repeat(32),
        "fork_merkle_root": "11".repeat(32),
        "include_ephemera": false,
        "ops": [
            { "op": "delete", "path": "x.txt", "was_dir": false },
            { "op": "delete", "path": "x.txt", "was_dir": false }
        ]
    });
    write_signed_test_bundle(&b4, &dup_manifest, &[]);
    assert!(matches!(
        verify_patch_bundle(&b4, &BundleLimits::default()),
        Err(CowError::CorruptedMetadata(_))
    ));

    let b5 = out4.path().join("b5");
    fs::create_dir_all(b5.join("blobs")).unwrap();
    let empty_hash = hex_blake3_file(b"");
    let df_manifest = serde_json::json!({
        "schema_version": "cow-wt-patch-bundle/v1",
        "base_merkle_root": "00".repeat(32),
        "fork_merkle_root": "11".repeat(32),
        "include_ephemera": false,
        "ops": [
            { "op": "add_regular", "path": "pkg", "mode": 420, "canonical_mode": "100644", "size": 0, "blake3": empty_hash },
            { "op": "add_regular", "path": "pkg/index.js", "mode": 420, "canonical_mode": "100644", "size": 0, "blake3": empty_hash }
        ]
    });
    write_signed_test_bundle(&b5, &df_manifest, &[(&empty_hash, b"")]);
    assert!(matches!(
        verify_patch_bundle(&b5, &BundleLimits::default()),
        Err(CowError::CorruptedMetadata(_))
    ));
}

#[test]
fn verify_patch_bundle_enforces_dos_bounds_before_hashing() {
    let dir = TempDir::new_in("/tmp").unwrap();

    // 1. Oversized manifest rejected via max_manifest_bytes BEFORE parsing.
    let b_man = dir.path().join("oversize-man");
    fs::create_dir_all(&b_man).unwrap();
    fs::write(b_man.join("manifest.json"), vec![b' '; 2048]).unwrap();
    fs::write(b_man.join("receipt.json"), b"{}").unwrap();
    let tight_man = BundleLimits {
        max_manifest_bytes: 512,
        ..BundleLimits::default()
    };
    assert!(matches!(
        verify_patch_bundle(&b_man, &tight_man),
        Err(CowError::LimitExceeded(_))
    ));

    // 2. Declared blob size > max_blob_bytes rejected BEFORE hashing.
    let b_blob = dir.path().join("oversize-blob");
    fs::create_dir_all(b_blob.join("blobs")).unwrap();
    let h = hex_blake3_file(b"0123456789");
    let man_blob = serde_json::json!({
        "schema_version": "cow-wt-patch-bundle/v1",
        "base_merkle_root": "00".repeat(32),
        "fork_merkle_root": "11".repeat(32),
        "include_ephemera": false,
        "ops": [
            { "op": "add_regular", "path": "big.bin", "mode": 420, "canonical_mode": "100644", "size": 10, "blake3": h }
        ]
    });
    write_signed_test_bundle(&b_blob, &man_blob, &[(&h, b"0123456789")]);
    let tight_blob = BundleLimits {
        max_blob_bytes: 5,
        ..BundleLimits::default()
    };
    assert!(matches!(
        verify_patch_bundle(&b_blob, &tight_blob),
        Err(CowError::LimitExceeded(_))
    ));

    // 3. Excessive op count rejected.
    let tight_ops = BundleLimits {
        max_ops: 0,
        ..BundleLimits::default()
    };
    assert!(matches!(
        verify_patch_bundle(&b_blob, &tight_ops),
        Err(CowError::LimitExceeded(_))
    ));

    // 4. Deep path rejected.
    let b_deep = dir.path().join("deep-path");
    fs::create_dir_all(b_deep.join("blobs")).unwrap();
    let man_deep = serde_json::json!({
        "schema_version": "cow-wt-patch-bundle/v1",
        "base_merkle_root": "00".repeat(32),
        "fork_merkle_root": "11".repeat(32),
        "include_ephemera": false,
        "ops": [
            { "op": "delete", "path": "a/b/c/d/e/f.txt", "was_dir": false }
        ]
    });
    write_signed_test_bundle(&b_deep, &man_deep, &[]);
    let tight_depth = BundleLimits {
        max_path_depth: 3,
        ..BundleLimits::default()
    };
    assert!(matches!(
        verify_patch_bundle(&b_deep, &tight_depth),
        Err(CowError::LimitExceeded(_))
    ));

    // 5. Non-regular FIFO entry inside bundle blobs/ rejected without blocking.
    let b_fifo = dir.path().join("fifo-blob");
    fs::create_dir_all(b_fifo.join("blobs")).unwrap();
    write_signed_test_bundle(&b_fifo, &man_deep, &[]);
    let fifo = b_fifo.join("blobs").join("bb".repeat(32));
    let cpath = CString::new(fifo.as_os_str().as_bytes()).unwrap();
    // SAFETY: valid NUL-terminated path and mode.
    let rc = unsafe { libc::mkfifo(cpath.as_ptr(), 0o600) };
    assert_eq!(rc, 0);
    assert!(matches!(
        verify_patch_bundle(&b_fifo, &BundleLimits::default()),
        Err(CowError::ConfinementViolation { .. })
    ));
}

#[test]
fn verify_patch_bundle_rejects_path_traversal_target_hex_mismatch_and_symlink_forgeries() {
    let dir = TempDir::new().unwrap();

    // 1. Path traversal in op rejected.
    let b_trav = dir.path().join("trav");
    fs::create_dir_all(b_trav.join("blobs")).unwrap();
    let man_trav = serde_json::json!({
        "schema_version": "cow-wt-patch-bundle/v1",
        "base_merkle_root": "00".repeat(32),
        "fork_merkle_root": "11".repeat(32),
        "include_ephemera": false,
        "ops": [
            { "op": "delete", "path": "../escape.txt", "was_dir": false }
        ]
    });
    write_signed_test_bundle(&b_trav, &man_trav, &[]);
    assert!(matches!(
        verify_patch_bundle(&b_trav, &BundleLimits::default()),
        Err(CowError::ConfinementViolation { .. })
    ));

    // 2. Symlink `target` and `target_hex` disagreement rejected!
    let b_mismatch = dir.path().join("target-mismatch");
    fs::create_dir_all(b_mismatch.join("blobs")).unwrap();
    let sym_hash = hex_blake3_symlink(b"real.txt");
    let man_mismatch = serde_json::json!({
        "schema_version": "cow-wt-patch-bundle/v1",
        "base_merkle_root": "00".repeat(32),
        "fork_merkle_root": "11".repeat(32),
        "include_ephemera": false,
        "ops": [
            {
                "op": "add_symlink",
                "path": "lnk",
                "target": "fake.txt",
                "target_hex": "7265616c2e747874",
                "blake3": sym_hash
            }
        ]
    });
    write_signed_test_bundle(&b_mismatch, &man_mismatch, &[]);
    assert!(matches!(
        verify_patch_bundle(&b_mismatch, &BundleLimits::default()),
        Err(CowError::CorruptedMetadata(_))
    ));

    // 3. Chained symlink escape inside bundle rejected!
    let b_chain = dir.path().join("sym-chain");
    fs::create_dir_all(b_chain.join("blobs")).unwrap();
    let h_q = hex_blake3_symlink(b".");
    let h_p = hex_blake3_symlink(b"q/..");
    let man_chain = serde_json::json!({
        "schema_version": "cow-wt-patch-bundle/v1",
        "base_merkle_root": "00".repeat(32),
        "fork_merkle_root": "11".repeat(32),
        "include_ephemera": false,
        "ops": [
            { "op": "add_symlink", "path": "p", "target": "q/..", "target_hex": "712f2e2e", "blake3": h_p },
            { "op": "add_symlink", "path": "q", "target": ".", "target_hex": "2e", "blake3": h_q }
        ]
    });
    write_signed_test_bundle(&b_chain, &man_chain, &[]);
    assert!(matches!(
        verify_patch_bundle(&b_chain, &BundleLimits::default()),
        Err(CowError::SymlinkEscape { .. })
    ));

    // 4. Symlinked bundle_dir rejected by O_NOFOLLOW!
    let sym_dir = dir.path().join("symlink-to-bundle");
    symlink(&b_trav, &sym_dir).unwrap();
    assert!(matches!(
        verify_patch_bundle(&sym_dir, &BundleLimits::default()),
        Err(CowError::ConfinementViolation { .. })
    ));
}

#[test]
fn export_refuses_out_dir_under_workspace_root_and_tainted_or_over_quota_forks() {
    let dir = TempDir::new().unwrap();
    fs::write(dir.path().join("shared.txt"), b"original-1234").unwrap();
    let cfg = PoolConfig::default()
        .with_force_strategy(Some(CowStrategy::HardlinkCow))
        .with_default_quota(WorkspaceQuota {
            max_delta_bytes: Some(64),
            ..WorkspaceQuota::default()
        });
    let pool = WorkspacePool::open_or_init(dir.path(), cfg).unwrap();

    let f_ok = pool.fork("ok").unwrap();
    f_ok.write_cow("a.txt", b"small").unwrap();

    // 1. Refuse out_dir anywhere under workspace root (root child, fork dir, or `.cow-wt/`).
    for bad_out in [
        dir.path().join("exported-bundle"),
        dir.path().join(".cow-wt/bundle"),
        f_ok.path().join("bundle"),
    ] {
        let err = pool
            .export_patch_bundle(&ForkId("ok".into()), &bad_out, false)
            .unwrap_err();
        assert!(
            matches!(err, CowError::ConfinementViolation { .. }),
            "expected ConfinementViolation for out_dir {}, got {err:?}",
            bad_out.display()
        );
        assert!(!bad_out.exists());
    }

    // 2. Refuse over-quota fork.
    let f_over = pool.fork("over").unwrap();
    fs::write(f_over.path().join("bloat.bin"), vec![b'Z'; 256]).unwrap();
    let ext_out = TempDir::new().unwrap();
    assert!(matches!(
        pool.export_patch_bundle(
            &ForkId("over".into()),
            &ext_out.path().join("b-over"),
            false
        ),
        Err(CowError::QuotaExceeded { .. })
    ));

    // 3. Refuse tainted hardlink fork.
    let f_hl = pool.fork("tainted").unwrap();
    let target = f_hl.path().join("shared.txt");
    fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
    fs::write(&target, b"CORRUPTD-1234").unwrap();
    assert!(matches!(
        pool.export_patch_bundle(
            &ForkId("tainted".into()),
            &ext_out.path().join("b-hl"),
            false
        ),
        Err(CowError::HardlinkInPlaceViolation { .. })
    ));
}

#[test]
fn cli_diff_plan_sarif_export_bundle_verify_apply_end_to_end() {
    let src = TempDir::new().unwrap();
    let dst = TempDir::new().unwrap();
    let out_tmp = TempDir::new().unwrap();

    for d in [src.path(), dst.path()] {
        fs::write(d.join("app.rs"), b"fn main() {}\n").unwrap();
    }
    let src_root = src.path().to_str().unwrap();
    let dst_root = dst.path().to_str().unwrap();

    assert!(Command::new(cow_wt_bin())
        .args(["--root", src_root, "init"])
        .status()
        .unwrap()
        .success());
    assert!(Command::new(cow_wt_bin())
        .args(["--root", dst_root, "init"])
        .status()
        .unwrap()
        .success());
    assert!(Command::new(cow_wt_bin())
        .args(["--root", src_root, "fork", "--count", "2", "--prefix", "e"])
        .status()
        .unwrap()
        .success());

    fs::write(
        src.path().join(".cow-wt/forks/e-0/added.rs"),
        b"pub fn x() {}\n",
    )
    .unwrap();
    fs::write(
        src.path().join(".cow-wt/forks/e-1/added.rs"),
        b"pub fn y() {}\n",
    )
    .unwrap();

    // 1. `cow-wt diff e-0 --format canonical-json`
    let cdiff = Command::new(cow_wt_bin())
        .args([
            "--root",
            src_root,
            "diff",
            "e-0",
            "--format",
            "canonical-json",
        ])
        .output()
        .unwrap();
    assert!(cdiff.status.success());
    let cdiff_json: Value = serde_json::from_slice(&cdiff.stdout).unwrap();
    assert_eq!(cdiff_json["schema_version"], "cow-wt-diff/v1");
    assert_eq!(cdiff_json["report_blake3"].as_str().unwrap().len(), 64);

    // 2. `cow-wt diff e-0 --format sarif`
    let dsarif = Command::new(cow_wt_bin())
        .args(["--root", src_root, "diff", "e-0", "--format", "sarif"])
        .output()
        .unwrap();
    assert!(dsarif.status.success());
    let dsarif_json: Value = serde_json::from_slice(&dsarif.stdout).unwrap();
    assert_eq!(dsarif_json["version"], "2.1.0");
    assert_eq!(dsarif_json["runs"][0]["results"][0]["ruleId"], "COW001");

    // 3. `cow-wt plan e-0 e-1 --format sarif` -> exit 2 with COW007 (AddAddDivergent)
    let psarif = Command::new(cow_wt_bin())
        .args([
            "--root", src_root, "plan", "e-0", "e-1", "--format", "sarif",
        ])
        .output()
        .unwrap();
    assert_eq!(psarif.status.code(), Some(2));
    let psarif_json: Value = serde_json::from_slice(&psarif.stdout).unwrap();
    assert_eq!(psarif_json["version"], "2.1.0");
    assert_eq!(psarif_json["runs"][0]["results"][0]["ruleId"], "COW007");

    // 4. `cow-wt export e-0 --out <dir> --json`
    let bundle_dir = out_tmp.path().join("cli-bundle");
    let exp = Command::new(cow_wt_bin())
        .args([
            "--root",
            src_root,
            "export",
            "e-0",
            "--out",
            bundle_dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        exp.status.success(),
        "{}",
        String::from_utf8_lossy(&exp.stderr)
    );
    let exp_json: Value = serde_json::from_slice(&exp.stdout).unwrap();
    let pinned = exp_json["bundle_blake3"].as_str().unwrap().to_string();

    // 5. `cow-wt bundle verify <dir> --expect-blake3 <hex> --json`
    let ver = Command::new(cow_wt_bin())
        .args([
            "bundle",
            "verify",
            bundle_dir.to_str().unwrap(),
            "--expect-blake3",
            &pinned,
            "--json",
        ])
        .output()
        .unwrap();
    assert!(ver.status.success());

    // 6. `cow-wt --root <dst> bundle apply <dir> --expect-blake3 <hex> --strict-base --json`
    let app = Command::new(cow_wt_bin())
        .args([
            "--root",
            dst_root,
            "bundle",
            "apply",
            bundle_dir.to_str().unwrap(),
            "--expect-blake3",
            &pinned,
            "--strict-base",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        app.status.success(),
        "{}",
        String::from_utf8_lossy(&app.stderr)
    );
    assert_eq!(
        fs::read(dst.path().join("added.rs")).unwrap(),
        b"pub fn x() {}\n"
    );
}

#[test]
fn bundle_apply_default_detects_three_way_base_drift_and_applies_disjoint_cleanly() {
    // 1. Conflicting base drift: f-0 exports changes to x/y/w, f-1 merges competing edits to x/y/w,
    //    then default `bundle apply` (without --strict-base) MUST exit 2 with structured conflicts
    //    and preserve every byte of f-1's merged work.
    {
        let ws = TempDir::new().unwrap();
        let out = TempDir::new().unwrap();
        fs::write(ws.path().join("x.txt"), b"base X\n").unwrap();
        fs::write(ws.path().join("y.txt"), b"base Y\n").unwrap();
        fs::write(ws.path().join("z.txt"), b"base Z\n").unwrap();

        let cfg = PoolConfig::default().with_force_strategy(Some(CowStrategy::HardlinkCow));
        let pool = WorkspacePool::open_or_init(ws.path(), cfg).unwrap();
        let f0 = pool.fork("f-0").unwrap();
        let f1 = pool.fork("f-1").unwrap();

        // f-0 edits x.txt, deletes y.txt, adds w.txt, and exports.
        f0.write_cow("x.txt", b"A version\n").unwrap();
        fs::remove_file(f0.path().join("y.txt")).unwrap();
        f0.write_cow("w.txt", b"A adds W\n").unwrap();
        let bundle_dir = out.path().join("stale-bundle");
        pool.export_patch_bundle(&ForkId("f-0".into()), &bundle_dir, false)
            .unwrap();

        // f-1 merges competing edits to x.txt, y.txt, and w.txt.
        f1.write_cow("x.txt", b"B version\n").unwrap();
        f1.write_cow("y.txt", b"B edit\n").unwrap();
        f1.write_cow("w.txt", b"B adds W\n").unwrap();
        pool.merge_atomic(&[ForkId("f-1".into())]).unwrap();

        // CLI default `cow-wt bundle apply` (no `--strict-base`) MUST exit 2 and clobber NOTHING!
        let cli = Command::new(cow_wt_bin())
            .args([
                "--root",
                ws.path().to_str().unwrap(),
                "bundle",
                "apply",
                bundle_dir.to_str().unwrap(),
                "--json",
            ])
            .output()
            .unwrap();
        assert_eq!(
            cli.status.code(),
            Some(2),
            "default bundle apply on conflicting drifted base must exit 2; stdout={} stderr={}",
            String::from_utf8_lossy(&cli.stdout),
            String::from_utf8_lossy(&cli.stderr)
        );
        assert_eq!(fs::read(ws.path().join("x.txt")).unwrap(), b"B version\n");
        assert_eq!(fs::read(ws.path().join("y.txt")).unwrap(), b"B edit\n");
        assert_eq!(fs::read(ws.path().join("w.txt")).unwrap(), b"B adds W\n");

        // Library API returns all three structured conflict variants (ModifyModify, ModifyDelete, AddAddDivergent).
        let err = pool
            .apply_patch_bundle(&bundle_dir, None, false)
            .unwrap_err();
        let MergeError::Conflicts(conflicts) = err else {
            panic!("expected MergeError::Conflicts, got {err:?}");
        };
        assert!(
            conflicts.iter().any(|c| matches!(
                c,
                cow_worktree_fs::MergeConflict::ModifyModify { path, .. }
                    if path == Path::new("x.txt")
            )),
            "missing ModifyModify for x.txt in {conflicts:?}"
        );
        assert!(
            conflicts.iter().any(|c| matches!(
                c,
                cow_worktree_fs::MergeConflict::ModifyDelete { path, .. }
                    if path == Path::new("y.txt")
            )),
            "missing ModifyDelete for y.txt in {conflicts:?}"
        );
        assert!(
            conflicts.iter().any(|c| matches!(
                c,
                cow_worktree_fs::MergeConflict::AddAddDivergent { path, .. }
                    if path == Path::new("w.txt")
            )),
            "missing AddAddDivergent for w.txt in {conflicts:?}"
        );

        // Legacy v1 synthetic bundle omitting per-op pre-images MUST also fail closed on drifted base.
        let legacy_dir = out.path().join("legacy-no-preimage");
        fs::create_dir_all(legacy_dir.join("blobs")).unwrap();
        let h_new = hex_blake3_file(b"clobber\n");
        let legacy_man = serde_json::json!({
            "schema_version": "cow-wt-patch-bundle/v1",
            "base_merkle_root": "00".repeat(32),
            "fork_merkle_root": "11".repeat(32),
            "include_ephemera": false,
            "ops": [
                {
                    "op": "modify_regular",
                    "path": "x.txt",
                    "mode": 420,
                    "canonical_mode": "100644",
                    "size": 8,
                    "blake3": h_new
                }
            ]
        });
        write_signed_test_bundle(&legacy_dir, &legacy_man, &[(&h_new, b"clobber\n")]);
        assert!(matches!(
            pool.apply_patch_bundle(&legacy_dir, None, false),
            Err(MergeError::Backend(CowError::CorruptedMetadata(_)))
        ));
        assert_eq!(fs::read(ws.path().join("x.txt")).unwrap(), b"B version\n");
    }

    // 2. Disjoint base drift: f-disjoint merges an edit to z.txt only; `--strict-base` rejects
    //    the whole-tree base mismatch (exit 1), whereas default 3-way `bundle apply` succeeds cleanly!
    {
        let ws = TempDir::new().unwrap();
        let out = TempDir::new().unwrap();
        fs::write(ws.path().join("x.txt"), b"base X\n").unwrap();
        fs::write(ws.path().join("y.txt"), b"base Y\n").unwrap();
        fs::write(ws.path().join("z.txt"), b"base Z\n").unwrap();

        let cfg = PoolConfig::default().with_force_strategy(Some(CowStrategy::HardlinkCow));
        let pool = WorkspacePool::open_or_init(ws.path(), cfg).unwrap();
        let f0 = pool.fork("f-0").unwrap();
        let f_disjoint = pool.fork("f-disjoint").unwrap();

        f0.write_cow("x.txt", b"A version\n").unwrap();
        fs::remove_file(f0.path().join("y.txt")).unwrap();
        f0.write_cow("w.txt", b"A adds W\n").unwrap();
        let bundle_dir = out.path().join("disjoint-bundle");
        pool.export_patch_bundle(&ForkId("f-0".into()), &bundle_dir, false)
            .unwrap();

        f_disjoint.write_cow("z.txt", b"disjoint Z\n").unwrap();
        pool.merge_atomic(&[ForkId("f-disjoint".into())]).unwrap();

        // `--strict-base` refuses whole-tree drift.
        assert!(matches!(
            pool.apply_patch_bundle(&bundle_dir, None, true),
            Err(MergeError::Backend(CowError::CorruptedMetadata(_)))
        ));

        // Default 3-way apply succeeds cleanly and preserves z.txt!
        let receipt = pool.apply_patch_bundle(&bundle_dir, None, false).unwrap();
        assert_eq!(receipt.files_upserted, 2);
        assert_eq!(receipt.files_deleted, 1);
        assert_eq!(fs::read(ws.path().join("x.txt")).unwrap(), b"A version\n");
        assert!(!ws.path().join("y.txt").exists());
        assert_eq!(fs::read(ws.path().join("w.txt")).unwrap(), b"A adds W\n");
        assert_eq!(fs::read(ws.path().join("z.txt")).unwrap(), b"disjoint Z\n");
    }
}

// --- Test helpers for crafting self-consistent synthetic bundles to probe structural rejection ---

fn hex_bytes(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn hex_blake3_file(data: &[u8]) -> String {
    let mut h = blake3::Hasher::new();
    h.update(b"file\0");
    h.update(data);
    hex_bytes(h.finalize().as_bytes())
}

fn hex_blake3_symlink(target: &[u8]) -> String {
    let mut h = blake3::Hasher::new();
    h.update(b"symlink\0");
    h.update(target);
    hex_bytes(h.finalize().as_bytes())
}

fn write_signed_test_bundle(dir: &Path, manifest: &Value, blobs: &[(&str, &[u8])]) {
    let man_bytes = serde_json::to_vec(manifest).unwrap();
    fs::write(dir.join("manifest.json"), &man_bytes).unwrap();
    let mut blob_map: BTreeMap<String, u64> = BTreeMap::new();
    for (hex, data) in blobs {
        fs::write(dir.join("blobs").join(hex), data).unwrap();
        blob_map.insert((*hex).to_string(), data.len() as u64);
    }
    let mut mh = blake3::Hasher::new();
    mh.update(b"cow-wt-bundle-manifest-v1\0");
    mh.update(&man_bytes);
    let man_hex = hex_bytes(mh.finalize().as_bytes());

    let mut bh = blake3::Hasher::new();
    bh.update(b"cow-wt-bundle-v1\0");
    bh.update(man_hex.as_bytes());
    bh.update(b"\0");
    bh.update(&(blob_map.len() as u64).to_le_bytes());
    for (hex, sz) in &blob_map {
        bh.update(hex.as_bytes());
        bh.update(&sz.to_le_bytes());
    }
    let bundle_hex = hex_bytes(bh.finalize().as_bytes());

    let ops_len = manifest["ops"].as_array().map(|a| a.len()).unwrap_or(0);
    let total_bytes: u64 = blob_map.values().copied().sum();
    let receipt = serde_json::json!({
        "schema_version": "cow-wt-patch-bundle-receipt/v1",
        "base_merkle_root": manifest["base_merkle_root"],
        "fork_merkle_root": manifest["fork_merkle_root"],
        "op_count": ops_len,
        "blob_count": blob_map.len(),
        "total_payload_bytes": total_bytes,
        "manifest_blake3": man_hex,
        "bundle_blake3": bundle_hex
    });
    fs::write(
        dir.join("receipt.json"),
        serde_json::to_vec_pretty(&receipt).unwrap(),
    )
    .unwrap();
}
