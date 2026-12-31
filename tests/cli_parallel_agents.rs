use serde_json::Value;
use std::fs;
use std::process::Command;
use tempfile::TempDir;

fn cow_wt_bin() -> &'static str {
    env!("CARGO_BIN_EXE_cow-wt")
}

#[test]
fn cli_fork_exec_parallel_diff_merge_and_discard_end_to_end() {
    let dir = TempDir::new().unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();
    fs::create_dir_all(dir.path().join("target/debug")).unwrap();
    fs::write(
        dir.path().join("src/lib.rs"),
        b"pub const VERSION: u32 = 1;\n",
    )
    .unwrap();
    fs::write(dir.path().join("target/debug/blob.o"), b"cached").unwrap();

    // 1. cow-wt init
    let init_out = Command::new(cow_wt_bin())
        .args([
            "--root",
            dir.path().to_str().unwrap(),
            "init",
            "--ephemera-glob",
            "target/**,node_modules/**,.venv/**",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        init_out.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    let init_json: Value = serde_json::from_slice(&init_out.stdout).unwrap();
    assert!(init_json.get("strategy").is_some());

    // 2. cow-wt fork --count 8 --prefix agent --json
    let fork_out = Command::new(cow_wt_bin())
        .args([
            "--root",
            dir.path().to_str().unwrap(),
            "fork",
            "--count",
            "8",
            "--prefix",
            "agent",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        fork_out.status.success(),
        "fork failed: {}",
        String::from_utf8_lossy(&fork_out.stderr)
    );
    let forks_json: Value = serde_json::from_slice(&fork_out.stdout).unwrap();
    assert_eq!(forks_json.as_array().unwrap().len(), 8);

    // 3. cow-wt exec --forks agent-0..agent-7 --parallel 8 -- sh -c ...
    // Each parallel agent writes a unique source file and verifies isolated TMPDIR & COW_FORK_ID.
    let script = r#"set -e
test -n "$COW_FORK_ID"
test -d "$TMPDIR"
printf '%s\n' "$TMPDIR" > "$TMPDIR/probe.txt"
printf 'pub fn %s() {}\n' "$(echo "$COW_FORK_ID" | tr '-' '_')" > "src/${COW_FORK_ID}.rs"
"#;
    let exec_out = Command::new(cow_wt_bin())
        .args([
            "--root",
            dir.path().to_str().unwrap(),
            "exec",
            "--forks",
            "agent-0..agent-7",
            "--parallel",
            "8",
            "--json",
            "--",
            "sh",
            "-c",
            script,
        ])
        .output()
        .unwrap();
    assert!(
        exec_out.status.success(),
        "exec failed: {}",
        String::from_utf8_lossy(&exec_out.stderr)
    );
    let exec_json: Value = serde_json::from_slice(&exec_out.stdout).unwrap();
    let results = exec_json.as_array().unwrap();
    assert_eq!(results.len(), 8);
    assert!(results.iter().all(|r| r["exit_code"] == 0));

    // 4. cow-wt diff agent-0 --json
    let diff_out = Command::new(cow_wt_bin())
        .args([
            "--root",
            dir.path().to_str().unwrap(),
            "diff",
            "agent-0",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(diff_out.status.success());
    let diff_json: Value = serde_json::from_slice(&diff_out.stdout).unwrap();
    assert!(diff_json["added"]
        .as_object()
        .unwrap()
        .contains_key("src/agent-0.rs"));

    // 5. cow-wt merge --dry-run followed by real atomic merge
    let dry_out = Command::new(cow_wt_bin())
        .args([
            "--root",
            dir.path().to_str().unwrap(),
            "merge",
            "--dry-run",
            "--json",
            "agent-0",
            "agent-1",
            "agent-2",
            "agent-3",
            "agent-4",
            "agent-5",
            "agent-6",
            "agent-7",
        ])
        .output()
        .unwrap();
    assert!(dry_out.status.success());
    assert!(!dir.path().join("src/agent-0.rs").exists());

    let merge_out = Command::new(cow_wt_bin())
        .args([
            "--root",
            dir.path().to_str().unwrap(),
            "merge",
            "--json",
            "agent-0",
            "agent-1",
            "agent-2",
            "agent-3",
            "agent-4",
            "agent-5",
            "agent-6",
            "agent-7",
        ])
        .output()
        .unwrap();
    assert!(
        merge_out.status.success(),
        "merge failed: {}",
        String::from_utf8_lossy(&merge_out.stderr)
    );
    let merge_json: Value = serde_json::from_slice(&merge_out.stdout).unwrap();
    assert_eq!(merge_json["files_upserted"], 8);

    for i in 0..8 {
        let p = dir.path().join(format!("src/agent-{i}.rs"));
        assert!(p.exists(), "missing merged file {}", p.display());
        assert_eq!(
            fs::read_to_string(&p).unwrap(),
            format!("pub fn agent_{i}() {{}}\n")
        );
    }

    // 6. cow-wt discard --all --json (verifying clean read-only hardlink teardown)
    let disc_out = Command::new(cow_wt_bin())
        .args([
            "--root",
            dir.path().to_str().unwrap(),
            "discard",
            "--all",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        disc_out.status.success(),
        "discard failed: {}",
        String::from_utf8_lossy(&disc_out.stderr)
    );
    assert!(!dir.path().join(".cow-wt/forks/agent-0").exists());
    assert!(!dir.path().join(".cow-wt/tmp/agent-0").exists());
}

#[test]
fn cli_bench_json_emits_valid_telemetry() {
    let dir = TempDir::new().unwrap();
    let out = Command::new(cow_wt_bin())
        .args([
            "--root",
            dir.path().to_str().unwrap(),
            "bench",
            "--files",
            "120",
            "--cache-mb",
            "4",
            "--forks",
            "4",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "bench failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["files"], 120);
    assert_eq!(json["forks"], 4);
    assert!(json["space_savings_pct"].as_f64().unwrap() > 50.0);
    for field in [
        "checkpoint_create_ms",
        "checkpoint_rollback_ms",
        "plan_ms",
        "quota_check_ms",
        "export_bundle_ms",
        "verify_bundle_ms",
    ] {
        let v = json[field]
            .as_f64()
            .unwrap_or_else(|| panic!("missing numeric bench field {field}"));
        assert!(
            v.is_finite() && v >= 0.0,
            "bench field {field} must be finite non-negative, got {v}"
        );
    }
}

#[test]
fn cli_exec_timeout_and_clean_env_isolation() {
    let dir = TempDir::new().unwrap();
    fs::write(dir.path().join("seed.txt"), b"seed").unwrap();
    let root = dir.path().to_str().unwrap();

    assert!(Command::new(cow_wt_bin())
        .args(["--root", root, "init"])
        .status()
        .unwrap()
        .success());
    assert!(Command::new(cow_wt_bin())
        .args(["--root", root, "fork", "--count", "1", "--prefix", "iso"])
        .status()
        .unwrap()
        .success());

    // --clean-env must prevent arbitrary parent secrets from leaking into fork subprocesses.
    let env_out = Command::new(cow_wt_bin())
        .env("TEST_PARENT_SECRET", "must-not-leak")
        .args([
            "--root",
            root,
            "exec",
            "--forks",
            "iso-0",
            "--clean-env",
            "--json",
            "--",
            "sh",
            "-c",
            "printf '%s' \"${TEST_PARENT_SECRET:-CLEARED}\"",
        ])
        .output()
        .unwrap();
    assert!(env_out.status.success());
    let env_json: Value = serde_json::from_slice(&env_out.stdout).unwrap();
    assert_eq!(env_json[0]["stdout"], "CLEARED");

    // --timeout-secs must terminate hung child process group cleanly with exit 124.
    let to_out = Command::new(cow_wt_bin())
        .args([
            "--root",
            root,
            "exec",
            "--forks",
            "iso-0",
            "--timeout-secs",
            "1",
            "--json",
            "--",
            "sh",
            "-c",
            "sleep 30",
        ])
        .output()
        .unwrap();
    assert!(!to_out.status.success());
    let to_json: Value = serde_json::from_slice(&to_out.stdout).unwrap();
    assert_eq!(to_json[0]["timed_out"], true);
    assert_eq!(to_json[0]["exit_code"], 124);
}
