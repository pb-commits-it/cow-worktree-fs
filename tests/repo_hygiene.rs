use cow_worktree_fs::{ExecConfig, DEFAULT_MAX_OUTPUT_BYTES};
use std::fs;
use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read_repo_file(rel: &str) -> String {
    let path = repo_root().join(rel);
    fs::read_to_string(&path).unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()))
}

fn svg_paths() -> [&'static str; 2] {
    [
        "assets/cow-architecture.svg",
        "assets/cow-architecture-dark.svg",
    ]
}

fn assert_valid_xml_comments(rel: &str, content: &str) {
    let mut rest = content;
    while let Some(start) = rest.find("<!--") {
        let after_open = &rest[start + 4..];
        let end = after_open
            .find("-->")
            .unwrap_or_else(|| panic!("{rel} contains an unterminated XML comment"));
        let body = &after_open[..end];
        assert!(
            !body.contains("--") && !body.ends_with('-'),
            "{rel} violates XML 1.0 section 2.5 comment syntax: {body:?}"
        );
        rest = &after_open[end + 3..];
    }
}

#[test]
fn forbids_github_actions_directory() {
    let root = repo_root();
    assert!(
        !root.join(".github").exists(),
        ".github directory must not exist in this repository"
    );
    assert!(
        !root.join(".github/workflows").exists(),
        ".github/workflows directory must not exist in this repository"
    );
}

#[test]
fn forbids_hosted_ci_claims_in_readme_and_svgs() {
    let forbidden = [
        "github actions",
        "actions ci",
        "macos-15",
        "ubuntu-24.04",
        "ubuntu btrfs ci",
        "enforces all of these unconditionally",
    ];
    let files = [
        "README.md",
        "assets/cow-architecture.svg",
        "assets/cow-architecture-dark.svg",
    ];
    for rel in files {
        let lower = read_repo_file(rel).to_ascii_lowercase();
        for needle in forbidden {
            assert!(
                !lower.contains(needle),
                "{rel} must not contain hosted CI claim {needle:?}"
            );
        }
    }
}

#[test]
fn svg_plates_match_exec_pipe_cap_constant() {
    let cap_bytes = ExecConfig::default().max_output_bytes;
    assert_eq!(
        cap_bytes, DEFAULT_MAX_OUTPUT_BYTES,
        "ExecConfig::default().max_output_bytes must match DEFAULT_MAX_OUTPUT_BYTES"
    );
    assert_eq!(
        cap_bytes % (1024 * 1024),
        0,
        "ExecConfig::default().max_output_bytes ({cap_bytes}) must be an exact MiB multiple"
    );
    let cap_mib = cap_bytes / (1024 * 1024);
    let expected_label = format!("{cap_mib} MiB/stream pipe cap");

    for rel in svg_paths() {
        let content = read_repo_file(rel);
        assert!(
            content.contains(&expected_label),
            "{rel} must document the current pipe cap {expected_label:?}"
        );
        assert!(
            !content.contains("4 MiB pipe cap"),
            "{rel} must not contain stale \"4 MiB pipe cap\" text"
        );
    }
}

#[test]
fn svg_plates_have_zero_external_fetches_and_valid_font_policy() {
    let forbidden_tokens = [
        "@import",
        "<link",
        "@font-face",
        "woff2",
        "woff",
        "data:font",
        "data:application/font",
        "base64",
        "xlink:href",
        "href=",
    ];

    for rel in svg_paths() {
        let content = read_repo_file(rel);
        assert_valid_xml_comments(rel, &content);
        let lower = content.to_ascii_lowercase();

        assert!(
            !lower.contains("https://"),
            "{rel} must not contain any https:// URLs"
        );
        for (idx, _) in lower.match_indices("http://") {
            let tail = &content[idx..];
            let head = &content[..idx];
            let is_svg_xmlns = (head.ends_with("xmlns=\"")
                && tail.starts_with("http://www.w3.org/2000/svg\""))
                || (head.ends_with("xmlns='") && tail.starts_with("http://www.w3.org/2000/svg'"));
            assert!(
                is_svg_xmlns,
                "{rel} contains disallowed http:// URL near {:?}",
                &tail[..tail.len().min(64)]
            );
        }

        for (idx, _) in lower.match_indices("url(") {
            let after = content[idx + 4..].trim_start();
            let trimmed = after
                .strip_prefix('"')
                .or_else(|| after.strip_prefix('\''))
                .unwrap_or(after);
            assert!(
                trimmed.starts_with('#'),
                "{rel} contains non-local url() reference near {:?}",
                &after[..after.len().min(48)]
            );
        }

        for token in forbidden_tokens {
            assert!(
                !lower.contains(token),
                "{rel} must not contain disallowed external/font token {token:?}"
            );
        }
    }
}

#[test]
fn verify_script_guards_github_dir_and_target_dir() {
    let rel = "scripts/verify.sh";
    let path = repo_root().join(rel);
    assert!(Path::new(&path).is_file(), "{rel} must exist");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&path)
            .unwrap_or_else(|e| panic!("failed to stat {}: {e}", path.display()))
            .permissions()
            .mode();
        assert_ne!(mode & 0o111, 0, "{rel} must be executable (mode={mode:#o})");
    }

    let content = read_repo_file(rel);
    let mut lines = content.lines();
    assert_eq!(
        lines.next(),
        Some("#!/usr/bin/env bash"),
        "{rel} must start with bash shebang"
    );
    assert_eq!(
        lines.next(),
        Some("set -euo pipefail"),
        "{rel} must immediately enable set -euo pipefail"
    );

    let sigpipe_pattern = concat!("| grep", " -q");
    assert!(
        !content.contains(sigpipe_pattern),
        "{rel} must not contain SIGPIPE-prone grep-q pipeline under pipefail"
    );

    for required in [
        ".github",
        "CARGO_TARGET_DIR",
        "--release",
        "--no-fetch",
        "REQUIRE_MSRV",
        "STRICT_VERIFY",
        "VERIFY_BENCH",
    ] {
        assert!(
            content.contains(required),
            "{rel} must include guard/support for {required:?}"
        );
    }
}

#[test]
fn license_and_svg_metadata_align_with_repository_identity() {
    let license = read_repo_file("LICENSE");
    assert!(
        license.contains("Copyright (c) 2026 pb-commits-it"),
        "LICENSE must attribute copyright to pb-commits-it"
    );

    let pkg_ver = env!("CARGO_PKG_VERSION");
    let expected_rev_attr = format!("revision=\"{pkg_ver}\"");
    let expected_rev_header = format!("REV {pkg_ver} · 2026-12-30 · pb-commits-it");

    for rel in svg_paths() {
        let content = read_repo_file(rel);
        let meta_start = content
            .find("<metadata>")
            .unwrap_or_else(|| panic!("{rel} must include a lightweight <metadata> element"));
        let meta_end = content[meta_start..]
            .find("</metadata>")
            .map(|off| meta_start + off)
            .unwrap_or_else(|| panic!("{rel} must close its <metadata> element"));
        let metadata = &content[meta_start..meta_end];
        assert!(
            metadata.contains("MIT"),
            "{rel} must declare MIT license inside <metadata>"
        );
        assert!(
            metadata.contains("pb-commits-it"),
            "{rel} must attribute pb-commits-it inside <metadata>"
        );
        assert!(
            metadata.contains(&expected_rev_attr),
            "{rel} <metadata> must declare {expected_rev_attr:?}"
        );
        assert!(
            content.contains(&expected_rev_header),
            "{rel} title block must align to {expected_rev_header:?}"
        );
        assert!(
            !content.contains("DRAWN P.E.B."),
            "{rel} must not retain outdated DRAWN P.E.B. title block attribution"
        );
    }
}

#[test]
fn strict_top_level_tree_allowlist_when_enabled() {
    if std::env::var("COW_STRICT_TREE").as_deref() != Ok("1") {
        return;
    }
    let root = repo_root();
    let mut observed: Vec<String> = Vec::new();
    for entry in fs::read_dir(&root).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name().to_string_lossy().into_owned();
        // Skip `.git` whether directory (clone) or file (git worktree).
        if name == ".git" {
            continue;
        }
        observed.push(name);
    }
    observed.sort();
    let expected = vec![
        ".gitignore",
        "Cargo.lock",
        "Cargo.toml",
        "LICENSE",
        "README.md",
        "assets",
        "scripts",
        "src",
        "tests",
    ];
    assert_eq!(
        observed, expected,
        "COW_STRICT_TREE=1 top-level tree mismatch"
    );
}
