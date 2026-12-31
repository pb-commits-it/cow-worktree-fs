# `cow-worktree-fs`

Zero-FUSE, zero-daemon Copy-on-Write speculative workspace engine (`cow_worktree_fs` Rust library + `cow-wt` CLI) for running parallel coding agents against a full project tree — including untracked `node_modules/`, `.venv/`, and `target/` caches — without duplicating gigabytes of build artifacts or risking partial workspace corruption.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/cow-architecture-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/cow-architecture.svg">
  <img alt="cow-worktree-fs architecture and measured CoW benchmark telemetry" src="assets/cow-architecture.svg" width="100%">
</picture>

## Why This Exists

`git worktree` isolates tracked source files, not multi-gigabyte untracked dependency and build caches (`target/`, `node_modules/`, `.venv/`). Running 16–32 parallel agent sandboxes either forces cold rebuilds in every worktree or copies tens of gigabytes per batch. FUSE filesystems add daemon lifecycles, mount privileges, and syscall overhead.

`cow-worktree-fs` uses native OS filesystem primitives directly:

| Backend | Filesystem | Mechanism | Isolation Guarantee |
|---|---|---|---|
| `ApfsClonefile` | macOS APFS | Top-level `clonefile(2)` (`CLONE_NOFOLLOW`), skipping `.cow-wt/`, with automatic entry-by-entry `ENOTSUP` fallback when sockets/FIFOs appear | Kernel extent-tree CoW; zero shared-block write bleed *(Linux-mocked; uncompiled/unmeasured on Linux hosts)* |
| `LinuxFiclone` | Linux Btrfs / XFS / bcachefs | Held-fd directory walk + `ioctl(dst_fd, FICLONE, src_fd)` + `futimens` mtime sync | Kernel reflink CoW; zero shared-block write bleed |
| `HardlinkCow` | Linux ext4 / tmpfs fallback | Immutable `.cow-wt/base/` (`(mode & 0o555) | 0o400`) + read-only hardlink farms (`0755` dirs) | Accidental `O_WRONLY` fails with `EACCES`; rogue `chmod u+w` + in-place writes caught via per-fork/per-checkpoint watermarks and `retired_base_inodes` |

## What's New in `v0.2.0`

- **Held-FD confinement & deadlock-free `PoolLock` discipline:** Crate-level `#![deny(unsafe_code)]` with scoped FFI in five modules (`sys`, `confinement`, `backend::apfs`, `backend::ficlone`, `runner::parallel`), `unsafe_op_in_unsafe_fn = "deny"`, `clippy::undocumented_unsafe_blocks = "deny"`, `errno = 0`-disciplined `readdir`, `readlinkat` truncation rejection, memoized step-budgeted symlink chain resolution (`MAX_SYMLINK_STEPS = 4096`, `MAX_SCAN_SYMLINK_STEPS = 65_536`), `PoolLock` `LOCK_EX`/`LOCK_SH` with per-thread `(st_dev, st_ino)` re-entrancy detection (`CowError::LockReentrant`), and confused-deputy `ExternalHardlinkPolicy` (`Reject | Warn | Allow`) scoped to non-ephemera merge/checkpoint/export paths.
- **Dir→NonDir 5-phase atomic merge parity & multi-workspace wave planner:** Replaces directories with files or symlinks cleanly via an invertible 5-phase WAL (`pre_mkdir_deletes` → `dirs_to_create` → `delete_ops` → `dirs_to_delete ∪ pre_upsert_dir_removals` with recorded original directory modes → `upsert_ops` using `renameat2(RENAME_NOREPLACE)` for new/flipped paths), full legacy `v0.1` `Applying` journal rollback compatibility, commutative `cow-wt plan` conflict matrix across `11` `ConflictKind`s (`#[non_exhaustive]`) with sound Wave 1 `clean_subset` / informational Waves 2+ and `--expect-plan <blake3>` anti-TOCTOU pinning.
- **Stackable checkpoints, sound per-fork watermarks & `ForkBusy` leases:** Per-fork stackable checkpoints (`MAX_CHECKPOINTS_PER_FORK = 64`) with content-addressed `objects/<blake3>` deduplication (`0400`), bottom-up `fsync` durability, Linux `renameat2(RENAME_EXCHANGE)` swap with 2-step fallback, exhaustive `Staging`/`Swapping`/`Committed` crash recovery checked before merge journals, fail-closed orphan GC, per-fork/per-checkpoint ctime watermarks + `retired_base_inodes` (eliminating post-merge stealth-tamper masking), and per-fork `flock` leases (`ForkBusy`, exit `4`, with shared-lease self-checkpointing during `cow-wt exec`).
- **Per-workspace quotas & PID-reuse-safe `exec` reaping:** `WorkspaceQuota` across `max_total_bytes`, `max_allocated_bytes` (sparse-file-aware `st_blocks * 512`), `max_delta_bytes`, `max_tmp_bytes` (separate `$TMPDIR` budget), `max_checkpoint_bytes`, `max_files`, and `max_inodes`; adaptive unlocked polling (`max(50ms, 4 * walk_ms).min(2000ms)`); `waitid(P_PID, pid, WEXITED | WNOWAIT | WNOHANG)` → `killpg` BEFORE reaping (zero PID-reuse signal race); `O_NONBLOCK` + `poll` stdout/stderr readers with a `200 ms` post-kill drain deadline (`pipe_drain_timed_out`); and Linux `PR_SET_CHILD_SUBREAPER` + `/proc/self/task/*/children` orphan reaping strictly in the `cow-wt exec` CLI binary.
- **Canonical JSON diff, 14-rule SARIF v2.1.0 & single-fd verified patch bundles:** Host-independent `CanonicalDiffReport` with git-style normalized modes (`100644`/`100755`/`120000`/`040000`), `COW001..COW014` SARIF v2.1.0 export with `ruleIndex`, `%SRCROOT%` RFC 3986 percent-encoded URIs and `cow-wt/blake3/v1` fingerprints, and DoS-bounded `BundleLimits` + single-fd parse-once `VerifiedPatchBundle` apply (`--expect-blake3`, optional keyed BLAKE3 MAC, `--strict-base`, and `out_dir` refusal under workspace root).

## Security, Confinement & Operational Boundaries

### Filesystem Call-Site Confinement Inventory

| Call Site | Confinement Mode |
|---|---|
| `ForkHandle::write_cow` | Held `open_fork_root_fd` (`O_NOFOLLOW` beneath `forks/`) → `mkdir_p_beneath_fd` → `openat(O_CREAT\|O_EXCL\|O_NOFOLLOW)` → `renameat` |
| `Manifest::scan` (`collect_entries_fd`) | Held `open_dir_root_nofollow` → `read_dir_fd_entries` (`errno=0` before each `readdir`, closed `DIR*`) → `fstatat(AT_SYMLINK_NOFOLLOW)` → `openat(O_DIRECTORY\|O_NOFOLLOW)` / `readlinkat_fd` |
| `tx::stage` & `tx::verify_root` | Held `root_fd` / `fork_fd` / `bundle_fd` → `open_beneath_fd` (`openat2 RESOLVE_BENEATH\|NO_SYMLINKS` + stepwise fallback) + `fstatat_nofollow_fd` + streaming BLAKE3 |
| `tx::journal` (`apply_record`, `rollback_journal`, `sync_touched_parents`, `recover_pending_transactions`) | Held `root_fd`, `stage_fd`, `backup_fd`, `tx_root_fd` → `mkdir_p_beneath_fd`, `fstatat_nofollow_fd`, `renameat_fd` / `renameat_noreplace_fd`, `unlinkat_fd`, `sync_dir_fd` |
| `pool::sync_base_after_commit` | Held `root_fd` + `base_fd` → `copy_regular_beneath_verified` (verifies `actual_blake3 == planned_blake3`; returns `PostCommitBaseSyncFailed` leaving `Committed` journal for rebuild on next open) |
| `backend::{hardlink,ficlone,apfs}` & `remove_tree_safe` | Held dir fds (`read_dir_fd_entries`, `fstatat_nofollow_fd`, `linkat_beneath_fd`, `fchmod_dir_fd`); macOS native `clonefile(2)` mocked on Linux |
| `checkpoint.rs`, `quota.rs`, `export.rs` | Built natively on held-fd primitives (`open_dir_root_nofollow`, `open_fork_root_fd`, `open_file_create_new_beneath_fd`, `mkdir_at_fd`, `renameat2_exchange`, `StageSource::BundleFd`) |
| `.cow-wt/` metadata I/O (`write_json_atomic`, `read_json`, `persist_journal`, `persist_rollback_journal`, `probe_fs_ctime_ns`, `create_dir_0700`, `pool.lock`, `leases/*.lock`, `retired/<dev>-<ino>`, `tmp/<fork>`) | Internal `0700`-restricted `.cow-wt/` metadata directory beneath canonicalized workspace root; `persist_journal` / `persist_rollback_journal` use held `tx_fd` + `O_CREAT\|O_EXCL\|O_NOFOLLOW` + `renameat` + `sync_dir_fd`; `write_json_atomic` writes `0600` sibling temp + `sync_all` + `rename` + `sync_dir_path`; `retired/<dev>-<ino>` pins retired base inodes via `linkat` until unreferenced so ext4 cannot recycle their inode numbers; `pool.lock` / `leases/*.lock` use validated labels and `flock(2)`; `tmp/<fork>` uses validated fork labels with `0700` perms |

### Honest Threat-Model & Residual-Boundary Notes

- **Not a same-UID OS sandbox:** `cow-wt` executes under the invoking user's UID and does not replace a container, PID namespace, or seccomp sandbox for hostile untrusted code. Same-UID processes can write directly to `/tmp`, `$HOME`, or `.cow-wt/`.
- **External-hardlink confused-deputy hygiene:** A fork file is classified as an external hardlink **only** if its inode is not a known birth-base inode (live or retired) **and** `st_nlink` exceeds its in-fork link count. Intra-fork hardlinks (`ln a b`) and ephemera cache stores (`node_modules/**`, `.venv/**`, `target/**`) are permitted under default `ExternalHardlinkPolicy::Reject`; non-ephemera external links (e.g. smuggling `.cow-wt/state.json` or an outside file into `src/`) are blocked at merge, plan, checkpoint, and export.
- **Residual HardlinkCow watermark race & tamper recovery:** Link-mutating operations verify all live `.cow-wt/base/` inodes and all active `retired_base_inodes` under `LOCK_EX` before advancing watermarks; a concurrent same-UID tamper occurring strictly between an inode's check and the post-operation ctime probe could fall at or below the new watermark. If a shared hardlink inode is tampered, normal operations (including `discard`) fail closed; use `cow-wt discard --force <tainted-fork>...` to remove the tainted fork(s) without advancing watermarks over unverified inodes.
- **Quota polling overshoot, `max_allocated_bytes`, & `exec` subreaper/lease scope:** Live quota monitoring runs lock-free at `max(50ms, 4 * last_walk_ms).min(2000ms)` (capping walk overhead to `<= 20%` of one core per active fork); live overshoot is bounded by `write_rate * (interval + walk_duration)`, backed by fail-closed checks on `write_cow` (O(1) bypass when unbounded), `checkpoint create`, `plan`, and `merge`. On `HardlinkCow`, `max_allocated_bytes` counts `st_blocks * 512` across unique inodes reachable from the fork (including shared read-only base hardlinks), so pair it with `max_delta_bytes` to bound fork-local CoW divergence. Per-fork `flock` busy leases (`leases/*.lock`) are held by the `cow-wt exec` process only: if `cow-wt exec` itself is killed (`SIGKILL`) before its child processes exit, the kernel releases the lease and surviving child processes could still write into a fork replaced by `rollback` or `discard`. On Linux, the `cow-wt exec` CLI sets `PR_SET_CHILD_SUBREAPER` and kills/reaps remaining reparented direct children per round before exit (note: this also terminates intentional background daemons such as `sccache` or test servers spawned by the command). Library callers (`run_parallel_exec`) and non-Linux hosts rely on process groups + bounded `200 ms` non-blocking pipe drain (`pipe_drain_timed_out`) and require a PID namespace or delegated cgroup v2 (`cgroup.kill`) to kill hostile same-UID `setsid(2)` descendants.
- **Patch bundle 3-way base-drift checks, integrity & authenticity:** Every exported patch op records its birth-base pre-image (`base_kind` + `base_blake3`, or absent for adds). By default, `cow-wt bundle apply` enforces 3-way conflict detection against the target pool's current base, applying cleanly across disjoint base changes and refusing with exit `2` (`ModifyModify`, `ModifyDelete`, `AddAddDivergent`, or D/F conflicts) whenever a touched path drifted incompatibly; pass `--strict-base` to require exact whole-tree `base_merkle_root` equality (exit `1` on any base change). Unpinned `receipt.json` proves tamper-evident **integrity**, not origin **authenticity** — pin `bundle_blake3` over a trusted channel with `--expect-blake3 <hex>`, or use shared-key `export_patch_bundle_keyed` / `verify_patch_bundle_keyed`.
- **Pool downgrade (`v0.2.0` `format_version = 2` → `v0.1.0`):** `v0.2.0` upgrades `v0.1.0` `.cow-wt/` pools smoothly on open (reconstructing `retired_base_inodes` and replaying any legacy `v0.1` `Applying` journals). Before reopening a `v0.2.0` pool with a `v0.1.0` binary, run `cow-wt discard --all` and remove `.cow-wt/` so `v0.1.0` re-initializes cleanly.

## Unified CLI Exit-Code Table

| Exit Code | Meaning | Subcommands |
|---:|---|---|
| `0` | Success / clean (also `--help` and `--version`) | All |
| `1` | Runtime / I/O / confinement / backend / digest-mismatch error; non-zero child exit or timeout (`timed_out: true`, `exit_code: 124` in `--json`) | All (`exec` on non-zero/timeout) |
| `2` | Structured merge/plan conflict or `HardlinkInPlaceViolation` | `diff`, `plan`, `merge`, `bundle apply`, `checkpoint`, `export`, `discard` |
| `3` | Workspace quota exceeded (`QuotaExceeded`) | `quota show`, `exec`, `merge`, `checkpoint create`, `export` |
| `4` | Fork busy with active `exec` lease (`ForkBusy`, override with `--force`) | `checkpoint rollback/drop`, `discard` |
| `64` (`EX_USAGE`) | CLI argument / flag parse error (never collides with exit `2` conflicts) | All |

## Quickstart (`cow-wt` CLI)

```bash
# Build release binary (Rust 1.85+)
cargo build --release --locked

# 1. Initialize workspace pool with default quotas and ephemera globs
cow-wt init --ephemera-glob "target/**,node_modules/**,.venv/**" --max-delta-bytes 268435456

# 2. Fork 16 isolated workspaces in parallel
cow-wt fork --count 16 --prefix agent --json

# 3. Execute parallel agent commands with isolated TMPDIR, leases & live quota monitoring
cow-wt exec --forks agent-0..agent-15 --parallel 8 --timeout-secs 60 -- \
  sh -c 'mkdir -p src && echo "$COW_FORK_ID" > "src/${COW_FORK_ID}.txt"'

# 4. Create stackable checkpoints and inspect canonical JSON / SARIF diffs & quotas
cow-wt checkpoint create agent-0 before-refactor --json
cow-wt diff agent-0 --format canonical-json
cow-wt diff agent-0 --format sarif
cow-wt quota show agent-0 --json

# 5. Compute commutative wave plan and atomically merge planned forks with anti-TOCTOU digest pinning
PLAN_DIGEST="$(cow-wt plan agent-0 agent-1 --json | jq -r '.report_blake3')"
cow-wt merge --expect-plan "${PLAN_DIGEST}" agent-0 agent-1 --json

# 6. Export, verify, and apply a self-contained patch bundle across pools
cow-wt export agent-2 --out /tmp/agent-2-bundle --json
cow-wt bundle verify /tmp/agent-2-bundle --json
cow-wt discard --all
```

## Rust Library API

```rust
use cow_worktree_fs::{ForkId, PoolConfig, WorkspacePool, WorkspaceQuota};
use std::path::Path;

let cfg = PoolConfig::default().with_default_quota(WorkspaceQuota {
    max_delta_bytes: Some(64 * 1024 * 1024),
    ..WorkspaceQuota::default()
});
let pool = WorkspacePool::open_or_init(Path::new("."), cfg)?;
let fork_a = pool.fork("agent-a")?;
let fork_b = pool.fork("agent-b")?;

fork_a.write_cow("src/a.rs", b"pub fn a() -> u32 { 1 }\n")?;
pool.checkpoint_create(&ForkId("agent-a".into()), "step-1")?;
fork_b.write_cow("src/b.rs", b"pub fn b() -> u32 { 2 }\n")?;

let report = pool.plan_merge(&[ForkId("agent-a".into()), ForkId("agent-b".into())], false)?;
let receipt = pool.merge_atomic_with_plan_digest(
    &report.clean_subset,
    Some(&report.report_blake3),
    false,
    cow_worktree_fs::FaultMode::None,
)?;
assert_eq!(receipt.files_upserted, 2);

pool.discard_batch(&[ForkId("agent-a".into()), ForkId("agent-b".into())])?;
```

## Measured Benchmarks (CPU Only · `v0.2.0`)

Measured on Linux `7.0.0-42-generic` `x86_64`, `AMD Ryzen 7 9700X 8-Core Processor`, `rustc 1.100.1` (`--release --locked`), `HardlinkCow` strategy. Multi-run rows report median with `[min, max]` range in parentheses.

| Workload / Backend | `init_ms` | `fork_total_ms` (`p50` / `p95`) | Disk Delta (32x Naive) | Warm Diff (`1 edit`) | `checkpoint` Create / Rollback | `quota` / `plan` | `export` / `verify` | `merge_ms` / `discard_ms` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `ext4` · 4,000 files · 256 MiB · 32 forks (`n=5`) | `2,400.83` (`1,084.00–6,687.56`) | `1,280.01` (`810.27–2,144.90`; `393.59` / `637.53`) | `6.63 MiB` vs `8,220.52 MiB` (`99.92%` saved) | `86.80` (`131.87`; `100.0%` hit) | `2,293.34` / `1,980.08` | `47.79` / `287.62` | `647.45` / `0.37` | `1,850.60` / `1,117.21` |
| `tmpfs` (`/dev/shm`) · 4,000 files · 256 MiB · 32 forks (`n=1`) | `141.11` | `44.08` (`8.74` / `18.90`) | `0.008 MiB` (`8 KiB`) vs `8,220.52 MiB` (`99.9999%` saved) | `25.32` (`27.20`; `100.0%` hit) | `82.97` / `95.77` | `12.07` / `122.21` | `51.89` / `0.21` | `75.10` / `47.35` |
| `ext4` · 10,000 files · 512 MiB · 32 forks (`n=3`) | `5,395.10` (`1,891.07–29,929.99`) | `2,037.73` (`1,889.22–3,136.25`; `842.03` / `1,126.53`) | `14.63 MiB` vs `16,455.31 MiB` (`99.91%` saved) | `86.21` (`225.89`; `100.0%` hit) | `2,183.64` / `3,355.10` | `72.52` / `634.33` | `586.49` / `0.89` | `2,487.78` / `1,440.62` |
| macOS APFS `clonefile(2)` | `[not measured on ext4 host]` | `[not measured on ext4 host]` | `[not measured on ext4 host]` | `[not measured on ext4 host]` | `[not measured on ext4 host]` | `[not measured on ext4 host]` | `[not measured on ext4 host]` | `[not measured on ext4 host]` |
| Linux Btrfs / XFS `ioctl(FICLONE)` | `[not measured on ext4 host]` | `[not measured on ext4 host]` | `[not measured on ext4 host]` | `[not measured on ext4 host]` | `[not measured on ext4 host]` | `[not measured on ext4 host]` | `[not measured on ext4 host]` | `[not measured on ext4 host]` |

Observed `ext4` multi-run `[min, max]` tails for `v0.2.0` operations (reflecting durable journal and bottom-up directory `fsync` under shared NVMe writeback load):
- `4,000` files / `256 MiB` (`n=5`): `diff_untouched_ms` `[61.29, 218.83]`, `diff_1_edit_ms` `[38.37, 209.75]`, `checkpoint_create_ms` `[957.94, 3,052.19]`, `checkpoint_rollback_ms` `[1,250.70, 3,064.84]`, `quota_check_ms` `[33.26, 49.52]`, `plan_ms` `[194.04, 775.81]`, `export_bundle_ms` `[287.52, 932.20]`, `verify_bundle_ms` `[0.32, 38.09]`, `merge_ms` `[893.61, 14,130.66]`, `discard_ms` `[459.42, 1,427.60]`.
- `10,000` files / `512 MiB` (`n=3`): `diff_untouched_ms` `[42.65, 134.88]`, `diff_1_edit_ms` `[164.10, 431.20]`, `checkpoint_create_ms` `[1,715.00, 89,584.67]`, `checkpoint_rollback_ms` `[2,858.65, 3,526.71]`, `quota_check_ms` `[30.34, 79.53]`, `plan_ms` `[253.32, 778.97]`, `export_bundle_ms` `[494.69, 765.73]`, `verify_bundle_ms` `[0.29, 14.15]`, `merge_ms` `[1,847.19, 35,819.20]`, `discard_ms` `[1,276.91, 1,610.51]`.

Reproduce locally:

```bash
cargo run --release --locked -- bench --files 4000 --cache-mb 256 --forks 32 --json
cargo run --release --locked -- bench --files 10000 --cache-mb 512 --forks 32 --json
```

## Verification

```bash
./scripts/verify.sh
# Strict full-gate run (MSRV 1.85.0 + smoke benchmark + strict top-level tree check):
COW_STRICT_TREE=1 REQUIRE_MSRV=1 VERIFY_BENCH=1 ./scripts/verify.sh
```

Runs `rustfmt`, `clippy --workspace --all-targets --locked -- -D warnings`, and the full unit, integration, `proptest`, and doc-test suites (`adversarial_containment`, `backend_clone_parity`, `checkpoints_rollback`, `cli_parallel_agents`, `confinement_security`, `export_sarif_bundles`, `merge3_proptest`, `merge_planner`, `repo_hygiene`, `workspace_quotas`) in both debug and `--release` modes on the active `stable` toolchain, defaulting `CARGO_TARGET_DIR` to an out-of-tree temp path so the working tree stays clean. Also runs MSRV `1.85.0` when installed via `rustup` (fail-closed with `REQUIRE_MSRV=1`), propagates `--offline` when `CARGO_NET_OFFLINE=true`/`1`, optionally runs an auto-cleaned release smoke benchmark with `VERIFY_BENCH=1`, and runs local `gitleaks`, `cargo-audit`, and `cargo-deny` when present (fail-closed with `STRICT_VERIFY=1`).

Backend test coverage is platform-conditional: on Linux `ext4`/`tmpfs`, `HardlinkCow` runs live end-to-end while `LinuxFiclone` (`src/backend/ficlone.rs`) and `ApfsClonefile` (`src/backend/apfs.rs`) orchestration and fallback paths are verified via deterministic mock unit tests. Live kernel `ioctl(FICLONE)` parity tests (`tests/backend_clone_parity.rs`) run when `COW_TEST_REFLINK_DIR` points to a local Btrfs, XFS, or bcachefs mount, and native macOS APFS `clonefile(2)` compilation and parity tests require a macOS APFS host (uncompiled/unmeasured on Linux hosts).

## License

MIT — see [`LICENSE`](LICENSE).
