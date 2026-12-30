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
| `ApfsClonefile` | macOS APFS | Top-level `clonefile(2)` (`CLONE_NOFOLLOW`), skipping `.cow-wt/`, with automatic entry-by-entry `ENOTSUP` fallback when sockets/FIFOs appear | Kernel extent-tree CoW; zero shared-block write bleed |
| `LinuxFiclone` | Linux Btrfs / XFS / bcachefs | Directory walk + `ioctl(dst_fd, FICLONE, src_fd)` + `futimens` mtime sync | Kernel reflink CoW; zero shared-block write bleed |
| `HardlinkCow` | Linux ext4 / tmpfs fallback | Immutable `.cow-wt/base/` (`0444`/`0555`) + read-only hardlink farms (`0755` dirs) | Accidental `O_WRONLY` fails with `EACCES`; rogue `chmod u+w` + in-place writes caught as `HardlinkInPlaceViolation` |

## Security & Data-Integrity Guarantees

- **Kernel-enforced I/O confinement:** Tool reads, staging, and merge `renameat` writes use Linux `openat2(..., RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` with `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` (and component-wise `openat(..., O_NOFOLLOW | O_DIRECTORY)` on macOS and seccomp-filtered environments), protecting `cow-wt` against directory-swap TOCTOU races and blocking FIFO hangs. Note: `cow-wt` runs under the invoking user's UID and does not replace an OS container or seccomp sandbox for untrusted code; `cow-wt exec` isolates `TMPDIR`/`COW_*`, optionally clears inherited env via `--clean-env`, caps captured `stdout`/`stderr` at `1 MiB` per stream, and reaps child process groups (`process_group(0)` + `killpg`) on exit or `--timeout-secs`.
- **Multi-hop symlink & special-file defense:** Relative symlinks are stored verbatim and resolved across multi-hop chains (up to 40 hops) in both manifests and projected post-merge trees, rejecting chained escapes (e.g. `q -> .` + `p -> q/..`), cycles, `.cow-wt/` targets, absolute symlinks, FIFOs, Unix sockets, and device nodes.
- **Permission preservation & base-inode integrity:** `.cow-wt/` metadata stores are created `0700`; read-only hardlink base snapshots strip only write bits (`mode & 0o555`) so private `0600` files stay owner-only (`0400`) rather than becoming world-readable; merge staging preserves original permission bits; and `.cow-wt/base/` inodes are verified before watermark advances so `chmod u+w` + in-place writes are detected even across subsequent pool operations.
- **Racy-`mtime` sound stat-caching:** Untouched files skip `BLAKE3` re-hashing only when `mtime_ns` is strictly below `fork_start - 20 ms` (covering Linux `CLOCK_REALTIME_COARSE`) and `ctime_ns` does not exceed the strictly separated fork-completion watermark.
- **Per-fork birth bases, live-root drift checks & atomic `renameat` rollback:** Each fork diffs against the content-addressed birth base manifest it was cloned from (so sequential merges never revert earlier merges and overlapping merges conflict cleanly); `merge_atomic` verifies live workspace targets match the current base before touching disk, detects `ModifyModify`, `ModifyDelete`, `AddAddDivergent`, `HardlinkInPlaceViolation`, and File-vs-Directory collisions upfront, stages `BLAKE3`-verified files with `fsync`, keeps `Committed` journals until base sync completes, validates all recovered journal paths, and rolls back idempotently via fd-relative `renameat` on failure or crash recovery.

## Quickstart (`cow-wt` CLI)

```bash
# Build release binary (Rust 1.85+)
cargo build --release --locked

# 1. Initialize workspace pool (excludes build caches on diff/merge by default)
cow-wt init --ephemera-glob "target/**,node_modules/**,.venv/**"

# 2. Fork 16 isolated workspaces in parallel
cow-wt fork --count 16 --prefix agent --json

# 3. Execute parallel agent commands with isolated TMPDIR & COW_FORK_ID
cow-wt exec --forks agent-0..agent-15 --parallel 8 -- sh -c 'echo "$COW_FORK_ID" > "src/${COW_FORK_ID}.txt"'

# 4. Inspect stat-cached BLAKE3 diff & preview merge
cow-wt diff agent-0 --json
cow-wt merge agent-0 agent-1 --dry-run --json

# 5. Atomically commit non-conflicting forks & tear down
cow-wt merge agent-0 agent-1 --json
cow-wt discard --all
```

## Rust Library API

```rust
use cow_worktree_fs::{ForkId, PoolConfig, WorkspacePool};
use std::path::Path;

let pool = WorkspacePool::open_or_init(Path::new("."), PoolConfig::default())?;
let fork_a = pool.fork("agent-a")?;
let fork_b = pool.fork("agent-b")?;

fork_a.write_cow("src/a.rs", b"pub fn a() -> u32 { 1 }\n")?;
fork_b.write_cow("src/b.rs", b"pub fn b() -> u32 { 2 }\n")?;

let diff_a = pool.diff(ForkId("agent-a".into()))?;
assert_eq!(diff_a.added.len(), 1);

let receipt = pool.merge_atomic(&[ForkId("agent-a".into()), ForkId("agent-b".into())])?;
assert_eq!(receipt.files_upserted, 2);

pool.discard(ForkId("agent-a".into()))?;
pool.discard(ForkId("agent-b".into()))?;
```

## Measured Benchmarks (CPU Only)

Recorded on Linux 7.0 x86_64 (`AMD Ryzen 7 9700X`, NVMe `ext4` + RAM-backed `/dev/shm` `tmpfs`, `rustc 1.100.1`, `--release`, non-zero deterministic cache payloads):

| Workload | Host Filesystem & Backend | Runs (*n*) | 32/16-Fork Wall Clock (median / range) | Unique Block Delta vs Naive Copy | Space Saved | Warm Diff (`100%` cache hit) | Atomic Merge | Parallel Discard |
|---|---|---:|---|---|---|---|---|---|
| `2,000` files · `64 MiB` · `16` forks | Linux `ext4` · `HardlinkCow` | 1 | `162.1 ms` | `3.31 MiB` vs `1,031 MiB` | `99.68%` | `54.3 ms` | `94.5 ms` | `116.8 ms` |
| `4,000` files · `256 MiB` · `32` forks | Linux `ext4` · `HardlinkCow` | 5 | `485.0 ms` (`414.4–586.4 ms`) | `6.63 MiB` vs `8,220 MiB` | `99.92%` | `189.1 ms` | `302.9 ms` | `409.7 ms` |
| `4,000` files · `256 MiB` · `32` forks | Linux `tmpfs` · `HardlinkCow` | 1 | `209.5 ms` | `4 KiB` vs `8,220 MiB` | `99.99995%` | `109.6 ms` | `268.3 ms` | `186.7 ms` |
| `10,000` files · `512 MiB` · `32` forks | Linux `ext4` · `HardlinkCow` | 3 | `1,616.3 ms` (`1,593.4–1,894.8 ms`) | `14.63 MiB` vs `16,455 MiB` | `99.91%` | `477.4 ms` | `739.1 ms` | `1,204.2 ms` |
| `4,000` files · `256 MiB` · `32` forks | macOS APFS · `ApfsClonefile` | — | `[not measured on ext4 host]` | `[not measured on ext4 host]` | — | — | — | — |
| `4,000` files · `256 MiB` · `32` forks | Linux Btrfs · `LinuxFiclone` | — | `[not measured on ext4 host]` | `[not measured on ext4 host]` | — | — | — | — |

Reproduce locally:

```bash
cargo run --release --locked -- bench --files 4000 --cache-mb 256 --forks 32 --json
cargo run --release --locked -- bench --files 10000 --cache-mb 512 --forks 32 --json
```

## Verification

```bash
./scripts/verify.sh
```

Runs `rustfmt`, `clippy --workspace --all-targets --locked -- -D warnings`, and the full unit, integration, and `proptest` suites (`backend_clone_parity`, `confinement_security`, `merge3_proptest`, `cli_parallel_agents`, `repo_hygiene`) in both debug and `--release` modes on the active `stable` toolchain, defaulting `CARGO_TARGET_DIR` to an out-of-tree temp path so the working tree stays clean. Also runs MSRV `1.85.0` when installed via `rustup` (fail-closed with `REQUIRE_MSRV=1`), plus local `gitleaks` and `cargo-audit` when present on `PATH` or `.toolchain/bin` (fail-closed with `STRICT_VERIFY=1`; offline runs with `CARGO_NET_OFFLINE=true` or `CARGO_AUDIT_NO_FETCH=1` pass `--no-fetch` to `cargo-audit` against a local RustSec advisory DB, optionally pointed to by `CARGO_AUDIT_DB`).

Backend test coverage is platform-conditional: on Linux `ext4`/`tmpfs`, `HardlinkCow` runs live end-to-end while `LinuxFiclone` (`src/backend/ficlone.rs`) and `ApfsClonefile` (`src/backend/apfs.rs`) orchestration and fallback paths are verified via deterministic mock unit tests. Live kernel `ioctl(FICLONE)` parity tests (`tests/backend_clone_parity.rs`) run when `COW_TEST_REFLINK_DIR` points to a local Btrfs, XFS, or bcachefs mount, and live APFS `clonefile(2)` parity tests run natively on macOS APFS hosts.

## License

MIT — see [`LICENSE`](LICENSE).
