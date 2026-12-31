#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd -P)"
cd "${REPO_ROOT}"

if [ -e .github ]; then
  echo "ERROR: .github directory is forbidden in this repository." >&2
  exit 1
fi

if [ -z "${CARGO_TARGET_DIR+x}" ]; then
  tmp_base="${TMPDIR:-/tmp}"
  tmp_base="${tmp_base%/}"
  CARGO_TARGET_DIR="${tmp_base:-/tmp}/cow-worktree-fs-target-$(id -u)"
fi

case "${CARGO_TARGET_DIR}" in
  ""|"/"|"."|"./")
    echo "ERROR: unsafe CARGO_TARGET_DIR='${CARGO_TARGET_DIR}'" >&2
    exit 1
    ;;
esac

normalized_target="${CARGO_TARGET_DIR}"
while [ "${normalized_target%/}" != "${normalized_target}" ]; do
  normalized_target="${normalized_target%/}"
done
if [ -z "${normalized_target}" ]; then
  echo "ERROR: unsafe CARGO_TARGET_DIR='${CARGO_TARGET_DIR}'" >&2
  exit 1
fi

resolved_target="${normalized_target}"
if [ -d "${normalized_target}" ]; then
  resolved_target="$(cd "${normalized_target}" && pwd -P)"
fi

home_clean="${HOME:-}"
while [ -n "${home_clean}" ] && [ "${home_clean%/}" != "${home_clean}" ]; do
  home_clean="${home_clean%/}"
done
if [ "${normalized_target}" = "${REPO_ROOT}" ] \
  || [ "${resolved_target}" = "${REPO_ROOT}" ] \
  || { [ -n "${home_clean}" ] && { [ "${normalized_target}" = "${home_clean}" ] || [ "${resolved_target}" = "${home_clean}" ]; }; } \
  || [ "${resolved_target}" = "/" ]; then
  echo "ERROR: unsafe CARGO_TARGET_DIR='${CARGO_TARGET_DIR}'" >&2
  exit 1
fi

export CARGO_TARGET_DIR
export PATH="$HOME/.cargo/bin:$PWD/.toolchain/bin:$PATH"

OFFLINE_FLAGS=()
if [ "${CARGO_NET_OFFLINE:-false}" = "true" ] || [ "${CARGO_NET_OFFLINE:-false}" = "1" ]; then
  OFFLINE_FLAGS+=(--offline)
fi

run_toolchain() {
  local tc="$1"
  echo "=== verifying with Rust toolchain: ${tc} ==="
  cargo "+${tc}" fmt --all -- --check
  cargo "+${tc}" clippy --workspace --all-targets --locked ${OFFLINE_FLAGS[@]+"${OFFLINE_FLAGS[@]}"} -- -D warnings
  cargo "+${tc}" test --workspace --all-targets --locked ${OFFLINE_FLAGS[@]+"${OFFLINE_FLAGS[@]}"}
}

has_msrv=0
if command -v rustup >/dev/null 2>&1; then
  toolchains="$(rustup toolchain list 2>/dev/null || true)"
  case $'\n'"${toolchains}"$'\n' in
    *$'\n'1.85.0*)
      has_msrv=1
      ;;
  esac
fi

if [ "${has_msrv}" -eq 1 ]; then
  run_toolchain "1.85.0"
elif [ "${REQUIRE_MSRV:-0}" = "1" ]; then
  echo "ERROR: REQUIRE_MSRV=1 is set, but Rust 1.85.0 toolchain is not installed." >&2
  exit 1
fi

echo "=== verifying with default stable toolchain ==="
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked ${OFFLINE_FLAGS[@]+"${OFFLINE_FLAGS[@]}"} -- -D warnings
cargo test --workspace --all-targets --locked ${OFFLINE_FLAGS[@]+"${OFFLINE_FLAGS[@]}"}
cargo test --workspace --all-targets --locked ${OFFLINE_FLAGS[@]+"${OFFLINE_FLAGS[@]}"} --release
cargo test --doc --locked ${OFFLINE_FLAGS[@]+"${OFFLINE_FLAGS[@]}"}

if [ "${VERIFY_BENCH:-0}" = "1" ]; then
  echo "=== running smoke benchmark (VERIFY_BENCH=1) ==="
  BENCH_TMP="$(mktemp -d "${TMPDIR:-/tmp}/cow-wt-verify-bench.XXXXXX")"
  cleanup_bench() {
    rm -rf "${BENCH_TMP}"
  }
  trap cleanup_bench EXIT
  BENCH_JSON="${BENCH_TMP}/bench.json"
  cargo run --release --locked ${OFFLINE_FLAGS[@]+"${OFFLINE_FLAGS[@]}"} -- \
    --root "${BENCH_TMP}" bench --files 120 --cache-mb 4 --forks 4 --json > "${BENCH_JSON}"
  python3 -I -B - "${BENCH_JSON}" <<'PY'
import json, math, pathlib, sys

data = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
if data.get("files") != 120 or data.get("forks") != 4:
    raise SystemExit(f"FAIL: unexpected bench counts: files={data.get('files')} forks={data.get('forks')}")
savings = data.get("space_savings_pct")
if not isinstance(savings, (int, float)) or not math.isfinite(savings) or savings <= 50.0:
    raise SystemExit(f"FAIL: unexpected space_savings_pct={savings!r}")
for key in (
    "init_ms",
    "fork_total_ms",
    "diff_untouched_ms",
    "diff_1_edit_ms",
    "checkpoint_create_ms",
    "checkpoint_rollback_ms",
    "plan_ms",
    "quota_check_ms",
    "export_bundle_ms",
    "verify_bundle_ms",
    "merge_ms",
    "discard_ms",
):
    val = data.get(key)
    if not isinstance(val, (int, float)) or not math.isfinite(val) or val < 0.0:
        raise SystemExit(f"FAIL: invalid bench metric {key}={val!r}")
PY
  rm -rf "${BENCH_TMP}"
  trap - EXIT
fi

if command -v gitleaks >/dev/null 2>&1; then
  echo "=== running gitleaks ==="
  gitleaks dir --redact --exit-code 1 --no-banner .
  if [ -e .git ] && git rev-parse --is-inside-work-tree >/dev/null 2>&1 && git rev-parse --verify HEAD >/dev/null 2>&1; then
    gitleaks git --redact --exit-code 1 --no-banner .
  fi
elif [ "${STRICT_VERIFY:-0}" = "1" ]; then
  echo "ERROR: STRICT_VERIFY=1 is set, but gitleaks is not installed on PATH." >&2
  exit 1
fi

if [ "${SKIP_CARGO_AUDIT:-0}" != "1" ]; then
  if command -v cargo-audit >/dev/null 2>&1; then
    echo "=== running cargo-audit ==="
    audit_args=(audit)
    if [ "${CARGO_NET_OFFLINE:-false}" = "true" ] \
      || [ "${CARGO_NET_OFFLINE:-false}" = "1" ] \
      || [ "${CARGO_AUDIT_NO_FETCH:-0}" = "1" ]; then
      audit_args+=(--no-fetch)
    fi
    if [ -n "${CARGO_AUDIT_DB:-}" ]; then
      audit_args+=(--db "${CARGO_AUDIT_DB}")
    fi
    cargo-audit "${audit_args[@]}"
  elif [ "${STRICT_VERIFY:-0}" = "1" ]; then
    echo "ERROR: STRICT_VERIFY=1 is set, but cargo-audit is not installed on PATH." >&2
    exit 1
  fi
fi

if [ -f deny.toml ] && command -v cargo-deny >/dev/null 2>&1; then
  echo "=== running cargo-deny ==="
  if [ "${CARGO_NET_OFFLINE:-false}" = "true" ] \
    || [ "${CARGO_NET_OFFLINE:-false}" = "1" ]; then
    cargo-deny --offline check
  else
    cargo-deny check
  fi
fi

echo "=== verify.sh PASSED ==="
