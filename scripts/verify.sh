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

run_toolchain() {
  local tc="$1"
  echo "=== verifying with Rust toolchain: ${tc} ==="
  cargo "+${tc}" fmt --all -- --check
  cargo "+${tc}" clippy --workspace --all-targets --locked -- -D warnings
  cargo "+${tc}" test --workspace --all-targets --locked
}

if command -v rustup >/dev/null 2>&1 && rustup toolchain list 2>/dev/null | grep -q '^1\.85\.0'; then
  run_toolchain "1.85.0"
elif [ "${REQUIRE_MSRV:-0}" = "1" ]; then
  echo "ERROR: REQUIRE_MSRV=1 is set, but Rust 1.85.0 toolchain is not installed." >&2
  exit 1
fi

echo "=== verifying with default stable toolchain ==="
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --all-targets --locked
cargo test --workspace --all-targets --locked --release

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
