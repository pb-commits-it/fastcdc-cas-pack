#!/usr/bin/env bash
set -euo pipefail

if [ -d "${HOME:-}/.cargo/bin" ]; then
  export PATH="${HOME}/.cargo/bin:${PATH}"
fi
if [ -d "${HOME:-}/.local/bin" ]; then
  export PATH="${HOME}/.local/bin:${PATH}"
fi

if [ -n "${CARGO_TARGET_DIR:-}" ]; then
  case "${CARGO_TARGET_DIR}" in
    /*) ;;
    *)
      echo "FAIL: CARGO_TARGET_DIR must be an absolute path (got '${CARGO_TARGET_DIR}')" >&2
      exit 1
      ;;
  esac
fi

if [ "${FASTCDC_OFFLINE:-0}" = "1" ]; then
  export CARGO_NET_OFFLINE=true
  export UV_OFFLINE=1
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT}"

if [ -d "${ROOT}/.github/workflows" ]; then
  echo "FAIL: .github/workflows must not exist (local CI only)" >&2
  exit 1
fi

MSRV_TOOLCHAIN="${FASTCDC_MSRV:-1.85.0}"
STABLE_TOOLCHAIN="${FASTCDC_STABLE:-stable}"

echo "==> [verify] rustfmt check (${STABLE_TOOLCHAIN})"
cargo "+${STABLE_TOOLCHAIN}" fmt --all -- --check

echo "==> [verify] clippy & tests on MSRV (${MSRV_TOOLCHAIN})"
cargo "+${MSRV_TOOLCHAIN}" clippy --locked --workspace --all-targets -- -D warnings
cargo "+${MSRV_TOOLCHAIN}" test --locked --workspace --all-targets
cargo "+${MSRV_TOOLCHAIN}" test --locked --workspace --doc

echo "==> [verify] clippy, release tests & release build on stable (${STABLE_TOOLCHAIN})"
cargo "+${STABLE_TOOLCHAIN}" clippy --locked --workspace --all-targets -- -D warnings
cargo "+${STABLE_TOOLCHAIN}" test --locked --workspace --all-targets --release
cargo "+${STABLE_TOOLCHAIN}" test --locked --workspace --doc
cargo "+${STABLE_TOOLCHAIN}" build --locked --workspace --release

if [ -f "${ROOT}/pyproject.toml" ]; then
  if ! command -v uv >/dev/null 2>&1; then
    echo "FAIL: uv is required for Python 3.12/3.13 clean-env verification" >&2
    exit 1
  fi

  WORK_TMP="$(mktemp -d)"
  trap 'rm -rf "${WORK_TMP}"' EXIT
  export UV_LINK_MODE=copy

  echo "==> [verify] build cp312-abi3 wheel with maturin"
  export UV_PYTHON="3.12"
  BUILD_VENV="${WORK_TMP}/build-venv"
  BUILD_REQS="${WORK_TMP}/build-reqs.txt"
  uv venv --python 3.12 "${BUILD_VENV}"
  uv export --locked --no-emit-project --only-group dev --format requirements-txt -o "${BUILD_REQS}"
  uv pip install --python "${BUILD_VENV}/bin/python" -r "${BUILD_REQS}"
  "${BUILD_VENV}/bin/maturin" build --release --locked --out "${WORK_TMP}"
  WHEEL_PATH="$(find "${WORK_TMP}" -maxdepth 1 -name 'fastcdc_cas_pack-*.whl' | head -n 1)"
  if [ -z "${WHEEL_PATH}" ]; then
    echo "FAIL: maturin did not produce a wheel" >&2
    exit 1
  fi
  echo "    built wheel: $(basename "${WHEEL_PATH}")"

  echo "==> [verify] ruff lint check"
  "${BUILD_VENV}/bin/ruff" check python/ scripts/

  for PYVER in 3.12 3.13; do
    echo "==> [verify] clean-env Python ${PYVER} wheel install & pytest"
    export UV_PYTHON="${PYVER}"
    VENV_DIR="${WORK_TMP}/venv-${PYVER}"
    REQ_FILE="${WORK_TMP}/dev-reqs-${PYVER}.txt"
    uv venv --python "${PYVER}" "${VENV_DIR}"
    uv export --locked --no-emit-project --only-group dev --format requirements-txt -o "${REQ_FILE}"
    uv pip install --python "${VENV_DIR}/bin/python" -r "${REQ_FILE}"
    uv pip install --python "${VENV_DIR}/bin/python" --no-deps "${WHEEL_PATH}"
    "${VENV_DIR}/bin/pytest" -v python/tests/
  done

  rm -rf "${WORK_TMP}"
  trap - EXIT
fi

echo "==> verify.sh: ALL CHECKS PASSED"
