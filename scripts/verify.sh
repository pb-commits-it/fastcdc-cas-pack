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

if [ -z "${UV_CACHE_DIR:-}" ] && [ -d "${HOME:-}/.cache/uv" ]; then
  export UV_CACHE_DIR="${HOME}/.cache/uv"
fi

if [ "${FASTCDC_OFFLINE:-0}" = "1" ]; then
  export CARGO_NET_OFFLINE=true
  export UV_OFFLINE=1
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT}"

if [ -e "${ROOT}/.github" ]; then
  echo "FAIL: .github must not exist (local verification only)" >&2
  exit 1
fi

if [ "${FASTCDC_STRICT_TREE:-0}" = "1" ]; then
  echo "==> [verify] strict top-level tree allowlist check"
  python3 -I -B - "${ROOT}" <<'PY'
import sys
from pathlib import Path

root = Path(sys.argv[1]).resolve()
allowed = {
    ".gitignore",
    "Cargo.lock",
    "Cargo.toml",
    "LICENSE",
    "README.md",
    "assets",
    "crates",
    "pyproject.toml",
    "python",
    "scripts",
    "uv.lock",
}
actual = {p.name for p in root.iterdir() if p.name != ".git"}
extra = sorted(actual - allowed)
if extra:
    raise SystemExit(f"FAIL: unexpected top-level entries under FASTCDC_STRICT_TREE=1: {extra}")
print(f"    strict tree OK ({len(actual)} entries <= {len(allowed)} allowlisted)")
PY
fi

echo "==> [verify] PyO3 zero-unsafe / buffer static audit"
python3 -I -B - "${ROOT}" <<'PY'
import re
import sys
from pathlib import Path

src_dir = Path(sys.argv[1]).resolve() / "crates" / "fastcdc-cas-py" / "src"
buf_rs = src_dir / "buffer.rs"
unsafe_re = re.compile(r"\bunsafe\b")

rs_files = sorted(src_dir.rglob("*.rs"))
if not rs_files:
    raise SystemExit(f"FAIL: no .rs files found in {src_dir}")

buf_unsafe = 0
for rs_file in rs_files:
    lines = rs_file.read_text("utf-8").splitlines()
    for idx, line in enumerate(lines):
        if unsafe_re.search(line.split("//", 1)[0]):
            if rs_file != buf_rs:
                raise SystemExit(
                    f"FAIL: forbidden unsafe outside buffer.rs at {rs_file}:{idx + 1}: {line.strip()}"
                )
            buf_unsafe += 1
            window = lines[max(0, idx - 4) : idx + 1]
            if not any("SAFETY:" in w for w in window):
                raise SystemExit(
                    f"FAIL: unsafe in {buf_rs}:{idx + 1} missing adjacent '// SAFETY:' comment"
                )

if buf_unsafe == 0:
    print(f"    PyO3 zero-unsafe audit OK (0 unsafe across {len(rs_files)} files)")
else:
    print(f"    PyO3 unsafe audit OK ({buf_unsafe} SAFETY-annotated sites in buffer.rs, 0 elsewhere)")
PY

MSRV_TOOLCHAIN="${FASTCDC_MSRV:-1.85.0}"
STABLE_TOOLCHAIN="${FASTCDC_STABLE:-stable}"

echo "==> [verify] rustfmt check (${STABLE_TOOLCHAIN})"
cargo "+${STABLE_TOOLCHAIN}" fmt --all -- --check </dev/null

echo "==> [verify] clippy & tests on MSRV (${MSRV_TOOLCHAIN})"
cargo "+${MSRV_TOOLCHAIN}" clippy --locked --workspace --all-targets -- -D warnings </dev/null
cargo "+${MSRV_TOOLCHAIN}" test --locked --workspace --all-targets </dev/null
cargo "+${MSRV_TOOLCHAIN}" test --locked --workspace --doc </dev/null

echo "==> [verify] clippy, release tests & release build on stable (${STABLE_TOOLCHAIN})"
cargo "+${STABLE_TOOLCHAIN}" clippy --locked --workspace --all-targets -- -D warnings </dev/null
cargo "+${STABLE_TOOLCHAIN}" test --locked --workspace --all-targets --release </dev/null
cargo "+${STABLE_TOOLCHAIN}" test --locked --workspace --doc </dev/null
cargo "+${STABLE_TOOLCHAIN}" build --locked --workspace --release </dev/null

install_dev_reqs() {
  local venv_py="$1"
  local offline_nomaturin="$2"
  local work_dir="$3"

  if [ "${offline_nomaturin}" = "0" ]; then
    local req_file="${work_dir}/dev-reqs-hashed.txt"
    uv export --locked --no-emit-project --only-group dev --format requirements-txt -o "${req_file}" >/dev/null </dev/null
    uv pip install --python "${venv_py}" --require-hashes -r "${req_file}" </dev/null
    return 0
  fi

  # Offline fallback without maturin: prefer hash-verified install (stripping only maturin's
  # multi-line hashed stanza), falling back to --no-hashes only if raw archive blobs are absent
  # from an unpacked local uv cache.
  local hashed_all="${work_dir}/dev-hashed-all.txt"
  local hashed_nomat="${work_dir}/dev-hashed-nomaturin.txt"
  uv export --locked --no-emit-project --only-group dev --format requirements-txt -o "${hashed_all}" >/dev/null </dev/null
  python3 -I -B - "${hashed_all}" "${hashed_nomat}" <<'PY'
import sys
from pathlib import Path

lines = Path(sys.argv[1]).read_text("utf-8").splitlines()
out: list[str] = []
skip = False
for ln in lines:
    stripped = ln.strip()
    if skip:
        if stripped.startswith("--hash=") or stripped.startswith("#"):
            if stripped.startswith("--hash=") and not stripped.endswith("\\"):
                skip = False
            continue
        skip = False
    if stripped.startswith("maturin=="):
        skip = stripped.endswith("\\")
        continue
    out.append(ln)
Path(sys.argv[2]).write_text("\n".join(out) + "\n", "utf-8")
PY

  local hash_err="${work_dir}/dev-hashed-install.err"
  if uv pip install --python "${venv_py}" --no-deps --require-hashes -r "${hashed_nomat}" >"${hash_err}" 2>&1 </dev/null; then
    return 0
  fi
  if grep -qiE "wasn't found in the cache|not found in the cache|not available in the cache" "${hash_err}" \
    && ! grep -qiE "hash.*mismatch|does not match|expected.*hash" "${hash_err}"; then
    echo "    NOTE: offline uv cache lacks raw wheel archive(s) for --require-hashes; falling back to locked --no-hashes install" >&2
  else
    cat "${hash_err}" >&2
    echo "FAIL: offline --require-hashes dev install failed (refusing fallback on non-cache-miss error)" >&2
    return 1
  fi

  local nohash_all="${work_dir}/dev-nohash-all.txt"
  local nohash_nomat="${work_dir}/dev-nohash-nomaturin.txt"
  uv export --locked --no-emit-project --only-group dev --no-hashes --format requirements-txt -o "${nohash_all}" >/dev/null </dev/null
  python3 -I -B - "${nohash_all}" "${nohash_nomat}" <<'PY'
import sys
from pathlib import Path

lines = [
    ln
    for ln in Path(sys.argv[1]).read_text("utf-8").splitlines()
    if ln.strip() and not ln.strip().startswith("#") and not ln.strip().startswith("maturin==")
]
Path(sys.argv[2]).write_text("\n".join(lines) + "\n", "utf-8")
PY
  uv pip install --python "${venv_py}" --no-deps -r "${nohash_nomat}" </dev/null
}

if [ -f "${ROOT}/pyproject.toml" ]; then
  if ! command -v uv >/dev/null 2>&1; then
    echo "FAIL: uv is required for Python 3.12/3.13 clean-env verification" >&2
    exit 1
  fi

  WORK_TMP="$(mktemp -d)"
  trap 'rm -rf "${WORK_TMP}"' EXIT
  export UV_LINK_MODE="${UV_LINK_MODE:-copy}"

  OFFLINE_NOMATURIN=0
  WHEEL_PATH=""

  if command -v maturin >/dev/null 2>&1; then
    echo "==> [verify] build cp312-abi3 wheel with system maturin"
    maturin build --release --locked --out "${WORK_TMP}" </dev/null
  elif [ "${FASTCDC_OFFLINE:-0}" != "1" ]; then
    echo "==> [verify] build cp312-abi3 wheel with maturin"
    export UV_PYTHON="3.12"
    BUILD_VENV="${WORK_TMP}/build-venv"
    uv venv --python 3.12 "${BUILD_VENV}" </dev/null
    install_dev_reqs "${BUILD_VENV}/bin/python" 0 "${WORK_TMP}"
    "${BUILD_VENV}/bin/maturin" build --release --locked --out "${WORK_TMP}" </dev/null
  else
    # Offline mode: try locked + hash-verified cached maturin first, otherwise build
    # the extension cdylib directly and package a PEP-427 cp312-abi3 wheel via stdlib.
    export UV_PYTHON="3.12"
    BUILD_VENV="${WORK_TMP}/build-venv"
    uv venv --python 3.12 "${BUILD_VENV}" </dev/null
    uv export --locked --no-emit-project --only-group dev --format requirements-txt -o "${WORK_TMP}/dev-all-for-maturin.txt" >/dev/null </dev/null
    python3 -I -B - "${WORK_TMP}/dev-all-for-maturin.txt" "${WORK_TMP}/maturin-hashed.txt" <<'PY'
import sys
from pathlib import Path

lines = Path(sys.argv[1]).read_text("utf-8").splitlines()
out: list[str] = []
keep = False
for ln in lines:
    stripped = ln.strip()
    if keep:
        if stripped.startswith("--hash="):
            out.append(ln)
            if not stripped.endswith("\\"):
                keep = False
            continue
        keep = False
    if stripped.startswith("maturin=="):
        out.append(ln)
        keep = stripped.endswith("\\")
Path(sys.argv[2]).write_text(("\n".join(out) + "\n") if out else "", "utf-8")
PY
    if [ -s "${WORK_TMP}/maturin-hashed.txt" ] \
      && uv pip install --python "${BUILD_VENV}/bin/python" --no-deps --require-hashes -r "${WORK_TMP}/maturin-hashed.txt" >/dev/null 2>&1 </dev/null; then
      echo "==> [verify] build cp312-abi3 wheel with cached offline maturin"
      "${BUILD_VENV}/bin/maturin" build --release --locked --out "${WORK_TMP}" </dev/null
    else
      echo "==> [verify] build cp312-abi3 wheel offline via cargo + stdlib PEP-427 packager"
      OFFLINE_NOMATURIN=1
      cargo "+${STABLE_TOOLCHAIN}" build --release --locked -p fastcdc-cas-py --features extension-module </dev/null
      TARGET_ROOT="${CARGO_TARGET_DIR:-${ROOT}/target}"
      SO_PATH="${TARGET_ROOT}/release/lib_native.so"
      if [ ! -f "${SO_PATH}" ]; then
        echo "FAIL: missing compiled extension library at ${SO_PATH}" >&2
        exit 1
      fi
      python3 -I -B - "${SO_PATH}" "${WORK_TMP}" "${ROOT}" <<'PY'
import base64
import hashlib
import sys
import tomllib
import zipfile
from pathlib import Path

so_path, out_dir, root = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])
ver = tomllib.loads((root / "pyproject.toml").read_text("utf-8"))["project"]["version"]
whl_path = out_dir / f"fastcdc_cas_pack-{ver}-cp312-abi3-linux_x86_64.whl"
di = f"fastcdc_cas_pack-{ver}.dist-info"
entries = [
    ("fastcdc_cas_pack/__init__.py", (root / "python/fastcdc_cas_pack/__init__.py").read_bytes()),
    ("fastcdc_cas_pack/py.typed", (root / "python/fastcdc_cas_pack/py.typed").read_bytes()),
    ("fastcdc_cas_pack/_native.abi3.so", so_path.read_bytes()),
    (
        f"{di}/METADATA",
        f"Metadata-Version: 2.1\nName: fastcdc-cas-pack\nVersion: {ver}\nRequires-Python: >=3.12\n".encode(),
    ),
    (
        f"{di}/WHEEL",
        b"Wheel-Version: 1.0\nGenerator: fastcdc-offline-wheel\nRoot-Is-Purelib: false\nTag: cp312-abi3-linux_x86_64\n",
    ),
]
recs: list[str] = []
with zipfile.ZipFile(whl_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
    for name, data in entries:
        zf.writestr(name, data)
        digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode("ascii")
        recs.append(f"{name},sha256={digest},{len(data)}")
    recs.append(f"{di}/RECORD,,")
    zf.writestr(f"{di}/RECORD", ("\n".join(recs) + "\n").encode())
PY
    fi
  fi

  # Zero-SIGPIPE wheel discovery via shell glob.
  for candidate in "${WORK_TMP}"/fastcdc_cas_pack-*.whl; do
    if [ -f "${candidate}" ]; then
      WHEEL_PATH="${candidate}"
      break
    fi
  done
  if [ -z "${WHEEL_PATH}" ]; then
    echo "FAIL: wheel build did not produce fastcdc_cas_pack-*.whl" >&2
    exit 1
  fi
  echo "    built wheel: $(basename "${WHEEL_PATH}")"

  for PYVER in 3.12 3.13; do
    echo "==> [verify] clean-env Python ${PYVER} wheel install & pytest"
    export UV_PYTHON="${PYVER}"
    VENV_DIR="${WORK_TMP}/venv-${PYVER}"
    uv venv --python "${PYVER}" "${VENV_DIR}" </dev/null
    install_dev_reqs "${VENV_DIR}/bin/python" "${OFFLINE_NOMATURIN}" "${WORK_TMP}"
    uv pip install --python "${VENV_DIR}/bin/python" --no-deps "${WHEEL_PATH}" </dev/null
    if [ "${PYVER}" = "3.12" ]; then
      echo "==> [verify] ruff lint check"
      "${VENV_DIR}/bin/ruff" check --cache-dir "${WORK_TMP}/ruff-cache" python/ scripts/ </dev/null
    fi
    "${VENV_DIR}/bin/pytest" -v -o "cache_dir=${WORK_TMP}/pytest-cache-${PYVER}" python/tests/ </dev/null
  done

  rm -rf "${WORK_TMP}"
  trap - EXIT
fi

echo "==> verify.sh: ALL CHECKS PASSED"
