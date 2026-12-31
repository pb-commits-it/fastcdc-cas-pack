#!/usr/bin/env bash
set -euo pipefail

HYGIENE_ONLY=0
for arg in "$@"; do
  case "${arg}" in
    --hygiene-only)
      HYGIENE_ONLY=1
      ;;
    *)
      echo "FAIL: unknown argument '${arg}' (supported: --hygiene-only)" >&2
      exit 2
      ;;
  esac
done

if [ -d "${HOME:-}/.cargo/bin" ]; then
  export PATH="${HOME}/.cargo/bin:${PATH}"
fi
if [ -d "${HOME:-}/.local/bin" ]; then
  export PATH="${HOME}/.local/bin:${PATH}"
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT}"

if [ -e "${ROOT}/.github" ]; then
  echo "FAIL: .github must not exist (local verification only)" >&2
  exit 1
fi

if [ "${FASTCDC_OFFLINE:-0}" = "1" ]; then
  export UV_OFFLINE=1
fi
if [ -z "${UV_CACHE_DIR:-}" ] && [ -d "${HOME:-}/.cache/uv" ]; then
  export UV_CACHE_DIR="${HOME}/.cache/uv"
fi

if [ "${HYGIENE_ONLY}" = "1" ]; then
  echo "WARNING: PARTIAL (--hygiene-only; gitleaks/cargo-audit/pip-audit skipped)" >&2
else
  export PATH="${ROOT}/.toolchain/bin:${PATH}"
  "${ROOT}/scripts/install_toolchain.sh" security </dev/null

  echo "==> [security] gitleaks git history scan"
  gitleaks git --redact --exit-code 1 --no-banner "${ROOT}" </dev/null

  echo "==> [security] gitleaks working-tree scan"
  gitleaks dir --redact --exit-code 1 --no-banner "${ROOT}" </dev/null

  echo "==> [security] cargo audit"
  AUDIT_ARGS=(audit)
  if [ "${FASTCDC_OFFLINE:-0}" = "1" ]; then
    AUDIT_ARGS+=(--no-fetch)
  fi
  if [ -n "${CARGO_AUDIT_DB:-}" ]; then
    AUDIT_ARGS+=(--db "${CARGO_AUDIT_DB}")
  fi
  cargo-audit "${AUDIT_ARGS[@]}" </dev/null

  if [ -f "${ROOT}/pyproject.toml" ] && [ -f "${ROOT}/uv.lock" ]; then
    if ! command -v uv >/dev/null 2>&1; then
      echo "FAIL: uv is required for Python dependency audit" >&2
      exit 1
    fi
    echo "==> [security] pip-audit (locked Python dependencies)"
    export UV_PYTHON="3.12"
    TMP_REQ="$(mktemp)"
    trap 'rm -f "${TMP_REQ}"' EXIT
    uv export --locked --no-emit-project --all-groups --format requirements-txt -o "${TMP_REQ}" </dev/null
    if command -v pip-audit >/dev/null 2>&1; then
      pip-audit -r "${TMP_REQ}" --strict --progress-spinner off </dev/null
    elif [ "${FASTCDC_OFFLINE:-0}" = "1" ]; then
      echo "FAIL: pip-audit not found on PATH (FASTCDC_OFFLINE=1 disables uvx download)" >&2
      exit 1
    else
      uvx pip-audit -r "${TMP_REQ}" --strict --progress-spinner off </dev/null
    fi
    rm -f "${TMP_REQ}"
    trap - EXIT
  fi
fi

echo "==> [security] repository hygiene & metadata check"
python3 -I -B - "${ROOT}" <<'PY'
import re
import subprocess
import sys
from pathlib import Path

root = Path(sys.argv[1]).resolve()
lockfiles = {"Cargo.lock", "uv.lock"}
binary_exts = {".png", ".jpg", ".jpeg", ".webp", ".woff2", ".ttf", ".ico", ".pack", ".zdict"}

patterns = [
    ("private_key", re.compile(r"BEGIN (?:OPENSSH|RSA|EC|DSA|PGP|PRIVATE) .*KEY")),
    ("ssh_pubkey", re.compile(r"\bssh-(?:ed25519|rsa)\s+AAAA[0-9A-Za-z+/=]{20,}")),
    (
        "local_home",
        re.compile(
            r"(?:/Users/(?!example\b|alice\b|runner\b)[A-Za-z0-9._-]+|"
            r"/home/(?!example\b|runner\b|user\b)[a-z][a-z0-9._-]{1,31}/)"
        ),
    ),
    ("trailer", re.compile(r"(?im)^\s*(?:co-authored-by\s*:|generated\s+(?:with|by)\b)")),
]
ipv4_re = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")


def allowed_ip(ip: str) -> bool:
    parts = ip.split(".")
    if len(parts) != 4 or any(len(p) > 1 and p.startswith("0") for p in parts):
        return True
    nums = [int(p) for p in parts]
    if any(n < 0 or n > 255 for n in nums):
        return True
    a, b, c, _ = nums
    return (
        a in (0, 127)
        or (a, b) == (169, 254)
        or (a, b, c) in {(192, 0, 2), (198, 51, 100), (203, 0, 113)}
    )


in_git = subprocess.run(
    ["git", "-C", str(root), "rev-parse", "--is-inside-work-tree"],
    stdin=subprocess.DEVNULL,
    capture_output=True,
    text=True,
    check=False,
)
if in_git.returncode == 0 and in_git.stdout.strip() == "true":
    tracked_res = subprocess.run(
        ["git", "-C", str(root), "ls-files"],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=False,
    )
    if tracked_res.returncode != 0:
        raise SystemExit(f"FAIL: git ls-files exited {tracked_res.returncode}")
    tracked = tracked_res.stdout.splitlines()
else:
    print(
        f"NOTE: {root} is not a git worktree; scanning directory tree (git commit-message scan skipped)",
        file=sys.stderr,
    )
    skip_dirs = {
        ".git",
        ".toolchain",
        "target",
        ".venv",
        "__pycache__",
        ".pytest_cache",
        ".ruff_cache",
    }
    tracked = []
    for p in sorted(root.rglob("*")):
        rel_parts = p.relative_to(root).parts
        if any(part in skip_dirs for part in rel_parts):
            continue
        if rel_parts and rel_parts[0] == ".github":
            tracked.append(p.relative_to(root).as_posix())
            continue
        if p.is_file() and not p.is_symlink():
            tracked.append(p.relative_to(root).as_posix())

hits: list[str] = []
for rel in tracked:
    if rel == ".github" or rel.startswith(".github/"):
        hits.append(f"{rel}:0:forbidden_github")
        continue
    p = root / rel
    if not p.is_file() or p.suffix.lower() in binary_exts:
        continue
    txt = p.read_text("utf-8", errors="ignore")
    if p.suffix.lower() == ".svg":
        txt = re.sub(r"data:font/woff2;base64,[A-Za-z0-9+/=]+", "", txt)
    for lineno, line in enumerate(txt.splitlines(), 1):
        for label, rx in patterns:
            if rx.search(line):
                hits.append(f"{rel}:{lineno}:{label}")
        if p.name not in lockfiles and not rel.startswith("tests/"):
            for m in ipv4_re.finditer(line):
                ip = m.group(0)
                if not allowed_ip(ip):
                    hits.append(f"{rel}:{lineno}:ipv4:{ip}")

head_check = subprocess.run(
    ["git", "-C", str(root), "rev-parse", "--verify", "HEAD"],
    stdin=subprocess.DEVNULL,
    capture_output=True,
    check=False,
)
if head_check.returncode == 0:
    log_res = subprocess.run(
        ["git", "-C", str(root), "log", "--format=%B"],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=False,
    )
    if log_res.returncode != 0:
        raise SystemExit(f"FAIL: git log exited {log_res.returncode}")
    msgs = log_res.stdout
    for label, rx in patterns:
        if rx.search(msgs):
            hits.append(f"git-log:{label}")

if hits:
    for h in hits[:20]:
        print(f"FAIL: {h}", file=sys.stderr)
    raise SystemExit(1)
print("hygiene: OK")
PY

if [ "${HYGIENE_ONLY}" = "1" ]; then
  echo "==> security.sh: PARTIAL HYGIENE PASSED (scanners skipped via --hygiene-only)"
else
  echo "==> security.sh: ALL CHECKS PASSED"
fi
