#!/usr/bin/env bash
set -euo pipefail

if [ -d "${HOME:-}/.cargo/bin" ]; then
  export PATH="${HOME}/.cargo/bin:${PATH}"
fi
if [ -d "${HOME:-}/.local/bin" ]; then
  export PATH="${HOME}/.local/bin:${PATH}"
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT}"

if [ -d "${ROOT}/.github/workflows" ]; then
  echo "FAIL: .github/workflows must not exist (local CI only)" >&2
  exit 1
fi

if [ "${FASTCDC_OFFLINE:-0}" = "1" ]; then
  export UV_OFFLINE=1
fi

export PATH="${ROOT}/.toolchain/bin:${PATH}"
"${ROOT}/scripts/install_toolchain.sh" security

echo "==> [security] gitleaks git history scan"
gitleaks git --redact --exit-code 1 --no-banner "${ROOT}"

echo "==> [security] gitleaks working-tree scan"
gitleaks dir --redact --exit-code 1 --no-banner "${ROOT}"

echo "==> [security] cargo audit"
AUDIT_ARGS=(audit)
if [ "${FASTCDC_OFFLINE:-0}" = "1" ]; then
  AUDIT_ARGS+=(--no-fetch)
fi
if [ -n "${CARGO_AUDIT_DB:-}" ]; then
  AUDIT_ARGS+=(--db "${CARGO_AUDIT_DB}")
fi
cargo-audit "${AUDIT_ARGS[@]}"

if [ -f "${ROOT}/pyproject.toml" ] && [ -f "${ROOT}/uv.lock" ]; then
  if ! command -v uv >/dev/null 2>&1; then
    echo "FAIL: uv is required for Python dependency audit" >&2
    exit 1
  fi
  echo "==> [security] pip-audit (locked Python dependencies)"
  export UV_PYTHON="3.12"
  TMP_REQ="$(mktemp)"
  trap 'rm -f "${TMP_REQ}"' EXIT
  uv export --locked --no-emit-project --all-groups --format requirements-txt -o "${TMP_REQ}"
  if command -v pip-audit >/dev/null 2>&1; then
    pip-audit -r "${TMP_REQ}" --strict --progress-spinner off
  elif [ "${FASTCDC_OFFLINE:-0}" = "1" ]; then
    echo "FAIL: pip-audit not found on PATH (FASTCDC_OFFLINE=1 disables uvx download)" >&2
    exit 1
  else
    uvx pip-audit -r "${TMP_REQ}" --strict --progress-spinner off
  fi
  rm -f "${TMP_REQ}"
  trap - EXIT
fi

echo "==> [security] repository hygiene & metadata check"
python3 - "${ROOT}" <<'PY'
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
    ("local_home", re.compile(r"(?:/Users/(?!example\b|alice\b|runner\b)[A-Za-z0-9._-]+|/home/(?!example\b|runner\b|user\b)[a-z][a-z0-9._-]{1,31}/)")),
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
    return a in (0, 127) or (a, b) == (169, 254) or (a, b, c) in {(192, 0, 2), (198, 51, 100), (203, 0, 113)}

tracked = subprocess.check_output(["git", "-C", str(root), "ls-files"], text=True).splitlines()
hits = []
for rel in tracked:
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

if subprocess.run(["git", "-C", str(root), "rev-parse", "--verify", "HEAD"], capture_output=True).returncode == 0:
    msgs = subprocess.check_output(["git", "-C", str(root), "log", "--format=%B"], text=True)
    for label, rx in patterns:
        if rx.search(msgs):
            hits.append(f"git-log:{label}")

if hits:
    for h in hits[:20]:
        print(f"FAIL: {h}", file=sys.stderr)
    sys.exit(1)
print("hygiene: OK")
PY

echo "==> security.sh: ALL CHECKS PASSED"
