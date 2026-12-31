"""Verify README technical precision, GFM math, v0.2 docs parity, and 1:1 SVG parity."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
README_PATH = REPO_ROOT / "README.md"
ARCH_SVG_LIGHT = REPO_ROOT / "assets" / "architecture-plate.svg"
ARCH_SVG_DARK = REPO_ROOT / "assets" / "architecture-plate-dark.svg"
BENCH_SVG_LIGHT = REPO_ROOT / "assets" / "benchmark-plate.svg"
BENCH_SVG_DARK = REPO_ROOT / "assets" / "benchmark-plate-dark.svg"


def _extract_svg_throughputs(svg_path: Path) -> list[str]:
    root = ET.fromstring(svg_path.read_text("utf-8"))
    texts = [
        "".join(el.itertext()).strip()
        for el in root.iter()
        if el.tag.endswith("text")
    ]
    return [t for t in texts if re.fullmatch(r"\d+\.\d{2} GB/s", t)]


def test_readme_precision_and_no_host_load_telemetry() -> None:
    readme = README_PATH.read_text("utf-8")

    # GitHub-Flavored Markdown inline math (no LaTeX \( ... \) delimiters).
    assert r"\(" not in readme, "README.md must use GFM $...$ math instead of \\("
    assert r"\)" not in readme, "README.md must use GFM $...$ math instead of \\)"
    assert r"$2^{64} \equiv 0 \pmod{2^{64}}$" in readme

    # Zero live host load-average telemetry in public documentation.
    assert not re.search(
        r"(?i)(?:host\s+load|load\s+avg|load\s+contention|\bload\s+`?\d+\.\d+)",
        readme,
    ), "README.md must not report host load-average telemetry"

    # Neutral ISA-class platform labels.
    assert "Linux x86_64 (8C/16T, AVX2 + AVX-512)" in readme
    assert "modern x86_64 AVX-512 CPUs" in readme

    # Zero ad-hoc internal metric tokens.
    assert "vpgather_count=" not in readme

    # Accurate 13-file C-tree corpus description.
    assert "12 files/ver" not in readme
    assert "top/mid edits" not in readme
    assert "13 files/ver" in readme
    assert "include/version.h" in readme

    # Verification order: stored-payload CRC32C before bounded Zstd decompression, then BLAKE3.
    pack_bullet = next(
        (line for line in readme.splitlines() if "zstd_safe::DCtx::decompress" in line),
        "",
    )
    assert pack_bullet, "missing packfile decompression bullet in README.md"
    assert pack_bullet.index("CRC32C") < pack_bullet.index("decompress"), (
        "README.md must state CRC32C verification runs before decompression"
    )
    assert pack_bullet.index("decompress") < pack_bullet.index("BLAKE3"), (
        "README.md must state BLAKE3 verification runs after decompression"
    )

    # Prerequisites, MSRV AVX-512 note, and derivative font attribution.
    assert "1.89" in readme
    assert "sqlite3" in readme
    assert "FastCDC Mono" in readme

    # Single-run 1:1 parity between benchmark SVG plates and README Table 1.
    light_vals = _extract_svg_throughputs(BENCH_SVG_LIGHT)
    dark_vals = _extract_svg_throughputs(BENCH_SVG_DARK)
    assert len(light_vals) == 3, (
        f"expected 3 backend throughput bars in light SVG, got {light_vals}"
    )
    assert light_vals == dark_vals, "light and dark benchmark SVG throughputs diverge"
    for val in light_vals:
        assert val in readme, f"benchmark SVG throughput {val!r} missing from README.md"


def test_v02_cli_python_and_architecture_documentation_parity() -> None:
    readme = README_PATH.read_text("utf-8")

    # v0.2 CLI operational commands documented.
    for cmd in (
        "fastcdc-pack diff",
        "fastcdc-pack repack",
        "fastcdc-pack scrub",
        "fastcdc-pack export",
        "fastcdc-pack import",
        "fastcdc-pack gc ./repo --dry-run",
        "--pack-file",
        "--max-total-bytes",
        "--hygiene-only",
    ):
        assert cmd in readme, f"README.md missing v0.2 CLI reference {cmd!r}"

    # v0.2 Python APIs & buffer validation notes documented.
    for sym in (
        "StreamChunker",
        "chunk_bytes_batch",
        "put_bytes_batch",
        "put_stream",
        "plan_gc",
        "repack",
        "merkle_root",
        "diff_snapshots",
        "export_snapshot",
        "scrub",
        "InvalidConfigError",
        "ValueError",
        "512 MiB",
        "4 GiB",
    ):
        assert sym in readme, f"README.md missing v0.2 Python/operational note {sym!r}"

    # Architecture plates document v0.2 bundle format and capabilities.
    for svg_path in (ARCH_SVG_LIGHT, ARCH_SVG_DARK):
        raw = svg_path.read_text("utf-8")
        assert "FCDCBND1" in raw, f"{svg_path.name} missing FCDCBND1 wire format tag"
        assert "Merkle" in raw, f"{svg_path.name} missing Merkle capability label"
        assert "Repack" in raw, f"{svg_path.name} missing Repack capability label"
