"""Verify embedded WOFF2 fonts, >=8% text headroom, viewBox bounds, and zero overlaps in SVGs."""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import io
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

import pytest
from fontTools.ttLib import TTFont

REPO_ROOT = Path(__file__).resolve().parents[2]
FONTS_DIR = REPO_ROOT / "assets" / "fonts"
BENCHMARK_SVGS = [
    REPO_ROOT / "assets" / "benchmark-plate.svg",
    REPO_ROOT / "assets" / "benchmark-plate-dark.svg",
]
REQUIRED_SVGS = [
    REPO_ROOT / "assets" / "architecture-plate.svg",
    REPO_ROOT / "assets" / "architecture-plate-dark.svg",
    *BENCHMARK_SVGS,
]
REQUIRED_FAMILIES = {"Instrument Serif", "Inter Tight", "FastCDC Mono"}
EXPECTED_PLATFORM_HEADER = "Platform: Linux x86_64 (AVX2 + AVX-512) | GPU: not measured"
MIN_HEADROOM = 0.08

FONT_FACE_RE = re.compile(r"@font-face\s*\{([^}]+)\}", re.DOTALL | re.IGNORECASE)
FAMILY_RE = re.compile(r"font-family:\s*['\"]([^'\"]+)['\"]", re.IGNORECASE)
WEIGHT_RE = re.compile(r"font-weight:\s*(\d+)", re.IGNORECASE)
WOFF2_DATA_RE = re.compile(r"data:font/woff2;base64,([A-Za-z0-9+/=\s]+)")
EXTERNAL_URL_RE = re.compile(
    r"(?:url\(\s*['\"]?(?:https?:)?//|href=['\"](?:https?:)?//|@import\s+)",
    re.IGNORECASE,
)


def parse_embedded_fonts(style_text: str) -> dict[tuple[str, int], TTFont]:
    """Decode every inline base64 WOFF2 `@font-face` directly from an SVG `<style>` element."""
    fonts: dict[tuple[str, int], TTFont] = {}
    for block in FONT_FACE_RE.findall(style_text):
        fam_m = FAMILY_RE.search(block)
        data_m = WOFF2_DATA_RE.search(block)
        if not fam_m or not data_m:
            continue
        family = fam_m.group(1).strip()
        w_m = WEIGHT_RE.search(block)
        weight = int(w_m.group(1)) if w_m else 400
        raw_b64 = re.sub(r"\s+", "", data_m.group(1))
        woff_bytes = base64.b64decode(raw_b64)
        tt = TTFont(io.BytesIO(woff_bytes))
        fonts[(family, weight)] = tt
    return fonts


def measure_text_px(
    font: TTFont,
    text: str,
    font_size: float,
    letter_spacing: float = 0.0,
) -> float:
    """Measure exact horizontal glyph advance width in SVG pixels using decoded WOFF2 metrics."""
    upm = float(font["head"].unitsPerEm)
    cmap = font.getBestCmap() or {}
    hmtx = font["hmtx"].metrics
    total_units = 0.0
    for ch in text:
        gname = cmap.get(ord(ch))
        if not gname or gname not in hmtx:
            raise AssertionError(
                f"embedded WOFF2 missing glyph for character {ch!r} (U+{ord(ch):04X})"
            )
        total_units += float(hmtx[gname][0])
    width = (total_units / upm) * font_size
    if len(text) > 1 and letter_spacing != 0.0:
        width += letter_spacing * (len(text) - 1)
    return width


def _parse_px(val: str | None, default: float = 0.0) -> float:
    if not val:
        return default
    return float(val.strip().removesuffix("px"))


def _select_font(fonts: dict[tuple[str, int], TTFont], family: str, weight: int) -> TTFont:
    fam = family.split(",")[0].strip().strip("'\"")
    if (fam, weight) in fonts:
        return fonts[(fam, weight)]
    if (fam, 400) in fonts:
        return fonts[(fam, 400)]
    raise AssertionError(f"no embedded WOFF2 font for ({fam!r}, {weight})")


@pytest.mark.parametrize("svg_path", REQUIRED_SVGS, ids=lambda p: p.name)
def test_svg_embedded_woff2_headroom_and_no_overlap(svg_path: Path) -> None:
    assert svg_path.is_file(), f"missing SVG plate: {svg_path}"
    raw_svg = svg_path.read_text("utf-8")
    assert not EXTERNAL_URL_RE.search(raw_svg), f"{svg_path.name} contains external URL reference"

    root = ET.fromstring(raw_svg)
    vb = [float(x) for x in root.attrib["viewBox"].split()]
    vb_x, vb_y, vb_w, vb_h = vb

    style_texts = [
        (el.text or "")
        for el in root.iter()
        if el.tag.endswith("style")
    ]
    fonts = parse_embedded_fonts("\n".join(style_texts))
    loaded_families = {fam for fam, _ in fonts}
    assert REQUIRED_FAMILIES.issubset(loaded_families), (
        f"{svg_path.name} missing font families: {REQUIRED_FAMILIES - loaded_families}"
    )

    text_boxes: list[tuple[float, float, float, float, str]] = []
    text_count = 0

    for el in root.iter():
        if not el.tag.endswith("text"):
            continue
        content = "".join(el.itertext()).strip()
        if not content:
            continue
        text_count += 1
        family = el.attrib.get("font-family", "Inter Tight")
        weight = int(el.attrib.get("font-weight", "400"))
        font_size = _parse_px(el.attrib.get("font-size"), 12.0)
        letter_spacing = _parse_px(el.attrib.get("letter-spacing"), 0.0)
        x = float(el.attrib.get("x", "0"))
        y = float(el.attrib.get("y", "0"))
        anchor = el.attrib.get("text-anchor", "start")

        tt = _select_font(fonts, family, weight)
        measured_w = measure_text_px(tt, content, font_size, letter_spacing)

        # Check explicit container width headroom (`data-max-width`) if annotated.
        max_w_attr = el.attrib.get("data-max-width")
        if max_w_attr is not None:
            container_w = float(max_w_attr)
            headroom = (container_w - measured_w) / container_w
            assert headroom >= MIN_HEADROOM, (
                f"{svg_path.name}: text {content!r} measured {measured_w:.1f}px in "
                f"{container_w:.1f}px container -> headroom {headroom * 100:.2f}% < 8%"
            )

        if anchor == "middle":
            left = x - measured_w / 2.0
            right = x + measured_w / 2.0
        elif anchor == "end":
            left = x - measured_w
            right = x
        else:
            left = x
            right = x + measured_w

        top = y - font_size * 0.85
        bottom = y + font_size * 0.25

        assert left >= vb_x + 4.0 and right <= vb_x + vb_w - 4.0, (
            f"{svg_path.name}: text {content!r} [{left:.1f}, {right:.1f}] "
            f"overflows viewBox width {vb_w}"
        )
        assert top >= vb_y + 4.0 and bottom <= vb_y + vb_h - 4.0, (
            f"{svg_path.name}: text {content!r} [{top:.1f}, {bottom:.1f}] "
            f"overflows viewBox height {vb_h}"
        )

        text_boxes.append((left, top, right, bottom, content))

    assert text_count >= 12, f"{svg_path.name} has too few text elements ({text_count})"

    # Pairwise bounding-box overlap check across all text elements.
    for i in range(len(text_boxes)):
        l1, t1, r1, b1, s1 = text_boxes[i]
        for j in range(i + 1, len(text_boxes)):
            l2, t2, r2, b2, s2 = text_boxes[j]
            ox = min(r1, r2) - max(l1, l2)
            oy = min(b1, b2) - max(t1, t2)
            assert not (ox > 1.0 and oy > 1.0), (
                f"{svg_path.name}: text overlap ({ox:.1f}x{oy:.1f}px) between {s1!r} and {s2!r}"
            )


def _extract_embedded_woff2_blobs(raw_svg: str) -> list[tuple[str, int, bytes]]:
    root = ET.fromstring(raw_svg)
    style_text = "\n".join(
        (el.text or "") for el in root.iter() if el.tag.endswith("style")
    )
    blobs: list[tuple[str, int, bytes]] = []
    for block in FONT_FACE_RE.findall(style_text):
        fam_m = FAMILY_RE.search(block)
        data_m = WOFF2_DATA_RE.search(block)
        if not fam_m or not data_m:
            continue
        family = fam_m.group(1).strip()
        w_m = WEIGHT_RE.search(block)
        weight = int(w_m.group(1)) if w_m else 400
        raw_b64 = re.sub(r"\s+", "", data_m.group(1))
        blobs.append((family, weight, base64.b64decode(raw_b64)))
    return blobs


def _load_render_plates_module() -> Any:
    script_path = REPO_ROOT / "scripts" / "render_plates.py"
    spec = importlib.util.spec_from_file_location("render_plates", script_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _synthetic_bench_data() -> dict[str, Any]:
    return {
        "cpu_model": "CANARY-HOST-CPU",
        "host_load_avg": "99.99 88.88 77.77",
        "gpu": "not measured",
        "chunk_bench": {
            "nc2_cv": 0.315,
            "nc0_cv": 0.733,
            "backends": [
                {
                    "backend": "scalar",
                    "buffer_bytes": 256 * 1024 * 1024,
                    "median_gb_per_sec": 3.10,
                    "mean_chunk_bytes": 15499.0,
                    "cut_checksum": "5cd8854060266a0d",
                },
                {
                    "backend": "avx2",
                    "buffer_bytes": 256 * 1024 * 1024,
                    "median_gb_per_sec": 4.20,
                    "mean_chunk_bytes": 15499.0,
                    "cut_checksum": "5cd8854060266a0d",
                },
                {
                    "backend": "avx512",
                    "buffer_bytes": 256 * 1024 * 1024,
                    "median_gb_per_sec": 5.50,
                    "mean_chunk_bytes": 15499.0,
                    "cut_checksum": "5cd8854060266a0d",
                },
            ],
        },
        "mmap_lookup": {"entry_count": 10500, "avg_lookup_ns": 38.4, "avg_lookup_us": 0.0384},
        "corpora": [
            {
                "corpus": name,
                "logical_bytes": 50 * 1024 * 1024,
                "tar_gzip": {"stored_bytes": 10 * 1024 * 1024, "reduction_ratio": 5.0},
                "fixed_16k_cas": {"stored_bytes": 4 * 1024 * 1024, "reduction_ratio": 12.5},
                "fastcdc_cas": {"stored_bytes": 2 * 1024 * 1024, "reduction_ratio": 25.0},
                "fastcdc_cas_dict": {"stored_bytes": 1 * 1024 * 1024, "reduction_ratio": 50.0},
                "vs_tar_gzip_factor": 10.0,
                "vs_fixed_block_factor": 4.0,
            }
            for name in ("linux-style-c-tree", "real-sqlite3-db", "json-telemetry")
        ],
        "gc_bench": {
            "dead_reclaim_pct": 97.4,
            "elapsed_ms": 3.10,
            "roaring_bitmap_bytes": 1070,
        },
    }


@pytest.mark.parametrize("svg_path", REQUIRED_SVGS, ids=lambda p: p.name)
def test_svg_contains_xml_safe_ofl_metadata(svg_path: Path) -> None:
    raw_svg = svg_path.read_text("utf-8")
    for comment in re.findall(r"<!--(.*?)-->", raw_svg, re.DOTALL):
        assert "--" not in comment, f"{svg_path.name}: XML comment contains forbidden '--'"

    root = ET.fromstring(raw_svg)
    metadata_els = [el for el in root if el.tag.endswith("metadata")]
    assert len(metadata_els) == 1, f"{svg_path.name}: expected exactly one <metadata> element"
    meta_text = "".join(metadata_els[0].itertext())

    assert "SIL OPEN FONT LICENSE Version 1.1" in meta_text
    for holder in (
        "IBM Corp.",
        "The Inter Project Authors",
        "The Instrument Serif Project Authors",
    ):
        assert holder in meta_text, (
            f"{svg_path.name}: <metadata> missing copyright holder {holder!r}"
        )
    assert "FastCDC Mono" in meta_text


def test_benchmark_svg_and_renderer_omit_host_load_telemetry() -> None:
    for svg_path in BENCHMARK_SVGS:
        raw_svg = svg_path.read_text("utf-8")
        assert EXPECTED_PLATFORM_HEADER in raw_svg, (
            f"{svg_path.name}: missing expected platform header {EXPECTED_PLATFORM_HEADER!r}"
        )
        assert not re.search(r"(?i)load\s+avg|host\s+load", raw_svg), (
            f"{svg_path.name}: must not contain host load telemetry"
        )
        root = ET.fromstring(raw_svg)
        header_els = [
            el
            for el in root.iter()
            if el.tag.endswith("text")
            and "".join(el.itertext()).strip() == EXPECTED_PLATFORM_HEADER
        ]
        assert len(header_els) == 1
        assert float(header_els[0].attrib["data-max-width"]) <= 740.0

    mod = _load_render_plates_module()
    canary = _synthetic_bench_data()
    for theme in ("light", "dark"):
        rendered = mod.render_benchmark_svg(theme, "", canary)
        assert EXPECTED_PLATFORM_HEADER in rendered
        for forbidden in ("Load avg", "99.99", "88.88", "77.77", "CANARY-HOST-CPU"):
            assert forbidden not in rendered, (
                f"render_benchmark_svg({theme!r}) leaked {forbidden!r}"
            )


@pytest.mark.parametrize("svg_path", REQUIRED_SVGS, ids=lambda p: p.name)
def test_embedded_woff2_rfn_and_license_name_records(svg_path: Path) -> None:
    disk_hashes = {
        hashlib.sha256(p.read_bytes()).hexdigest(): p.name
        for p in sorted(FONTS_DIR.glob("*.woff2"))
    }
    assert len(disk_hashes) == 5, f"expected 5 WOFF2 files in {FONTS_DIR}, got {len(disk_hashes)}"

    for lic_name in (
        "LICENSE-ibm-plex-mono.txt",
        "LICENSE-instrument-serif.txt",
        "LICENSE-inter-tight.txt",
    ):
        assert (FONTS_DIR / lic_name).is_file(), f"missing font license file {lic_name}"

    blobs = _extract_embedded_woff2_blobs(svg_path.read_text("utf-8"))
    embedded_hashes = {hashlib.sha256(b).hexdigest() for _, _, b in blobs}
    assert embedded_hashes == set(disk_hashes.keys()), (
        f"{svg_path.name}: embedded WOFF2 bytes do not match assets/fonts/*.woff2"
    )

    mono_weights_seen: set[int] = set()
    for family, weight, woff_bytes in blobs:
        tt = TTFont(io.BytesIO(woff_bytes))
        records = [(r.nameID, r.toUnicode()) for r in tt["name"].names]
        by_id: dict[int, list[str]] = {}
        for nid, val in records:
            by_id.setdefault(nid, []).append(val)

        assert by_id.get(0) and all(v.strip() for v in by_id[0]), (
            f"{svg_path.name}: ({family}, {weight}) missing nameID=0 copyright"
        )
        assert by_id.get(14) and any("scripts.sil.org/OFL" in v for v in by_id[14]), (
            f"{svg_path.name}: ({family}, {weight}) missing nameID=14 OFL URL"
        )

        # Subsetted derivative fonts must not retain reserved font names in primary name records.
        if tt["maxp"].numGlyphs < 500:
            for nid in (1, 3, 4, 6, 16, 17):
                for val in by_id.get(nid, []):
                    low = val.lower()
                    assert "plex" not in low and "ibm" not in low, (
                        f"{svg_path.name}: subsetted font ({family}, {weight}) "
                        f"nameID={nid} retains reserved token in {val!r}"
                    )

        if family == "FastCDC Mono":
            mono_weights_seen.add(weight)
            assert any("IBM Corp." in v for v in by_id[0])
            assert any(v.startswith("FastCDC Mono") for v in by_id.get(1, []))
            assert any(v.startswith("FastCDC Mono") for v in by_id.get(4, []))
            assert any(v.startswith("FastCDCMono-") for v in by_id.get(6, []))

    assert mono_weights_seen == {400, 600}, (
        f"{svg_path.name}: expected FastCDC Mono weights {{400, 600}}, got {mono_weights_seen}"
    )
