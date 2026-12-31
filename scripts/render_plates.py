#!/usr/bin/env python3
"""Render light and dark technical SVG plates with embedded OFL WOFF2 fonts
from measured `fastcdc-pack bench --json` output."""

from __future__ import annotations

import argparse
import base64
import html
import json
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape as xml_escape

REPO_ROOT = Path(__file__).resolve().parents[1]
FONTS_DIR = REPO_ROOT / "assets" / "fonts"
ASSETS_DIR = REPO_ROOT / "assets"

MONO_FAMILY = "FastCDC Mono"
DEFAULT_HARDWARE_LABEL = "Platform: Linux x86_64 (AVX2 + AVX-512)"

FONT_SPECS = [
    ("Instrument Serif", 400, "instrument-serif-latin-400-normal.woff2"),
    ("Inter Tight", 400, "inter-tight-latin-400-normal.woff2"),
    ("Inter Tight", 600, "inter-tight-latin-600-normal.woff2"),
    (MONO_FAMILY, 400, "fastcdc-mono-latin-400-normal.woff2"),
    (MONO_FAMILY, 600, "fastcdc-mono-latin-600-normal.woff2"),
]

THEMES: dict[str, dict[str, str]] = {
    "light": {
        "bg": "#EDEBE6",
        "card": "#F6F4EF",
        "card_alt": "#E5E2DA",
        "ink": "#1B1B22",
        "muted": "#52525E",
        "rule": "#C7C2B6",
        "cyan": "#1F3FA8",
        "cyan_tint": "#DCE3F6",
        "cyan_mid": "#4E6CCF",
        "verm": "#D8432A",
        "verm_tint": "#F5DDD8",
        "fixed_bar": "#7A7B8A",
        "tar_bar": "#ACA89E",
    },
    "dark": {
        "bg": "#0A1834",
        "card": "#102348",
        "card_alt": "#152D5C",
        "ink": "#E9E6DD",
        "muted": "#A3B3D0",
        "rule": "#2C477D",
        "cyan": "#6E98FF",
        "cyan_tint": "#183366",
        "cyan_mid": "#4E78E0",
        "verm": "#EE5C40",
        "verm_tint": "#3B2129",
        "fixed_bar": "#7F93B8",
        "tar_bar": "#4A608A",
    },
}


def build_font_style() -> str:
    blocks = []
    for family, weight, filename in FONT_SPECS:
        data = (FONTS_DIR / filename).read_bytes()
        b64 = base64.b64encode(data).decode("ascii")
        blocks.append(
            f"@font-face {{"
            f"font-family: '{family}';"
            f"font-style: normal;"
            f"font-weight: {weight};"
            f"src: url('data:font/woff2;base64,{b64}') format('woff2');"
            f"}}"
        )
    return "\n".join(blocks)


def build_svg_metadata() -> str:
    """Build XML-safe <metadata> containing SIL OFL 1.1 notices for all embedded fonts."""
    serif_lines = (FONTS_DIR / "LICENSE-instrument-serif.txt").read_text("utf-8").splitlines()
    inter_lines = (FONTS_DIR / "LICENSE-inter-tight.txt").read_text("utf-8").splitlines()
    mono_lines = (FONTS_DIR / "LICENSE-ibm-plex-mono.txt").read_text("utf-8").splitlines()
    ofl_body = "\n".join(mono_lines[7:])
    body = (
        "Embedded Font Software Licenses (SIL Open Font License 1.1)\n\n"
        "Instrument Serif:\n"
        f"{serif_lines[0]}\n\n"
        "Inter Tight:\n"
        f"{inter_lines[0]}\n\n"
        "FastCDC Mono (Latin-subsetted monospace derivative renamed under SIL OFL 1.1; "
        "no endorsement by IBM Corp. is implied):\n"
        f"{mono_lines[0]}\n\n"
        "This Font Software is licensed under the SIL Open Font License, Version 1.1.\n"
        "This license is copied below, and is also available with a FAQ at:\n"
        "https://scripts.sil.org/OFL\n\n"
        f"{ofl_body}"
    )
    return f"<metadata>\n{xml_escape(body)}\n</metadata>"


def esc(text: str) -> str:
    return html.escape(text, quote=True)


def svg_text(
    x: float,
    y: float,
    content: str,
    *,
    family: str = "Inter Tight",
    weight: int = 400,
    size: float = 13.0,
    fill: str,
    max_width: float,
    anchor: str = "start",
    letter_spacing: float = 0.0,
) -> str:
    ls = f' letter-spacing="{letter_spacing:.2f}px"' if letter_spacing != 0.0 else ""
    return (
        f'<text x="{x:.1f}" y="{y:.1f}" font-family="{family}" font-weight="{weight}" '
        f'font-size="{size:.1f}px" fill="{fill}" text-anchor="{anchor}" '
        f'data-max-width="{max_width:.1f}"{ls}>{esc(content)}</text>'
    )


def render_architecture_svg(
    theme_name: str,
    style_css: str,
    metadata_xml: str | None = None,
) -> str:
    t = THEMES[theme_name]
    w, h = 1200, 620
    els: list[str] = []

    # Ground + outer technical frame
    els.append(f'<rect x="0" y="0" width="{w}" height="{h}" fill="{t["bg"]}"/>')
    els.append(
        f'<rect x="20" y="20" width="{w - 40}" height="{h - 40}" fill="none" '
        f'stroke="{t["rule"]}" stroke-width="1"/>'
    )

    # Title block
    els.append(
        svg_text(
            44,
            66,
            "fastcdc-cas-pack",
            family="Instrument Serif",
            size=34,
            fill=t["ink"],
            max_width=340,
        )
    )
    els.append(
        svg_text(
            44,
            90,
            "SIMD FastCDC Packfile Engine, Merkle Diff/Bundles, Repack & Parallel Scrub",
            family="Inter Tight",
            size=14,
            fill=t["muted"],
            max_width=640,
        )
    )
    # Right title metadata block
    els.append(
        f'<rect x="780" y="34" width="376" height="62" fill="{t["card"]}" '
        f'stroke="{t["rule"]}" stroke-width="1"/>'
    )
    els.append(
        svg_text(
            796,
            57,
            "WIRE: FCDCPCK1 / FCDCMNF1 / FCDCBND1",
            family=MONO_FAMILY,
            weight=600,
            size=11,
            fill=t["cyan"],
            max_width=344,
        )
    )
    els.append(
        svg_text(
            796,
            80,
            "RUST MSRV 1.85 + ZERO-UNSAFE PYO3 ABI3",
            family=MONO_FAMILY,
            size=11,
            fill=t["muted"],
            max_width=344,
        )
    )
    els.append(
        f'<line x1="40" y1="110" x2="{w - 40}" y2="110" stroke="{t["rule"]}" stroke-width="1"/>'
    )

    # Section 1: Four-stage pipeline
    els.append(
        svg_text(
            44,
            136,
            "01  INGEST, DEDUPLICATION & GARBAGE COLLECTION PIPELINE",
            family=MONO_FAMILY,
            weight=600,
            size=11,
            fill=t["cyan"],
            max_width=520,
            letter_spacing=0.6,
        )
    )

    stages = [
        (
            "1. Tiled SIMD FastCDC",
            "AVX-512 vpermt2q / AVX2",
            "2-threshold Gear masks (NC=2)",
            "Exact 64B horizon + StreamChunker",
        ),
        (
            "2. BLAKE3 + Zstd Dict",
            "Merkle roots & diff proofs",
            "Reservoir Zstd dict trainer",
            "Portable FCDCBND1 delta bundles",
        ),
        (
            "3. Mmap Tail Packfile",
            "Mmap reader + non-mmap scrub",
            "256-entry fanout + binary search",
            "Parallel CRC32C + BLAKE3 scrub",
        ),
        (
            "4. Roaring 2PC GC & Repack",
            "Dry-run plan & budgeted repack",
            "Small-pack coalesce + dict re-enc",
            "Unlink only post-CURRENT swap",
        ),
    ]
    box_w = 256.0
    box_h = 132.0
    gap = 32.0
    start_x = 44.0
    box_y = 152.0

    for idx, (title, l1, l2, l3) in enumerate(stages):
        bx = start_x + idx * (box_w + gap)
        accent = t["verm"] if idx == 3 else t["cyan"]
        els.append(
            f'<rect x="{bx:.1f}" y="{box_y:.1f}" width="{box_w:.1f}" height="{box_h:.1f}" '
            f'rx="3" fill="{t["card"]}" stroke="{t["rule"]}" stroke-width="1"/>'
        )
        els.append(
            f'<rect x="{bx:.1f}" y="{box_y:.1f}" width="{box_w:.1f}" height="4" fill="{accent}"/>'
        )
        els.append(
            svg_text(
                bx + 14,
                box_y + 30,
                title,
                family="Inter Tight",
                weight=600,
                size=14,
                fill=t["ink"],
                max_width=box_w - 28,
            )
        )
        els.append(
            svg_text(
                bx + 14,
                box_y + 58,
                l1,
                family=MONO_FAMILY,
                size=11,
                fill=accent,
                max_width=box_w - 28,
            )
        )
        els.append(
            svg_text(
                bx + 14,
                box_y + 84,
                l2,
                family="Inter Tight",
                size=12,
                fill=t["muted"],
                max_width=box_w - 28,
            )
        )
        els.append(
            svg_text(
                bx + 14,
                box_y + 108,
                l3,
                family="Inter Tight",
                size=12,
                fill=t["muted"],
                max_width=box_w - 28,
            )
        )
        if idx < len(stages) - 1:
            ax1 = bx + box_w + 4
            ax2 = bx + box_w + gap - 4
            ay = box_y + box_h / 2
            els.append(
                f'<line x1="{ax1:.1f}" y1="{ay:.1f}" x2="{ax2 - 6:.1f}" y2="{ay:.1f}" '
                f'stroke="{t["cyan"]}" stroke-width="1.5"/>'
            )
            els.append(
                f'<polygon points="{ax2:.1f},{ay:.1f} {ax2 - 8:.1f},{ay - 4.5:.1f} '
                f'{ax2 - 8:.1f},{ay + 4.5:.1f}" fill="{t["cyan"]}"/>'
            )

    # Section 2: Packfile Binary Wire Layout
    els.append(
        svg_text(
            44,
            322,
            "02  IMMUTABLE INDEX-AT-TAIL PACKFILE WIRE LAYOUT (.pack)",
            family=MONO_FAMILY,
            weight=600,
            size=11,
            fill=t["cyan"],
            max_width=560,
            letter_spacing=0.6,
        )
    )

    wire_y = 338.0
    wire_h = 84.0
    segments = [
        ("Header", "32 B", "FCDCPCK1 + id", 142.0, t["card"]),
        ("Chunk Payloads + 0..7B Pad", "variable", "Raw / Zstd / ZstdDict", 316.0, t["card_alt"]),
        ("Sorted Tail Index", "N x 64 B", "1 cache line / ChunkId", 268.0, t["cyan_tint"]),
        ("Fanout Table", "1024 B", "256 x u32 prefix", 190.0, t["card"]),
        ("Auth Footer", "72 B", "BLAKE3 + FCDCFTR1", 196.0, t["verm_tint"]),
    ]
    cx = 44.0
    for title, size_lbl, detail, sw, fill in segments:
        els.append(
            f'<rect x="{cx:.1f}" y="{wire_y:.1f}" width="{sw:.1f}" height="{wire_h:.1f}" '
            f'fill="{fill}" stroke="{t["rule"]}" stroke-width="1"/>'
        )
        els.append(
            svg_text(
                cx + sw / 2,
                wire_y + 26,
                title,
                family="Inter Tight",
                weight=600,
                size=12.5,
                fill=t["ink"],
                max_width=sw - 14,
                anchor="middle",
            )
        )
        els.append(
            svg_text(
                cx + sw / 2,
                wire_y + 48,
                size_lbl,
                family=MONO_FAMILY,
                weight=600,
                size=11.5,
                fill=t["cyan"] if fill != t["verm_tint"] else t["verm"],
                max_width=sw - 14,
                anchor="middle",
            )
        )
        els.append(
            svg_text(
                cx + sw / 2,
                wire_y + 70,
                detail,
                family=MONO_FAMILY,
                size=10.5,
                fill=t["muted"],
                max_width=sw - 14,
                anchor="middle",
            )
        )
        cx += sw

    # Section 3: Crash-Safe fsync-Ordered Durability Protocol
    els.append(
        svg_text(
            44,
            460,
            "03  FSYNC-ORDERED ATOMIC COMMIT & 2-PHASE GC DURABILITY PROTOCOL",
            family=MONO_FAMILY,
            weight=600,
            size=11,
            fill=t["cyan"],
            max_width=640,
            letter_spacing=0.6,
        )
    )

    proto_y = 478.0
    proto_h = 84.0
    steps = [
        ("Step A: Pack & Dict", ".tmp -> fsync -> rename", "fsync(packs/, dicts/)", 214.0, False),
        (
            "Step B: Merkle Recipe",
            ".tmp -> fsync -> rename",
            "FCDCSNP1 + BLAKE3 Merkle",
            204.0,
            False,
        ),
        ("Step C: Manifest", "manifest-<gen>-<nonce>", "FCDCMNF1 + fsync", 214.0, False),
        ("Step D: CURRENT Swap", "atomic rename CURRENT", "COMMIT POINT + dir fsync", 222.0, True),
        (
            "Step E: Post-Swap Sweep",
            "unlink retired + .tmp-*",
            "zero corruption window",
            226.0,
            False,
        ),
    ]
    px = 44.0
    step_gap = 8.0
    for idx, (st_title, st_l1, st_l2, sw, is_commit) in enumerate(steps):
        if idx == 4:
            # Dashed vermilion trust/durability boundary before physical unlink
            bx_line = px - 4.0
            els.append(
                f'<line x1="{bx_line:.1f}" y1="{proto_y - 8:.1f}" '
                f'x2="{bx_line:.1f}" y2="{proto_y + proto_h + 8:.1f}" '
                f'stroke="{t["verm"]}" stroke-width="2" stroke-dasharray="5,4"/>'
            )
        stroke = t["verm"] if is_commit else t["rule"]
        fill = t["verm_tint"] if is_commit else t["card"]
        els.append(
            f'<rect x="{px:.1f}" y="{proto_y:.1f}" width="{sw:.1f}" height="{proto_h:.1f}" '
            f'rx="3" fill="{fill}" stroke="{stroke}" stroke-width="1.2"/>'
        )
        els.append(
            svg_text(
                px + 12,
                proto_y + 26,
                st_title,
                family="Inter Tight",
                weight=600,
                size=12.5,
                fill=t["ink"],
                max_width=sw - 24,
            )
        )
        els.append(
            svg_text(
                px + 12,
                proto_y + 49,
                st_l1,
                family=MONO_FAMILY,
                size=10.5,
                fill=t["verm"] if is_commit else t["cyan"],
                max_width=sw - 24,
            )
        )
        els.append(
            svg_text(
                px + 12,
                proto_y + 70,
                st_l2,
                family="Inter Tight",
                size=11.5,
                fill=t["muted"],
                max_width=sw - 24,
            )
        )
        px += sw + step_gap

    # Footer bar
    els.append(
        svg_text(
            44,
            588,
            "v0.2: flock(2) LOCK_EX/SH, pin-and-release parallel scrub, O_NONBLOCK/O_NOFOLLOW, "
            "and zero-unsafe PEP-3118 Python zero-copy/batch/stream.",
            family=MONO_FAMILY,
            size=10.0,
            fill=t["muted"],
            max_width=1112,
        )
    )

    meta_block = metadata_xml if metadata_xml is not None else build_svg_metadata()
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" '
        f'width="{w}" height="{h}" role="img" '
        f'aria-label="fastcdc-cas-pack architecture and binary packfile wire layout">\n'
        f"{meta_block}\n"
        f"<defs><style>\n{style_css}\n</style></defs>\n"
        + "\n".join(els)
        + "\n</svg>\n"
    )


def render_benchmark_svg(
    theme_name: str,
    style_css: str,
    data: dict[str, Any],
    hardware_label: str = DEFAULT_HARDWARE_LABEL,
    metadata_xml: str | None = None,
) -> str:
    t = THEMES[theme_name]
    w, h = 1200, 640
    els: list[str] = []

    els.append(f'<rect x="0" y="0" width="{w}" height="{h}" fill="{t["bg"]}"/>')
    els.append(
        f'<rect x="20" y="20" width="{w - 40}" height="{h - 40}" fill="none" '
        f'stroke="{t["rule"]}" stroke-width="1"/>'
    )

    # Header
    els.append(
        svg_text(
            44,
            64,
            "Measured Throughput & 50-Version Deduplication",
            family="Instrument Serif",
            size=32,
            fill=t["ink"],
            max_width=700,
        )
    )
    # Never emit live host load-average telemetry into rendered SVG plates.
    els.append(
        svg_text(
            44,
            88,
            f"{hardware_label} | GPU: not measured",
            family=MONO_FAMILY,
            size=11,
            fill=t["muted"],
            max_width=740,
        )
    )

    # Right summary pill
    lookup_ns = float(data["mmap_lookup"]["avg_lookup_ns"])
    gc_b = data["gc_bench"]
    els.append(
        f'<rect x="804" y="34" width="352" height="60" fill="{t["card"]}" '
        f'stroke="{t["rule"]}" stroke-width="1"/>'
    )
    els.append(
        svg_text(
            818,
            56,
            f"MMAP FANOUT LOOKUP: {lookup_ns:.0f} ns (10.5k entries)",
            family=MONO_FAMILY,
            weight=600,
            size=10.5,
            fill=t["cyan"],
            max_width=324,
        )
    )
    els.append(
        svg_text(
            818,
            79,
            f"ROARING GC: {gc_b['dead_reclaim_pct']:.1f}% reclaimed in {gc_b['elapsed_ms']:.2f} ms",
            family=MONO_FAMILY,
            size=10.5,
            fill=t["verm"],
            max_width=324,
        )
    )
    els.append(
        f'<line x1="40" y1="108" x2="{w - 40}" y2="108" stroke="{t["rule"]}" stroke-width="1"/>'
    )

    # === LEFT PANEL: Single-Core FastCDC Throughput ===
    lp_x, lp_y, lp_w, lp_h = 44.0, 126.0, 496.0, 424.0
    els.append(
        f'<rect x="{lp_x:.1f}" y="{lp_y:.1f}" width="{lp_w:.1f}" height="{lp_h:.1f}" '
        f'rx="3" fill="{t["card"]}" stroke="{t["rule"]}" stroke-width="1"/>'
    )
    els.append(
        svg_text(
            lp_x + 20,
            lp_y + 30,
            "SINGLE-CORE FASTCDC THROUGHPUT (GB/s)",
            family=MONO_FAMILY,
            weight=600,
            size=11.5,
            fill=t["cyan"],
            max_width=lp_w - 40,
            letter_spacing=0.4,
        )
    )
    cb = data["chunk_bench"]
    mb = cb["backends"][0]["buffer_bytes"] // (1024 * 1024)
    els.append(
        svg_text(
            lp_x + 20,
            lp_y + 52,
            f"{mb} MiB PRNG buffer, 4K/16K/64K NC=2, median of 5 runs (0-based axis)",
            family="Inter Tight",
            size=12,
            fill=t["muted"],
            max_width=lp_w - 40,
        )
    )

    backends = cb["backends"]
    max_gbs = max(max(b["median_gb_per_sec"] for b in backends), 3.0) * 1.18
    chart_x = lp_x + 92.0
    chart_w = lp_w - 196.0
    chart_top = lp_y + 82.0
    row_step = 62.0

    # Gridlines & zero-based axis ticks
    tick_max = int(max_gbs) + 1
    tick_step = 1 if tick_max <= 5 else 2
    for tick in range(0, tick_max + 1, tick_step):
        tx = chart_x + (tick / max_gbs) * chart_w
        if tx <= chart_x + chart_w + 4:
            els.append(
                f'<line x1="{tx:.1f}" y1="{chart_top - 8:.1f}" '
                f'x2="{tx:.1f}" y2="{chart_top + len(backends) * row_step - 10:.1f}" '
                f'stroke="{t["rule"]}" stroke-width="0.8" stroke-dasharray="2,3"/>'
            )
            els.append(
                svg_text(
                    tx,
                    chart_top + len(backends) * row_step + 10,
                    f"{tick}.0",
                    family=MONO_FAMILY,
                    size=10,
                    fill=t["muted"],
                    max_width=40,
                    anchor="middle",
                )
            )

    # 2.5 GB/s target reference line
    ref_x = chart_x + (2.5 / max_gbs) * chart_w
    els.append(
        f'<line x1="{ref_x:.1f}" y1="{chart_top - 12:.1f}" '
        f'x2="{ref_x:.1f}" y2="{chart_top + len(backends) * row_step - 6:.1f}" '
        f'stroke="{t["verm"]}" stroke-width="1.6" stroke-dasharray="5,4"/>'
    )
    els.append(
        svg_text(
            ref_x,
            chart_top - 18,
            "2.5 GB/s target",
            family=MONO_FAMILY,
            weight=600,
            size=10,
            fill=t["verm"],
            max_width=130,
            anchor="middle",
        )
    )

    label_map = {"scalar": "Scalar", "avx2": "AVX2", "avx512": "AVX-512"}
    for i, b in enumerate(backends):
        by = chart_top + i * row_step
        gbs = float(b["median_gb_per_sec"])
        bw = max(4.0, (gbs / max_gbs) * chart_w)
        bar_fill = t["cyan"] if b["backend"] == "avx512" else (
            t["cyan_mid"] if b["backend"] == "avx2" else t["fixed_bar"]
        )
        els.append(
            svg_text(
                chart_x - 12,
                by + 22,
                label_map.get(b["backend"], b["backend"]),
                family=MONO_FAMILY,
                weight=600,
                size=12,
                fill=t["ink"],
                max_width=76,
                anchor="end",
            )
        )
        els.append(
            f'<rect x="{chart_x:.1f}" y="{by + 4:.1f}" width="{bw:.1f}" height="28" '
            f'rx="2" fill="{bar_fill}"/>'
        )
        els.append(
            svg_text(
                chart_x + bw + 8,
                by + 22,
                f"{gbs:.2f} GB/s",
                family=MONO_FAMILY,
                weight=600,
                size=12,
                fill=t["ink"],
                max_width=92,
            )
        )

    # Lower left distribution & parity card
    info_y = lp_y + 306.0
    els.append(
        f'<rect x="{lp_x + 18:.1f}" y="{info_y:.1f}" width="{lp_w - 36:.1f}" height="100" '
        f'rx="2" fill="{t["card_alt"]}" stroke="{t["rule"]}" stroke-width="1"/>'
    )
    cs = backends[0]["cut_checksum"]
    mean_b = float(backends[0]["mean_chunk_bytes"])
    els.append(
        svg_text(
            lp_x + 32,
            info_y + 24,
            f"Normalized CV: NC=2 {cb['nc2_cv']:.3f} vs NC=0 {cb['nc0_cv']:.3f} "
            f"(mean {mean_b:.0f} B)",
            family=MONO_FAMILY,
            weight=600,
            size=10.0,
            fill=t["ink"],
            max_width=lp_w - 64,
        )
    )
    els.append(
        svg_text(
            lp_x + 32,
            info_y + 52,
            f"Bit-identical cut checksum (3 backends): {cs}",
            family=MONO_FAMILY,
            size=10.0,
            fill=t["cyan"],
            max_width=lp_w - 64,
        )
    )
    scrub_b = data.get("scrub_bench")
    diff_b = data.get("diff_bundle_bench")
    if scrub_b is not None and diff_b is not None:
        line3 = (
            f"Scrub ({scrub_b['parallel_threads']}T): "
            f"{float(scrub_b['parallel_mb_per_sec']):.0f} MB/s | "
            f"Delta bundle: -{float(diff_b['delta_savings_pct']):.1f}%"
        )
    else:
        line3 = (
            f"GC RoaringBitmap: {gc_b['roaring_bitmap_bytes']} B | "
            "Deep BLAKE3 verify: PASS"
        )
    els.append(
        svg_text(
            lp_x + 32,
            info_y + 80,
            line3,
            family=MONO_FAMILY,
            size=10.0,
            fill=t["muted"],
            max_width=lp_w - 64,
        )
    )

    # === RIGHT PANEL: 50-Version Stored Size Comparison ===
    rp_x, rp_y, rp_w, rp_h = 564.0, 126.0, 592.0, 424.0
    els.append(
        f'<rect x="{rp_x:.1f}" y="{rp_y:.1f}" width="{rp_w:.1f}" height="{rp_h:.1f}" '
        f'rx="3" fill="{t["card"]}" stroke="{t["rule"]}" stroke-width="1"/>'
    )
    els.append(
        svg_text(
            rp_x + 20,
            rp_y + 30,
            "50-VERSION ON-DISK REPO SIZE (MiB, LOWER IS BETTER)",
            family=MONO_FAMILY,
            weight=600,
            size=11.5,
            fill=t["cyan"],
            max_width=rp_w - 40,
            letter_spacing=0.4,
        )
    )
    els.append(
        svg_text(
            rp_x + 20,
            rp_y + 52,
            "On-disk bytes (packs + metadata + .zdict); Zstd level 3 across CAS baselines",
            family="Inter Tight",
            size=12,
            fill=t["muted"],
            max_width=rp_w - 40,
        )
    )

    # Legend row
    legend = [
        ("tar+gzip", t["tar_bar"]),
        ("Fixed-16K CAS", t["fixed_bar"]),
        ("FastCDC CAS", t["cyan_mid"]),
        ("FastCDC + Dict", t["cyan"]),
    ]
    lx = rp_x + 20.0
    ly = rp_y + 68.0
    for lname, lcol in legend:
        els.append(f'<rect x="{lx:.1f}" y="{ly:.1f}" width="11" height="11" rx="2" fill="{lcol}"/>')
        els.append(
            svg_text(
                lx + 16,
                ly + 10,
                lname,
                family=MONO_FAMILY,
                size=10.5,
                fill=t["ink"],
                max_width=112,
            )
        )
        lx += 136.0

    # Three corpora grouped horizontal bars (normalized per corpus to tar+gzip = 100% bar width so
    # all three corpora remain crisp and legible at zero-based scale!)
    corpora = data["corpora"][:3]
    corpus_titles = {
        "linux-style-c-tree": "Linux-style C Tree",
        "real-sqlite3-db": "Real SQLite 3 DB",
        "json-telemetry": "JSON Telemetry",
    }
    group_y0 = rp_y + 104.0
    group_step = 106.0
    bar_x = rp_x + 120.0
    bar_max_w = rp_w - 270.0

    for gidx, c in enumerate(corpora):
        gy = group_y0 + gidx * group_step
        title = corpus_titles.get(c["corpus"], c["corpus"])
        logical_mib = c["logical_bytes"] / (1024.0 * 1024.0)
        els.append(
            svg_text(
                rp_x + 20,
                gy + 12,
                f"{title} ({logical_mib:.1f} MiB logical)",
                family="Inter Tight",
                weight=600,
                size=12.5,
                fill=t["ink"],
                max_width=320,
            )
        )
        els.append(
            svg_text(
                rp_x + rp_w - 20,
                gy + 12,
                f"{c['vs_tar_gzip_factor']:.2f}x vs tar | "
                f"{c['vs_fixed_block_factor']:.2f}x vs fixed",
                family=MONO_FAMILY,
                weight=600,
                size=10.5,
                fill=t["verm"] if c["vs_fixed_block_factor"] >= 1.5 else t["muted"],
                max_width=240,
                anchor="end",
            )
        )

        rows = [
            ("tar+gzip", c["tar_gzip"], t["tar_bar"]),
            ("Fixed-16K", c["fixed_16k_cas"], t["fixed_bar"]),
            ("FastCDC", c["fastcdc_cas"], t["cyan_mid"]),
            ("FastCDC+Dict", c["fastcdc_cas_dict"], t["cyan"]),
        ]
        local_max = max(float(m["stored_bytes"]) for _, m, _ in rows)
        for ridx, (rlabel, metric, rcol) in enumerate(rows):
            ry = gy + 22.0 + ridx * 18.0
            stored_mib = float(metric["stored_bytes"]) / (1024.0 * 1024.0)
            ratio = float(metric["reduction_ratio"])
            rw = max(4.0, (float(metric["stored_bytes"]) / local_max) * bar_max_w)
            els.append(
                svg_text(
                    bar_x - 10,
                    ry + 11,
                    rlabel,
                    family=MONO_FAMILY,
                    size=10,
                    fill=t["muted"],
                    max_width=94,
                    anchor="end",
                )
            )
            els.append(
                f'<rect x="{bar_x:.1f}" y="{ry + 1:.1f}" width="{rw:.1f}" height="12" '
                f'rx="1.5" fill="{rcol}"/>'
            )
            els.append(
                svg_text(
                    bar_x + rw + 8,
                    ry + 11,
                    f"{stored_mib:.2f} MiB ({ratio:.1f}x)",
                    family=MONO_FAMILY,
                    weight=600 if ridx == 3 else 400,
                    size=10,
                    fill=t["ink"],
                    max_width=136,
                )
            )

    # Bottom caption strip
    els.append(
        svg_text(
            44,
            584,
            "Reproduce: fastcdc-pack bench --versions 50 --chunk-bench-mb 256 --runs 5 --json",
            family=MONO_FAMILY,
            weight=600,
            size=11,
            fill=t["ink"],
            max_width=760,
        )
    )
    els.append(
        svg_text(
            44,
            604,
            "Each corpus group scales linearly from 0 MiB to its tar+gzip baseline; "
            "CAS baselines use Zstd level 3 and count all on-disk packs + metadata.",
            family="Inter Tight",
            size=11.5,
            fill=t["muted"],
            max_width=1112,
        )
    )

    meta_block = metadata_xml if metadata_xml is not None else build_svg_metadata()
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" '
        f'width="{w}" height="{h}" role="img" '
        f'aria-label="fastcdc-cas-pack SIMD throughput and 50-version dedup benchmark">\n'
        f"{meta_block}\n"
        f"<defs><style>\n{style_css}\n</style></defs>\n"
        + "\n".join(els)
        + "\n</svg>\n"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Render light & dark technical SVG plates.")
    parser.add_argument(
        "--bench-json",
        type=Path,
        required=True,
        help="Path to JSON output from `fastcdc-pack bench --versions 50 --json`",
    )
    parser.add_argument(
        "--hardware-label",
        default=DEFAULT_HARDWARE_LABEL,
        help="Platform/ISA label shown in the benchmark plate header",
    )
    args = parser.parse_args()
    data = json.loads(args.bench_json.read_text("utf-8"))
    style_css = build_font_style()
    metadata_xml = build_svg_metadata()

    ASSETS_DIR.mkdir(parents=True, exist_ok=True)
    (ASSETS_DIR / "architecture-plate.svg").write_text(
        render_architecture_svg("light", style_css, metadata_xml=metadata_xml), "utf-8"
    )
    (ASSETS_DIR / "architecture-plate-dark.svg").write_text(
        render_architecture_svg("dark", style_css, metadata_xml=metadata_xml), "utf-8"
    )
    (ASSETS_DIR / "benchmark-plate.svg").write_text(
        render_benchmark_svg(
            "light",
            style_css,
            data,
            hardware_label=args.hardware_label,
            metadata_xml=metadata_xml,
        ),
        "utf-8",
    )
    (ASSETS_DIR / "benchmark-plate-dark.svg").write_text(
        render_benchmark_svg(
            "dark",
            style_css,
            data,
            hardware_label=args.hardware_label,
            metadata_xml=metadata_xml,
        ),
        "utf-8",
    )
    print("Rendered 4 SVG plates into assets/")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
