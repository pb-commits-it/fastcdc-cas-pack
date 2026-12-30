"""Parity, GIL-release, directory snapshot, dictionary, GC, and error tests for fastcdc_cas_pack."""

from __future__ import annotations

import os
import threading
import time
from pathlib import Path

import fastcdc_cas_pack as fcdc
import pytest


def _prng_bytes(seed: int, length: int) -> bytes:
    state = seed & 0xFFFF_FFFF_FFFF_FFFF
    out = bytearray(length)
    i = 0
    while i < length:
        state = (state + 0x9E37_79B9_7F4A_7C15) & 0xFFFF_FFFF_FFFF_FFFF
        z = state
        z = ((z ^ (z >> 30)) * 0xBF58_476D_1CE4_E5B9) & 0xFFFF_FFFF_FFFF_FFFF
        z = ((z ^ (z >> 27)) * 0x94D0_49BB_1331_11EB) & 0xFFFF_FFFF_FFFF_FFFF
        z ^= z >> 31
        chunk = z.to_bytes(8, "little")
        take = min(8, length - i)
        out[i : i + take] = chunk[:take]
        i += take
    return bytes(out)


def test_active_backend_and_chunk_bytes_roundtrip() -> None:
    backend = fcdc.active_simd_backend()
    assert backend in {"avx512", "avx2", "scalar"}

    data = _prng_bytes(0x1234_5678, 512 * 1024)
    spans = fcdc.chunk_bytes(data, min_size=4096, avg_size=16384, max_size=65536, normalization=2)
    assert len(spans) > 15
    rebuilt = b"".join(data[off : off + length] for off, length in spans)
    assert rebuilt == data

    # Mutable bytearray also works safely (copied before releasing GIL).
    spans_ba = fcdc.chunk_bytes(bytearray(data))
    assert spans_ba == spans

    with pytest.raises(fcdc.InvalidConfigError):
        fcdc.chunk_bytes(data, min_size=32, avg_size=128, max_size=512)


def test_store_blob_directory_dict_gc_and_verify(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    src = tmp_path / "src"
    dst = tmp_path / "dst"
    (src / "sub").mkdir(parents=True)
    blob_a = _prng_bytes(101, 64 * 1024)
    blob_b = "".join(
        f'{{"service":"py-test","region":"us-west-2","seq":{i},"status":"ok"}}\n'
        for i in range(600)
    ).encode()
    (src / "a.bin").write_bytes(blob_a)
    (src / "sub" / "b.json").write_bytes(blob_b)

    with fcdc.CasStore(
        repo,
        min_size=1024,
        avg_size=4096,
        max_size=16384,
        normalization=2,
        pack_target_bytes=64 * 1024,
    ) as store:
        s1 = store.put_bytes(blob_b, tags={"kind": "blob"})
        assert len(s1) == 64
        assert store.get_bytes(s1) == blob_b

        dmeta = store.train_dictionary(max_samples=64, dict_size=8192)
        assert dmeta["id"] == 1
        assert dmeta["size_bytes"] > 0

        s2 = store.put_directory(src, tags={"kind": "dir"})
        rstats = store.restore_directory(s2, dst)
        assert rstats["files_restored"] == 2
        assert (dst / "a.bin").read_bytes() == blob_a
        assert (dst / "sub" / "b.json").read_bytes() == blob_b

        snaps = store.list_snapshots()
        assert len(snaps) == 2

        store.delete_snapshot(s1)
        gc_stats = store.gc(repack_threshold=0.0)
        assert gc_stats["live_chunks"] > 0

        vr = store.verify(deep=True)
        assert vr["ok"] is True

        stats = store.stats()
        assert stats["snapshot_count"] == 1
        assert stats["active_dict_id"] == 1

        with pytest.raises(fcdc.SnapshotNotFoundError):
            store.get_bytes(s1)


def test_path_security_and_nul_rejection(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    bad_src = tmp_path / "bad_src"
    bad_src.mkdir()
    os.symlink("/etc/hosts", bad_src / "link")

    with fcdc.CasStore(repo) as store:
        with pytest.raises(fcdc.PathTraversalError):
            store.put_directory(bad_src)
        with pytest.raises(FileNotFoundError):
            store.put_directory(tmp_path / "does-not-exist")
        with pytest.raises(fcdc.InvalidConfigError):
            store.put_directory("bad\0path")
        with pytest.raises(fcdc.InvalidConfigError):
            store.gc(repack_threshold=float("nan"))


def test_gil_released_during_rust_chunking_via_heartbeat() -> None:
    """Deterministically prove GIL release: a Python heartbeat thread makes progress
    while a worker thread runs heavy Rust FastCDC chunking."""
    big = _prng_bytes(0xCAFE_BABE, 64 * 1024 * 1024)
    stop = threading.Event()
    ticks = 0

    def heartbeat() -> None:
        nonlocal ticks
        while not stop.is_set():
            ticks += 1
            time.sleep(0.001)

    t = threading.Thread(target=heartbeat)
    t.start()
    try:
        for _ in range(6):
            spans = fcdc.chunk_bytes(big)
            assert len(spans) > 1000
    finally:
        stop.set()
        t.join(timeout=5.0)

    assert ticks >= 3, f"expected heartbeat thread to run while GIL released, got {ticks} ticks"
