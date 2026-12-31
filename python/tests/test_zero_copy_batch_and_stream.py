"""Verify zero-copy PEP-3118 buffers, batch/stream APIs, re-entrancy safety, and v0.2 store APIs."""

from __future__ import annotations

import array
import io
import mmap
import re
import threading
import time
from pathlib import Path

import fastcdc_cas_pack as fcdc
import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]


def _prng_bytes(seed: int, n: int) -> bytes:
    state = seed & 0xFFFFFFFFFFFFFFFF
    out = bytearray(n)
    i = 0
    while i < n:
        state = (state + 0x9E3779B97F4A7C15) & 0xFFFFFFFFFFFFFFFF
        z = state
        z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & 0xFFFFFFFFFFFFFFFF
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & 0xFFFFFFFFFFFFFFFF
        z ^= z >> 31
        chunk = z.to_bytes(8, "little")
        take = min(8, n - i)
        out[i : i + take] = chunk[:take]
        i += take
    return bytes(out)


class _SubBytes(bytes):
    """PEP-688 bytes subclass — must NEVER take the zero-copy path."""


def test_buffer_mode_classification_and_zero_copy_slices(tmp_path: Path) -> None:
    raw = _prng_bytes(0x1111, 64 * 1024)
    mv = memoryview(raw)
    sliced = mv[17:40000]
    nested = memoryview(mv[5:])[12:39995]
    assert sliced.tobytes() == nested.tobytes()

    # Zero-copy strictly for exact bytes, sliced/nested memoryview(bytes), and empty bytes.
    assert fcdc._buffer_mode(raw) == "zero_copy"
    assert fcdc._buffer_mode(sliced) == "zero_copy"
    assert fcdc._buffer_mode(nested) == "zero_copy"
    assert fcdc._buffer_mode(b"") == "zero_copy"
    assert fcdc._buffer_mode(memoryview(b"")[0:0]) == "zero_copy"

    # Safe copy for mutable, .toreadonly() over mutable, array('B'), mmap, subclass, strided!
    ba = bytearray(raw[:20000])
    mv_ba = memoryview(ba)
    mv_ba_ro = mv_ba.toreadonly()
    arr_b = array.array("B", raw[:16384])
    sub = _SubBytes(raw[:16384])
    strided = mv[::2]

    assert fcdc._buffer_mode(ba) == "copied"
    assert fcdc._buffer_mode(mv_ba) == "copied"
    assert fcdc._buffer_mode(mv_ba_ro) == "copied"
    assert fcdc._buffer_mode(arr_b) == "copied"
    assert fcdc._buffer_mode(sub) == "copied"
    assert fcdc._buffer_mode(strided) == "copied"

    mm_file = tmp_path / "mapped.bin"
    mm_file.write_bytes(raw[:16384])
    with mm_file.open("r+b") as fh, mmap.mmap(fh.fileno(), 0) as mm:
        assert fcdc._buffer_mode(mm) == "copied"
        assert fcdc.chunk_bytes(mm) == fcdc.chunk_bytes(raw[:16384])

    # Bit-exact chunk span parity across zero-copy and copied paths!
    expected_slice_spans = fcdc.chunk_bytes(raw[17:40000])
    assert fcdc.chunk_bytes(sliced) == expected_slice_spans
    assert fcdc.chunk_bytes(nested) == expected_slice_spans
    assert fcdc.chunk_bytes(ba) == fcdc.chunk_bytes(raw[:20000])
    assert fcdc.chunk_bytes(mv_ba_ro) == fcdc.chunk_bytes(raw[:20000])
    assert fcdc.chunk_bytes(arr_b) == fcdc.chunk_bytes(raw[:16384])
    assert fcdc.chunk_bytes(sub) == fcdc.chunk_bytes(raw[:16384])
    assert fcdc.chunk_bytes(strided) == fcdc.chunk_bytes(raw[::2])


def test_multibyte_ndim_and_closed_views_rejected(tmp_path: Path) -> None:
    arr_i = array.array("I", [1, 2, 3, 4])
    with pytest.raises(fcdc.InvalidConfigError):
        fcdc.chunk_bytes(arr_i)
    with pytest.raises(fcdc.InvalidConfigError):
        fcdc.chunk_bytes(memoryview(arr_i))

    mv_2d = memoryview(b"01234567").cast("B", (2, 4))
    with pytest.raises(fcdc.InvalidConfigError):
        fcdc.chunk_bytes(mv_2d)

    closed = memoryview(b"abcdef")
    closed.release()
    with pytest.raises(ValueError):
        fcdc.chunk_bytes(closed)

    # Strided 1D single-byte view succeeds with exact logical bytes!
    strided = memoryview(b"0123456789")[::2]
    assert fcdc.chunk_bytes(strided) == [(0, 5)]
    with fcdc.CasStore(tmp_path / "repo") as store:
        sid = store.put_bytes(strided)
        assert store.get_bytes(sid) == b"02468"


def test_concurrent_bytearray_and_toreadonly_mutation_safety() -> None:
    ba = bytearray(_prng_bytes(0x2222, 64 * 1024))
    ro = memoryview(ba).toreadonly()
    stop = threading.Event()

    def mutator() -> None:
        v = 0
        while not stop.is_set():
            ba[0:4096] = bytes([v & 0xFF]) * 4096
            ba[-4096:] = bytes([(v ^ 0xAA) & 0xFF]) * 4096
            v += 1

    t = threading.Thread(target=mutator, daemon=True)
    t.start()
    try:
        for _ in range(40):
            spans_ba = fcdc.chunk_bytes(ba, min_size=512, avg_size=2048, max_size=8192)
            assert sum(length for _, length in spans_ba) == len(ba)
            spans_ro = fcdc.chunk_bytes(ro, min_size=512, avg_size=2048, max_size=8192)
            assert sum(length for _, length in spans_ro) == len(ba)
    finally:
        stop.set()
        t.join(timeout=5.0)


def test_stream_chunker_and_put_get_stream_parity_and_callback_edge_cases(tmp_path: Path) -> None:
    data = _prng_bytes(0x3333, 96 * 1024)
    expected_spans = fcdc.chunk_bytes(data, min_size=512, avg_size=2048, max_size=8192)
    expected_chunks = [data[o : o + n] for o, n in expected_spans]

    sc = fcdc.StreamChunker(min_size=512, avg_size=2048, max_size=8192)
    for feed_size in (1, 17, 63, 4096, 65536):
        sc.reset()
        got: list[bytes] = []
        mv = memoryview(data)
        for pos in range(0, len(data), feed_size):
            got.extend(sc.feed(mv[pos : pos + feed_size]))
        got.extend(sc.finish())
        # Repeated finish() is idempotent.
        assert sc.finish() == []
        assert got == expected_chunks

    with fcdc.CasStore(tmp_path / "repo") as store:
        # Standard BytesIO roundtrip.
        sid = store.put_stream(io.BytesIO(data), read_size=4096, tags={"src": "stream"})
        sink = io.BytesIO()
        written = store.get_stream(sid, sink)
        assert written == len(data)
        assert sink.getvalue() == data

        # Short-writing sink (writes at most 113 bytes per call).
        class ShortWriter:
            def __init__(self) -> None:
                self.buf = bytearray()

            def write(self, chunk: bytes) -> int:
                assert isinstance(chunk, bytes)
                take = min(113, len(chunk))
                self.buf.extend(chunk[:take])
                return take

        sw = ShortWriter()
        assert store.get_stream(sid, sw) == len(data)
        assert bytes(sw.buf) == data

        # Reader returning MORE bytes than requested (`> n` excess buffering).
        class ExcessReader:
            def __init__(self, payload: bytes) -> None:
                self.payload = payload
                self.done = False

            def read(self, _n: int) -> bytes:
                if self.done:
                    return b""
                self.done = True
                return self.payload

        sid_excess = store.put_stream(ExcessReader(data), read_size=64)
        assert store.get_bytes(sid_excess) == data

        # Reader returning None or str rejected cleanly.
        class NoneReader:
            def read(self, _n: int) -> None:
                return None

        class StrReader:
            def read(self, _n: int) -> str:
                return "not-bytes"

        with pytest.raises(fcdc.InvalidConfigError):
            store.put_stream(NoneReader())
        with pytest.raises(TypeError):
            store.put_stream(StrReader())

        # Custom Python exceptions inside .read() / .write() re-raised intact!
        class CustomBoomError(Exception):
            pass

        class BoomReader:
            def read(self, _n: int) -> bytes:
                raise CustomBoomError("read-boom")

        class BoomWriter:
            def write(self, _b: bytes) -> int:
                raise CustomBoomError("write-boom")

        with pytest.raises(CustomBoomError, match="read-boom"):
            store.put_stream(BoomReader())
        with pytest.raises(CustomBoomError, match="write-boom"):
            store.get_stream(sid, BoomWriter())


def test_reentrant_stream_callback_raises_and_concurrent_second_handle_completes(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    with fcdc.CasStore(repo) as store:
        seed_payload = _prng_bytes(0x4444, 16 * 1024)
        seed_id = store.put_bytes(seed_payload)

        # (a1) Same-handle re-entrant call inside .read() raises RuntimeError immediately!
        class SameHandleReentrantReader:
            def read(self, _n: int) -> bytes:
                store.stats()
                return b""

        with pytest.raises(RuntimeError, match="re-entrant"):
            store.put_stream(SameHandleReentrantReader())

        # (a2) Second-handle open inside .read() raises RuntimeError instead of flock deadlock!
        class SecondHandleReentrantReader:
            def read(self, _n: int) -> bytes:
                fcdc.CasStore(repo)
                return b""

        with pytest.raises(RuntimeError, match="re-entrant"):
            store.put_stream(SecondHandleReentrantReader())

        # (b) Slow put_stream + concurrent get_bytes on a second handle in another thread
        # both complete cleanly well within 5 seconds (proving GIL release & clean flock order).
        stream_data = _prng_bytes(0x4445, 32 * 1024)
        started = threading.Event()

        class SlowReader:
            def __init__(self, payload: bytes) -> None:
                self.payload = payload
                self.pos = 0

            def read(self, n: int) -> bytes:
                started.set()
                time.sleep(0.02)
                if self.pos >= len(self.payload):
                    return b""
                end = min(len(self.payload), self.pos + min(n, 8192))
                chunk = self.payload[self.pos : end]
                self.pos = end
                return chunk

        reader_result: list[bytes] = []
        reader_err: list[BaseException] = []

        def concurrent_reader() -> None:
            try:
                started.wait(timeout=2.0)
                with fcdc.CasStore(repo) as other:
                    reader_result.append(other.get_bytes(seed_id))
            except BaseException as exc:
                reader_err.append(exc)

        t = threading.Thread(target=concurrent_reader)
        t.start()
        t0 = time.monotonic()
        new_id = store.put_stream(SlowReader(stream_data), read_size=8192)
        t.join(timeout=5.0)
        elapsed = time.monotonic() - t0
        assert not t.is_alive(), "concurrent reader thread hung"
        assert elapsed < 5.0
        assert not reader_err, f"concurrent reader failed: {reader_err}"
        assert reader_result == [seed_payload]
        assert store.get_bytes(new_id) == stream_data


def test_chunk_bytes_batch_and_store_batch_single_generation(tmp_path: Path) -> None:
    blobs = [_prng_bytes(0x5500 + i, 8192 + i * 317) for i in range(16)]
    batch_spans = fcdc.chunk_bytes_batch(
        [memoryview(b) if i % 2 == 0 else bytearray(b) for i, b in enumerate(blobs)],
        min_size=512,
        avg_size=2048,
        max_size=8192,
    )
    assert batch_spans == [
        fcdc.chunk_bytes(b, min_size=512, avg_size=2048, max_size=8192) for b in blobs
    ]

    with fcdc.CasStore(
        tmp_path / "repo",
        min_size=512,
        avg_size=2048,
        max_size=8192,
        pack_target_bytes=256 * 1024,
    ) as store:
        gen_before = store.stats()["generation"]
        ids = store.put_bytes_batch(
            [memoryview(b) for b in blobs],
            tags={"batch": "16"},
        )
        assert len(ids) == 16
        assert store.stats()["generation"] == gen_before + 1
        assert store.get_bytes_batch(ids) == blobs
        snaps = store.list_snapshots()
        assert len(snaps) == 16
        assert all(isinstance(s["merkle_root"], str) and len(s["merkle_root"]) == 64 for s in snaps)


def test_python_v02_repack_merkle_diff_bundle_and_scrub(tmp_path: Path) -> None:
    repo_a = tmp_path / "repo-a"
    repo_b = tmp_path / "repo-b"
    bundle_v1 = tmp_path / "v1.bundle"
    bundle_v2 = tmp_path / "v2.delta.bundle"

    src_v1 = tmp_path / "src-v1"
    src_v2 = tmp_path / "src-v2"
    src_v1.mkdir()
    src_v2.mkdir()
    f1 = _prng_bytes(0x6601, 24 * 1024)
    f2 = _prng_bytes(0x6602, 16 * 1024)
    (src_v1 / "a.bin").write_bytes(f1)
    (src_v1 / "b.bin").write_bytes(f2)

    (src_v2 / "a.bin").write_bytes(f1[:64] + b"X" * 32 + f1[64:])
    (src_v2 / "c.bin").write_bytes(_prng_bytes(0x6603, 12 * 1024))

    with fcdc.CasStore(
        repo_a,
        min_size=512,
        avg_size=2048,
        max_size=8192,
        pack_target_bytes=256 * 1024,
    ) as store_a:
        s1 = store_a.put_directory(src_v1, tags={"rev": "v1"})
        s2 = store_a.put_directory(src_v2, tags={"rev": "v2"})
        s_del = store_a.put_bytes(_prng_bytes(0x6604, 10 * 1024))
        store_a.delete_snapshot(s_del)

        m1 = store_a.merkle_root(s1)
        m2 = store_a.merkle_root(s2)
        assert len(m1) == 64 and m1 != m2

        diff = store_a.diff_snapshots(s1, s2)
        assert diff["files_added"] == 1
        assert diff["files_removed"] == 1
        assert diff["files_modified"] == 1
        assert diff["base_merkle_root"] == m1
        assert diff["target_merkle_root"] == m2

        gc_plan = store_a.plan_gc(repack_threshold=0.0)
        assert gc_plan["packs_to_delete"] >= 1

        repack_plan = store_a.plan_repack(min_pack_fill_ratio=0.90, repack_threshold=0.0)
        assert repack_plan["packs_to_delete"] >= 1
        repack_stats = store_a.repack(min_pack_fill_ratio=0.90, repack_threshold=0.0)
        assert repack_stats["packs_deleted"] >= 1

        exp1 = store_a.export_snapshot(s1, bundle_v1)
        exp2 = store_a.export_snapshot(s2, bundle_v2, base_snapshot_id=s1)
        assert exp1["merkle_root"] == m1
        assert exp2["chunks_skipped_from_base"] > 0

        scrub_a = store_a.scrub(deep=True, threads=2)
        assert scrub_a["ok"] is True
        assert scrub_a["findings"] == []

    with fcdc.CasStore(repo_b) as store_b:
        # Wrong expected_snapshot_id fails closed!
        with pytest.raises(fcdc.CorruptionError):
            store_b.import_snapshot(bundle_v1, expected_snapshot_id=s2)

        imp1 = store_b.import_snapshot(bundle_v1, expected_snapshot_id=s1, max_total_bytes=0)
        imp2 = store_b.import_snapshot(bundle_v2, expected_snapshot_id=s2, max_total_bytes=None)
        assert imp1["snapshot_id"] == s1
        assert imp2["snapshot_id"] == s2

        out_v2 = tmp_path / "restored-v2"
        store_b.restore_directory(s2, out_v2)
        assert (out_v2 / "a.bin").read_bytes() == (src_v2 / "a.bin").read_bytes()
        assert (out_v2 / "c.bin").read_bytes() == (src_v2 / "c.bin").read_bytes()
        assert store_b.scrub(deep=True, threads=2)["ok"] is True

    # Failed rename in export_snapshot (dest is an existing directory) cleans up its temp file.
    export_parent = tmp_path / "export-fail-parent"
    export_parent.mkdir()
    blocking_dir = export_parent / "already-a-dir"
    blocking_dir.mkdir()
    with fcdc.CasStore(repo_a) as store_a, pytest.raises(OSError):
        store_a.export_snapshot(s1, blocking_dir)
    leaked = [p.name for p in export_parent.iterdir() if p.name.startswith(".tmp-bundle-")]
    assert leaked == [], f"failed export_snapshot leaked temp file(s): {leaked}"


def test_get_stream_short_write_window_is_linear_not_quadratic(tmp_path: Path) -> None:
    payload = _prng_bytes(0x7711, 256 * 1024)

    class TinyStepWriter:
        def __init__(self, step: int) -> None:
            self.step = step
            self.out = bytearray()
            self.total_bytes_handed = 0

        def write(self, data: bytes) -> int:
            self.total_bytes_handed += len(data)
            take = min(self.step, len(data))
            self.out.extend(data[:take])
            return take

    with fcdc.CasStore(tmp_path / "repo") as store:
        sid = store.put_bytes(payload)
        writer = TinyStepWriter(step=32)
        n = store.get_stream(sid, writer)
        assert n == len(payload)
        assert bytes(writer.out) == payload
        # Without adaptive windowing, 256 KiB / 32 = 8192 calls would hand ~1 GiB total;
        # with adaptive O(n) windowing it stays well under 4x payload + 1 chunk window.
        assert writer.total_bytes_handed < len(payload) * 4 + 256 * 1024, (
            f"short-write adapter copied {writer.total_bytes_handed} B for {len(payload)} B payload"
        )


def test_zero_unsafe_audit_in_fastcdc_cas_py() -> None:
    src_dir = REPO_ROOT / "crates" / "fastcdc-cas-py" / "src"
    rs_files = sorted(src_dir.rglob("*.rs"))
    assert rs_files, f"no Rust sources found in {src_dir}"
    unsafe_re = re.compile(r"\bunsafe\b")

    for rs_file in rs_files:
        lines = rs_file.read_text("utf-8").splitlines()
        for idx, line in enumerate(lines, 1):
            code = line.split("//", 1)[0]
            assert not unsafe_re.search(code), (
                f"unexpected unsafe in {rs_file.name}:{idx}: {line.strip()}"
            )
