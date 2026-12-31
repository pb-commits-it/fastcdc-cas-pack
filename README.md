# fastcdc-cas-pack

Embeddable SIMD-accelerated Gear-hash FastCDC content-addressed packfile engine with BLAKE3 Merkle manifests, semantic snapshot diff, portable streaming delta bundles, Zstd dictionary training, mmap tail-indexed packfiles, crash-safe Roaring-bitmap GC & multi-pack repack, and parallel integrity scrubbing — exposed as a Rust library, a CLI (`fastcdc-pack`), and a zero-dependency, zero-`unsafe` `cp312-abi3` Python wheel (via PyO3).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/architecture-plate-dark.svg">
  <img alt="fastcdc-cas-pack architecture and binary packfile wire layout" src="assets/architecture-plate.svg" width="100%">
</picture>

## Why This Exists

Content-defined chunking (CDC) solves the byte-shift problem of fixed-block deduplication across versioned trees: inserting a few bytes near the start of a source file or JSON array shifts every downstream fixed-block boundary, whereas CDC re-synchronizes after a single chunk. Production backup tools (`restic`, `borg`, `casync`) keep strong CDC engines locked inside CLI monoliths. `fastcdc-cas-pack` exposes the storage engine directly as an embeddable Rust + Python primitive for model checkpoints, dataset snapshots, SQLite backups, and build caches.

## Core Design

1. **Exact Tiled Multi-Lane SIMD FastCDC (`Scalar` / `AVX2` / `AVX-512`)** *(AVX-512 compiles automatically on `rustc >= 1.89` via `build.rs`; MSRV `1.85.0` compiles cleanly with `AVX2` and `Scalar`)*
   - Uses a 2-threshold normalized Gear rolling hash (`h = (h << 1).wrapping_add(GEAR[b])`, default `4 KiB / 16 KiB / 64 KiB`, `NC=2`) with sparse upper-bit masks distributed across bits `[16..64)` so cut decisions depend on a 48–64 byte window.
   - Because $2^{64} \equiv 0 \pmod{2^{64}}$, even with `wrapping_add` carries, `h_t` depends strictly on the preceding 64 bytes (`data[t-63..=t]`). After scanning offsets `< min_size - 1 + 63` scalar, uniform-mask regions execute in fixed-stride parallel tiles (4 lanes on AVX2, 8 lanes on AVX-512) with 63-byte SIMD warmup, producing **100% bit-for-bit identical cut boundaries** across Scalar, AVX2, AVX-512, and arbitrary-granularity streaming `StreamChunker`.
   - Decomposing `GEAR[b] = GEAR_LO[b & 0x0f].wrapping_add(GEAR_HI[b >> 4])` keeps the entire 256-entry lookup table resident in 4 ZMM registers on AVX-512 (`vpermt2q`), avoiding microcoded hardware gather latency.

2. **Immutable Mmap Index-at-Tail Packfiles (`.pack`) & Non-`mmap` Untrusted Scrubbing**
   - Single-file write-once layout: 32 B `FCDCPCK1` header, contiguous chunk payloads (`Raw` / `Zstd` / `ZstdDict`) + `0..7` B 8-byte alignment padding, sorted 64 B cache-line index entries, 1024 B 256-entry `u32` prefix fanout table, and 72 B `FCDCFTR1` BLAKE3-authenticated footer.
   - `PackReader::open` opens with `O_NONBLOCK | O_CLOEXEC`, verifies `fstat` regular-file status (`is_file()`) and `file_len >= 1128` before `mmap` (never blocking on FIFOs), authenticates `index_blake3` over header + index + fanout + footer prefix, and validates fanout monotonicity, strict sort order, payload slice bounds, and codec/dict invariants in one pass. Zero-copy lookups run in tens of nanoseconds via fanout-narrowed binary search.
   - Payload reads verify stored-payload `CRC32C` **before** fixed-buffer `zstd_safe::DCtx::decompress` / `decompress_using_ddict` (`WindowLogMax = 25`, `32 MiB` defence-in-depth, into an exact pre-validated `raw_len <= 16 MiB` buffer — never unbounded `zstd::decode_all`), followed by end-to-end `BLAKE3(plaintext) == ChunkId` verification after decompression.
   - Standalone untrusted `.pack` scrubbing (`scrub_pack_file` / `fastcdc-pack scrub --pack-file`) **never uses `mmap`**: it opens with `O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW`, reads bounded bytes into an owned buffer via `File::take(max_pack_bytes + 1)`, defaults to full payload verification (`--shallow` opts into structure-only verification), enforces caller-supplied `--max-pack-bytes` (default `512 MiB`) and `--max-pack-entries` (default `4,000,000`) budgets, and reports overruns as error-severity `BudgetExceeded` findings so over-budget or corrupted files never exit `0`.

3. **Zstd Dictionary Trainer, Multi-Pack Coalescing & Incremental Repack**
   - Deterministic reservoir sampling (Algorithm R) trains bounded Zstd dictionaries (`<= 4 MiB`) over stored chunks, stores immutable `.zdict` files with BLAKE3 verification in the manifest, caches prepared `CDict`/`DDict` objects, and falls back adaptively to `Codec::Raw` whenever compression does not shrink a chunk.
   - `CasStore::plan_gc` and `CasStore::plan_repack` compute strictly read-only dry-run plans under `LOCK_SH`. `CasStore::repack` coalesces fragmented small live packs, compacts dead chunks verbatim with `CRC32C` checks, optionally recompresses legacy chunks with the active dictionary, and supports bounded incremental `max_bytes_budget` sweeps while preserving exact 2-phase commit ordering.

4. **BLAKE3 Merkle Snapshot Roots, Semantic Diff & Portable Streaming Delta Bundles**
   - Every snapshot recipe commits a backward-compatible domain-separated binary BLAKE3 Merkle root (`FCDC_MERKLE_{EMPTY,CHUNK,FILE,NODE,ROOT}_V1`) with odd-node promotion and `leaf_count` root binding, enabling preimage- and position-bound `MerkleProof::verify` inclusion proofs while keeping `v0.1.0` recipes readable without migration.
   - `CasStore::diff_snapshots` computes file-level (`added`, `removed`, `modified`, `mode_changed`) and chunk-level deduplication reuse metrics between snapshots.
   - `CasStore::export_snapshot_stream` / `import_snapshot_stream` (`FCDCBND1` / `FCDCBTR1`) stream self-certifying full and incremental delta backups across independent repositories (re-encoding `ZstdDict` chunks to portable `Zstd`/`Raw`, persisting verbatim `FCDCSNP1` recipe envelopes, reusing overlapping destination chunks while verifying every frame, supporting pinned `expected_snapshot_id` / `--expect`, and enforcing a consistent `4 GiB` `DEFAULT_MAX_IMPORT_BYTES` cap across Rust, CLI, and Python — pass `--max-total-bytes 0` or `max_total_bytes=None`/`0` for larger restores).

5. **Crash-Safe 2-Phase Commit, Per-Pack Roaring-Bitmap GC & Parallel Scrub**
   - Every write uses same-directory unique `O_CREAT|O_EXCL` tempfiles (`.tmp-<kind>-<pid>-<16-hex>`), `sync_all()`, atomic `rename()`, and directory `sync_all()` (`O_RDONLY`), with collision-free nonce-suffixed immutable filenames and durable recipe verification + fsync on retry.
   - `CURRENT` stores a typed `{version, generation, manifest_nonce, manifest_blake3}` pointer (never a free-form file path); manifests and snapshot recipes use raw-bytes BLAKE3 envelopes verified before JSON parsing.
   - POSIX `flock(2)` coordinates concurrent local processes (`LOCK_EX` mutators, `LOCK_SH` readers) with mandatory `CURRENT` generation reload under lock.
   - `CasStore::scrub` pins active immutable pack mmaps and dictionaries under `LOCK_SH`, releases `LOCK_SH` to avoid starving concurrent writers, and verifies chunks across `std::thread::scope` workers (`1..=32` threads) with scheduling-independent deterministic finding order. Worst-case peak decompression buffer memory during parallel deep scrub is `threads * 16 MiB` (up to `512 MiB` at `32` threads).

6. **Zero-`unsafe` PEP-3118 Python Bindings (`cp312-abi3`)**
   - `chunk_bytes`, `chunk_bytes_batch`, `StreamChunker`, `put_bytes`, `put_bytes_batch`, `get_bytes_batch`, `put_stream`, and `get_stream` release the GIL (`py.detach`) and use zero-copy slicing strictly for exact `bytes` and C-contiguous `bytes`-backed `memoryview`s, while safely copying mutable buffers (`bytearray`, `memoryview(bytearray).toreadonly()`, `array('B')`, `mmap`, `bytes` subclasses, and strided 1D byte views) under the GIL with **zero `unsafe` blocks** in `fastcdc-cas-py`.
   - Buffer validation notes: multi-byte element views (`item_size != 1`, e.g., `array.array('I', ...)`) and multi-dimensional views (`ndim > 1`) raise `InvalidConfigError`; released/closed `memoryview` objects raise `ValueError`; same-thread re-entrant `CasStore` calls inside `put_stream`/`get_stream` callbacks raise `RuntimeError` immediately rather than deadlocking.

## Measured Results

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/benchmark-plate-dark.svg">
  <img alt="Measured SIMD FastCDC throughput and 50-version deduplication benchmark" src="assets/benchmark-plate.svg" width="100%">
</picture>

All numbers below were measured in a single run on **Linux x86_64 (8C/16T, AVX2 + AVX-512)** via `fastcdc-pack bench --versions 50 --chunk-bench-mb 256 --runs 5 --json`. **GPU:** not measured (CPU-only storage engine).

### 1. Single-Core FastCDC Throughput (`256 MiB` PRNG, `4K/16K/64K NC=2`, median of 5 runs)

| Backend | Throughput (median of 5) | Mean chunk | CV (`NC=2` vs `NC=0`) | Cut checksum |
|---------|--------------------------|------------|-----------------------|--------------|
| `scalar` | `3.57 GB/s` | `15,499 B` | `0.315` vs `0.733` | `5cd8854060266a0d` |
| `avx2` | `4.90 GB/s` | `15,499 B` | `0.315` vs `0.733` | `5cd8854060266a0d` |
| `avx512` (active) | **`5.93 GB/s`** | `15,499 B` | `0.315` vs `0.733` | `5cd8854060266a0d` |

- All three backends exceed the `>= 2.5 GB/s` single-core target while producing 100% bit-identical cut checksums (`5cd8854060266a0d`), with the active `avx512` backend reaching `5.93 GB/s` (`1.66x` over scalar).
- **Mmap fanout index lookup (`10,500` entries):** **`34.3 ns`** (`0.034 us`) average per lookup (best of 5 passes over `10,500` entries).

### 2. 50-Version Deduplication (On-Disk Repository Bytes)

All CAS baselines use Zstd level `3`. `FastCDC CAS` and `FastCDC + Dict` count full on-disk repository bytes (`CURRENT` + active manifest + packs + snapshot recipes + `.zdict`); `Fixed-16K CAS` counts packs + plain-text snapshot recipes. Ratios in the last three columns compare `FastCDC + Dict` against each baseline.

| Corpus (`50` versions) | Logical | `tar + gzip` | `Fixed-16K CAS` | `FastCDC CAS` | `FastCDC + Dict` | `FastCDC+Dict` vs `tar+gzip` | `FastCDC+Dict` vs `Fixed-16K` | Dict vs Plain |
|------------------------|---------|--------------|-----------------|---------------|------------------|------------------------------|-------------------------------|---------------|
| Linux-style C tree (13 files/ver: 12 C/H modules + `include/version.h`, near-top line insertions) | `92.21 MiB` | `11.94 MiB` (`7.7x`) | `2.33 MiB` (`39.5x`) | **`1.02 MiB` (`90.8x`)** | `1.02 MiB` (`90.4x`) | **`11.71x`** | **`2.29x`** | `-0.4%` |
| Real SQLite 3 DB (4 KiB pages, OLTP + `VACUUM`/10 rev) | `45.21 MiB` | `20.87 MiB` (`2.2x`) | `4.41 MiB` (`10.3x`) | `4.78 MiB` (`9.5x`) | `4.58 MiB` (`9.9x`) | **`4.55x`** | `0.96x` | `+4.2%` |
| JSON telemetry (12 shards/ver, prepended records) | `82.66 MiB` | `5.34 MiB` (`15.5x`) | `3.10 MiB` (`26.7x`) | `1.21 MiB` (`68.3x`) | **`0.92 MiB` (`90.2x`)** | **`5.83x`** | **`3.38x`** | **`+24.3%`** |
| **Combined (150 snapshots)** | **`220.08 MiB`** | **`38.15 MiB` (`5.8x`)** | **`9.84 MiB` (`22.4x`)** | **`7.01 MiB` (`31.4x`)** | **`6.52 MiB` (`33.8x`)** | **`5.85x`** | **`1.51x`** | **`+7.0%`** |

### 3. Roaring-Bitmap GC, Multi-Pack Repack, Parallel Scrub & Delta Bundles

| Operation | Measured Result |
|-----------|-----------------|
| **Roaring-Bitmap GC** (delete 25/50 C-tree versions, `repack_threshold=0.0`) | `1,061,914 B -> 657,129 B` (**`97.4%`** of unreachable bytes reclaimed in **`2.38 ms`**, bitmap `1,070 B`, deep verify `PASS`) |
| **Multi-Pack Coalescing + Active-Dict Repack** (24 fragmented JSON packs) | `24 -> 1` pack, `593,052 B -> 192,025 B` (**`-67.6%`**) in **`4.21 ms`** (`141.0 MB/s`, deep verify `PASS`) |
| **Parallel Deep Pack Scrub** (`838` chunks / `12.25 MiB` raw across 50 SQLite packs) | `1T = 13.03 ms` vs `8T = 4.99 ms` (**`2.61x`** speedup, **`2,575 MB/s`** verified CRC32C + Zstd + BLAKE3) |
| **Semantic Diff & Incremental Delta Bundle** (C-tree `v48 -> v49`) | `diff` in **`0.24 ms`**; full `226,999 B` -> delta `15,422 B` (**`93.2%`** smaller); delta import in **`0.25 ms`** (deep verify `PASS`) |

- **Crash & `SIGKILL` safety:** Verified across deterministic commit, GC, repack, and recipe-retry failpoints plus pipe-synchronized real OS `SIGKILL` (`kill -9`, asserting `WTERMSIG == SIGKILL`) across every durability boundary in GC, repack, and bundle import — **0 lost live snapshots, 0 corruptions, 0 orphan leaks** after follow-up recovery.

## Quickstart

### Rust

```rust
use fastcdc_cas_core::{
    CasStore, GcPolicy, ImportOptions, RepackPolicy, ScrubConfig, StoreConfig,
};
use std::collections::BTreeMap;
use std::path::Path;

let mut store = CasStore::open_or_create(Path::new("./repo"), StoreConfig::default())?;
let v1 = store.put_directory(Path::new("./dataset-v1"), BTreeMap::new())?;
let _dict = store.train_dictionary(1000, 65_536)?;
let v2 = store.put_directory(Path::new("./dataset-v2"), BTreeMap::new())?;

let root = store.snapshot_merkle_root(&v2)?;
let diff = store.diff_snapshots(&v1, &v2)?;
let _plan = store.plan_gc(GcPolicy::default())?;
let _repack = store.repack(RepackPolicy {
    recompress_with_active_dict: true,
    ..RepackPolicy::default()
})?;
let scrub = store.scrub(ScrubConfig::default())?;
assert!(scrub.ok);

let mut delta = Vec::new();
store.export_snapshot_stream(&v2, Some(&v1), &mut delta)?;
let _ = (root, diff, ImportOptions::default());
```

### Python (`>= 3.12`, `cp312-abi3` wheel)

```python
import io
import fastcdc_cas_pack as fcdc

print("SIMD backend:", fcdc.active_simd_backend())
spans = fcdc.chunk_bytes(memoryview(b"..." * 10000))
batch_spans = fcdc.chunk_bytes_batch([b"..." * 4096, bytearray(b"..." * 4096)])

sc = fcdc.StreamChunker()
chunks = sc.feed(b"..." * 10000) + sc.finish()

with fcdc.CasStore("./repo") as store:
    v1 = store.put_directory("./dataset-v1", tags={"rev": "v1"})
    store.train_dictionary(max_samples=1000, dict_size=65536)
    v2 = store.put_directory("./dataset-v2", tags={"rev": "v2"})
    batch_ids = store.put_bytes_batch([b"alpha", b"beta"])
    stream_id = store.put_stream(io.BytesIO(b"streamed-payload"))

    merkle = store.merkle_root(v2)
    diff = store.diff_snapshots(v1, v2)
    gc_plan = store.plan_gc(repack_threshold=0.25)
    repack_stats = store.repack(recompress_with_active_dict=True)
    store.export_snapshot(v2, "./v2.delta.bundle", base_snapshot_id=v1)
    assert store.scrub(deep=True, threads=0)["ok"]
```

### CLI

```bash
cargo build --release --locked
./target/release/fastcdc-pack init ./repo
./target/release/fastcdc-pack snapshot ./repo ./my-tree-v1 --tag rev=v1 --json
./target/release/fastcdc-pack train-dict ./repo --max-samples 1000 --dict-size 65536
./target/release/fastcdc-pack snapshot ./repo ./my-tree-v2 --tag rev=v2 --json
./target/release/fastcdc-pack diff ./repo <v1-id> <v2-id> --limit 1000
./target/release/fastcdc-pack inspect ./repo --merkle <v2-id> --json
./target/release/fastcdc-pack inspect ./repo --dicts --json
./target/release/fastcdc-pack inspect ./repo --pack 1 --chunks --limit 20
./target/release/fastcdc-pack export ./repo <v2-id> ./v2.delta.bundle --base <v1-id> --json
./target/release/fastcdc-pack import ./repo-b ./v2.delta.bundle --expect <v2-id> --max-total-bytes 4294967296 --json
./target/release/fastcdc-pack gc ./repo --dry-run --json
./target/release/fastcdc-pack repack ./repo --recompress-dict --min-fill-ratio 0.5 --json
./target/release/fastcdc-pack scrub ./repo --threads 0 --json            # deep payload scrub by default (pass --shallow for structure-only)
./target/release/fastcdc-pack scrub --pack-file ./repo/packs/pack-*.pack --repo ./repo --json
```

### Reproduce Benchmarks & SVG Plates

Reproducing the real SQLite 3 corpus requires the `sqlite3` CLI on `PATH`.

```bash
./target/release/fastcdc-pack bench --versions 50 --chunk-bench-mb 256 --runs 5 --json > bench.json
python3 scripts/render_plates.py --bench-json bench.json
```

## What Did Not Work & Honest Trade-Offs

- **Hardware SIMD gathers (`vpgatherdq` / `vpgatherqq`) hurt throughput on modern x86_64 AVX-512 CPUs:** Our first AVX-512 kernel compiled 8-lane Gear lookups into `vpgatherdq` (and LLVM auto-synthesized `vpgatherqq` for strided input loads), dropping AVX-512 to `1.11 GB/s`. Decomposing the Gear table into `GEAR_LO[16] + GEAR_HI[16]` for in-register `vpermt2q` and loading input words with explicit `vmovq + vpunpcklqdq` removed all gathers (zero `vpgather*` instructions in release disassembly) and boosted AVX-512 by over `5x` to `5.93 GB/s`.
- **Page-aligned SQLite databases vs fixed blocks:** On 4 KiB-paged SQLite 3 OLTP workloads between `VACUUM` runs, 16 KiB fixed blocks align naturally to 4-page boundaries (`4.41 MiB` vs FastCDC+Dict `4.58 MiB`), whereas byte-shifting C source (`2.29x` smaller) and prepended JSON (`3.38x` smaller) show large FastCDC gains.
- **Dictionary size amortization:** On small total unique payload (~1 MiB C source), a 32 KiB `.zdict` file costs roughly as much as the extra compression gain (`-0.4%`); on heterogeneous structured JSON chunks, the dictionary delivers `+24.3%` net savings even after counting `.zdict`.
- **Single-pass Zstd `WindowLogMax` vs exact-buffer bounding:** `zstd_safe::DCtx::decompress` (single-pass) bounds memory strictly via the pre-validated destination buffer (`raw_len <= 16 MiB`) and rejects expanding zip-bombs (`Destination buffer is too small`); `DParameter::WindowLogMax(25)` is enforced on streaming paths and retained as defence-in-depth.
- **Bundle import exclusivity:** `import_snapshot_stream` holds `LOCK_EX` for the duration of the stream; when ingesting from slow or untrusted network links, spool the bundle to a bounded local temp file first before importing.

## Local Verification & Security Audit

```bash
./scripts/verify.sh                     # rustfmt, PyO3 zero-unsafe audit, MSRV 1.85.0 & stable clippy/tests, release build, cp312-abi3 wheel, ruff, clean Python 3.12 & 3.13 pytest + SVG headroom
FASTCDC_OFFLINE=1 ./scripts/verify.sh   # 100% offline verification using local cargo/uv caches (auto-falls back to stdlib PEP-427 wheel packager when maturin is uncached)
./scripts/security.sh                   # full gitleaks git + working-tree scan, cargo-audit, pip-audit, repository hygiene checks
./scripts/security.sh --hygiene-only    # partial offline hygiene-only check (skips network fetch and external vulnerability scanners; prints PARTIAL warning)
```

`./scripts/security.sh` uses `gitleaks`, `cargo-audit`, `pip-audit`, and `uv`. On Linux `x86_64` when online, `scripts/install_toolchain.sh` auto-downloads SHA-256-verified `gitleaks` and `cargo-audit` binaries into `.toolchain/bin/`; set `FASTCDC_OFFLINE=1` (and `CARGO_AUDIT_DB=<path>` for a local RustSec advisory database) for offline full scans, or `--hygiene-only` for partial offline repository hygiene verification.

## License

MIT — see [LICENSE](LICENSE). Bundled SIL Open Font License 1.1 notices are in `assets/fonts/` and embedded in each SVG `<metadata>` block, covering `Instrument Serif`, `Inter Tight`, and `FastCDC Mono` (a Latin-subsetted monospace derivative renamed under SIL OFL 1.1 with original IBM Corp. copyright notice preserved in `assets/fonts/LICENSE-ibm-plex-mono.txt`; no endorsement by IBM Corp. is implied).
