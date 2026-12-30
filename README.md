# fastcdc-cas-pack

Embeddable SIMD-accelerated Gear-hash FastCDC content-addressed packfile engine with BLAKE3 indexing, Zstd dictionary training, mmap tail-indexed packfiles, and crash-safe Roaring-bitmap mark-sweep garbage collection — exposed as a Rust library, a CLI (`fastcdc-pack`), and a zero-dependency `cp312-abi3` Python wheel (via PyO3).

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

2. **Immutable Mmap Index-at-Tail Packfiles (`.pack`)**
   - Single-file write-once layout: 32 B `FCDCPCK1` header, contiguous chunk payloads (`Raw` / `Zstd` / `ZstdDict`) + `0..7` B 8-byte alignment padding, sorted 64 B cache-line index entries, 1024 B 256-entry `u32` prefix fanout table, and 72 B `FCDCFTR1` BLAKE3-authenticated footer.
   - `PackReader::open` checks `file_len >= 1128` before `mmap`, authenticates `index_blake3` over header + index + fanout + footer prefix, and validates fanout monotonicity, strict sort order, payload slice bounds, and codec/dict invariants in one pass. Zero-copy lookups run in tens of nanoseconds via fanout-narrowed binary search.
   - Payload reads verify stored-payload `CRC32C` **before** fixed-buffer `zstd_safe::DCtx::decompress` / `decompress_using_ddict` (`WindowLogMax = 25`, `32 MiB`, into an exact pre-validated `raw_len <= 16 MiB` buffer — never unbounded `zstd::decode_all`), followed by end-to-end `BLAKE3(plaintext) == ChunkId` verification after decompression.

3. **Zstd Dictionary Trainer**
   - Deterministic reservoir sampling (Algorithm R) trains bounded Zstd dictionaries (`<= 4 MiB`) over stored chunks, stores immutable `.zdict` files with BLAKE3 verification in the manifest, caches prepared `CDict`/`DDict` objects, and falls back adaptively to `Codec::Raw` whenever compression does not shrink a chunk.

4. **Crash-Safe 2-Phase Commit & Per-Pack Roaring-Bitmap GC**
   - Every write uses same-directory unique `O_CREAT|O_EXCL` tempfiles (`.tmp-<kind>-<pid>-<16-hex>`), `sync_all()`, atomic `rename()`, and directory `sync_all()` (`O_RDONLY`), with collision-free nonce-suffixed immutable filenames.
   - `CURRENT` stores a typed `{version, generation, manifest_nonce, manifest_blake3}` pointer (never a free-form file path); manifests and snapshot recipes use raw-bytes BLAKE3 envelopes verified before JSON parsing.
   - POSIX `flock(2)` coordinates concurrent local processes (`LOCK_EX` mutators, `LOCK_SH` readers) with mandatory `CURRENT` generation reload under lock.
   - `CasStore::gc` marks live chunk ordinals in one `roaring::RoaringBitmap` per active pack (sharing the exact canonical chunk-owner precedence used by reads), retains `live_dicts = referenced_dicts ∪ active_dict_id`, compacts partially dead packs verbatim with `CRC32C` checks, swaps `CURRENT` atomically, and **only after `CURRENT` is durable** sweeps retired/orphaned files and stale `.tmp-*` files across all directories.

## Measured Results

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/benchmark-plate-dark.svg">
  <img alt="Measured SIMD FastCDC throughput and 50-version deduplication benchmark" src="assets/benchmark-plate.svg" width="100%">
</picture>

All numbers below were measured on **Linux x86_64 (8C/16T, AVX2 + AVX-512)** via `fastcdc-pack bench --versions 50 --chunk-bench-mb 256 --runs 5 --json`. **GPU:** not measured (CPU-only storage engine).

### 1. Single-Core FastCDC Throughput (`256 MiB` PRNG, `4K/16K/64K NC=2`, median of 5 runs)

| Backend | Throughput (median of 5) | Mean chunk | CV (`NC=2` vs `NC=0`) | Cut checksum |
|---------|--------------------------|------------|-----------------------|--------------|
| `scalar` | `3.05 GB/s` | `15,499 B` | `0.315` vs `0.733` | `5cd8854060266a0d` |
| `avx2` | `3.99 GB/s` | `15,499 B` | `0.315` vs `0.733` | `5cd8854060266a0d` |
| `avx512` (active) | **`5.26 GB/s`** | `15,499 B` | `0.315` vs `0.733` | `5cd8854060266a0d` |

- All three backends exceed the `>= 2.5 GB/s` single-core target while producing 100% bit-identical cut checksums (`5cd8854060266a0d`), with the active `avx512` backend reaching `5.26 GB/s` (`1.72x` over scalar).
- **Mmap fanout index lookup (`10,500` entries):** **`44.4 ns`** (`0.044 us`) average per lookup (best of 5 passes over `10,500` entries).

### 2. 50-Version Deduplication (On-Disk Repository Bytes)

All CAS baselines use Zstd level `3`. `FastCDC CAS` and `FastCDC + Dict` count full on-disk repository bytes (`CURRENT` + active manifest + packs + snapshot recipes + `.zdict`); `Fixed-16K CAS` counts packs + plain-text snapshot recipes. Ratios in the last three columns compare `FastCDC + Dict` against each baseline.

| Corpus (`50` versions) | Logical | `tar + gzip` | `Fixed-16K CAS` | `FastCDC CAS` | `FastCDC + Dict` | `FastCDC+Dict` vs `tar+gzip` | `FastCDC+Dict` vs `Fixed-16K` | Dict vs Plain |
|------------------------|---------|--------------|-----------------|---------------|------------------|------------------------------|-------------------------------|---------------|
| Linux-style C tree (13 files/ver: 12 C/H modules + `include/version.h`, near-top line insertions) | `92.21 MiB` | `11.94 MiB` (`7.7x`) | `2.33 MiB` (`39.5x`) | **`1.01 MiB` (`91.5x`)** | `1.01 MiB` (`91.1x`) | **`11.80x`** | **`2.31x`** | `-0.4%` |
| Real SQLite 3 DB (4 KiB pages, OLTP + `VACUUM`/10 rev) | `45.21 MiB` | `20.87 MiB` (`2.2x`) | `4.41 MiB` (`10.3x`) | `4.77 MiB` (`9.5x`) | `4.57 MiB` (`9.9x`) | **`4.56x`** | `0.96x` | `+4.2%` |
| JSON telemetry (12 shards/ver, prepended records) | `82.66 MiB` | `5.34 MiB` (`15.5x`) | `3.10 MiB` (`26.7x`) | `1.20 MiB` (`68.7x`) | **`0.91 MiB` (`91.0x`)** | **`5.88x`** | **`3.41x`** | **`+24.5%`** |
| **Combined (150 snapshots)** | **`220.08 MiB`** | **`38.15 MiB` (`5.8x`)** | **`9.84 MiB` (`22.4x`)** | **`6.99 MiB` (`31.5x`)** | **`6.49 MiB` (`33.9x`)** | **`5.87x`** | **`1.52x`** | **`+7.0%`** |

### 3. Roaring-Bitmap Mark-Sweep GC & Crash-Kill Verification

- Deleting 25 of 50 versions on the C-tree repo and running `gc(repack_threshold=0.0)`: `1,055,839 B -> 653,079 B` (**`97.4%`** of unreachable bytes reclaimed in **`2.32 ms`**, Roaring bitmap footprint **`1,070 B`**, deep BLAKE3 verify `PASS`).
- **Crash safety:** Tested across 18 deterministic failpoints in commit & GC, 10 pipe-synchronized real OS `SIGKILL` (`kill -9`, asserting `WTERMSIG == SIGKILL`) boundaries across pack write/fsync/rename, manifest fsync/rename, `CURRENT` swap, and mid-sweep unlinks, plus 6 randomized jitter `SIGKILL` runs — **0 lost live snapshots, 0 corruptions, 0 orphan leaks** after follow-up `gc()`.

## Quickstart

### Rust

```rust
use fastcdc_cas_core::{CasStore, GcPolicy, StoreConfig};
use std::collections::BTreeMap;
use std::path::Path;

let mut store = CasStore::open_or_create(Path::new("./repo"), StoreConfig::default())?;
let snap_id = store.put_directory(Path::new("./dataset-v1"), BTreeMap::new())?;
let _dict = store.train_dictionary(1000, 65_536)?;
store.restore_directory(&snap_id, Path::new("./restored-v1"))?;
let report = store.verify(true)?;
assert!(report.ok);
let _gc = store.gc(GcPolicy::default())?;
```

### Python (`>= 3.12`, `cp312-abi3` wheel)

```python
import fastcdc_cas_pack as fcdc

print("SIMD backend:", fcdc.active_simd_backend())
spans = fcdc.chunk_bytes(b"..." * 10000)

with fcdc.CasStore("./repo") as store:
    snap = store.put_directory("./dataset-v1", tags={"rev": "v1"})
    store.train_dictionary(max_samples=1000, dict_size=65536)
    store.restore_directory(snap, "./restored-v1")
    assert store.verify(deep=True)["ok"]
    gc_stats = store.gc(repack_threshold=0.25)
```

### CLI

```bash
cargo build --release --locked
./target/release/fastcdc-pack init ./repo
./target/release/fastcdc-pack snapshot ./repo ./my-tree --tag rev=v1 --json
./target/release/fastcdc-pack train-dict ./repo --max-samples 1000 --dict-size 65536
./target/release/fastcdc-pack verify ./repo --deep --json
./target/release/fastcdc-pack restore ./repo <snapshot-id> ./restored-tree
./target/release/fastcdc-pack gc ./repo --repack-threshold 0.25 --json
```

### Reproduce Benchmarks & SVG Plates

Reproducing the real SQLite 3 corpus requires the `sqlite3` CLI on `PATH`.

```bash
./target/release/fastcdc-pack bench --versions 50 --chunk-bench-mb 256 --runs 5 --json > bench.json
python3 scripts/render_plates.py --bench-json bench.json
```

## What Did Not Work & Honest Trade-Offs

- **Hardware SIMD gathers (`vpgatherdq` / `vpgatherqq`) hurt throughput on modern x86_64 AVX-512 CPUs:** Our first AVX-512 kernel compiled 8-lane Gear lookups into `vpgatherdq` (and LLVM auto-synthesized `vpgatherqq` for strided input loads), dropping AVX-512 to `1.11 GB/s`. Decomposing the Gear table into `GEAR_LO[16] + GEAR_HI[16]` for in-register `vpermt2q` and loading input words with explicit `vmovq + vpunpcklqdq` removed all gathers (zero `vpgather*` instructions in release disassembly) and boosted AVX-512 by `4.7x` to `5.26 GB/s`.
- **Page-aligned SQLite databases vs fixed blocks:** On 4 KiB-paged SQLite 3 OLTP workloads between `VACUUM` runs, 16 KiB fixed blocks align naturally to 4-page boundaries (`4.41 MiB` vs FastCDC+Dict `4.57 MiB`), whereas byte-shifting C source (`2.31x` smaller) and prepended JSON (`3.41x` smaller) show large FastCDC gains.
- **Dictionary size amortization:** On small total unique payload (~1 MiB C source), a 32 KiB `.zdict` file costs roughly as much as the extra compression gain (`-0.4%`); on heterogeneous structured JSON chunks, the dictionary delivers `+24.5%` net savings even after counting `.zdict`.
- **Superseded manifest pruning:** Retaining every historical manifest file caused `O(commits^2)` metadata bloat during 50-version benchmarks; pruning the immediately superseded manifest after `CURRENT` + `sync_dir(root)` is durable reduced repo metadata to `O(1)` while keeping full crash safety.

## Local Verification & Security Audit

```bash
./scripts/verify.sh    # rustfmt, clippy+tests on MSRV 1.85.0 & stable, release build, maturin cp312-abi3 wheel, ruff, clean Python 3.12 & 3.13 pytest + SVG glyph headroom
./scripts/security.sh  # gitleaks git + working-tree scan, cargo-audit, pip-audit, repository hygiene checks
```

`./scripts/security.sh` uses `gitleaks`, `cargo-audit`, `pip-audit`, and `uv`. On Linux `x86_64` when online, `scripts/install_toolchain.sh` auto-downloads SHA-256-verified `gitleaks` and `cargo-audit` binaries into `.toolchain/bin/`; set `FASTCDC_OFFLINE=1` (and `CARGO_AUDIT_DB=<path>` for a local RustSec advisory database) for offline runs.

## License

MIT — see [LICENSE](LICENSE). Bundled SIL Open Font License 1.1 notices are in `assets/fonts/` and embedded in each SVG `<metadata>` block, covering `Instrument Serif`, `Inter Tight`, and `FastCDC Mono` (a Latin-subsetted monospace derivative renamed under SIL OFL 1.1 with original IBM Corp. copyright notice preserved in `assets/fonts/LICENSE-ibm-plex-mono.txt`; no endorsement by IBM Corp. is implied).
