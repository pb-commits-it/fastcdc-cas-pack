//! Deterministic benchmark suite comparing SIMD FastCDC throughput, mmap
//! fanout lookup latency, 50-version deduplication vs `tar+gzip` and 16 KiB
//! fixed-block CAS (across Linux-style C source, real SQLite 3 databases, and
//! byte-shifting JSON datasets), and Roaring-bitmap mark-sweep GC reclamation.

use fastcdc_cas_core::dict::DictionaryTrainer;
use fastcdc_cas_core::fsync::{atomic_write_file, generate_nonce, NoopCrashHook, WriteCrashPoints};
use fastcdc_cas_core::hash::ChunkId;
use fastcdc_cas_core::pack::{PackReader, PackWriter};
use fastcdc_cas_core::{
    active_backend, is_backend_supported, CasStore, ChunkerConfig, FastCdcChunker, GcPolicy,
    ImportOptions, RepackPolicy, ScrubConfig, SimdBackend, SnapshotId, StoreConfig,
};
use flate2::write::GzEncoder;
use flate2::Compression;
use serde::Serialize;
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::hint::black_box;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;
use tempfile::TempDir;

#[derive(Debug, Serialize)]
pub struct BackendBenchResult {
    pub backend: String,
    pub buffer_bytes: usize,
    pub chunk_count: usize,
    pub mean_chunk_bytes: f64,
    pub cv: f64,
    pub cut_checksum: String,
    pub median_secs: f64,
    pub median_gb_per_sec: f64,
    pub all_gb_per_sec: Vec<f64>,
}

#[derive(Debug, Serialize)]
pub struct ChunkBenchReport {
    pub active_backend: String,
    pub config: ChunkerConfig,
    pub nc0_cv: f64,
    pub nc2_cv: f64,
    pub parity_verified: bool,
    pub backends: Vec<BackendBenchResult>,
}

#[derive(Debug, Serialize)]
pub struct MmapLookupReport {
    pub entry_count: usize,
    pub avg_lookup_us: f64,
    pub avg_lookup_ns: f64,
}

#[derive(Debug, Serialize)]
pub struct MethodMetric {
    pub method: String,
    pub logical_bytes: u64,
    pub stored_bytes: u64,
    pub reduction_ratio: f64,
    pub ingest_secs: f64,
    pub ingest_mb_per_sec: f64,
}

#[derive(Debug, Serialize)]
pub struct CorpusBenchResult {
    pub corpus: String,
    pub description: String,
    pub versions: usize,
    pub logical_bytes: u64,
    pub tar_gzip: MethodMetric,
    pub fixed_16k_cas: MethodMetric,
    pub fastcdc_cas: MethodMetric,
    pub fastcdc_cas_dict: MethodMetric,
    pub vs_tar_gzip_factor: f64,
    pub vs_fixed_block_factor: f64,
    pub dict_vs_plain_savings_pct: f64,
}

#[derive(Debug, Serialize)]
pub struct GcBenchResult {
    pub corpus: String,
    pub versions_total: usize,
    pub versions_deleted: usize,
    pub bytes_before: u64,
    pub bytes_after: u64,
    pub bytes_reclaimed: u64,
    pub live_reference_bytes: u64,
    pub dead_reclaim_pct: f64,
    pub elapsed_ms: f64,
    pub roaring_bitmap_bytes: usize,
    pub verify_deep_ok: bool,
}

#[derive(Debug, Serialize)]
pub struct RepackBenchResult {
    pub packs_before: usize,
    pub packs_after: usize,
    pub bytes_before: u64,
    pub bytes_after: u64,
    pub elapsed_ms: f64,
    pub throughput_mb_per_sec: f64,
}

#[derive(Debug, Serialize)]
pub struct ScrubBenchResult {
    pub chunks_scrubbed: usize,
    pub bytes_scrubbed: u64,
    pub single_thread_ms: f64,
    pub parallel_ms: f64,
    pub parallel_threads: usize,
    pub speedup_factor: f64,
    pub parallel_mb_per_sec: f64,
}

#[derive(Debug, Serialize)]
pub struct DiffBundleBenchResult {
    pub diff_ms: f64,
    pub full_bundle_bytes: u64,
    pub delta_bundle_bytes: u64,
    pub delta_savings_pct: f64,
    pub import_ms: f64,
}

#[derive(Debug, Serialize)]
pub struct FullBenchReport {
    pub cpu_model: String,
    pub host_load_avg: String,
    pub gpu: String,
    pub chunk_bench: ChunkBenchReport,
    pub mmap_lookup: MmapLookupReport,
    pub corpora: Vec<CorpusBenchResult>,
    pub gc_bench: GcBenchResult,
    pub repack_bench: RepackBenchResult,
    pub scrub_bench: ScrubBenchResult,
    pub diff_bundle_bench: DiffBundleBenchResult,
}

fn read_cpu_model() -> String {
    if let Ok(txt) = fs::read_to_string("/proc/cpuinfo") {
        for line in txt.lines() {
            if let Some(rest) = line.strip_prefix("model name") {
                if let Some((_, val)) = rest.split_once(':') {
                    return val.trim().to_string();
                }
            }
        }
    }
    "unknown".to_string()
}

fn read_load_avg() -> String {
    fs::read_to_string("/proc/loadavg")
        .map(|s| s.split_whitespace().take(3).collect::<Vec<_>>().join(" "))
        .unwrap_or_else(|_| "unknown".to_string())
}

fn prng_buffer(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed;
    let mut buf = vec![0u8; len];
    let mut i = 0usize;
    while i < len {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        let b = z.to_le_bytes();
        let take = (len - i).min(8);
        buf[i..i + take].copy_from_slice(&b[..take]);
        i += take;
    }
    buf
}

fn chunk_cv_and_mean(chunker: &FastCdcChunker, data: &[u8]) -> (usize, f64, f64, String) {
    let chunks = chunker.chunk_bytes(data);
    let mut checksum: u64 = 0xcbf2_9ce4_8422_2325;
    for c in &chunks {
        checksum ^= c.length as u64;
        checksum = checksum.wrapping_mul(0x0100_0000_01b3);
    }
    let body = &chunks[..chunks.len().saturating_sub(1)];
    let mean = if body.is_empty() {
        0.0
    } else {
        body.iter().map(|c| c.length as f64).sum::<f64>() / body.len() as f64
    };
    let var = if body.is_empty() {
        0.0
    } else {
        body.iter()
            .map(|c| {
                let d = c.length as f64 - mean;
                d * d
            })
            .sum::<f64>()
            / body.len() as f64
    };
    let cv = if mean > 0.0 { var.sqrt() / mean } else { 0.0 };
    (chunks.len(), mean, cv, format!("{checksum:016x}"))
}

pub fn run_chunk_bench(mb: usize, runs: usize) -> ChunkBenchReport {
    let cfg = ChunkerConfig::default();
    let total_bytes = mb.max(1) * 1024 * 1024;
    let data = prng_buffer(0x243f_6a88_85a3_08d3, total_bytes);
    let runs = runs.max(1);

    let nc0_cfg = ChunkerConfig::new(cfg.min_size, cfg.avg_size, cfg.max_size, 0).unwrap();
    let (_, _, nc0_cv, _) = chunk_cv_and_mean(
        &FastCdcChunker::new(nc0_cfg).unwrap(),
        &data[..data.len().min(16 * 1024 * 1024)],
    );

    let mut results = Vec::new();
    let mut reference_checksum: Option<String> = None;
    let mut parity_verified = true;
    let mut nc2_cv = 0.0;

    for backend in [SimdBackend::Scalar, SimdBackend::Avx2, SimdBackend::Avx512] {
        if !is_backend_supported(backend) {
            continue;
        }
        let chunker = FastCdcChunker::with_backend(cfg, backend).expect("valid config");
        let (chunk_count, mean, cv, checksum_hex) = chunk_cv_and_mean(&chunker, &data);
        nc2_cv = cv;
        match &reference_checksum {
            None => reference_checksum = Some(checksum_hex.clone()),
            Some(ref_cs) => {
                if ref_cs != &checksum_hex {
                    parity_verified = false;
                }
            }
        }

        let mut secs = Vec::with_capacity(runs);
        for _ in 0..runs {
            let start = Instant::now();
            let mut count = 0usize;
            let mut offset = 0usize;
            let slice = black_box(data.as_slice());
            while offset < slice.len() {
                let len = chunker.find_cut(&slice[offset..]);
                offset += len;
                count += 1;
            }
            black_box(count);
            secs.push(start.elapsed().as_secs_f64());
        }
        secs.sort_by(|a, b| a.total_cmp(b));
        let median_secs = secs[secs.len() / 2];
        let gb = total_bytes as f64 / 1e9;
        let median_gb_per_sec = gb / median_secs;
        let all_gb_per_sec = secs.iter().map(|&s| gb / s).collect();

        results.push(BackendBenchResult {
            backend: backend.as_str().to_string(),
            buffer_bytes: total_bytes,
            chunk_count,
            mean_chunk_bytes: mean,
            cv,
            cut_checksum: checksum_hex,
            median_secs,
            median_gb_per_sec,
            all_gb_per_sec,
        });
    }

    assert!(
        parity_verified,
        "SIMD backend cut checksum diverged from scalar oracle"
    );

    ChunkBenchReport {
        active_backend: active_backend().as_str().to_string(),
        config: cfg,
        nc0_cv,
        nc2_cv,
        parity_verified,
        backends: results,
    }
}

fn run_mmap_lookup_bench() -> MmapLookupReport {
    let dir = TempDir::new().unwrap();
    let mut writer = PackWriter::create(dir.path(), 1, 1).unwrap();
    let n = 10_500usize;
    let mut ids = Vec::with_capacity(n);
    for i in 0..n as u32 {
        let payload = i.to_le_bytes();
        let id = ChunkId::from_bytes(&payload);
        writer.add_chunk(id, &payload, 1, None).unwrap();
        ids.push(id);
    }
    let summary = writer
        .finish(
            "pack-0000000000000001-0123456789abcdef.pack",
            &NoopCrashHook,
        )
        .unwrap();
    let reader = PackReader::open(&summary.path).unwrap();

    // Warmup + 5-round timed pass.
    let rounds = 5usize;
    let mut best_secs = f64::MAX;
    for _ in 0..rounds {
        let start = Instant::now();
        let mut hits = 0usize;
        for id in &ids {
            if black_box(reader.find_entry(black_box(id))).is_some() {
                hits += 1;
            }
        }
        black_box(hits);
        let s = start.elapsed().as_secs_f64();
        if s < best_secs {
            best_secs = s;
        }
    }
    let avg_ns = best_secs * 1e9 / n as f64;
    MmapLookupReport {
        entry_count: n,
        avg_lookup_us: avg_ns / 1e3,
        avg_lookup_ns: avg_ns,
    }
}

const C_TREE_DESCRIPTION: &str = "50-version Linux-style C source tree (13 files/ver: 12 C/H modules + include/version.h, near-top line insertions shifting offsets)";

fn generate_c_tree_versions(base_dir: &Path, versions: usize) -> Vec<PathBuf> {
    let subsystems = [
        "mm/page_alloc.c",
        "mm/slab_common.c",
        "fs/ext4/inode.c",
        "fs/ext4/extents.c",
        "net/ipv4/tcp_output.c",
        "net/core/skbuff.c",
        "kernel/sched/fair.c",
        "kernel/rcu/tree.c",
        "block/blk-mq.c",
        "drivers/nvme/host/core.c",
        "include/linux/mm_types.h",
        "include/linux/sched.h",
    ];

    let mut files: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (fidx, &rel) in subsystems.iter().enumerate() {
        let mut lines = Vec::with_capacity(4200);
        lines.push("/* SPDX-License-Identifier: MIT */".to_string());
        lines.push(format!("/* Subsystem module: {rel} */"));
        lines.push("#include <stdint.h>".to_string());
        lines.push("#include <stddef.h>".to_string());
        for fn_idx in 0..320 {
            let tag = fidx * 1000 + fn_idx;
            let k1 = (tag as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
            let k2 = k1.rotate_left(23) ^ 0xbf58_476d_1ce4_e5b9;
            lines.push(format!("struct page_desc_{tag} {{"));
            lines.push(format!("    uint64_t pfn_{tag}; /* key 0x{k1:016x} */"));
            lines.push(format!("    uint32_t refcount_{tag};"));
            lines.push(format!("    uint32_t flags_{tag};"));
            lines.push(format!(
                "    uintptr_t mapping_{tag}; /* salt 0x{k2:016x} */"
            ));
            lines.push("};".to_string());
            lines.push(format!(
                "static inline int subsystem_op_{tag}(struct page_desc_{tag} *d, uint64_t mask) {{"
            ));
            lines.push(format!(
                "    if (!d || (d->flags_{tag} & 0x{:x}u) == 0u) return -22;",
                (tag % 251) + 1
            ));
            lines.push(format!(
                "    uint64_t h = (d->pfn_{tag} << 3) ^ (mask + 0x{k1:016x}ull);"
            ));
            lines.push(format!("    d->refcount_{tag} += (uint32_t)(h & 0x7u);"));
            lines.push(format!(
                "    return (int)((h >> 4) ^ (uint64_t)d->refcount_{tag});"
            ));
            lines.push("}".to_string());
        }
        files.insert(rel.to_string(), lines);
    }

    let mut dirs = Vec::with_capacity(versions);
    for v in 0..versions {
        if v > 0 {
            // Patch 2 files per version by inserting lines near the top (shifting
            // ~160 KiB of downstream code so fixed-block loses alignment!).
            for k in 0..2 {
                let rel = subsystems[(v * 3 + k * 5) % subsystems.len()];
                let lines = files.get_mut(rel).unwrap();
                let insert_at = 6 + ((v * 11 + k * 19) % 40);
                lines.insert(
                    insert_at,
                    format!(
                        "/* patch rev {v:03}: guard page refcount overflow on path {k} (seq={}) */",
                        v * 31 + k
                    ),
                );
                lines.insert(
                    insert_at + 1,
                    format!(
                        "static const uint64_t PATCH_MARKER_{v}_{k} = 0x{:016x}ull;",
                        (v as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ (k as u64)
                    ),
                );
            }
        }
        let vdir = base_dir.join(format!("v{v:02}"));
        for (rel, lines) in &files {
            let p = vdir.join(rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, lines.join("\n")).unwrap();
        }
        let ver_hdr = vdir.join("include/version.h");
        fs::create_dir_all(ver_hdr.parent().unwrap()).unwrap();
        fs::write(
            ver_hdr,
            format!("#define KERNEL_STYLE_REV {v}\n#define BUILD_TAG \"v6.12.{v}\"\n"),
        )
        .unwrap();
        dirs.push(vdir);
    }
    dirs
}

fn generate_real_sqlite3_versions(
    base_dir: &Path,
    versions: usize,
) -> Result<Vec<PathBuf>, String> {
    let live_db = base_dir.join("working.db");

    // Create initial real SQLite 3 database (~1.5 MiB) via /usr/bin/sqlite3 with
    // realistic varied per-row digests so pages have authentic entropy.
    let mut init_sql = String::with_capacity(512 * 1024);
    init_sql.push_str("PRAGMA page_size = 4096;\n");
    init_sql.push_str("PRAGMA journal_mode = DELETE;\n");
    init_sql.push_str("BEGIN;\n");
    init_sql.push_str(
        "CREATE TABLE ledger (id INTEGER PRIMARY KEY, tenant TEXT NOT NULL, region TEXT NOT NULL, rev INTEGER NOT NULL, body TEXT NOT NULL);\n",
    );
    init_sql.push_str("CREATE INDEX idx_ledger_tenant ON ledger(tenant, rev);\n");
    for i in 1..=4000usize {
        let tenant = format!("tenant-{:02}", i % 24);
        let region = ["us-west-2", "us-east-1", "eu-central-1", "ap-northeast-1"][i % 4];
        let h1 = (i as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let h2 = (h1 ^ (h1 >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        let h3 = (h2 ^ (h2 >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        let h4 = h3.rotate_left(19) ^ (i as u64).wrapping_mul(0x517c_c1b7_2722_0a95);
        let body = format!(
            "rec-{i:06}|{h1:016x}:{h2:016x}:{h3:016x}:{h4:016x}|{:016x}:{:016x}|{:016x}:{:016x}|acct={}|ok",
            h1 ^ h3,
            h2 ^ h4,
            h1.wrapping_add(h4),
            h2.wrapping_add(h3),
            i * 17 % 9973
        );
        init_sql.push_str(&format!(
            "INSERT INTO ledger VALUES ({i}, '{tenant}', '{region}', 0, '{body}');\n"
        ));
    }
    init_sql.push_str("COMMIT;\n");
    run_sqlite3(&live_db, &init_sql)?;

    let mut dirs = Vec::with_capacity(versions);
    for v in 0..versions {
        if v > 0 {
            let mut sql = String::with_capacity(16 * 1024);
            sql.push_str("BEGIN;\n");
            // Localized OLTP workload: append 20 new rows + update 6 recent rows + delete 2 old rows.
            let base_id = 4000 + v * 20;
            for k in 0..20usize {
                let id = base_id + k;
                let tenant = format!("tenant-{:02}", id % 24);
                let region = ["us-west-2", "us-east-1", "eu-central-1", "ap-northeast-1"][id % 4];
                let h1 = (id as u64).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                let h2 = h1.rotate_left(17) ^ (v as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
                let h3 = (h2 ^ (h2 >> 29)).wrapping_mul(0x94d0_49bb_1331_11eb);
                let body = format!(
                    "dlt-v{v:02}-{k:02}|{h1:016x}:{h2:016x}:{h3:016x}|{:016x}:{:016x}|acct={}|ok",
                    h1 ^ h2,
                    h2 ^ h3,
                    id * 13 % 9973
                );
                sql.push_str(&format!(
                    "INSERT INTO ledger VALUES ({id}, '{tenant}', '{region}', {v}, '{body}');\n"
                ));
            }
            let recent_start = base_id.saturating_sub(12);
            sql.push_str(&format!(
                "UPDATE ledger SET rev = {v} WHERE id BETWEEN {recent_start} AND {};\n",
                recent_start + 5
            ));
            let del_id = v * 2;
            sql.push_str(&format!(
                "DELETE FROM ledger WHERE id IN ({del_id}, {});\n",
                del_id + 1
            ));
            sql.push_str("COMMIT;\n");
            if v % 10 == 0 {
                sql.push_str("VACUUM;\n");
            }
            run_sqlite3(&live_db, &sql)?;
        }

        let db_bytes = fs::read(&live_db).map_err(|e| e.to_string())?;
        if !db_bytes.starts_with(b"SQLite format 3\0") {
            return Err("generated database missing SQLite format 3 header".into());
        }
        let vdir = base_dir.join(format!("v{v:02}"));
        fs::create_dir_all(&vdir).map_err(|e| e.to_string())?;
        fs::write(vdir.join("ledger.db"), &db_bytes).map_err(|e| e.to_string())?;
        dirs.push(vdir);
    }

    // Verify final database passes PRAGMA integrity_check.
    let check_out = Command::new("sqlite3")
        .arg(&live_db)
        .arg("PRAGMA integrity_check;")
        .output()
        .map_err(|e| format!("failed to run sqlite3 integrity_check: {e}"))?;
    if !check_out.status.success() || String::from_utf8_lossy(&check_out.stdout).trim() != "ok" {
        return Err("sqlite3 PRAGMA integrity_check failed".into());
    }
    let _ = fs::remove_file(&live_db);
    Ok(dirs)
}

fn run_sqlite3(db_path: &Path, sql: &str) -> Result<(), String> {
    let mut child = Command::new("sqlite3")
        .arg(db_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to spawn sqlite3 CLI: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(sql.as_bytes())
            .map_err(|e| format!("failed writing SQL to sqlite3: {e}"))?;
    }
    let output = child.wait_with_output().map_err(|e| e.to_string())?;
    if !output.status.success() {
        return Err(format!(
            "sqlite3 exited with {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    Ok(())
}

fn make_json_event(shard: usize, seq: usize, rev: usize) -> String {
    let regions = ["us-west-2", "us-east-1", "eu-central-1", "ap-northeast-1"];
    let services = [
        "checkout-orchestrator",
        "inventory-ledger",
        "snapshot-compactor",
        "auth-token-broker",
        "feature-store-router",
        "model-checkpoint-sync",
    ];
    let endpoints = [
        "/api/v2/storage/snapshots/commit",
        "/api/v2/storage/packs/verify-index",
        "/api/v2/billing/invoices/reconcile",
        "/api/v2/identity/sessions/refresh",
        "/api/v2/ml/checkpoints/publish",
    ];
    let region = regions[(shard + seq) % regions.len()];
    let service = services[(shard * 3 + seq) % services.len()];
    let endpoint = endpoints[(shard + seq * 2) % endpoints.len()];
    let trace =
        (((shard as u64) << 32) | (seq as u64)).wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ (rev as u64);
    let span = trace.rotate_left(17) ^ 0xbf58_476d_1ce4_e5b9;
    format!(
        "{{\"schema_version\":\"2026-12-telemetry-v4\",\"environment\":\"production\",\
\"service_name\":\"{service}\",\"deployment_region\":\"{region}\",\
\"availability_zone\":\"{region}a\",\"cluster_identifier\":\"prod-core-{:02}\",\
\"request_context\":{{\"http_method\":\"POST\",\"request_path\":\"{endpoint}\",\
\"protocol_version\":\"HTTP/2.0\",\"content_type\":\"application/json; charset=utf-8\",\
\"user_agent\":\"fastcdc-storage-client/0.1.0 (linux-x86_64)\",\
\"trace_id\":\"{trace:016x}{span:016x}\",\"parent_span_id\":\"{span:016x}\"}},\
\"storage_metrics\":{{\"chunks_scanned\":{},\"chunks_deduplicated\":{},\"bytes_ingested\":{},\
\"bytes_stored_compressed\":{},\"packfile_generation\":{},\"roaring_bitmap_cardinality\":{},\
\"fsync_barrier_microseconds\":{},\"mmap_fanout_lookup_nanoseconds\":{}}},\
\"auth_envelope\":{{\"principal_kind\":\"service_account\",\"key_algorithm\":\"ed25519\",\
\"token_audience\":\"storage.internal.example\",\"scope_grants\":[\"cas:read\",\"cas:write\",\"gc:compact\"]}},\
\"outcome\":{{\"status_code\":200,\"retry_attempt\":0,\"degraded_mode\":false,\
\"shard\":{shard},\"sequence\":{seq},\"revision\":{rev}}}}}",
        shard % 16,
        120 + (seq * 17 + rev) % 900,
        90 + (seq * 13) % 700,
        65536 + (seq * 4093) % 524288,
        12000 + (seq * 1997) % 98000,
        1000 + rev * 10 + shard,
        4096 + (seq * 31) % 32768,
        180 + (seq * 29) % 1400,
        120 + (seq * 11) % 450,
    )
}

fn generate_json_versions(base_dir: &Path, versions: usize) -> Vec<PathBuf> {
    let shards = 12usize;
    let mut shard_records: Vec<Vec<String>> = (0..shards)
        .map(|s| (0..130).map(|seq| make_json_event(s, seq, 0)).collect())
        .collect();

    let mut dirs = Vec::with_capacity(versions);
    for v in 0..versions {
        if v > 0 {
            // Prepend 1 new JSON record at the FRONT of 3 shards per version,
            // shifting ~110 KiB of downstream JSON bytes in each patched shard!
            for k in 0..3 {
                let s = (v * 5 + k * 3) % shards;
                shard_records[s].insert(0, make_json_event(s, 1000 + v * 10 + k, v));
            }
        }
        let vdir = base_dir.join(format!("v{v:02}"));
        fs::create_dir_all(&vdir).unwrap();
        for (s, records) in shard_records.iter().enumerate() {
            let mut doc = String::with_capacity(records.len() * 820);
            doc.push_str("[\n");
            for (idx, rec) in records.iter().enumerate() {
                if idx > 0 {
                    doc.push_str(",\n");
                }
                doc.push_str(rec);
            }
            doc.push_str("\n]\n");
            fs::write(vdir.join(format!("shard-{s:02}.json")), doc).unwrap();
        }
        dirs.push(vdir);
    }
    dirs
}

fn dir_logical_bytes(dir: &Path) -> u64 {
    let mut total = 0u64;
    if let Ok(rd) = fs::read_dir(dir) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                total += dir_logical_bytes(&p);
            } else if let Ok(m) = e.metadata() {
                total += m.len();
            }
        }
    }
    total
}

fn collect_sorted_files(dir: &Path, prefix: &str, out: &mut Vec<(String, PathBuf)>) {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .collect::<std::io::Result<Vec<_>>>()
        .unwrap();
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let p = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        let rel = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };
        if p.is_dir() {
            collect_sorted_files(&p, &rel, out);
        } else {
            out.push((rel, p));
        }
    }
}

fn bench_tar_gzip(version_dirs: &[PathBuf], logical_bytes: u64) -> MethodMetric {
    let scratch = TempDir::new().unwrap();
    let start = Instant::now();
    let mut stored_bytes = 0u64;

    for (idx, vdir) in version_dirs.iter().enumerate() {
        let tgz_path = scratch.path().join(format!("v{idx:03}.tar.gz"));
        let file = fs::File::create(&tgz_path).unwrap();
        let enc = GzEncoder::new(file, Compression::default());
        let mut tar = tar::Builder::new(enc);
        tar.append_dir_all(".", vdir).unwrap();
        let enc = tar.into_inner().unwrap();
        let _ = enc.finish().unwrap();
        stored_bytes += fs::metadata(&tgz_path).unwrap().len();
    }
    let secs = start.elapsed().as_secs_f64();
    MethodMetric {
        method: "tar+gzip".into(),
        logical_bytes,
        stored_bytes,
        reduction_ratio: logical_bytes as f64 / stored_bytes.max(1) as f64,
        ingest_secs: secs,
        ingest_mb_per_sec: (logical_bytes as f64 / 1e6) / secs.max(1e-9),
    }
}

/// Fair 16 KiB fixed-block CAS baseline using the exact same BLAKE3 dedup,
/// Zstd compression level 3, and PackWriter packfile format as FastCDC CAS.
fn bench_fixed_block_cas(version_dirs: &[PathBuf], logical_bytes: u64) -> MethodMetric {
    const BLOCK_SIZE: usize = 16 * 1024;
    let scratch = TempDir::new().unwrap();
    let packs_dir = scratch.path().join("packs");
    let snaps_dir = scratch.path().join("snapshots");
    fs::create_dir_all(&packs_dir).unwrap();
    fs::create_dir_all(&snaps_dir).unwrap();

    let start = Instant::now();
    let mut seen: HashSet<ChunkId> = HashSet::new();
    let mut next_pack_id = 1u64;
    let mut stored_bytes = 0u64;

    for (idx, vdir) in version_dirs.iter().enumerate() {
        let mut files = Vec::new();
        collect_sorted_files(vdir, "", &mut files);

        let mut writer: Option<PackWriter> = None;
        let mut recipe_ids: Vec<String> = Vec::new();

        for (rel, full) in files {
            let bytes = fs::read(&full).unwrap();
            let mut f_chunks = Vec::new();
            for block in bytes.chunks(BLOCK_SIZE) {
                let cid = ChunkId::from_bytes(block);
                if seen.insert(cid) {
                    if writer.is_none() {
                        writer = Some(
                            PackWriter::create(&packs_dir, next_pack_id, (idx + 1) as u64).unwrap(),
                        );
                        next_pack_id += 1;
                    }
                    let w = writer.as_mut().unwrap();
                    w.add_chunk(cid, block, 3, None).unwrap();
                    if w.payload_bytes() >= 16 * 1024 * 1024 {
                        let sealed = writer.take().unwrap();
                        let fname = format!(
                            "pack-{:016x}-{}.pack",
                            sealed.pack_id(),
                            generate_nonce().unwrap()
                        );
                        let s = sealed.finish(&fname, &NoopCrashHook).unwrap();
                        stored_bytes += s.file_bytes;
                    }
                }
                f_chunks.push(cid.to_hex());
            }
            recipe_ids.push(format!("{rel}:{}", f_chunks.join(",")));
        }

        if let Some(sealed) = writer.take() {
            if sealed.entry_count() > 0 {
                let fname = format!(
                    "pack-{:016x}-{}.pack",
                    sealed.pack_id(),
                    generate_nonce().unwrap()
                );
                let s = sealed.finish(&fname, &NoopCrashHook).unwrap();
                stored_bytes += s.file_bytes;
            }
        }
        let recipe_bytes = recipe_ids.join("\n").into_bytes();
        let rpath = atomic_write_file(
            &snaps_dir,
            &format!("snap-{idx:04}.txt"),
            "snap",
            &recipe_bytes,
            WriteCrashPoints::default(),
            &NoopCrashHook,
        )
        .unwrap();
        stored_bytes += fs::metadata(&rpath).unwrap().len();
    }

    let secs = start.elapsed().as_secs_f64();
    MethodMetric {
        method: "fixed-16k-cas".into(),
        logical_bytes,
        stored_bytes,
        reduction_ratio: logical_bytes as f64 / stored_bytes.max(1) as f64,
        ingest_secs: secs,
        ingest_mb_per_sec: (logical_bytes as f64 / 1e6) / secs.max(1e-9),
    }
}

fn bench_fastcdc_store(
    version_dirs: &[PathBuf],
    logical_bytes: u64,
    with_dict: bool,
    keep_repo: Option<&Path>,
) -> (MethodMetric, Vec<fastcdc_cas_core::SnapshotId>) {
    let tmp_holder;
    let repo_path = match keep_repo {
        Some(p) => p,
        None => {
            tmp_holder = TempDir::new().unwrap();
            tmp_holder.path()
        }
    };

    let cfg = StoreConfig {
        chunker: ChunkerConfig::new(4096, 16384, 65536, 2).unwrap(),
        compression_level: 3,
        pack_target_bytes: 16 * 1024 * 1024,
    };

    let start = Instant::now();
    let mut store = CasStore::create(repo_path, cfg).unwrap();

    if with_dict && !version_dirs.is_empty() {
        // Pre-train a 32 KiB Zstd dictionary from version 0's FastCDC chunks
        // (matching production snapshot seeding), then ingest all 50 versions
        // with that dictionary active. `.zdict` bytes are counted in total_disk_bytes.
        let chunker = FastCdcChunker::new(cfg.chunker).unwrap();
        let mut files = Vec::new();
        collect_sorted_files(&version_dirs[0], "", &mut files);
        let mut v0_chunks: Vec<Vec<u8>> = Vec::new();
        for (_, full) in &files {
            let bytes = fs::read(full).unwrap();
            for c in chunker.chunk_iter(&bytes) {
                v0_chunks.push(bytes[c.offset..c.offset + c.length].to_vec());
            }
        }
        // Only train & activate when enough distinct chunk samples exist (>= 8).
        if v0_chunks.len() >= 8 {
            let trainer = DictionaryTrainer::new(512, 32 * 1024, 0x4449_4354_5341_4d50).unwrap();
            if trainer.train(&v0_chunks).is_ok() {
                // Seed via temporary snapshot -> train_dictionary -> delete seed -> GC
                // OR directly ingest v0, train dict, delete v0 & GC? Better: seed a temp
                // sample blob, train_dictionary, delete seed + GC so v0..v49 ALL compress
                // with the trained dict cleanly through public CasStore APIs!
                let sample_blob: Vec<u8> = v0_chunks
                    .iter()
                    .take(128)
                    .flat_map(|c| c.iter().copied())
                    .collect();
                let seed_snap = store.put_bytes(&sample_blob, BTreeMap::new()).unwrap();
                let _ = store.train_dictionary(256, 32 * 1024).unwrap();
                store.delete_snapshot(&seed_snap).unwrap();
                let _ = store
                    .gc(GcPolicy {
                        repack_threshold: 0.0,
                    })
                    .unwrap();
            }
        }
    }

    let mut snap_ids = Vec::with_capacity(version_dirs.len());
    for (idx, vdir) in version_dirs.iter().enumerate() {
        let mut tags = BTreeMap::new();
        tags.insert("version".into(), format!("v{idx:02}"));
        let sid = store.put_directory(vdir, tags).unwrap();
        snap_ids.push(sid);
    }

    let secs = start.elapsed().as_secs_f64();
    let stats = store.stats().unwrap();
    let stored_bytes = stats.total_disk_bytes;

    (
        MethodMetric {
            method: if with_dict {
                "fastcdc-cas-dict".into()
            } else {
                "fastcdc-cas".into()
            },
            logical_bytes,
            stored_bytes,
            reduction_ratio: logical_bytes as f64 / stored_bytes.max(1) as f64,
            ingest_secs: secs,
            ingest_mb_per_sec: (logical_bytes as f64 / 1e6) / secs.max(1e-9),
        },
        snap_ids,
    )
}

fn benchmark_corpus(
    name: &str,
    description: &str,
    version_dirs: &[PathBuf],
    keep_dict_repo: Option<&Path>,
) -> (CorpusBenchResult, Vec<fastcdc_cas_core::SnapshotId>) {
    let logical_bytes: u64 = version_dirs.iter().map(|d| dir_logical_bytes(d)).sum();
    let tar_gzip = bench_tar_gzip(version_dirs, logical_bytes);
    let fixed_16k_cas = bench_fixed_block_cas(version_dirs, logical_bytes);
    let (fastcdc_cas, _) = bench_fastcdc_store(version_dirs, logical_bytes, false, None);
    let (fastcdc_cas_dict, dict_snaps) =
        bench_fastcdc_store(version_dirs, logical_bytes, true, keep_dict_repo);

    let vs_tar_gzip_factor =
        tar_gzip.stored_bytes as f64 / fastcdc_cas_dict.stored_bytes.max(1) as f64;
    let vs_fixed_block_factor =
        fixed_16k_cas.stored_bytes as f64 / fastcdc_cas_dict.stored_bytes.max(1) as f64;
    let dict_vs_plain_savings_pct = (1.0
        - (fastcdc_cas_dict.stored_bytes as f64 / fastcdc_cas.stored_bytes.max(1) as f64))
        * 100.0;

    (
        CorpusBenchResult {
            corpus: name.into(),
            description: description.into(),
            versions: version_dirs.len(),
            logical_bytes,
            tar_gzip,
            fixed_16k_cas,
            fastcdc_cas,
            fastcdc_cas_dict,
            vs_tar_gzip_factor,
            vs_fixed_block_factor,
            dict_vs_plain_savings_pct,
        },
        dict_snaps,
    )
}

fn run_repack_bench(num_snapshots: usize) -> Result<RepackBenchResult, String> {
    let dir = TempDir::new().map_err(|e| e.to_string())?;
    let cfg = StoreConfig {
        chunker: ChunkerConfig::new(512, 2048, 8192, 2).map_err(|e| e.to_string())?,
        compression_level: 3,
        pack_target_bytes: 256 * 1024,
    };
    let mut store = CasStore::create(dir.path(), cfg).map_err(|e| e.to_string())?;

    // Fragment `num_snapshots` small structured JSON snapshots into individual packs without a dict.
    for s in 0..num_snapshots {
        let mut doc = Vec::with_capacity(48 * 1024);
        for seq in 0..45usize {
            doc.extend_from_slice(make_json_event(s, seq, s).as_bytes());
            doc.push(b'\n');
        }
        let mut tags = BTreeMap::new();
        tags.insert("shard".into(), format!("s{s:02}"));
        store.put_bytes(&doc, tags).map_err(|e| e.to_string())?;
    }

    let _ = store
        .train_dictionary(512, 32 * 1024)
        .map_err(|e| e.to_string())?;
    let packs_before = store.list_packs().map_err(|e| e.to_string())?.len();
    let policy = RepackPolicy {
        min_pack_fill_ratio: 1.0,
        recompress_with_active_dict: true,
        ..RepackPolicy::default()
    };

    let t0 = Instant::now();
    let stats = store.repack(policy).map_err(|e| e.to_string())?;
    let secs = t0.elapsed().as_secs_f64();
    let vr = store.verify(true).map_err(|e| e.to_string())?;
    if !vr.ok {
        return Err("repack_bench deep verify failed".into());
    }
    let packs_after = store.list_packs().map_err(|e| e.to_string())?.len();
    let throughput_mb_per_sec = (stats.bytes_before as f64 / 1e6) / secs.max(1e-9);

    Ok(RepackBenchResult {
        packs_before,
        packs_after,
        bytes_before: stats.bytes_before,
        bytes_after: stats.bytes_after,
        elapsed_ms: secs * 1e3,
        throughput_mb_per_sec,
    })
}

fn run_scrub_bench(repo_path: &Path) -> Result<ScrubBenchResult, String> {
    let mut store = CasStore::open(repo_path).map_err(|e| e.to_string())?;
    let parallel_threads = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1)
        .clamp(1, 8);

    // Warm page cache once, then time 1-thread vs parallel deep scrub.
    let _ = store
        .scrub(ScrubConfig {
            deep: true,
            threads: 1,
            check_orphans: false,
            max_findings: 64,
        })
        .map_err(|e| e.to_string())?;

    let t1 = Instant::now();
    let r1 = store
        .scrub(ScrubConfig {
            deep: true,
            threads: 1,
            check_orphans: false,
            max_findings: 64,
        })
        .map_err(|e| e.to_string())?;
    let single_secs = t1.elapsed().as_secs_f64();
    if !r1.ok {
        return Err("scrub_bench single-thread scrub failed".into());
    }

    let tp = Instant::now();
    let rp = store
        .scrub(ScrubConfig {
            deep: true,
            threads: parallel_threads,
            check_orphans: false,
            max_findings: 64,
        })
        .map_err(|e| e.to_string())?;
    let par_secs = tp.elapsed().as_secs_f64();
    if !rp.ok {
        return Err("scrub_bench parallel scrub failed".into());
    }

    let speedup_factor = single_secs / par_secs.max(1e-9);
    let parallel_mb_per_sec = (rp.bytes_scrubbed as f64 / 1e6) / par_secs.max(1e-9);

    Ok(ScrubBenchResult {
        chunks_scrubbed: rp.chunks_scrubbed,
        bytes_scrubbed: rp.bytes_scrubbed,
        single_thread_ms: single_secs * 1e3,
        parallel_ms: par_secs * 1e3,
        parallel_threads: rp.threads_used,
        speedup_factor,
        parallel_mb_per_sec,
    })
}

fn run_diff_bundle_bench(
    repo_path: &Path,
    base_id: &SnapshotId,
    target_id: &SnapshotId,
) -> Result<DiffBundleBenchResult, String> {
    let mut src = CasStore::open(repo_path).map_err(|e| e.to_string())?;

    let td = Instant::now();
    let _diff = src
        .diff_snapshots(base_id, target_id)
        .map_err(|e| e.to_string())?;
    let diff_ms = td.elapsed().as_secs_f64() * 1e3;

    let mut base_full = Vec::new();
    let _ = src
        .export_snapshot_stream(base_id, None, &mut base_full)
        .map_err(|e| e.to_string())?;

    let mut target_full = Vec::new();
    let exp_full = src
        .export_snapshot_stream(target_id, None, &mut target_full)
        .map_err(|e| e.to_string())?;

    let mut target_delta = Vec::new();
    let exp_delta = src
        .export_snapshot_stream(target_id, Some(base_id), &mut target_delta)
        .map_err(|e| e.to_string())?;

    // Seed a fresh destination store with `base_id`, then time incremental delta import.
    let dst_dir = TempDir::new().map_err(|e| e.to_string())?;
    let mut dst = CasStore::create(dst_dir.path(), src.config()).map_err(|e| e.to_string())?;
    dst.import_snapshot_stream(
        std::io::Cursor::new(&base_full),
        ImportOptions {
            expected_snapshot_id: Some(*base_id),
            ..ImportOptions::default()
        },
    )
    .map_err(|e| e.to_string())?;

    let ti = Instant::now();
    dst.import_snapshot_stream(
        std::io::Cursor::new(&target_delta),
        ImportOptions {
            expected_snapshot_id: Some(*target_id),
            ..ImportOptions::default()
        },
    )
    .map_err(|e| e.to_string())?;
    let import_ms = ti.elapsed().as_secs_f64() * 1e3;
    let vr = dst.verify(true).map_err(|e| e.to_string())?;
    if !vr.ok {
        return Err("diff_bundle_bench destination deep verify failed".into());
    }

    let delta_savings_pct =
        (1.0 - (exp_delta.stream_bytes as f64 / exp_full.stream_bytes.max(1) as f64)) * 100.0;

    Ok(DiffBundleBenchResult {
        diff_ms,
        full_bundle_bytes: exp_full.stream_bytes,
        delta_bundle_bytes: exp_delta.stream_bytes,
        delta_savings_pct,
        import_ms,
    })
}

pub fn run_full_bench(
    versions: usize,
    chunk_bench_mb: usize,
    runs: usize,
    corpus_dir: Option<&Path>,
) -> Result<FullBenchReport, String> {
    let chunk_bench = run_chunk_bench(chunk_bench_mb, runs);
    let mmap_lookup = run_mmap_lookup_bench();

    let scratch = TempDir::new().map_err(|e| e.to_string())?;
    let mut corpora = Vec::new();

    // 1. 50-version Linux-style C source tree
    let c_dir = scratch.path().join("c-tree");
    let c_versions = generate_c_tree_versions(&c_dir, versions);
    let c_repo = scratch.path().join("c-dict-repo");
    let (c_res, c_snaps) = benchmark_corpus(
        "linux-style-c-tree",
        C_TREE_DESCRIPTION,
        &c_versions,
        Some(&c_repo),
    );
    corpora.push(c_res);

    // 2. 50-version real SQLite 3 database (via /usr/bin/sqlite3)
    let sq_dir = scratch.path().join("sqlite3");
    fs::create_dir_all(&sq_dir).map_err(|e| e.to_string())?;
    let sq_versions = generate_real_sqlite3_versions(&sq_dir, versions)?;
    let sq_repo = scratch.path().join("sq-dict-repo");
    let (sq_res, _) = benchmark_corpus(
        "real-sqlite3-db",
        "50-version real SQLite 3 database (4 KiB pages, incremental INSERT/UPDATE/DELETE + VACUUM every 10th rev)",
        &sq_versions,
        Some(&sq_repo),
    );
    corpora.push(sq_res);

    // 3. 50-version byte-shifting JSON telemetry snapshots
    let js_dir = scratch.path().join("json");
    let js_versions = generate_json_versions(&js_dir, versions);
    let (js_res, _) = benchmark_corpus(
        "json-telemetry",
        "50-version JSON telemetry snapshots (12 shards/ver, prepended array records shifting all downstream bytes)",
        &js_versions,
        None,
    );
    corpora.push(js_res);

    // Optional external user corpus directory containing version subdirs
    if let Some(ext) = corpus_dir {
        let mut ext_versions: Vec<PathBuf> = fs::read_dir(ext)
            .map_err(|e| e.to_string())?
            .filter_map(|e| e.ok().map(|x| x.path()))
            .filter(|p| p.is_dir())
            .collect();
        ext_versions.sort();
        if !ext_versions.is_empty() {
            let (ext_res, _) = benchmark_corpus(
                "external-corpus",
                &format!("User-supplied {} version directories", ext_versions.len()),
                &ext_versions,
                None,
            );
            corpora.push(ext_res);
        }
    }

    // Part E/F/G (v0.2 operational benchmarks): run diff/bundle on c_repo before GC deletion,
    // parallel deep scrub on multi-pack sq_repo, and multi-pack active-dict repack!
    let base_idx = c_snaps.len().saturating_sub(2);
    let target_idx = c_snaps.len().saturating_sub(1);
    let diff_bundle_bench =
        run_diff_bundle_bench(&c_repo, &c_snaps[base_idx], &c_snaps[target_idx])?;
    let scrub_bench = run_scrub_bench(&sq_repo)?;
    let repack_bench = run_repack_bench(24)?;

    // Part D: GC reclamation benchmark on the 50-version C-tree dict repo (delete half = first 25 versions)
    let delete_count = c_snaps.len() / 2;
    let mut store = CasStore::open(&c_repo).map_err(|e| e.to_string())?;
    for sid in &c_snaps[..delete_count] {
        store.delete_snapshot(sid).map_err(|e| e.to_string())?;
    }
    let gc_start = Instant::now();
    let gc_stats = store
        .gc(GcPolicy {
            repack_threshold: 0.0,
        })
        .map_err(|e| e.to_string())?;
    let bytes_before = gc_stats.bytes_before;
    let elapsed_ms = gc_start.elapsed().as_secs_f64() * 1e3;
    let vr = store.verify(true).map_err(|e| e.to_string())?;

    // Compute clean reference bytes for surviving 25 versions to measure dead-byte reclaim %.
    let (ref_metric, _) = bench_fastcdc_store(
        &c_versions[delete_count..],
        c_versions[delete_count..]
            .iter()
            .map(|d| dir_logical_bytes(d))
            .sum(),
        true,
        None,
    );
    let unreachable_bytes = bytes_before.saturating_sub(ref_metric.stored_bytes);
    let dead_reclaim_pct = if unreachable_bytes == 0 {
        100.0
    } else {
        ((gc_stats.bytes_reclaimed as f64 / unreachable_bytes as f64) * 100.0).min(100.0)
    };

    let gc_bench = GcBenchResult {
        corpus: "linux-style-c-tree".into(),
        versions_total: c_snaps.len(),
        versions_deleted: delete_count,
        bytes_before,
        bytes_after: gc_stats.bytes_after,
        bytes_reclaimed: gc_stats.bytes_reclaimed,
        live_reference_bytes: ref_metric.stored_bytes,
        dead_reclaim_pct,
        elapsed_ms,
        roaring_bitmap_bytes: gc_stats.roaring_bitmap_bytes,
        verify_deep_ok: vr.ok,
    };

    Ok(FullBenchReport {
        cpu_model: read_cpu_model(),
        host_load_avg: read_load_avg(),
        gpu: "not measured".into(),
        chunk_bench,
        mmap_lookup,
        corpora,
        gc_bench,
        repack_bench,
        scrub_bench,
        diff_bundle_bench,
    })
}

pub fn print_human_report(r: &FullBenchReport) -> std::io::Result<()> {
    use std::io::{self, BufWriter, Write};

    let stdout = io::stdout();
    let mut w = BufWriter::new(stdout.lock());
    writeln!(w, "=== fastcdc-cas-pack Benchmark Report ===")?;
    writeln!(
        w,
        "CPU: {} | load: {} | GPU: {}",
        r.cpu_model, r.host_load_avg, r.gpu
    )?;
    writeln!(
        w,
        "\n[1] Single-Core FastCDC ({} MiB PRNG, {}/{}/{} NC=2, CV(NC=2)={:.3} vs CV(NC=0)={:.3})",
        r.chunk_bench.backends[0].buffer_bytes / (1024 * 1024),
        r.chunk_bench.config.min_size,
        r.chunk_bench.config.avg_size,
        r.chunk_bench.config.max_size,
        r.chunk_bench.nc2_cv,
        r.chunk_bench.nc0_cv
    )?;
    for b in &r.chunk_bench.backends {
        writeln!(
            w,
            "  {:<6}  {:>6.2} GB/s  ({:.4}s)  chunks={}  mean={:.0}B  checksum={}",
            b.backend,
            b.median_gb_per_sec,
            b.median_secs,
            b.chunk_count,
            b.mean_chunk_bytes,
            b.cut_checksum
        )?;
    }
    writeln!(
        w,
        "\n[2] Mmap Fanout Index Lookup ({} entries): {:.3} us ({:.0} ns/lookup)",
        r.mmap_lookup.entry_count, r.mmap_lookup.avg_lookup_us, r.mmap_lookup.avg_lookup_ns
    )?;
    writeln!(
        w,
        "\n[3] 50-Version Deduplication & Ingest Throughput (total on-disk bytes)"
    )?;
    for c in &r.corpora {
        writeln!(
            w,
            "  Corpus: {} ({} versions, {:.2} MiB logical)",
            c.corpus,
            c.versions,
            c.logical_bytes as f64 / (1024.0 * 1024.0)
        )?;
        for m in [
            &c.tar_gzip,
            &c.fixed_16k_cas,
            &c.fastcdc_cas,
            &c.fastcdc_cas_dict,
        ] {
            writeln!(
                w,
                "    {:<17}  stored={:>9} B ({:>6.2} MiB)  ratio={:>6.2}x  ingest={:>7.1} MB/s",
                m.method,
                m.stored_bytes,
                m.stored_bytes as f64 / (1024.0 * 1024.0),
                m.reduction_ratio,
                m.ingest_mb_per_sec
            )?;
        }
        writeln!(
            w,
            "    -> vs tar+gzip: {:.2}x smaller | vs fixed-16K: {:.2}x smaller | dict vs plain: {:+.1}%",
            c.vs_tar_gzip_factor, c.vs_fixed_block_factor, c.dict_vs_plain_savings_pct
        )?;
    }
    writeln!(
        w,
        "\n[4] Roaring-Bitmap Mark-Sweep GC ({}: delete {}/{} versions)",
        r.gc_bench.corpus, r.gc_bench.versions_deleted, r.gc_bench.versions_total
    )?;
    writeln!(
        w,
        "  before={} B -> after={} B (reclaimed={} B, {:.1}% of unreachable) in {:.2} ms | bitmap={} B | deep_verify={}",
        r.gc_bench.bytes_before,
        r.gc_bench.bytes_after,
        r.gc_bench.bytes_reclaimed,
        r.gc_bench.dead_reclaim_pct,
        r.gc_bench.elapsed_ms,
        r.gc_bench.roaring_bitmap_bytes,
        r.gc_bench.verify_deep_ok
    )?;
    writeln!(w, "\n[5] Multi-Pack Coalescing & Active-Dict Repack")?;
    writeln!(
        w,
        "  packs: {} -> {} | bytes: {} B -> {} B | elapsed={:.2} ms ({:.1} MB/s)",
        r.repack_bench.packs_before,
        r.repack_bench.packs_after,
        r.repack_bench.bytes_before,
        r.repack_bench.bytes_after,
        r.repack_bench.elapsed_ms,
        r.repack_bench.throughput_mb_per_sec
    )?;
    writeln!(w, "\n[6] Parallel Deep Pack Integrity Scrub")?;
    writeln!(
        w,
        "  chunks={} ({:.2} MiB raw) | 1T={:.2} ms vs {}T={:.2} ms ({:.2}x speedup, {:.1} MB/s)",
        r.scrub_bench.chunks_scrubbed,
        r.scrub_bench.bytes_scrubbed as f64 / (1024.0 * 1024.0),
        r.scrub_bench.single_thread_ms,
        r.scrub_bench.parallel_threads,
        r.scrub_bench.parallel_ms,
        r.scrub_bench.speedup_factor,
        r.scrub_bench.parallel_mb_per_sec
    )?;
    writeln!(
        w,
        "\n[7] Semantic Snapshot Diff & Incremental Delta Bundle (v48 -> v49)"
    )?;
    writeln!(
        w,
        "  diff={:.2} ms | full={} B -> delta={} B ({:.1}% smaller) | delta_import={:.2} ms",
        r.diff_bundle_bench.diff_ms,
        r.diff_bundle_bench.full_bundle_bytes,
        r.diff_bundle_bench.delta_bundle_bytes,
        r.diff_bundle_bench.delta_savings_pct,
        r.diff_bundle_bench.import_ms
    )?;
    w.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn collect_relative_files(root: &Path, dir: &Path, out: &mut Vec<String>) {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                collect_relative_files(root, &path, out);
            } else {
                let rel = path
                    .strip_prefix(root)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                out.push(rel);
            }
        }
    }

    #[test]
    fn c_tree_corpus_generates_13_files_and_matches_description() {
        let tmp = TempDir::new().unwrap();
        let versions = generate_c_tree_versions(tmp.path(), 2);
        assert_eq!(versions.len(), 2);

        for vdir in &versions {
            let mut rels = Vec::new();
            collect_relative_files(vdir, vdir, &mut rels);
            rels.sort();
            assert_eq!(
                rels.len(),
                13,
                "expected 13 files (12 C/H modules + include/version.h), got {:?}",
                rels
            );
            assert!(
                rels.iter().any(|p| p == "include/version.h"),
                "expected include/version.h in {:?}",
                rels
            );
        }

        assert!(
            C_TREE_DESCRIPTION.contains("13 files/ver"),
            "C_TREE_DESCRIPTION must state 13 files/ver: {C_TREE_DESCRIPTION}"
        );
        assert!(
            C_TREE_DESCRIPTION.contains("include/version.h"),
            "C_TREE_DESCRIPTION must cite include/version.h: {C_TREE_DESCRIPTION}"
        );
        assert!(
            !C_TREE_DESCRIPTION.contains("12 files/ver")
                && !C_TREE_DESCRIPTION.contains("top/middle"),
            "C_TREE_DESCRIPTION must not contain inaccurate file count or edit location: {C_TREE_DESCRIPTION}"
        );
    }

    #[test]
    fn v02_bench_subroutines_execute_and_verify_invariants() {
        let rep = run_repack_bench(6).unwrap();
        assert_eq!(rep.packs_before, 6);
        assert!(rep.packs_after < rep.packs_before);
        assert!(rep.bytes_after < rep.bytes_before);
        assert!(rep.elapsed_ms >= 0.0);

        let tmp = TempDir::new().unwrap();
        let c_dir = tmp.path().join("c");
        let versions = generate_c_tree_versions(&c_dir, 3);
        let repo_dir = tmp.path().join("repo");
        let logical: u64 = versions.iter().map(|d| dir_logical_bytes(d)).sum();
        let (_, snaps) = bench_fastcdc_store(&versions, logical, false, Some(&repo_dir));

        let scrub = run_scrub_bench(&repo_dir).unwrap();
        assert!(scrub.chunks_scrubbed > 0);
        assert!(scrub.bytes_scrubbed > 0);
        assert!(scrub.parallel_threads >= 1);

        let db = run_diff_bundle_bench(&repo_dir, &snaps[1], &snaps[2]).unwrap();
        assert!(db.full_bundle_bytes > 0);
        assert!(db.delta_bundle_bytes < db.full_bundle_bytes);
        assert!(db.delta_savings_pct > 50.0);
    }
}
