mod bench;

use clap::{Parser, Subcommand};
use fastcdc_cas_core::{
    active_backend, CasStore, ChunkerConfig, GcPolicy, SnapshotId, StoreConfig,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "fastcdc-pack",
    version,
    about = "SIMD FastCDC content-addressed packfile engine"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Print active SIMD backend information.
    Info,

    /// Initialize a new content-addressed packfile repository.
    Init {
        repo: PathBuf,
        #[arg(long, default_value_t = 4096)]
        min_size: usize,
        #[arg(long, default_value_t = 16384)]
        avg_size: usize,
        #[arg(long, default_value_t = 65536)]
        max_size: usize,
        #[arg(long, default_value_t = 2)]
        normalization: u32,
        #[arg(long, default_value_t = 3)]
        compression_level: i32,
        #[arg(long, default_value_t = 16 * 1024 * 1024)]
        pack_target_bytes: u64,
    },

    /// Snapshot a file or directory tree into the repository.
    Snapshot {
        repo: PathBuf,
        path: PathBuf,
        #[arg(long = "tag")]
        tags: Vec<String>,
        #[arg(long)]
        json: bool,
    },

    /// Restore a snapshot (file or directory) to a destination path.
    Restore {
        repo: PathBuf,
        snapshot_id: String,
        dest: PathBuf,
        #[arg(long)]
        json: bool,
    },

    /// List live snapshots in the repository.
    Ls {
        repo: PathBuf,
        #[arg(long)]
        json: bool,
    },

    /// Remove a snapshot reference from the manifest.
    Rm { repo: PathBuf, snapshot_id: String },

    /// Train and activate a Zstd dictionary over stored chunks.
    TrainDict {
        repo: PathBuf,
        #[arg(long, default_value_t = 1000)]
        max_samples: usize,
        #[arg(long, default_value_t = 65536)]
        dict_size: usize,
        #[arg(long)]
        json: bool,
    },

    /// Run crash-safe Roaring-bitmap mark-sweep and pack-compaction GC.
    Gc {
        repo: PathBuf,
        #[arg(long, default_value_t = 0.25)]
        repack_threshold: f64,
        #[arg(long)]
        json: bool,
    },

    /// Verify repository manifests, pack indexes, and optionally every chunk payload.
    Verify {
        repo: PathBuf,
        #[arg(long)]
        deep: bool,
        #[arg(long)]
        json: bool,
    },

    /// Inspect repository storage statistics and packfiles.
    Inspect {
        repo: PathBuf,
        #[arg(long)]
        pack: Option<u64>,
        #[arg(long)]
        json: bool,
    },

    /// Run SIMD chunking, mmap lookup, 50-version deduplication, and GC benchmarks.
    Bench {
        /// Run only the single-core SIMD FastCDC chunking microbenchmark.
        #[arg(long)]
        chunk_only: bool,

        /// Number of incremental versions per corpus.
        #[arg(long, default_value_t = 50)]
        versions: usize,

        /// Buffer size in MiB for the raw chunking microbenchmark.
        #[arg(long, default_value_t = 256)]
        chunk_bench_mb: usize,

        /// Number of repeated chunking runs (median reported).
        #[arg(long, default_value_t = 5)]
        runs: usize,

        /// Optional directory of external version subdirectories to benchmark.
        #[arg(long)]
        corpus_dir: Option<PathBuf>,

        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
}

fn parse_tags(raw: &[String]) -> Result<BTreeMap<String, String>, String> {
    let mut map = BTreeMap::new();
    for item in raw {
        let Some((k, v)) = item.split_once('=') else {
            return Err(format!("invalid --tag {item:?}; expected key=value"));
        };
        map.insert(k.to_string(), v.to_string());
    }
    Ok(map)
}

fn run(cli: Cli) -> Result<(), String> {
    match cli.command {
        Commands::Info => {
            println!("active_simd_backend={}", active_backend().as_str());
        }
        Commands::Init {
            repo,
            min_size,
            avg_size,
            max_size,
            normalization,
            compression_level,
            pack_target_bytes,
        } => {
            let chunker = ChunkerConfig::new(min_size, avg_size, max_size, normalization)
                .map_err(|e| e.to_string())?;
            let cfg = StoreConfig {
                chunker,
                compression_level,
                pack_target_bytes,
            };
            CasStore::create(&repo, cfg).map_err(|e| e.to_string())?;
            println!("initialized repository at {}", repo.display());
        }
        Commands::Snapshot {
            repo,
            path,
            tags,
            json,
        } => {
            let tag_map = parse_tags(&tags)?;
            let mut store = CasStore::open(&repo).map_err(|e| e.to_string())?;
            let meta = fs::symlink_metadata(&path).map_err(|e| e.to_string())?;
            let (snap_id, kind) = if meta.is_dir() {
                (
                    store
                        .put_directory(&path, tag_map)
                        .map_err(|e| e.to_string())?,
                    "directory",
                )
            } else if meta.is_file() {
                let file = fs::File::open(&path).map_err(|e| e.to_string())?;
                (
                    store.put_reader(file, tag_map).map_err(|e| e.to_string())?,
                    "blob",
                )
            } else {
                return Err(format!("unsupported source path {}", path.display()));
            };
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "snapshot_id": snap_id.to_hex(),
                        "kind": kind,
                    }))
                    .unwrap()
                );
            } else {
                println!("{} ({})", snap_id.to_hex(), kind);
            }
        }
        Commands::Restore {
            repo,
            snapshot_id,
            dest,
            json,
        } => {
            let id = SnapshotId::from_hex(&snapshot_id).map_err(|e| e.to_string())?;
            let mut store = CasStore::open(&repo).map_err(|e| e.to_string())?;
            let snaps = store.list_snapshots().map_err(|e| e.to_string())?;
            let smeta = snaps
                .iter()
                .find(|s| s.id == id)
                .ok_or_else(|| format!("snapshot {snapshot_id} not found"))?;
            match smeta.kind {
                fastcdc_cas_core::SnapshotKind::Directory => {
                    let rstats = store
                        .restore_directory(&id, &dest)
                        .map_err(|e| e.to_string())?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&rstats).unwrap());
                    } else {
                        println!(
                            "restored {} files ({} bytes) to {}",
                            rstats.files_restored,
                            rstats.bytes_restored,
                            dest.display()
                        );
                    }
                }
                fastcdc_cas_core::SnapshotKind::Blob => {
                    let bytes = store.get_bytes(&id).map_err(|e| e.to_string())?;
                    fs::write(&dest, &bytes).map_err(|e| e.to_string())?;
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "snapshot_id": id.to_hex(),
                                "bytes_restored": bytes.len(),
                            }))
                            .unwrap()
                        );
                    } else {
                        println!("restored {} bytes to {}", bytes.len(), dest.display());
                    }
                }
            }
        }
        Commands::Ls { repo, json } => {
            let mut store = CasStore::open(&repo).map_err(|e| e.to_string())?;
            let snaps = store.list_snapshots().map_err(|e| e.to_string())?;
            if json {
                println!("{}", serde_json::to_string_pretty(&snaps).unwrap());
            } else {
                for s in snaps {
                    println!(
                        "{}  {:?}  files={}  chunks={}  bytes={}",
                        s.id.to_hex(),
                        s.kind,
                        s.file_count,
                        s.chunk_count,
                        s.total_bytes
                    );
                }
            }
        }
        Commands::Rm { repo, snapshot_id } => {
            let id = SnapshotId::from_hex(&snapshot_id).map_err(|e| e.to_string())?;
            let mut store = CasStore::open(&repo).map_err(|e| e.to_string())?;
            store.delete_snapshot(&id).map_err(|e| e.to_string())?;
            println!("removed snapshot {}", id.to_hex());
        }
        Commands::TrainDict {
            repo,
            max_samples,
            dict_size,
            json,
        } => {
            let mut store = CasStore::open(&repo).map_err(|e| e.to_string())?;
            let meta = store
                .train_dictionary(max_samples, dict_size)
                .map_err(|e| e.to_string())?;
            if json {
                println!("{}", serde_json::to_string_pretty(&meta).unwrap());
            } else {
                println!(
                    "trained dict id={} size={}B samples={} blake3={}",
                    meta.id, meta.size_bytes, meta.sample_count, meta.blake3
                );
            }
        }
        Commands::Gc {
            repo,
            repack_threshold,
            json,
        } => {
            let mut store = CasStore::open(&repo).map_err(|e| e.to_string())?;
            let stats = store
                .gc(GcPolicy { repack_threshold })
                .map_err(|e| e.to_string())?;
            if json {
                println!("{}", serde_json::to_string_pretty(&stats).unwrap());
            } else {
                println!(
                    "GC live_chunks={} dead_chunks={} kept={} repacked={} created={} deleted={} reclaimed={}B",
                    stats.live_chunks,
                    stats.dead_chunks,
                    stats.packs_kept,
                    stats.packs_repacked,
                    stats.packs_created,
                    stats.packs_deleted,
                    stats.bytes_reclaimed
                );
            }
        }
        Commands::Verify { repo, deep, json } => {
            let mut store = CasStore::open(&repo).map_err(|e| e.to_string())?;
            let report = store.verify(deep).map_err(|e| e.to_string())?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report).unwrap());
            } else {
                println!(
                    "OK gen={} packs={} dicts={} snapshots={} deep_chunks={}",
                    report.generation,
                    report.packs_verified,
                    report.dicts_verified,
                    report.snapshots_verified,
                    report.chunks_deep_verified
                );
            }
        }
        Commands::Inspect { repo, pack, json } => {
            let mut store = CasStore::open(&repo).map_err(|e| e.to_string())?;
            if let Some(pid) = pack {
                let packs = store.list_packs().map_err(|e| e.to_string())?;
                let pm = packs
                    .into_iter()
                    .find(|p| p.pack_id == pid)
                    .ok_or_else(|| format!("pack {pid} not found"))?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&pm).unwrap());
                } else {
                    println!(
                        "pack {} file={} entries={} bytes={} raw={} blake3={}",
                        pm.pack_id,
                        pm.filename,
                        pm.entry_count,
                        pm.file_bytes,
                        pm.raw_bytes,
                        pm.index_blake3
                    );
                }
            } else {
                let stats = store.stats().map_err(|e| e.to_string())?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&stats).unwrap());
                } else {
                    println!(
                        "gen={} snapshots={} packs={} chunks={} logical={}B disk={}B dedup={:.2}x",
                        stats.generation,
                        stats.snapshot_count,
                        stats.pack_count,
                        stats.unique_chunk_count,
                        stats.logical_bytes,
                        stats.total_disk_bytes,
                        stats.dedup_ratio
                    );
                }
            }
        }
        Commands::Bench {
            chunk_only,
            versions,
            chunk_bench_mb,
            runs,
            corpus_dir,
            json,
        } => {
            if chunk_only {
                let report = bench::run_chunk_bench(chunk_bench_mb, runs);
                if json {
                    println!("{}", serde_json::to_string_pretty(&report).unwrap());
                } else {
                    println!(
                        "FastCDC Chunking Benchmark (active={}, {} MiB PRNG, {}/{}/{} NC=2)",
                        report.active_backend,
                        chunk_bench_mb,
                        report.config.min_size,
                        report.config.avg_size,
                        report.config.max_size,
                    );
                    for r in &report.backends {
                        println!(
                            "  {:<6}  {:>6.2} GB/s  ({:.4}s)  chunks={}  mean={:.0}B  CV={:.3}  checksum={}",
                            r.backend,
                            r.median_gb_per_sec,
                            r.median_secs,
                            r.chunk_count,
                            r.mean_chunk_bytes,
                            r.cv,
                            r.cut_checksum
                        );
                    }
                }
            } else {
                let report =
                    bench::run_full_bench(versions, chunk_bench_mb, runs, corpus_dir.as_deref())?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&report).unwrap());
                } else {
                    bench::print_human_report(&report);
                }
            }
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}
