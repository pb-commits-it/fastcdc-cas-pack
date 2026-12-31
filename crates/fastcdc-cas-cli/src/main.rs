mod bench;
mod diagnostics;

use clap::{Parser, Subcommand};
use fastcdc_cas_core::{
    active_backend, scrub_pack_file, CasStore, ChunkerConfig, GcPolicy, ImportOptions,
    RepackPolicy, ScrubConfig, SnapshotId, StandaloneScrubOptions, StoreConfig,
    DEFAULT_MAX_IMPORT_BYTES, DEFAULT_MAX_SCRUB_PACK_BYTES, DEFAULT_MAX_SCRUB_PACK_ENTRIES,
};
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, BufReader, BufWriter, Write};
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

    /// Run crash-safe Roaring-bitmap mark-sweep and pack-compaction GC (or --dry-run plan).
    Gc {
        repo: PathBuf,
        #[arg(long, default_value_t = 0.25)]
        repack_threshold: f64,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        json: bool,
    },

    /// Compact, coalesce small packs, and optionally recompress chunks with the active dictionary.
    Repack {
        repo: PathBuf,
        #[arg(long)]
        target_pack_bytes: Option<u64>,
        #[arg(long, default_value_t = 0.5)]
        min_fill_ratio: f64,
        #[arg(long, default_value_t = 0.25)]
        repack_threshold: f64,
        #[arg(long)]
        recompress_dict: bool,
        #[arg(long)]
        max_bytes_budget: Option<u64>,
        #[arg(long)]
        no_sweep: bool,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        json: bool,
    },

    /// Compute a semantic file- and chunk-level diff between two snapshots.
    Diff {
        repo: PathBuf,
        base_snapshot_id: String,
        target_snapshot_id: String,
        /// Maximum file diff entries displayed (`0` = unlimited).
        #[arg(long, default_value_t = 1000)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },

    /// Run parallel non-short-circuiting repository scrub or bounded standalone packfile scrub.
    Scrub {
        /// Repository path (omit when scrubbing a standalone pack via `--pack-file`).
        repo: Option<PathBuf>,
        /// Standalone untrusted `.pack` file path (never uses `mmap`).
        #[arg(long)]
        pack_file: Option<PathBuf>,
        /// Verify every chunk payload (CRC32C, decompression, BLAKE3); enabled by default.
        #[arg(long, conflicts_with = "shallow")]
        deep: bool,
        /// Verify manifest, pack indexes/footers, and recipes only (skip payload verification).
        #[arg(long, conflicts_with = "deep")]
        shallow: bool,
        #[arg(long, default_value_t = 0)]
        threads: usize,
        #[arg(long)]
        no_orphans: bool,
        #[arg(long, default_value_t = 1024)]
        max_findings: usize,
        #[arg(long, default_value_t = DEFAULT_MAX_SCRUB_PACK_BYTES)]
        max_pack_bytes: u64,
        /// Entry-count budget for `--pack-file` (`0` = unlimited).
        #[arg(long, default_value_t = DEFAULT_MAX_SCRUB_PACK_ENTRIES)]
        max_pack_entries: u32,
        /// Optional repository supplying verified dictionaries for `--pack-file`.
        #[arg(long = "repo")]
        dict_repo: Option<PathBuf>,
        /// Optional dictionary `<id>:<path>` for `--pack-file` (repeatable).
        #[arg(long = "dict")]
        dicts: Vec<String>,
        #[arg(long)]
        json: bool,
    },

    /// Export a snapshot as a self-certifying portable full or incremental delta bundle.
    Export {
        repo: PathBuf,
        snapshot_id: String,
        out_file: PathBuf,
        #[arg(long)]
        base: Option<String>,
        #[arg(long)]
        json: bool,
    },

    /// Import a full or incremental delta bundle into a repository.
    Import {
        repo: PathBuf,
        bundle_file: PathBuf,
        /// Optional pinned SnapshotId authenticated before reading recipe/frames.
        #[arg(long)]
        expect: Option<String>,
        /// Cumulative raw chunk byte limit (`0` = explicit unlimited; default 4 GiB).
        #[arg(long, default_value_t = DEFAULT_MAX_IMPORT_BYTES)]
        max_total_bytes: u64,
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

    /// Inspect repository storage statistics, packfiles, dictionaries, or Merkle roots.
    Inspect {
        repo: PathBuf,
        #[arg(long)]
        pack: Option<u64>,
        #[arg(long)]
        chunks: bool,
        /// Maximum chunk entries shown with `--pack <id> --chunks` (`0` = unlimited).
        #[arg(long, default_value_t = 1000)]
        limit: usize,
        #[arg(long)]
        dicts: bool,
        #[arg(long)]
        merkle: Option<String>,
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

enum CommandOutcome {
    Ok,
    FailedStatus,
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

fn emit_json<T: serde::Serialize>(val: &T) -> Result<(), String> {
    diagnostics::ignore_broken_pipe(diagnostics::write_json_stdout(val))
}

fn emit_line(line: &str) -> Result<(), String> {
    diagnostics::ignore_broken_pipe(diagnostics::write_stdout_line(line))
}

fn run(cli: Cli) -> Result<CommandOutcome, String> {
    match cli.command {
        Commands::Info => {
            emit_line(&format!(
                "active_simd_backend={}",
                active_backend().as_str()
            ))?;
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
            emit_line(&format!("initialized repository at {}", repo.display()))?;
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
                emit_json(&serde_json::json!({
                    "snapshot_id": snap_id.to_hex(),
                    "kind": kind,
                }))?;
            } else {
                emit_line(&format!("{} ({})", snap_id.to_hex(), kind))?;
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
                        emit_json(&rstats)?;
                    } else {
                        emit_line(&format!(
                            "restored {} files ({} bytes) to {}",
                            rstats.files_restored,
                            rstats.bytes_restored,
                            dest.display()
                        ))?;
                    }
                }
                fastcdc_cas_core::SnapshotKind::Blob => {
                    let bytes = store.get_bytes(&id).map_err(|e| e.to_string())?;
                    fs::write(&dest, &bytes).map_err(|e| e.to_string())?;
                    if json {
                        emit_json(&serde_json::json!({
                            "snapshot_id": id.to_hex(),
                            "bytes_restored": bytes.len(),
                        }))?;
                    } else {
                        emit_line(&format!(
                            "restored {} bytes to {}",
                            bytes.len(),
                            dest.display()
                        ))?;
                    }
                }
            }
        }
        Commands::Ls { repo, json } => {
            let mut store = CasStore::open(&repo).map_err(|e| e.to_string())?;
            let snaps = store.list_snapshots().map_err(|e| e.to_string())?;
            if json {
                emit_json(&snaps)?;
            } else {
                let stdout = io::stdout();
                let mut w = BufWriter::new(stdout.lock());
                let res = (|| -> io::Result<()> {
                    for s in snaps {
                        if s.tags.is_empty() {
                            writeln!(
                                w,
                                "{}  {:?}  files={}  chunks={}  bytes={}",
                                s.id.to_hex(),
                                s.kind,
                                s.file_count,
                                s.chunk_count,
                                s.total_bytes
                            )?;
                        } else {
                            let tags_str = s
                                .tags
                                .iter()
                                .map(|(k, v)| {
                                    format!(
                                        "{}={}",
                                        diagnostics::sanitize_terminal_str(k),
                                        diagnostics::sanitize_terminal_str(v)
                                    )
                                })
                                .collect::<Vec<_>>()
                                .join(",");
                            writeln!(
                                w,
                                "{}  {:?}  files={}  chunks={}  bytes={}  tags=[{}]",
                                s.id.to_hex(),
                                s.kind,
                                s.file_count,
                                s.chunk_count,
                                s.total_bytes,
                                tags_str
                            )?;
                        }
                    }
                    w.flush()
                })();
                diagnostics::ignore_broken_pipe(res)?;
            }
        }
        Commands::Rm { repo, snapshot_id } => {
            let id = SnapshotId::from_hex(&snapshot_id).map_err(|e| e.to_string())?;
            let mut store = CasStore::open(&repo).map_err(|e| e.to_string())?;
            store.delete_snapshot(&id).map_err(|e| e.to_string())?;
            emit_line(&format!("removed snapshot {}", id.to_hex()))?;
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
                emit_json(&meta)?;
            } else {
                emit_line(&format!(
                    "trained dict id={} size={}B samples={} blake3={}",
                    meta.id, meta.size_bytes, meta.sample_count, meta.blake3
                ))?;
            }
        }
        Commands::Gc {
            repo,
            repack_threshold,
            dry_run,
            json,
        } => {
            let mut store = CasStore::open(&repo).map_err(|e| e.to_string())?;
            let policy = GcPolicy { repack_threshold };
            if dry_run {
                let plan = store.plan_gc(policy).map_err(|e| e.to_string())?;
                if json {
                    emit_json(&plan)?;
                } else {
                    diagnostics::ignore_broken_pipe(diagnostics::print_gc_plan(&plan))?;
                }
            } else {
                let stats = store.gc(policy).map_err(|e| e.to_string())?;
                if json {
                    emit_json(&stats)?;
                } else {
                    emit_line(&format!(
                        "GC live_chunks={} dead_chunks={} kept={} repacked={} created={} deleted={} reclaimed={}B",
                        stats.live_chunks,
                        stats.dead_chunks,
                        stats.packs_kept,
                        stats.packs_repacked,
                        stats.packs_created,
                        stats.packs_deleted,
                        stats.bytes_reclaimed
                    ))?;
                }
            }
        }
        Commands::Repack {
            repo,
            target_pack_bytes,
            min_fill_ratio,
            repack_threshold,
            recompress_dict,
            max_bytes_budget,
            no_sweep,
            dry_run,
            json,
        } => {
            let mut store = CasStore::open(&repo).map_err(|e| e.to_string())?;
            let policy = RepackPolicy {
                target_pack_bytes,
                min_pack_fill_ratio: min_fill_ratio,
                repack_threshold,
                recompress_with_active_dict: recompress_dict,
                max_bytes_budget,
                sweep_orphans: !no_sweep,
            };
            if dry_run {
                let plan = store.plan_repack(policy).map_err(|e| e.to_string())?;
                if json {
                    emit_json(&plan)?;
                } else {
                    diagnostics::ignore_broken_pipe(diagnostics::print_repack_plan(&plan))?;
                }
            } else {
                let stats = store.repack(policy).map_err(|e| e.to_string())?;
                if json {
                    emit_json(&stats)?;
                } else {
                    diagnostics::ignore_broken_pipe(diagnostics::print_repack_stats(&stats))?;
                }
            }
        }
        Commands::Diff {
            repo,
            base_snapshot_id,
            target_snapshot_id,
            limit,
            json,
        } => {
            let base_id = SnapshotId::from_hex(&base_snapshot_id).map_err(|e| e.to_string())?;
            let target_id = SnapshotId::from_hex(&target_snapshot_id).map_err(|e| e.to_string())?;
            let mut store = CasStore::open(&repo).map_err(|e| e.to_string())?;
            let diff = store
                .diff_snapshots(&base_id, &target_id)
                .map_err(|e| e.to_string())?;
            let bounded = diagnostics::BoundedSnapshotDiff::from_diff(diff, limit);
            if json {
                emit_json(&bounded)?;
            } else {
                diagnostics::ignore_broken_pipe(diagnostics::print_diff(&bounded))?;
            }
        }
        Commands::Scrub {
            repo,
            pack_file,
            deep: _,
            shallow,
            threads,
            no_orphans,
            max_findings,
            max_pack_bytes,
            max_pack_entries,
            dict_repo,
            dicts,
            json,
        } => {
            let deep_mode = !shallow;
            if let Some(pack_path) = pack_file {
                if repo.is_some() {
                    return Err(
                        "pass either positional <repo> OR --pack-file <path> (use --repo <repo> to load dicts for --pack-file)"
                            .into(),
                    );
                }
                let dict_map = diagnostics::load_standalone_dicts(dict_repo.as_deref(), &dicts)?;
                let opts = StandaloneScrubOptions {
                    deep: deep_mode,
                    max_findings,
                    max_pack_bytes,
                    max_pack_entries: if max_pack_entries == 0 {
                        None
                    } else {
                        Some(max_pack_entries)
                    },
                    allow_missing_dict_warning: true,
                };
                let result = scrub_pack_file(&pack_path, &dict_map, opts);
                let ok = result.ok;
                let write_res = if json {
                    diagnostics::write_json_stdout(&result)
                } else {
                    diagnostics::print_pack_scrub_result(&result, deep_mode)
                };
                diagnostics::ignore_broken_pipe(write_res)?;
                // Derive exit code strictly from `result.ok`, independent of BrokenPipe!
                return Ok(if ok {
                    CommandOutcome::Ok
                } else {
                    CommandOutcome::FailedStatus
                });
            }

            let Some(repo_path) = repo else {
                return Err("either <repo> or --pack-file <path> is required".into());
            };
            let mut store = CasStore::open(&repo_path).map_err(|e| e.to_string())?;
            let cfg = ScrubConfig {
                deep: deep_mode,
                threads,
                check_orphans: !no_orphans,
                max_findings,
            };
            let report = store.scrub(cfg).map_err(|e| e.to_string())?;
            let ok = report.ok;
            let write_res = if json {
                diagnostics::write_json_stdout(&report)
            } else {
                diagnostics::print_scrub_report(&report, deep_mode)
            };
            diagnostics::ignore_broken_pipe(write_res)?;
            // Derive exit code strictly from `report.ok`, independent of BrokenPipe!
            return Ok(if ok {
                CommandOutcome::Ok
            } else {
                CommandOutcome::FailedStatus
            });
        }
        Commands::Export {
            repo,
            snapshot_id,
            out_file,
            base,
            json,
        } => {
            let snap_id = SnapshotId::from_hex(&snapshot_id).map_err(|e| e.to_string())?;
            let base_id = match base {
                Some(b) => Some(SnapshotId::from_hex(&b).map_err(|e| e.to_string())?),
                None => None,
            };
            let mut store = CasStore::open(&repo).map_err(|e| e.to_string())?;
            let stats = diagnostics::export_bundle_atomic(
                &mut store,
                &snap_id,
                base_id.as_ref(),
                &out_file,
            )?;
            if json {
                emit_json(&stats)?;
            } else {
                emit_line(&format!(
                    "exported snapshot {} -> {} ({}B, chunks={}, skipped_base={}, reencoded_portable={})",
                    stats.snapshot_id,
                    out_file.display(),
                    stats.stream_bytes,
                    stats.chunks_exported,
                    stats.chunks_skipped_from_base,
                    stats.chunks_reencoded_portable
                ))?;
            }
        }
        Commands::Import {
            repo,
            bundle_file,
            expect,
            max_total_bytes,
            json,
        } => {
            let expected_snapshot_id = match expect {
                Some(hex) => Some(SnapshotId::from_hex(&hex).map_err(|e| e.to_string())?),
                None => None,
            };
            let opts = ImportOptions {
                expected_snapshot_id,
                max_total_bytes: if max_total_bytes == 0 {
                    None
                } else {
                    Some(max_total_bytes)
                },
            };
            let mut store = CasStore::open(&repo).map_err(|e| e.to_string())?;
            let file = fs::File::open(&bundle_file).map_err(|e| e.to_string())?;
            let br = BufReader::with_capacity(256 * 1024, file);
            let stats = store
                .import_snapshot_stream(br, opts)
                .map_err(|e| e.to_string())?;
            if json {
                emit_json(&stats)?;
            } else {
                emit_line(&format!(
                    "imported snapshot {} (imported={}, reused={}, packs_created={}, stream={}B, merkle={})",
                    stats.snapshot_id,
                    stats.chunks_imported,
                    stats.chunks_reused_existing,
                    stats.packs_created,
                    stats.stream_bytes,
                    stats.merkle_root
                ))?;
            }
        }
        Commands::Verify { repo, deep, json } => {
            let mut store = CasStore::open(&repo).map_err(|e| e.to_string())?;
            let report = store.verify(deep).map_err(|e| e.to_string())?;
            if json {
                emit_json(&report)?;
            } else {
                emit_line(&format!(
                    "OK gen={} packs={} dicts={} snapshots={} deep_chunks={}",
                    report.generation,
                    report.packs_verified,
                    report.dicts_verified,
                    report.snapshots_verified,
                    report.chunks_deep_verified
                ))?;
            }
        }
        Commands::Inspect {
            repo,
            pack,
            chunks,
            limit,
            dicts,
            merkle,
            json,
        } => {
            let mut store = CasStore::open(&repo).map_err(|e| e.to_string())?;
            if let Some(pid) = pack {
                let chunk_limit = if chunks { Some(limit) } else { None };
                let ins = store
                    .inspect_pack(pid, chunk_limit)
                    .map_err(|e| e.to_string())?;
                if json {
                    emit_json(&ins)?;
                } else {
                    diagnostics::ignore_broken_pipe(diagnostics::print_pack_inspection(&ins))?;
                }
            } else if dicts {
                let active_id = store.active_dict_id().map_err(|e| e.to_string())?;
                let list = store.list_dictionaries().map_err(|e| e.to_string())?;
                if json {
                    emit_json(&serde_json::json!({
                        "active_dict_id": active_id,
                        "dictionaries": list,
                    }))?;
                } else {
                    diagnostics::ignore_broken_pipe(diagnostics::print_dictionaries(
                        active_id, &list,
                    ))?;
                }
            } else if let Some(snap_hex) = merkle {
                let snap_id = SnapshotId::from_hex(&snap_hex).map_err(|e| e.to_string())?;
                let root = store
                    .snapshot_merkle_root(&snap_id)
                    .map_err(|e| e.to_string())?;
                if json {
                    emit_json(&serde_json::json!({
                        "snapshot_id": snap_id.to_hex(),
                        "merkle_root": root,
                    }))?;
                } else {
                    emit_line(&root)?;
                }
            } else {
                let stats = store.stats().map_err(|e| e.to_string())?;
                if json {
                    emit_json(&stats)?;
                } else {
                    emit_line(&format!(
                        "gen={} snapshots={} packs={} chunks={} logical={}B disk={}B dedup={:.2}x",
                        stats.generation,
                        stats.snapshot_count,
                        stats.pack_count,
                        stats.unique_chunk_count,
                        stats.logical_bytes,
                        stats.total_disk_bytes,
                        stats.dedup_ratio
                    ))?;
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
                    emit_json(&report)?;
                } else {
                    let stdout = io::stdout();
                    let mut w = BufWriter::new(stdout.lock());
                    let res = (|| -> io::Result<()> {
                        writeln!(
                            w,
                            "FastCDC Chunking Benchmark (active={}, {} MiB PRNG, {}/{}/{} NC=2)",
                            report.active_backend,
                            chunk_bench_mb,
                            report.config.min_size,
                            report.config.avg_size,
                            report.config.max_size,
                        )?;
                        for r in &report.backends {
                            writeln!(
                                w,
                                "  {:<6}  {:>6.2} GB/s  ({:.4}s)  chunks={}  mean={:.0}B  CV={:.3}  checksum={}",
                                r.backend,
                                r.median_gb_per_sec,
                                r.median_secs,
                                r.chunk_count,
                                r.mean_chunk_bytes,
                                r.cv,
                                r.cut_checksum
                            )?;
                        }
                        w.flush()
                    })();
                    diagnostics::ignore_broken_pipe(res)?;
                }
            } else {
                let report =
                    bench::run_full_bench(versions, chunk_bench_mb, runs, corpus_dir.as_deref())?;
                if json {
                    emit_json(&report)?;
                } else {
                    diagnostics::ignore_broken_pipe(bench::print_human_report(&report))?;
                }
            }
        }
    }
    Ok(CommandOutcome::Ok)
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(CommandOutcome::Ok) => ExitCode::SUCCESS,
        Ok(CommandOutcome::FailedStatus) => ExitCode::FAILURE,
        Err(msg) => {
            let _ = writeln!(io::stderr(), "error: {msg}");
            ExitCode::FAILURE
        }
    }
}
