//! Human-readable diagnostic formatters, streaming JSON output with clean
//! broken-pipe (`EPIPE`) handling, terminal-escape/bidi sanitization, atomic
//! bundle export, and standalone dictionary loading.

use fastcdc_cas_core::fsync::{create_unique_temp, read_bounded, sync_dir};
use fastcdc_cas_core::{
    CasStore, Codec, DictionaryMeta, ExportStats, FileChangeKind, FileDiffEntry, GcPlan,
    PackInspection, PackPlanAction, PackScrubResult, PreparedDict, RepackPlan, RepackStats,
    ScrubCategory, ScrubFinding, ScrubReport, ScrubSeverity, SnapshotDiff, SnapshotId,
    SnapshotKind, MAX_DICT_SIZE,
};
use serde::Serialize;
use std::collections::HashMap;
use std::fs;
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};

/// Escape ASCII control characters (`0x00..=0x1f`, `0x7f`, including ESC `0x1b`),
/// Unicode C1 controls (`U+0080..=U+009F`), line/paragraph separators (`U+2028`,
/// `U+2029`), and invisible/bidirectional format controls (`U+00AD`, `U+061C`,
/// `U+200B..=U+200F`, `U+202A..=U+202E`, `U+2060..=U+206F`, `U+FEFF`,
/// `U+FFF9..=U+FFFB`) before printing untrusted paths, tags, or messages.
pub fn sanitize_terminal_str(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        let cp = ch as u32;
        let is_ascii_ctrl = cp <= 0x1F || cp == 0x7F;
        let is_c1_ctrl = (0x0080..=0x009F).contains(&cp);
        let is_format_or_sep = matches!(
            cp,
            0x00AD
                | 0x061C
                | 0x200B..=0x200F
                | 0x2028..=0x202E
                | 0x2060..=0x206F
                | 0xFEFF
                | 0xFFF9..=0xFFFB
        );
        if is_ascii_ctrl {
            out.push_str(&format!("\\x{cp:02x}"));
        } else if is_c1_ctrl || is_format_or_sep {
            out.push_str(&format!("\\u{{{cp:04x}}}"));
        } else {
            out.push(ch);
        }
    }
    out
}

/// Convert `io::ErrorKind::BrokenPipe` into `Ok(())`, propagating all other I/O errors.
pub fn ignore_broken_pipe(res: io::Result<()>) -> Result<(), String> {
    match res {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        Err(e) => Err(e.to_string()),
    }
}

/// Write a single human-readable line to locked stdout without panicking on `BrokenPipe`.
pub fn write_stdout_line(line: &str) -> io::Result<()> {
    let mut out = io::stdout().lock();
    out.write_all(line.as_bytes())?;
    out.write_all(b"\n")?;
    out.flush()
}

/// Stream pretty-printed JSON directly to a buffered locked stdout without materializing
/// an intermediate multi-megabyte `String`, returning `BrokenPipe` cleanly without panicking.
pub fn write_json_stdout<T: Serialize>(value: &T) -> io::Result<()> {
    let stdout = io::stdout();
    let mut writer = BufWriter::with_capacity(64 * 1024, stdout.lock());
    if let Err(err) = serde_json::to_writer_pretty(&mut writer, value) {
        if let Some(kind) = err.io_error_kind() {
            return Err(io::Error::new(kind, err.to_string()));
        }
        return Err(io::Error::other(err.to_string()));
    }
    writer.write_all(b"\n")?;
    writer.flush()
}

/// Bounded JSON/human projection of [`SnapshotDiff`].
#[derive(Debug, Serialize)]
pub struct BoundedSnapshotDiff {
    pub base_id: SnapshotId,
    pub target_id: SnapshotId,
    pub kind: SnapshotKind,
    pub base_merkle_root: String,
    pub target_merkle_root: String,
    pub files_added: usize,
    pub files_removed: usize,
    pub files_modified: usize,
    pub files_mode_changed: usize,
    pub files_unchanged: usize,
    pub unique_chunks_base: usize,
    pub unique_chunks_target: usize,
    pub unique_chunks_shared: usize,
    pub unique_chunks_only_in_target: usize,
    pub bytes_to_transfer_incremental: u64,
    pub total_entries: usize,
    pub truncated: bool,
    pub entries: Vec<FileDiffEntry>,
}

impl BoundedSnapshotDiff {
    pub fn from_diff(mut diff: SnapshotDiff, limit: usize) -> Self {
        let total_entries = diff.entries.len();
        let truncated = if limit > 0 && total_entries > limit {
            diff.entries.truncate(limit);
            true
        } else {
            false
        };
        Self {
            base_id: diff.base_id,
            target_id: diff.target_id,
            kind: diff.kind,
            base_merkle_root: diff.base_merkle_root,
            target_merkle_root: diff.target_merkle_root,
            files_added: diff.files_added,
            files_removed: diff.files_removed,
            files_modified: diff.files_modified,
            files_mode_changed: diff.files_mode_changed,
            files_unchanged: diff.files_unchanged,
            unique_chunks_base: diff.unique_chunks_base,
            unique_chunks_target: diff.unique_chunks_target,
            unique_chunks_shared: diff.unique_chunks_shared,
            unique_chunks_only_in_target: diff.unique_chunks_only_in_target,
            bytes_to_transfer_incremental: diff.bytes_to_transfer_incremental,
            total_entries,
            truncated,
            entries: diff.entries,
        }
    }
}

fn action_label(action: PackPlanAction) -> &'static str {
    match action {
        PackPlanAction::Keep => "KEEP",
        PackPlanAction::Compact => "COMPACT",
        PackPlanAction::Delete => "DELETE",
    }
}

pub fn print_gc_plan(plan: &GcPlan) -> io::Result<()> {
    let stdout = io::stdout();
    let mut w = BufWriter::new(stdout.lock());
    writeln!(
        w,
        "GC DRY-RUN gen={} live_chunks={} dead_chunks={} keep={} compact={} delete={} dicts_del={} orphans={} tmp={} est_reclaim={}B",
        plan.generation,
        plan.live_chunks,
        plan.dead_chunks,
        plan.packs_to_keep,
        plan.packs_to_compact,
        plan.packs_to_delete,
        plan.dicts_to_delete,
        plan.orphaned_files,
        plan.stale_temp_files,
        plan.estimated_reclaimable_bytes
    )?;
    for p in &plan.packs {
        writeln!(
            w,
            "  {:<7}  pack={:<4}  entries={:<6}  live={:<6}  dead={:<6}  bytes={:<10}  file={}",
            action_label(p.action),
            p.pack_id,
            p.entry_count,
            p.live_entries,
            p.dead_entries,
            p.file_bytes,
            sanitize_terminal_str(&p.filename),
        )?;
    }
    w.flush()
}

pub fn print_repack_plan(plan: &RepackPlan) -> io::Result<()> {
    let stdout = io::stdout();
    let mut w = BufWriter::new(stdout.lock());
    writeln!(
        w,
        "REPACK DRY-RUN keep={} compact={} coalesce={} delete={} input={}B verbatim={} reencode={} dicts_del={} budget_capped={}",
        plan.packs_to_keep,
        plan.packs_to_compact,
        plan.packs_to_coalesce,
        plan.packs_to_delete,
        plan.planned_input_bytes,
        plan.chunks_to_copy_verbatim,
        plan.chunks_to_reencode,
        plan.dicts_to_delete,
        plan.budget_capped
    )?;
    for p in &plan.packs {
        writeln!(
            w,
            "  {:<7}  pack={:<4}  entries={:<6}  live={:<6}  dead={:<6}  bytes={:<10}  file={}",
            action_label(p.action),
            p.pack_id,
            p.entry_count,
            p.live_entries,
            p.dead_entries,
            p.file_bytes,
            sanitize_terminal_str(&p.filename),
        )?;
    }
    w.flush()
}

pub fn print_repack_stats(stats: &RepackStats) -> io::Result<()> {
    write_stdout_line(&format!(
        "REPACK live_chunks={} dead_chunks={} verbatim={} reencoded={} kept={} repacked={} coalesced={} created={} deleted={} dicts_del={} reclaimed={}B",
        stats.live_chunks,
        stats.dead_chunks,
        stats.chunks_copied_verbatim,
        stats.chunks_reencoded,
        stats.packs_kept,
        stats.packs_repacked,
        stats.packs_coalesced,
        stats.packs_created,
        stats.packs_deleted,
        stats.dicts_deleted,
        stats.bytes_reclaimed
    ))
}

pub fn print_diff(diff: &BoundedSnapshotDiff) -> io::Result<()> {
    let stdout = io::stdout();
    let mut w = BufWriter::new(stdout.lock());
    writeln!(
        w,
        "base_id={}  merkle={}",
        diff.base_id, diff.base_merkle_root
    )?;
    writeln!(
        w,
        "target_id={}  merkle={}",
        diff.target_id, diff.target_merkle_root
    )?;
    writeln!(
        w,
        "files: +{} -{} M{} mode={} unchanged={} | chunks: base={} target={} shared={} new={} | incremental_bytes={}B",
        diff.files_added,
        diff.files_removed,
        diff.files_modified,
        diff.files_mode_changed,
        diff.files_unchanged,
        diff.unique_chunks_base,
        diff.unique_chunks_target,
        diff.unique_chunks_shared,
        diff.unique_chunks_only_in_target,
        diff.bytes_to_transfer_incremental
    )?;
    for e in &diff.entries {
        let sym = match e.kind {
            FileChangeKind::Added => "+",
            FileChangeKind::Removed => "-",
            FileChangeKind::Modified => "M",
            FileChangeKind::ModeChanged => "mode",
        };
        let path_display = if e.rel_path.is_empty() {
            "<blob>".to_string()
        } else {
            sanitize_terminal_str(&e.rel_path)
        };
        writeln!(
            w,
            "  {:<4}  {}  reused={}B  added={}B  (chunks shared={} +{} -{})",
            sym,
            path_display,
            e.reused_bytes,
            e.delta_bytes_added,
            e.shared_chunks,
            e.added_chunks,
            e.removed_chunks
        )?;
    }
    if diff.truncated {
        writeln!(
            w,
            "  ... truncated ({} of {} entries shown; pass --limit 0 for all)",
            diff.entries.len(),
            diff.total_entries
        )?;
    }
    w.flush()
}

fn severity_str(s: ScrubSeverity) -> &'static str {
    match s {
        ScrubSeverity::Error => "ERROR",
        ScrubSeverity::Warning => "WARN",
    }
}

fn category_str(c: ScrubCategory) -> &'static str {
    match c {
        ScrubCategory::CurrentPointer => "current_pointer",
        ScrubCategory::Manifest => "manifest",
        ScrubCategory::Dictionary => "dictionary",
        ScrubCategory::PackIndex => "pack_index",
        ScrubCategory::PackPayloadCrc => "pack_payload_crc",
        ScrubCategory::PackPayloadDecompress => "pack_payload_decompress",
        ScrubCategory::PackPayloadBlake3 => "pack_payload_blake3",
        ScrubCategory::SnapshotRecipe => "snapshot_recipe",
        ScrubCategory::MissingChunk => "missing_chunk",
        ScrubCategory::BudgetExceeded => "budget_exceeded",
        ScrubCategory::OrphanFile => "orphan_file",
        ScrubCategory::StaleTempFile => "stale_temp_file",
    }
}

fn write_findings<W: Write>(
    w: &mut W,
    findings: &[ScrubFinding],
    truncated: bool,
) -> io::Result<()> {
    for f in findings {
        let loc = f
            .path
            .as_deref()
            .map(sanitize_terminal_str)
            .unwrap_or_else(|| "-".to_string());
        writeln!(
            w,
            "  [{}] {}  path={}  msg={}",
            severity_str(f.severity),
            category_str(f.category),
            loc,
            sanitize_terminal_str(&f.message)
        )?;
    }
    if truncated {
        writeln!(
            w,
            "  ... findings truncated (increase --max-findings to see more)"
        )?;
    }
    Ok(())
}

fn scrub_status_label(ok: bool, deep: bool) -> &'static str {
    match (ok, deep) {
        (true, true) => "OK",
        (true, false) => "OK (structure-only)",
        (false, true) => "FAILED",
        (false, false) => "FAILED (structure-only)",
    }
}

pub fn print_scrub_report(report: &ScrubReport, deep: bool) -> io::Result<()> {
    let stdout = io::stdout();
    let mut w = BufWriter::new(stdout.lock());
    writeln!(
        w,
        "SCRUB {} gen={} threads={} packs={} dicts={} snapshots={} chunks={} bytes={}B orphans={} tmp={} elapsed={:.2}ms",
        scrub_status_label(report.ok, deep),
        report.generation,
        report.threads_used,
        report.packs_scrubbed,
        report.dicts_scrubbed,
        report.snapshots_scrubbed,
        report.chunks_scrubbed,
        report.bytes_scrubbed,
        report.orphan_files_found,
        report.stale_temp_files_found,
        report.elapsed_ms
    )?;
    write_findings(&mut w, &report.findings, report.findings_truncated)?;
    w.flush()
}

pub fn print_pack_scrub_result(res: &PackScrubResult, deep: bool) -> io::Result<()> {
    let stdout = io::stdout();
    let mut w = BufWriter::new(stdout.lock());
    writeln!(
        w,
        "SCRUB PACK {} path={} pack_id={} entries={} bytes={}B chunks={} unverifiable_missing_dict={} elapsed={:.2}ms",
        scrub_status_label(res.ok, deep),
        sanitize_terminal_str(&res.path),
        res.pack_id
            .map(|p| p.to_string())
            .unwrap_or_else(|| "-".to_string()),
        res.entry_count,
        res.file_bytes,
        res.chunks_scrubbed,
        res.chunks_unverifiable_missing_dict,
        res.elapsed_ms
    )?;
    write_findings(&mut w, &res.findings, res.findings_truncated)?;
    w.flush()
}

pub fn print_pack_inspection(ins: &PackInspection) -> io::Result<()> {
    let stdout = io::stdout();
    let mut w = BufWriter::new(stdout.lock());
    writeln!(
        w,
        "pack {} file={} seq={} entries={} bytes={} payload={} raw={} index_off={} fanout_off={} codecs=(raw={},zstd={},dict={}) blake3={}",
        ins.pack_id,
        sanitize_terminal_str(&ins.filename),
        ins.created_seq,
        ins.entry_count,
        ins.file_bytes,
        ins.payload_bytes,
        ins.raw_bytes,
        ins.index_offset,
        ins.fanout_offset,
        ins.codec_counts.raw,
        ins.codec_counts.zstd,
        ins.codec_counts.zstd_dict,
        ins.index_blake3
    )?;
    if let Some(ref entries) = ins.entries {
        for e in entries {
            let cname = match e.codec {
                Codec::Raw => "raw",
                Codec::Zstd => "zstd",
                Codec::ZstdDict => "zstd_dict",
            };
            writeln!(
                w,
                "  chunk={}  off={}  stored={}B  raw={}B  codec={}  dict={}  crc=0x{:08x}",
                e.chunk_id, e.offset, e.stored_len, e.raw_len, cname, e.dict_id, e.stored_crc32c
            )?;
        }
        if ins.entries_truncated {
            writeln!(
                w,
                "  ... truncated ({} of {} entries shown; pass --limit 0 for all)",
                entries.len(),
                ins.entry_count
            )?;
        }
    }
    w.flush()
}

pub fn print_dictionaries(active_id: Option<u32>, dicts: &[DictionaryMeta]) -> io::Result<()> {
    let stdout = io::stdout();
    let mut w = BufWriter::new(stdout.lock());
    writeln!(
        w,
        "dictionaries={} active_dict_id={}",
        dicts.len(),
        active_id
            .map(|id| id.to_string())
            .unwrap_or_else(|| "none".to_string())
    )?;
    for d in dicts {
        let marker = if active_id == Some(d.id) { "*" } else { " " };
        writeln!(
            w,
            "  {marker} id={:<4} size={}B samples={} file={} blake3={}",
            d.id,
            d.size_bytes,
            d.sample_count,
            sanitize_terminal_str(&d.filename),
            d.blake3
        )?;
    }
    w.flush()
}

/// Atomically export a snapshot bundle to `out_file` via sibling temp file ->
/// `sync_all()` -> `rename()` -> `sync_dir(parent)`.
pub fn export_bundle_atomic(
    store: &mut CasStore,
    snap_id: &SnapshotId,
    base_id: Option<&SnapshotId>,
    out_file: &Path,
) -> Result<ExportStats, String> {
    let parent = out_file
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let (file, tmp_path) = create_unique_temp(parent, "bundle").map_err(|e| e.to_string())?;
    let write_res = (|| -> Result<ExportStats, String> {
        let mut bw = BufWriter::with_capacity(256 * 1024, file);
        let stats = store
            .export_snapshot_stream(snap_id, base_id, &mut bw)
            .map_err(|e| e.to_string())?;
        bw.flush().map_err(|e| e.to_string())?;
        let inner = bw.into_inner().map_err(|e| e.into_error().to_string())?;
        inner.sync_all().map_err(|e| e.to_string())?;
        Ok(stats)
    })();
    match write_res {
        Ok(stats) => {
            fs::rename(&tmp_path, out_file).map_err(|e| {
                let _ = fs::remove_file(&tmp_path);
                e.to_string()
            })?;
            sync_dir(parent).map_err(|e| e.to_string())?;
            Ok(stats)
        }
        Err(err) => {
            let _ = fs::remove_file(&tmp_path);
            Err(err)
        }
    }
}

/// Load dictionaries for standalone `--pack-file` scrubbing from optional `--repo`
/// and repeatable `--dict <id>:<path>` arguments.
pub fn load_standalone_dicts(
    repo: Option<&Path>,
    dict_specs: &[String],
) -> Result<HashMap<u32, PreparedDict>, String> {
    let mut map: HashMap<u32, PreparedDict> = HashMap::new();
    if let Some(repo_path) = repo {
        let mut store = CasStore::open(repo_path).map_err(|e| e.to_string())?;
        let loaded = store
            .load_prepared_dictionaries()
            .map_err(|e| e.to_string())?;
        map.extend(loaded);
    }
    for spec in dict_specs {
        let Some((id_str, path_str)) = spec.split_once(':') else {
            return Err(format!(
                "invalid --dict {spec:?}; expected <id>:<path> (e.g. 1:./dict.zdict)"
            ));
        };
        let dict_id: u32 = id_str
            .parse()
            .map_err(|_| format!("invalid dictionary id {id_str:?} in --dict {spec:?}"))?;
        let raw = read_bounded(&PathBuf::from(path_str), MAX_DICT_SIZE)
            .map_err(|e| format!("failed to read dictionary {path_str:?}: {e}"))?;
        let prepared = PreparedDict::from_bytes(dict_id, &raw, 3).map_err(|e| e.to_string())?;
        map.insert(dict_id, prepared);
    }
    Ok(map)
}
