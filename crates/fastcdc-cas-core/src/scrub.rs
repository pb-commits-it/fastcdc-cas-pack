//! Parallel non-short-circuiting repository integrity scrubber (`std::thread::scope`)
//! and bounded non-`mmap` standalone packfile scrubber.
//!
//! ## Concurrency & Locking Model
//!
//! `scrub_repository` uses a pin-and-release strategy:
//! 1. Acquire `RepoLock::shared` (`LOCK_SH`), load `CURRENT`, manifest, and dictionaries
//!    fresh from disk, open/mmap every active packfile (pinning their write-once immutable
//!    inodes), verify snapshot recipes, and collect optional orphan/temp inventories.
//! 2. Release `LOCK_SH` before launching the CPU-bound parallel deep chunk scan across
//!    pinned `PackReader` mappings so concurrent writers and GC are not starved. Because
//!    finalized packfiles are strictly immutable after atomic rename, POSIX guarantees
//!    that mapped inodes remain valid even if a later GC unlinks their directory entries.
//!
//! ## Memory Bounds
//!
//! During parallel deep scrubbing (`config.deep == true`), each worker thread allocates
//! a bounded decompression output buffer up to `MAX_CHUNK_SIZE` (`16 MiB`). Worst-case
//! peak decompression memory is therefore `threads * MAX_CHUNK_SIZE` (for example,
//! `32 * 16 MiB = 512 MiB` at `MAX_SCRUB_THREADS`).

use crate::dict::{DictLookup, PreparedDict};
use crate::fsync::{read_bounded, RepoLock};
use crate::hash::{bytes_to_hex, ChunkId};
use crate::manifest::snapshot_filename;
use crate::merkle::compute_snapshot_merkle_root;
use crate::pack::{ChunkVerifyFailure, PackBytesReader, PackReader};
use crate::store::{load_snapshot_recipe, read_current_pointer, read_manifest_from_pointer};
use crate::{Error, Result, MAX_DICT_SIZE};
use serde::{Deserialize, Serialize};
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

/// Maximum worker threads permitted by [`ScrubConfig`].
pub const MAX_SCRUB_THREADS: usize = 32;

/// Default maximum file size (`512 MiB`) accepted by standalone [`scrub_pack_file`].
pub const DEFAULT_MAX_SCRUB_PACK_BYTES: u64 = 512 * 1024 * 1024;

/// Default maximum index entry count (`4,000,000`) accepted by standalone [`scrub_pack_file`].
pub const DEFAULT_MAX_SCRUB_PACK_ENTRIES: u32 = 4_000_000;

// Compile-time guarantees that parallel scrub shares read-only state safely across threads.
const _: () = {
    fn assert_send_sync<T: Send + Sync>() {}
    fn check() {
        assert_send_sync::<PackReader>();
        assert_send_sync::<PreparedDict>();
        assert_send_sync::<HashMap<u32, PreparedDict>>();
    }
    let _ = check;
};

/// Configuration for [`crate::CasStore::scrub`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScrubConfig {
    /// When `true`, verifies every chunk's `CRC32C`, bounded decompression, and `BLAKE3`.
    pub deep: bool,
    /// Worker thread count (`0` = auto-detect up to `MAX_SCRUB_THREADS`; `1..=32` explicit).
    pub threads: usize,
    /// When `true`, reports unreferenced orphan files and stale `.tmp-*` files as warnings.
    pub check_orphans: bool,
    /// Maximum number of findings retained in [`ScrubReport::findings`] after deterministic sort.
    pub max_findings: usize,
}

impl Default for ScrubConfig {
    fn default() -> Self {
        Self {
            deep: true,
            threads: 0,
            check_orphans: true,
            max_findings: 1024,
        }
    }
}

impl ScrubConfig {
    pub fn validate(&self) -> Result<()> {
        if self.threads > MAX_SCRUB_THREADS {
            return Err(Error::InvalidConfig(format!(
                "scrub threads {} exceeds MAX_SCRUB_THREADS ({MAX_SCRUB_THREADS})",
                self.threads
            )));
        }
        if self.max_findings == 0 {
            return Err(Error::InvalidConfig(
                "scrub max_findings must be >= 1".into(),
            ));
        }
        Ok(())
    }
}

/// Configuration options for standalone untrusted packfile scrubbing via [`scrub_pack_file`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StandaloneScrubOptions {
    pub deep: bool,
    pub max_findings: usize,
    pub max_pack_bytes: u64,
    pub max_pack_entries: Option<u32>,
    pub allow_missing_dict_warning: bool,
}

impl Default for StandaloneScrubOptions {
    fn default() -> Self {
        Self {
            deep: true,
            max_findings: 1024,
            max_pack_bytes: DEFAULT_MAX_SCRUB_PACK_BYTES,
            max_pack_entries: Some(DEFAULT_MAX_SCRUB_PACK_ENTRIES),
            allow_missing_dict_warning: true,
        }
    }
}

impl StandaloneScrubOptions {
    pub fn validate(&self) -> Result<()> {
        if self.max_findings == 0 {
            return Err(Error::InvalidConfig(
                "standalone scrub max_findings must be >= 1".into(),
            ));
        }
        if self.max_pack_bytes == 0 {
            return Err(Error::InvalidConfig(
                "standalone scrub --max-pack-bytes must be >= 1".into(),
            ));
        }
        Ok(())
    }
}

/// Finding severity (ordered `Error < Warning` for deterministic top-k sorting).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScrubSeverity {
    Error,
    Warning,
}

/// Structured integrity finding category (ordered deterministically).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScrubCategory {
    CurrentPointer,
    Manifest,
    Dictionary,
    PackIndex,
    PackPayloadCrc,
    PackPayloadDecompress,
    PackPayloadBlake3,
    SnapshotRecipe,
    MissingChunk,
    BudgetExceeded,
    OrphanFile,
    StaleTempFile,
}

/// Individual structured integrity finding reported by repository or standalone scrub.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ScrubFinding {
    pub severity: ScrubSeverity,
    pub category: ScrubCategory,
    pub pack_id: Option<u64>,
    pub chunk_id: Option<String>,
    pub snapshot_id: Option<String>,
    pub path: Option<String>,
    pub message: String,
}

/// Structured report returned by [`crate::CasStore::scrub`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScrubReport {
    pub ok: bool,
    pub generation: u64,
    pub threads_used: usize,
    pub packs_scrubbed: usize,
    pub dicts_scrubbed: usize,
    pub snapshots_scrubbed: usize,
    pub chunks_scrubbed: usize,
    pub bytes_scrubbed: u64,
    pub orphan_files_found: usize,
    pub stale_temp_files_found: usize,
    pub findings_truncated: bool,
    pub findings: Vec<ScrubFinding>,
    pub elapsed_ms: f64,
}

/// Structured report returned by standalone [`scrub_pack_file`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PackScrubResult {
    pub ok: bool,
    pub path: String,
    pub pack_id: Option<u64>,
    pub entry_count: u32,
    pub file_bytes: u64,
    pub chunks_scrubbed: usize,
    pub chunks_unverifiable_missing_dict: usize,
    pub bytes_scrubbed: u64,
    pub findings_truncated: bool,
    pub findings: Vec<ScrubFinding>,
    pub elapsed_ms: f64,
}

/// Bounded top-k min-finding accumulator using a max-heap so memory stays strictly
/// bounded by `cap` while keeping the exact smallest findings under `ScrubFinding::Ord`.
struct BoundedFindings {
    cap: usize,
    heap: BinaryHeap<ScrubFinding>,
    total_seen: usize,
    error_count: usize,
}

impl BoundedFindings {
    fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            heap: BinaryHeap::with_capacity(cap.min(2048)),
            total_seen: 0,
            error_count: 0,
        }
    }

    fn push(&mut self, finding: ScrubFinding) {
        if finding.severity == ScrubSeverity::Error {
            self.error_count += 1;
        }
        self.total_seen += 1;
        if self.heap.len() < self.cap {
            self.heap.push(finding);
        } else if let Some(worst) = self.heap.peek() {
            if &finding < worst {
                self.heap.pop();
                self.heap.push(finding);
            }
        }
    }

    fn into_sorted_vec(self) -> (Vec<ScrubFinding>, usize, usize) {
        let mut out: Vec<ScrubFinding> = self.heap.into_vec();
        out.sort();
        (out, self.total_seen, self.error_count)
    }
}

struct PerPackScrubOutcome {
    chunks_scrubbed: usize,
    bytes_scrubbed: u64,
    total_findings: usize,
    error_count: usize,
    findings: Vec<ScrubFinding>,
}

fn map_chunk_failure(
    pack_id: u64,
    filename: &str,
    chunk_id: &ChunkId,
    failure: ChunkVerifyFailure,
) -> ScrubFinding {
    let (category, message) = match failure {
        ChunkVerifyFailure::StoredCrc(m) => (ScrubCategory::PackPayloadCrc, m),
        ChunkVerifyFailure::MissingDictionary(m) => (ScrubCategory::Dictionary, m),
        ChunkVerifyFailure::Decompress(m) => (ScrubCategory::PackPayloadDecompress, m),
        ChunkVerifyFailure::Blake3Mismatch(m) => (ScrubCategory::PackPayloadBlake3, m),
    };
    ScrubFinding {
        severity: ScrubSeverity::Error,
        category,
        pack_id: Some(pack_id),
        chunk_id: Some(chunk_id.to_hex()),
        snapshot_id: None,
        path: Some(filename.to_string()),
        message,
    }
}

fn collect_dir_orphans(
    dir: &Path,
    subdir_label: &str,
    active: &HashSet<String>,
    findings: &mut BoundedFindings,
    orphan_count: &mut usize,
    tmp_count: &mut usize,
) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut names: Vec<String> = Vec::new();
    for entry in rd.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        names.push(entry.file_name().to_string_lossy().into_owned());
    }
    names.sort();
    for name in names {
        let rel = if subdir_label.is_empty() {
            name.clone()
        } else {
            format!("{subdir_label}/{name}")
        };
        if name.starts_with(".tmp-") {
            *tmp_count += 1;
            findings.push(ScrubFinding {
                severity: ScrubSeverity::Warning,
                category: ScrubCategory::StaleTempFile,
                pack_id: None,
                chunk_id: None,
                snapshot_id: None,
                path: Some(rel),
                message: format!("stale temporary file {name}"),
            });
        } else if !subdir_label.is_empty() && !active.contains(&name) {
            *orphan_count += 1;
            findings.push(ScrubFinding {
                severity: ScrubSeverity::Warning,
                category: ScrubCategory::OrphanFile,
                pack_id: None,
                chunk_id: None,
                snapshot_id: None,
                path: Some(rel),
                message: format!("unreferenced orphan file {name}"),
            });
        }
    }
}

/// Run a parallel, non-short-circuiting, scheduling-independent integrity scrub over `root`.
pub(crate) fn scrub_repository(root: &Path, config: ScrubConfig) -> Result<ScrubReport> {
    config.validate()?;
    let start = Instant::now();

    let resolved_threads = if config.threads == 0 {
        std::thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(1)
            .clamp(1, MAX_SCRUB_THREADS)
    } else {
        config.threads.clamp(1, MAX_SCRUB_THREADS)
    };

    let mut pre_findings = BoundedFindings::new(config.max_findings.saturating_add(1));

    // Phase 1 (under LOCK_SH): authenticate CURRENT, manifest, dicts, open/pin active packs,
    // verify snapshot recipes, and collect optional orphan/temp inventory.
    let lock = RepoLock::shared(&root.join("LOCK"))?;

    let ptr = match read_current_pointer(root) {
        Ok(p) => p,
        Err(e) => {
            drop(lock);
            pre_findings.push(ScrubFinding {
                severity: ScrubSeverity::Error,
                category: ScrubCategory::CurrentPointer,
                pack_id: None,
                chunk_id: None,
                snapshot_id: None,
                path: Some("CURRENT".into()),
                message: e.to_string(),
            });
            let (mut findings, total_seen, error_count) = pre_findings.into_sorted_vec();
            let truncated = total_seen > config.max_findings;
            findings.truncate(config.max_findings);
            return Ok(ScrubReport {
                ok: error_count == 0,
                generation: 0,
                threads_used: 1,
                packs_scrubbed: 0,
                dicts_scrubbed: 0,
                snapshots_scrubbed: 0,
                chunks_scrubbed: 0,
                bytes_scrubbed: 0,
                orphan_files_found: 0,
                stale_temp_files_found: 0,
                findings_truncated: truncated,
                findings,
                elapsed_ms: start.elapsed().as_secs_f64() * 1e3,
            });
        }
    };

    let active_manifest_file = match ptr.manifest_filename() {
        Ok(f) => f,
        Err(e) => {
            drop(lock);
            pre_findings.push(ScrubFinding {
                severity: ScrubSeverity::Error,
                category: ScrubCategory::CurrentPointer,
                pack_id: None,
                chunk_id: None,
                snapshot_id: None,
                path: Some("CURRENT".into()),
                message: e.to_string(),
            });
            let (mut findings, total_seen, error_count) = pre_findings.into_sorted_vec();
            let truncated = total_seen > config.max_findings;
            findings.truncate(config.max_findings);
            return Ok(ScrubReport {
                ok: error_count == 0,
                generation: ptr.generation,
                threads_used: 1,
                packs_scrubbed: 0,
                dicts_scrubbed: 0,
                snapshots_scrubbed: 0,
                chunks_scrubbed: 0,
                bytes_scrubbed: 0,
                orphan_files_found: 0,
                stale_temp_files_found: 0,
                findings_truncated: truncated,
                findings,
                elapsed_ms: start.elapsed().as_secs_f64() * 1e3,
            });
        }
    };

    let manifest = match read_manifest_from_pointer(root, &ptr) {
        Ok((m, _)) => m,
        Err(e) => {
            drop(lock);
            pre_findings.push(ScrubFinding {
                severity: ScrubSeverity::Error,
                category: ScrubCategory::Manifest,
                pack_id: None,
                chunk_id: None,
                snapshot_id: None,
                path: Some(format!("manifests/{active_manifest_file}")),
                message: e.to_string(),
            });
            let (mut findings, total_seen, error_count) = pre_findings.into_sorted_vec();
            let truncated = total_seen > config.max_findings;
            findings.truncate(config.max_findings);
            return Ok(ScrubReport {
                ok: error_count == 0,
                generation: ptr.generation,
                threads_used: 1,
                packs_scrubbed: 0,
                dicts_scrubbed: 0,
                snapshots_scrubbed: 0,
                chunks_scrubbed: 0,
                bytes_scrubbed: 0,
                orphan_files_found: 0,
                stale_temp_files_found: 0,
                findings_truncated: truncated,
                findings,
                elapsed_ms: start.elapsed().as_secs_f64() * 1e3,
            });
        }
    };

    // Load and BLAKE3-verify all dictionaries without short-circuiting.
    let mut dicts: HashMap<u32, PreparedDict> = HashMap::with_capacity(manifest.dictionaries.len());
    let mut dicts_scrubbed = 0usize;
    for dmeta in &manifest.dictionaries {
        dicts_scrubbed += 1;
        let dpath = root.join("dicts").join(&dmeta.filename);
        let rel = format!("dicts/{}", dmeta.filename);
        match read_bounded(&dpath, MAX_DICT_SIZE).and_then(|raw| {
            PreparedDict::from_verified_bytes(
                dmeta.id,
                &raw,
                &dmeta.blake3,
                manifest.compression_level,
            )
        }) {
            Ok(prepared) => {
                dicts.insert(dmeta.id, prepared);
            }
            Err(e) => {
                pre_findings.push(ScrubFinding {
                    severity: ScrubSeverity::Error,
                    category: ScrubCategory::Dictionary,
                    pack_id: None,
                    chunk_id: None,
                    snapshot_id: None,
                    path: Some(rel),
                    message: format!("dictionary {} failed verification: {e}", dmeta.id),
                });
            }
        }
    }

    // Open and structurally verify every active pack (sorted by pack_id).
    let mut sorted_packs = manifest.packs.clone();
    sorted_packs.sort_by_key(|p| p.pack_id);

    let mut opened_packs: Vec<(u64, String, PackReader)> = Vec::with_capacity(sorted_packs.len());
    let mut known_chunks: HashSet<ChunkId> = HashSet::new();
    let mut packs_scrubbed = 0usize;

    for pmeta in &sorted_packs {
        packs_scrubbed += 1;
        let ppath = root.join("packs").join(&pmeta.filename);
        let rel = format!("packs/{}", pmeta.filename);
        match PackReader::open(&ppath) {
            Ok(reader) => {
                let mut meta_ok = true;
                if reader.pack_id() != pmeta.pack_id {
                    meta_ok = false;
                    pre_findings.push(ScrubFinding {
                        severity: ScrubSeverity::Error,
                        category: ScrubCategory::PackIndex,
                        pack_id: Some(pmeta.pack_id),
                        chunk_id: None,
                        snapshot_id: None,
                        path: Some(rel.clone()),
                        message: format!(
                            "pack id mismatch: manifest={}, file={}",
                            pmeta.pack_id,
                            reader.pack_id()
                        ),
                    });
                }
                if reader.entry_count() != pmeta.entry_count {
                    meta_ok = false;
                    pre_findings.push(ScrubFinding {
                        severity: ScrubSeverity::Error,
                        category: ScrubCategory::PackIndex,
                        pack_id: Some(pmeta.pack_id),
                        chunk_id: None,
                        snapshot_id: None,
                        path: Some(rel.clone()),
                        message: format!(
                            "pack entry_count mismatch: manifest={}, file={}",
                            pmeta.entry_count,
                            reader.entry_count()
                        ),
                    });
                }
                let actual_hex = bytes_to_hex(reader.index_blake3());
                if actual_hex != pmeta.index_blake3 {
                    meta_ok = false;
                    pre_findings.push(ScrubFinding {
                        severity: ScrubSeverity::Error,
                        category: ScrubCategory::PackIndex,
                        pack_id: Some(pmeta.pack_id),
                        chunk_id: None,
                        snapshot_id: None,
                        path: Some(rel.clone()),
                        message: format!(
                            "pack index_blake3 mismatch vs manifest: expected {}, got {actual_hex}",
                            pmeta.index_blake3
                        ),
                    });
                }
                for (_, entry) in reader.iter_entries() {
                    known_chunks.insert(entry.chunk_id);
                }
                if meta_ok {
                    opened_packs.push((pmeta.pack_id, rel, reader));
                }
            }
            Err(e) => {
                pre_findings.push(ScrubFinding {
                    severity: ScrubSeverity::Error,
                    category: ScrubCategory::PackIndex,
                    pack_id: Some(pmeta.pack_id),
                    chunk_id: None,
                    snapshot_id: None,
                    path: Some(rel),
                    message: e.to_string(),
                });
            }
        }
    }

    // Verify all snapshot recipes & chunk presence while still holding LOCK_SH.
    let mut snapshots_scrubbed = 0usize;
    for smeta in &manifest.snapshots {
        snapshots_scrubbed += 1;
        let snap_hex = smeta.id.to_hex();
        let snap_rel = format!("snapshots/{}", snapshot_filename(&smeta.id));
        match load_snapshot_recipe(root, &smeta.id) {
            Ok(recipe) => {
                if let Some(ref meta_root) = smeta.merkle_root {
                    match compute_snapshot_merkle_root(&recipe) {
                        Ok(computed) => {
                            let computed_hex = bytes_to_hex(&computed);
                            if &computed_hex != meta_root {
                                pre_findings.push(ScrubFinding {
                                    severity: ScrubSeverity::Error,
                                    category: ScrubCategory::SnapshotRecipe,
                                    pack_id: None,
                                    chunk_id: None,
                                    snapshot_id: Some(snap_hex.clone()),
                                    path: Some(snap_rel.clone()),
                                    message: format!(
                                        "snapshot manifest merkle_root mismatch: manifest={meta_root}, computed={computed_hex}"
                                    ),
                                });
                            }
                        }
                        Err(e) => {
                            pre_findings.push(ScrubFinding {
                                severity: ScrubSeverity::Error,
                                category: ScrubCategory::SnapshotRecipe,
                                pack_id: None,
                                chunk_id: None,
                                snapshot_id: Some(snap_hex.clone()),
                                path: Some(snap_rel.clone()),
                                message: e.to_string(),
                            });
                        }
                    }
                }
                let mut seen_missing: HashSet<ChunkId> = HashSet::new();
                for entry in &recipe.entries {
                    for &cid in &entry.chunks {
                        if !known_chunks.contains(&cid) && seen_missing.insert(cid) {
                            pre_findings.push(ScrubFinding {
                                severity: ScrubSeverity::Error,
                                category: ScrubCategory::MissingChunk,
                                pack_id: None,
                                chunk_id: Some(cid.to_hex()),
                                snapshot_id: Some(snap_hex.clone()),
                                path: Some(snap_rel.clone()),
                                message: format!(
                                    "snapshot {snap_hex} references missing chunk {cid}"
                                ),
                            });
                        }
                    }
                }
            }
            Err(e) => {
                pre_findings.push(ScrubFinding {
                    severity: ScrubSeverity::Error,
                    category: ScrubCategory::SnapshotRecipe,
                    pack_id: None,
                    chunk_id: None,
                    snapshot_id: Some(snap_hex),
                    path: Some(snap_rel),
                    message: e.to_string(),
                });
            }
        }
    }

    // Collect optional orphan/stale-temp warnings while under LOCK_SH so an active
    // concurrent writer's in-flight `.tmp-*` file cannot be misreported.
    let mut orphan_files_found = 0usize;
    let mut stale_temp_files_found = 0usize;
    if config.check_orphans {
        let active_packs: HashSet<String> =
            manifest.packs.iter().map(|p| p.filename.clone()).collect();
        let active_dicts: HashSet<String> = manifest
            .dictionaries
            .iter()
            .map(|d| d.filename.clone())
            .collect();
        let active_snaps: HashSet<String> = manifest
            .snapshots
            .iter()
            .map(|s| snapshot_filename(&s.id))
            .collect();
        let active_manifests: HashSet<String> = HashSet::from([active_manifest_file]);

        collect_dir_orphans(
            &root.join("packs"),
            "packs",
            &active_packs,
            &mut pre_findings,
            &mut orphan_files_found,
            &mut stale_temp_files_found,
        );
        collect_dir_orphans(
            &root.join("snapshots"),
            "snapshots",
            &active_snaps,
            &mut pre_findings,
            &mut orphan_files_found,
            &mut stale_temp_files_found,
        );
        collect_dir_orphans(
            &root.join("dicts"),
            "dicts",
            &active_dicts,
            &mut pre_findings,
            &mut orphan_files_found,
            &mut stale_temp_files_found,
        );
        collect_dir_orphans(
            &root.join("manifests"),
            "manifests",
            &active_manifests,
            &mut pre_findings,
            &mut orphan_files_found,
            &mut stale_temp_files_found,
        );
        let empty_set: HashSet<String> = HashSet::new();
        collect_dir_orphans(
            root,
            "",
            &empty_set,
            &mut pre_findings,
            &mut orphan_files_found,
            &mut stale_temp_files_found,
        );
    }

    // Release LOCK_SH before the CPU-bound parallel deep scan! All active pack inodes
    // are pinned by `opened_packs` mmaps and dictionaries are resident in `dicts`.
    drop(lock);

    // Phase 2: Scheduling-independent parallel deep chunk scrub (per-pack cap, global merge).
    let threads_used = if config.deep {
        resolved_threads.min(opened_packs.len().max(1))
    } else {
        1
    };

    let mut chunks_scrubbed = 0usize;
    let mut bytes_scrubbed = 0u64;
    let (mut merged_findings, mut total_findings_count, mut total_error_count) =
        pre_findings.into_sorted_vec();

    if config.deep && !opened_packs.is_empty() {
        let per_pack_cap = config.max_findings.saturating_add(1);
        let next_idx = AtomicUsize::new(0);
        let pack_count = opened_packs.len();
        let mut slot_outcomes: Vec<Option<PerPackScrubOutcome>> =
            (0..pack_count).map(|_| None).collect();

        // Collect per-worker `(pack_slot, outcome)` vectors and merge deterministically.
        let mut worker_results: Vec<Vec<(usize, PerPackScrubOutcome)>> =
            (0..threads_used).map(|_| Vec::new()).collect();

        std::thread::scope(|scope| {
            let opened_ref = &opened_packs;
            let dicts_ref = &dicts;
            let next_ref = &next_idx;
            for worker_slot in &mut worker_results {
                scope.spawn(move || loop {
                    let idx = next_ref.fetch_add(1, Ordering::Relaxed);
                    if idx >= pack_count {
                        break;
                    }
                    let (pid, ref rel_path, ref reader) = opened_ref[idx];
                    let mut p_chunks = 0usize;
                    let mut p_bytes = 0u64;
                    let mut p_findings = BoundedFindings::new(per_pack_cap);

                    for (_, entry) in reader.iter_entries() {
                        p_chunks += 1;
                        p_bytes = p_bytes.saturating_add(entry.raw_len as u64);
                        if let Err(failure) = reader.verify_entry_detailed(&entry, dicts_ref) {
                            p_findings.push(map_chunk_failure(
                                pid,
                                rel_path,
                                &entry.chunk_id,
                                failure,
                            ));
                        }
                    }

                    let (findings, total_findings, error_count) = p_findings.into_sorted_vec();
                    worker_slot.push((
                        idx,
                        PerPackScrubOutcome {
                            chunks_scrubbed: p_chunks,
                            bytes_scrubbed: p_bytes,
                            total_findings,
                            error_count,
                            findings,
                        },
                    ));
                });
            }
        });

        for batch in worker_results {
            for (idx, outcome) in batch {
                slot_outcomes[idx] = Some(outcome);
            }
        }

        for outcome in slot_outcomes.into_iter().flatten() {
            chunks_scrubbed += outcome.chunks_scrubbed;
            bytes_scrubbed = bytes_scrubbed.saturating_add(outcome.bytes_scrubbed);
            total_findings_count += outcome.total_findings;
            total_error_count += outcome.error_count;
            merged_findings.extend(outcome.findings);
        }
    }

    // Compute exact `ok` and truncation flag BEFORE applying ONE global sort & truncation.
    let ok = total_error_count == 0;
    merged_findings.sort();
    let findings_truncated = total_findings_count > config.max_findings;
    merged_findings.truncate(config.max_findings);

    Ok(ScrubReport {
        ok,
        generation: manifest.generation,
        threads_used,
        packs_scrubbed,
        dicts_scrubbed,
        snapshots_scrubbed,
        chunks_scrubbed,
        bytes_scrubbed,
        orphan_files_found,
        stale_temp_files_found,
        findings_truncated,
        findings: merged_findings,
        elapsed_ms: start.elapsed().as_secs_f64() * 1e3,
    })
}

/// Scrub an arbitrary untrusted standalone `.pack` file outside a repository without `mmap`.
///
/// Opens with `O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW`, validates regular-file status,
/// enforces caller-supplied `max_pack_bytes` and `max_pack_entries` budgets (reporting
/// overruns as `ScrubSeverity::Error` / `ScrubCategory::BudgetExceeded` so an unscrubbed
/// pack never reports `ok == true`), and optionally verifies every chunk payload.
pub fn scrub_pack_file(
    path: &Path,
    dicts: &dyn DictLookup,
    opts: StandaloneScrubOptions,
) -> PackScrubResult {
    let start = Instant::now();
    let path_str = path.display().to_string();

    if let Err(e) = opts.validate() {
        return PackScrubResult {
            ok: false,
            path: path_str.clone(),
            pack_id: None,
            entry_count: 0,
            file_bytes: 0,
            chunks_scrubbed: 0,
            chunks_unverifiable_missing_dict: 0,
            bytes_scrubbed: 0,
            findings_truncated: false,
            findings: vec![ScrubFinding {
                severity: ScrubSeverity::Error,
                category: ScrubCategory::BudgetExceeded,
                pack_id: None,
                chunk_id: None,
                snapshot_id: None,
                path: Some(path_str),
                message: e.to_string(),
            }],
            elapsed_ms: start.elapsed().as_secs_f64() * 1e3,
        };
    }

    let reader =
        match PackBytesReader::open_untrusted(path, opts.max_pack_bytes, opts.max_pack_entries) {
            Ok(r) => r,
            Err(Error::InvalidConfig(msg)) => {
                // Budget exceeded (e.g. --max-pack-bytes or --max-pack-entries): Error severity
                // so an unscrubbed over-budget pack NEVER passes as ok == true!
                return PackScrubResult {
                    ok: false,
                    path: path_str.clone(),
                    pack_id: None,
                    entry_count: 0,
                    file_bytes: fs::symlink_metadata(path).map(|m| m.len()).unwrap_or(0),
                    chunks_scrubbed: 0,
                    chunks_unverifiable_missing_dict: 0,
                    bytes_scrubbed: 0,
                    findings_truncated: false,
                    findings: vec![ScrubFinding {
                        severity: ScrubSeverity::Error,
                        category: ScrubCategory::BudgetExceeded,
                        pack_id: None,
                        chunk_id: None,
                        snapshot_id: None,
                        path: Some(path_str),
                        message: msg,
                    }],
                    elapsed_ms: start.elapsed().as_secs_f64() * 1e3,
                };
            }
            Err(e) => {
                return PackScrubResult {
                    ok: false,
                    path: path_str.clone(),
                    pack_id: None,
                    entry_count: 0,
                    file_bytes: fs::symlink_metadata(path).map(|m| m.len()).unwrap_or(0),
                    chunks_scrubbed: 0,
                    chunks_unverifiable_missing_dict: 0,
                    bytes_scrubbed: 0,
                    findings_truncated: false,
                    findings: vec![ScrubFinding {
                        severity: ScrubSeverity::Error,
                        category: ScrubCategory::PackIndex,
                        pack_id: None,
                        chunk_id: None,
                        snapshot_id: None,
                        path: Some(path_str),
                        message: e.to_string(),
                    }],
                    elapsed_ms: start.elapsed().as_secs_f64() * 1e3,
                };
            }
        };

    let pack_id = reader.pack_id();
    let entry_count = reader.entry_count();
    let file_bytes = reader.file_bytes() as u64;
    let mut chunks_scrubbed = 0usize;
    let mut chunks_unverifiable_missing_dict = 0usize;
    let mut bytes_scrubbed = 0u64;
    let mut acc = BoundedFindings::new(opts.max_findings.saturating_add(1));

    if opts.deep {
        for (_, entry) in reader.iter_entries() {
            chunks_scrubbed += 1;
            bytes_scrubbed = bytes_scrubbed.saturating_add(entry.raw_len as u64);
            match reader.verify_entry_detailed(&entry, dicts) {
                Ok(_) => {}
                Err(ChunkVerifyFailure::MissingDictionary(msg))
                    if opts.allow_missing_dict_warning =>
                {
                    // CRC32C of stored bytes was already verified by `verify_entry_detailed`.
                    chunks_unverifiable_missing_dict += 1;
                    acc.push(ScrubFinding {
                        severity: ScrubSeverity::Warning,
                        category: ScrubCategory::Dictionary,
                        pack_id: Some(pack_id),
                        chunk_id: Some(entry.chunk_id.to_hex()),
                        snapshot_id: None,
                        path: Some(path_str.clone()),
                        message: format!(
                            "stored CRC32C valid, plaintext unverifiable without dictionary: {msg}"
                        ),
                    });
                }
                Err(failure) => {
                    acc.push(map_chunk_failure(
                        pack_id,
                        &path_str,
                        &entry.chunk_id,
                        failure,
                    ));
                }
            }
        }
    }

    let (mut findings, total_seen, error_count) = acc.into_sorted_vec();
    let ok = error_count == 0;
    let findings_truncated = total_seen > opts.max_findings;
    findings.truncate(opts.max_findings);

    PackScrubResult {
        ok,
        path: path_str,
        pack_id: Some(pack_id),
        entry_count,
        file_bytes,
        chunks_scrubbed,
        chunks_unverifiable_missing_dict,
        bytes_scrubbed,
        findings_truncated,
        findings,
        elapsed_ms: start.elapsed().as_secs_f64() * 1e3,
    }
}
