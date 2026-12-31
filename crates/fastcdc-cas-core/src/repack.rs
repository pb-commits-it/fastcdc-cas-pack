//! Read-only GC dry-run planner, multi-pack coalescing, budgeted incremental
//! repack, and active-dictionary recompression with crash-safe 2-phase commit.

use crate::fsync::{CrashHook, NoopCrashHook, RepoLock};
use crate::gc::{
    collect_all_pack_dict_ids, execute_unlink_list, seal_compacted_pack, GcPolicy,
    ReachabilityMark, SweepKind,
};
use crate::manifest::PackMeta;
use crate::pack::{
    Codec, PackIndexEntry, PackWriter, DEFAULT_MAX_WRITE_PACK_ENTRIES, PACK_ENTRY_LEN,
};
use crate::store::{
    compute_total_disk_bytes, open_packs_and_dicts, write_manifest_and_swap_current, CasStore,
};
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use std::cmp::Reverse;
use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;

/// Planned action for an active packfile during GC or repack.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PackPlanAction {
    Keep,
    Compact,
    Delete,
}

/// Per-pack breakdown returned by [`CasStore::plan_gc`] and [`CasStore::plan_repack`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackPlanEntry {
    pub pack_id: u64,
    pub filename: String,
    pub entry_count: u32,
    pub live_entries: u32,
    pub dead_entries: u32,
    pub file_bytes: u64,
    pub live_raw_bytes: u64,
    pub action: PackPlanAction,
}

/// Read-only dry-run plan returned by [`CasStore::plan_gc`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GcPlan {
    pub generation: u64,
    pub live_chunks: u64,
    pub dead_chunks: u64,
    pub packs_to_keep: usize,
    pub packs_to_compact: usize,
    pub packs_to_delete: usize,
    pub dicts_to_delete: usize,
    pub orphaned_files: usize,
    pub stale_temp_files: usize,
    pub estimated_reclaimable_bytes: u64,
    pub roaring_bitmap_bytes: usize,
    pub packs: Vec<PackPlanEntry>,
}

/// Configuration policy for multi-pack compaction and incremental repack.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct RepackPolicy {
    /// Target payload bytes per replacement pack (defaults to `manifest.pack_target_bytes`).
    pub target_pack_bytes: Option<u64>,
    /// Minimum fill ratio (`0.0..=1.0`) below which small live packs become coalescing candidates.
    pub min_pack_fill_ratio: f64,
    /// Minimum dead-chunk fraction (`0.0..=1.0`) required to compact a partially-live pack.
    pub repack_threshold: f64,
    /// Re-encode surviving `Zstd` and old-dictionary `ZstdDict` chunks using `active_dict_id`.
    ///
    /// `Raw` chunks are treated as terminal so repeated or byte-budgeted runs converge cleanly.
    pub recompress_with_active_dict: bool,
    /// Optional upper bound on cumulative input pack `file_bytes` processed in one run.
    ///
    /// When set, candidates are selected greedily in deterministic priority order; if even the
    /// highest-priority candidate exceeds the budget, at least one progress step is still admitted
    /// so incremental callers looping on `budget_capped == true` always make forward progress.
    pub max_bytes_budget: Option<u64>,
    /// Whether to sweep unrelated pre-existing orphans and stale `.tmp-*` files after commit.
    /// Packs and dictionaries retired by the current repack run are always unlinked post-swap.
    pub sweep_orphans: bool,
}

impl Default for RepackPolicy {
    fn default() -> Self {
        Self {
            target_pack_bytes: None,
            min_pack_fill_ratio: 0.50,
            repack_threshold: 0.25,
            recompress_with_active_dict: false,
            max_bytes_budget: None,
            sweep_orphans: true,
        }
    }
}

impl RepackPolicy {
    pub fn validate(&self) -> Result<()> {
        if let Some(target) = self.target_pack_bytes {
            if target < 1024 {
                return Err(Error::InvalidConfig(format!(
                    "target_pack_bytes must be >= 1024, got {target}"
                )));
            }
        }
        if self.min_pack_fill_ratio.is_nan() || !(0.0..=1.0).contains(&self.min_pack_fill_ratio) {
            return Err(Error::InvalidConfig(format!(
                "min_pack_fill_ratio must be in 0.0..=1.0, got {}",
                self.min_pack_fill_ratio
            )));
        }
        if self.repack_threshold.is_nan() || !(0.0..=1.0).contains(&self.repack_threshold) {
            return Err(Error::InvalidConfig(format!(
                "repack_threshold must be in 0.0..=1.0, got {}",
                self.repack_threshold
            )));
        }
        if let Some(budget) = self.max_bytes_budget {
            if budget == 0 {
                return Err(Error::InvalidConfig(
                    "max_bytes_budget must be > 0 when specified".into(),
                ));
            }
        }
        Ok(())
    }
}

/// Read-only dry-run plan returned by [`CasStore::plan_repack`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepackPlan {
    pub packs_to_keep: usize,
    pub packs_to_compact: usize,
    pub packs_to_coalesce: usize,
    pub packs_to_delete: usize,
    pub planned_input_bytes: u64,
    pub chunks_to_copy_verbatim: u64,
    pub chunks_to_reencode: u64,
    pub dicts_to_delete: usize,
    pub orphaned_files: usize,
    pub stale_temp_files: usize,
    pub budget_capped: bool,
    pub packs: Vec<PackPlanEntry>,
}

/// Execution statistics returned by [`CasStore::repack`] and [`CasStore::repack_with_hook`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepackStats {
    pub live_chunks: u64,
    pub dead_chunks: u64,
    pub chunks_copied_verbatim: u64,
    pub chunks_reencoded: u64,
    pub packs_kept: usize,
    pub packs_repacked: usize,
    pub packs_coalesced: usize,
    pub packs_created: usize,
    pub packs_deleted: usize,
    pub dicts_deleted: usize,
    pub snapshots_orphaned_deleted: usize,
    pub manifests_pruned: usize,
    pub temp_files_cleaned: usize,
    pub bytes_before: u64,
    pub bytes_after: u64,
    pub bytes_reclaimed: u64,
    pub roaring_bitmap_bytes: usize,
}

struct PackCandidate {
    pack_idx: usize,
    pack_id: u64,
    file_bytes: u64,
    is_fully_dead: bool,
    is_dead_compact: bool,
    is_recompress: bool,
    is_small_live: bool,
    dead_ratio_bps: u32,
    fill_ratio_bps: u32,
}

impl PackCandidate {
    fn is_pure_coalesce(&self) -> bool {
        !self.is_fully_dead && !self.is_dead_compact && !self.is_recompress && self.is_small_live
    }

    /// Exact total-order priority comparator:
    /// 1. fully dead packs first
    /// 2. dead ratio descending (basis points)
    /// 3. recompress-eligible packs first
    /// 4. fill ratio ascending (basis points)
    /// 5. `pack_id` ascending
    fn sort_key(&self) -> (bool, Reverse<u32>, bool, u32, u64) {
        (
            !self.is_fully_dead,
            Reverse(self.dead_ratio_bps),
            !self.is_recompress,
            self.fill_ratio_bps,
            self.pack_id,
        )
    }
}

/// Return whether a surviving chunk is eligible for active-dictionary recompression.
///
/// `Codec::Raw` chunks are terminal (incompressible fallback), so repeated or
/// byte-budgeted recompress runs converge in bounded steps.
#[inline]
fn chunk_needs_reencode(entry: &PackIndexEntry, active_dict_id: Option<u32>) -> bool {
    let Some(did) = active_dict_id else {
        return false;
    };
    match entry.codec {
        Codec::Raw => false,
        Codec::Zstd => true,
        Codec::ZstdDict => entry.dict_id != did,
    }
}

struct ComputedRepackPlan {
    plan: RepackPlan,
    target_pack_bytes: u64,
    kept_packs: Vec<PackMeta>,
    compact_pack_ids: Vec<u64>,
    dead_pack_ids: Vec<u64>,
    predicted_dicts_removed_from_manifest: usize,
}

impl CasStore {
    /// Compute a read-only dry-run GC plan without modifying any files on disk.
    pub fn plan_gc(&mut self, policy: GcPolicy) -> Result<GcPlan> {
        policy.validate()?;
        let _lock = RepoLock::shared(&self.lock_path())?;
        self.reload_if_needed()?;

        let mark = self.mark_live_chunks()?;
        let sweep_candidates = self.collect_all_sweep_candidates()?;

        let mut orphaned_files = 0usize;
        let mut stale_temp_files = 0usize;
        let mut orphan_dict_files = 0usize;
        let mut sweep_reclaim_bytes = 0u64;
        for (_, path, kind) in &sweep_candidates {
            if let Ok(meta) = fs::symlink_metadata(path) {
                sweep_reclaim_bytes = sweep_reclaim_bytes.saturating_add(meta.len());
            }
            match kind {
                SweepKind::Temp => stale_temp_files += 1,
                SweepKind::Dict => {
                    orphaned_files += 1;
                    orphan_dict_files += 1;
                }
                SweepKind::Pack | SweepKind::Snapshot | SweepKind::Manifest => {
                    orphaned_files += 1;
                }
            }
        }

        let mut sorted_packs = self.manifest.packs.clone();
        sorted_packs.sort_by_key(|p| p.pack_id);

        let mut packs_to_keep = 0usize;
        let mut packs_to_compact = 0usize;
        let mut packs_to_delete = 0usize;
        let mut estimated_reclaimable_bytes = sweep_reclaim_bytes;
        let mut packs = Vec::with_capacity(sorted_packs.len());
        let mut retained_dicts: HashSet<u32> = HashSet::new();
        if let Some(active_id) = self.manifest.active_dict_id {
            retained_dicts.insert(active_id);
        }

        for pmeta in &sorted_packs {
            let pid = pmeta.pack_id;
            let bm = &mark.live_bitmaps[&pid];
            let reader = &self.packs[&pid];
            let total = pmeta.entry_count as u64;
            let live = bm.len();
            let dead = total.saturating_sub(live);

            let mut live_raw_bytes = 0u64;
            let mut live_stored_bytes = 0u64;
            for entry_idx in bm.iter() {
                if let Some(entry) = reader.entry_at(entry_idx) {
                    live_raw_bytes = live_raw_bytes.saturating_add(entry.raw_len as u64);
                    live_stored_bytes = live_stored_bytes
                        .saturating_add(entry.stored_len as u64 + PACK_ENTRY_LEN as u64);
                }
            }

            let action = if live == 0 {
                packs_to_delete += 1;
                estimated_reclaimable_bytes =
                    estimated_reclaimable_bytes.saturating_add(pmeta.file_bytes);
                PackPlanAction::Delete
            } else if dead > 0 && (dead as f64 / total as f64) >= policy.repack_threshold {
                packs_to_compact += 1;
                let reclaim = pmeta.file_bytes.saturating_sub(live_stored_bytes);
                estimated_reclaimable_bytes = estimated_reclaimable_bytes.saturating_add(reclaim);
                for entry_idx in bm.iter() {
                    if let Some(entry) = reader.entry_at(entry_idx) {
                        if entry.codec == Codec::ZstdDict {
                            retained_dicts.insert(entry.dict_id);
                        }
                    }
                }
                PackPlanAction::Compact
            } else {
                packs_to_keep += 1;
                collect_all_pack_dict_ids(reader, &mut retained_dicts);
                PackPlanAction::Keep
            };

            packs.push(PackPlanEntry {
                pack_id: pid,
                filename: pmeta.filename.clone(),
                entry_count: pmeta.entry_count,
                live_entries: live as u32,
                dead_entries: dead as u32,
                file_bytes: pmeta.file_bytes,
                live_raw_bytes,
                action,
            });
        }

        let mut dicts_removed_from_manifest = 0usize;
        for dmeta in &self.manifest.dictionaries {
            if !retained_dicts.contains(&dmeta.id) {
                dicts_removed_from_manifest += 1;
                estimated_reclaimable_bytes =
                    estimated_reclaimable_bytes.saturating_add(dmeta.size_bytes as u64);
            }
        }
        let dicts_to_delete = dicts_removed_from_manifest + orphan_dict_files;

        Ok(GcPlan {
            generation: self.manifest.generation,
            live_chunks: mark.live_chunks,
            dead_chunks: mark.dead_chunks,
            packs_to_keep,
            packs_to_compact,
            packs_to_delete,
            dicts_to_delete,
            orphaned_files,
            stale_temp_files,
            estimated_reclaimable_bytes,
            roaring_bitmap_bytes: mark.roaring_bitmap_bytes,
            packs,
        })
    }

    /// Compute a read-only dry-run multi-pack repack plan without mutating disk.
    pub fn plan_repack(&mut self, policy: RepackPolicy) -> Result<RepackPlan> {
        policy.validate()?;
        let _lock = RepoLock::shared(&self.lock_path())?;
        self.reload_if_needed()?;

        let mark = self.mark_live_chunks()?;
        let sweep_candidates = self.collect_all_sweep_candidates()?;
        let computed = self.compute_repack_plan(policy, &mark, &sweep_candidates)?;
        Ok(computed.plan)
    }

    /// Execute crash-safe multi-pack compaction, coalescing, and optional active-dict recompression.
    pub fn repack(&mut self, policy: RepackPolicy) -> Result<RepackStats> {
        self.repack_with_hook(policy, &NoopCrashHook)
    }

    /// Execute crash-safe repack with an explicit deterministic failpoint/crash-injection hook.
    pub fn repack_with_hook(
        &mut self,
        policy: RepackPolicy,
        hook: &dyn CrashHook,
    ) -> Result<RepackStats> {
        policy.validate()?;
        let _lock = RepoLock::exclusive(&self.lock_path())?;
        self.reload_if_needed()?;

        let bytes_before = compute_total_disk_bytes(&self.root)?;
        let mark = self.mark_live_chunks()?;
        let pre_sweep = self.collect_all_sweep_candidates()?;
        let computed = self.compute_repack_plan(policy, &mark, &pre_sweep)?;

        let packs_kept = computed.kept_packs.len();
        let packs_repacked = computed.compact_pack_ids.len();
        let packs_coalesced = computed.plan.packs_to_coalesce;
        let target_pack_bytes = computed.target_pack_bytes;

        let active_dict_id = if policy.recompress_with_active_dict {
            self.manifest.active_dict_id
        } else {
            None
        };
        let active_dict = active_dict_id.and_then(|did| self.dicts.get(&did));

        let manifest_needs_update = !computed.dead_pack_ids.is_empty()
            || !computed.compact_pack_ids.is_empty()
            || computed.predicted_dicts_removed_from_manifest > 0;

        let mut chunks_copied_verbatim = 0u64;
        let mut chunks_reencoded = 0u64;
        let mut packs_created = 0usize;

        let old_mname = self.loaded_manifest_filename.clone();
        let mut retired_pack_files: Vec<String> = Vec::new();
        let mut retired_dict_files: Vec<String> = Vec::new();

        if manifest_needs_update {
            let retired_pids: HashSet<u64> = computed
                .dead_pack_ids
                .iter()
                .chain(computed.compact_pack_ids.iter())
                .copied()
                .collect();
            for p in &self.manifest.packs {
                if retired_pids.contains(&p.pack_id) {
                    retired_pack_files.push(p.filename.clone());
                }
            }

            let mut next_manifest = self.manifest.clone();
            next_manifest.generation = next_manifest
                .generation
                .checked_add(1)
                .ok_or_else(|| Error::Corruption("manifest generation overflow".into()))?;

            let packs_dir = self.root.join("packs");
            let mut compacted_packs: Vec<(PackMeta, crate::pack::PackReader)> = Vec::new();
            let mut current_writer: Option<PackWriter> = None;

            for pid in &computed.compact_pack_ids {
                let reader = &self.packs[pid];
                let bm = &mark.live_bitmaps[pid];
                for entry_idx in bm.iter() {
                    let entry = reader.entry_at(entry_idx).ok_or_else(|| {
                        Error::Corruption(format!(
                            "missing entry {entry_idx} during repack of pack {pid}"
                        ))
                    })?;

                    if current_writer.is_none() {
                        let new_pid = next_manifest.next_pack_id;
                        next_manifest.next_pack_id = new_pid
                            .checked_add(1)
                            .ok_or_else(|| Error::Corruption("pack_id overflow".into()))?;
                        current_writer = Some(PackWriter::create(
                            &packs_dir,
                            new_pid,
                            next_manifest.generation,
                        )?);
                    }
                    let w = current_writer.as_mut().expect("repack writer active");

                    let should_reencode = chunk_needs_reencode(&entry, active_dict_id);
                    if should_reencode {
                        let plain = reader.read_entry(&entry, &self.dicts)?;
                        w.add_chunk(
                            entry.chunk_id,
                            &plain,
                            next_manifest.compression_level,
                            active_dict,
                        )?;
                        chunks_reencoded += 1;
                    } else {
                        let stored = reader.stored_slice(&entry)?;
                        w.add_precompressed_chunk(entry, stored)?;
                        chunks_copied_verbatim += 1;
                    }

                    if w.payload_bytes() >= target_pack_bytes
                        || w.entry_count() >= DEFAULT_MAX_WRITE_PACK_ENTRIES
                    {
                        let sealed = current_writer.take().unwrap();
                        let sealed_pair = seal_compacted_pack(sealed, hook)?;
                        compacted_packs.push(sealed_pair);
                        packs_created += 1;
                    }
                }
            }
            if let Some(sealed) = current_writer.take() {
                if sealed.entry_count() > 0 {
                    let sealed_pair = seal_compacted_pack(sealed, hook)?;
                    compacted_packs.push(sealed_pair);
                    packs_created += 1;
                }
            }

            // Recompute retained dictionaries across EVERY entry (live or dead)
            // in all kept packs, every entry in newly sealed replacement packs,
            // and `active_dict_id`.
            let mut final_retained_dicts: HashSet<u32> = HashSet::new();
            if let Some(aid) = next_manifest.active_dict_id {
                final_retained_dicts.insert(aid);
            }
            for pmeta in &computed.kept_packs {
                collect_all_pack_dict_ids(&self.packs[&pmeta.pack_id], &mut final_retained_dicts);
            }
            for (_, new_reader) in &compacted_packs {
                collect_all_pack_dict_ids(new_reader, &mut final_retained_dicts);
            }

            let mut final_dict_metas = Vec::new();
            for dmeta in &self.manifest.dictionaries {
                if final_retained_dicts.contains(&dmeta.id) {
                    final_dict_metas.push(dmeta.clone());
                } else {
                    retired_dict_files.push(dmeta.filename.clone());
                }
            }

            let mut final_packs = computed.kept_packs;
            final_packs.extend(compacted_packs.into_iter().map(|(meta, _)| meta));
            final_packs.sort_by_key(|p| p.pack_id);

            next_manifest.packs = final_packs;
            next_manifest.dictionaries = final_dict_metas;

            let (new_mname, manifest_blake3) =
                write_manifest_and_swap_current(&self.root, &next_manifest, hook)?;

            // Swap in-memory handles to release retired pack mmaps before physical unlinking.
            let (new_packs, new_dicts, new_index) =
                open_packs_and_dicts(&self.root, &next_manifest)?;
            self.packs = new_packs;
            self.dicts = new_dicts;
            self.chunk_index = new_index;
            self.loaded_generation = next_manifest.generation;
            self.loaded_manifest_filename = new_mname;
            self.loaded_manifest_blake3 = manifest_blake3;
            self.manifest = next_manifest;
        }

        // Post-swap unlinking:
        // - `sweep_orphans == true`: unlink all retired files, pre-existing orphans, and `.tmp-*`.
        // - `sweep_orphans == false`: always unlink packs/dicts/manifest retired by THIS repack,
        //   while leaving unrelated pre-existing orphans and `.tmp-*` files untouched.
        let to_unlink = if policy.sweep_orphans {
            self.collect_all_sweep_candidates()?
        } else if manifest_needs_update {
            let mut retired: Vec<(PathBuf, PathBuf, SweepKind)> = Vec::new();
            let packs_dir = self.root.join("packs");
            retired_pack_files.sort();
            for fname in retired_pack_files {
                retired.push((packs_dir.clone(), packs_dir.join(fname), SweepKind::Pack));
            }
            let dicts_dir = self.root.join("dicts");
            retired_dict_files.sort();
            for fname in retired_dict_files {
                retired.push((dicts_dir.clone(), dicts_dir.join(fname), SweepKind::Dict));
            }
            if !old_mname.is_empty() && old_mname != self.loaded_manifest_filename {
                let manifests_dir = self.root.join("manifests");
                retired.push((
                    manifests_dir.clone(),
                    manifests_dir.join(&old_mname),
                    SweepKind::Manifest,
                ));
            }
            retired
        } else {
            Vec::new()
        };

        let sweep_counts = execute_unlink_list(to_unlink, hook)?;
        let bytes_after = compute_total_disk_bytes(&self.root)?;
        let bytes_reclaimed = bytes_before.saturating_sub(bytes_after);

        Ok(RepackStats {
            live_chunks: mark.live_chunks,
            dead_chunks: mark.dead_chunks,
            chunks_copied_verbatim,
            chunks_reencoded,
            packs_kept,
            packs_repacked,
            packs_coalesced,
            packs_created,
            packs_deleted: sweep_counts.packs_deleted,
            dicts_deleted: sweep_counts.dicts_deleted,
            snapshots_orphaned_deleted: sweep_counts.snapshots_orphaned_deleted,
            manifests_pruned: sweep_counts.manifests_pruned,
            temp_files_cleaned: sweep_counts.temp_files_cleaned,
            bytes_before,
            bytes_after,
            bytes_reclaimed,
            roaring_bitmap_bytes: mark.roaring_bitmap_bytes,
        })
    }

    fn compute_repack_plan(
        &self,
        policy: RepackPolicy,
        mark: &ReachabilityMark,
        sweep_candidates: &[(PathBuf, PathBuf, SweepKind)],
    ) -> Result<ComputedRepackPlan> {
        let target_pack_bytes = policy
            .target_pack_bytes
            .unwrap_or(self.manifest.pack_target_bytes);
        let small_pack_limit = (target_pack_bytes as f64 * policy.min_pack_fill_ratio) as u64;
        let active_dict_id = if policy.recompress_with_active_dict {
            self.manifest.active_dict_id
        } else {
            None
        };

        let mut orphaned_files = 0usize;
        let mut stale_temp_files = 0usize;
        let mut orphan_dict_files = 0usize;
        for (_, _, kind) in sweep_candidates {
            match kind {
                SweepKind::Temp => stale_temp_files += 1,
                SweepKind::Dict => {
                    orphaned_files += 1;
                    orphan_dict_files += 1;
                }
                SweepKind::Pack | SweepKind::Snapshot | SweepKind::Manifest => {
                    orphaned_files += 1;
                }
            }
        }

        let mut sorted_packs = self.manifest.packs.clone();
        sorted_packs.sort_by_key(|p| p.pack_id);

        struct PerPackInfo {
            meta: PackMeta,
            live: u64,
            dead: u64,
            live_raw_bytes: u64,
            verbatim_chunks: u64,
            reencode_chunks: u64,
            is_fully_dead: bool,
            is_dead_compact: bool,
            is_recompress: bool,
            is_small_live: bool,
            dead_ratio_bps: u32,
            fill_ratio_bps: u32,
        }

        let mut infos: Vec<PerPackInfo> = Vec::with_capacity(sorted_packs.len());
        let mut small_live_count = 0usize;
        let mut non_coalesce_compact_count = 0usize;

        for pmeta in sorted_packs {
            let pid = pmeta.pack_id;
            let bm = &mark.live_bitmaps[&pid];
            let reader = &self.packs[&pid];
            let total = pmeta.entry_count as u64;
            let live = bm.len();
            let dead = total.saturating_sub(live);

            let mut live_raw_bytes = 0u64;
            let mut verbatim_chunks = 0u64;
            let mut reencode_chunks = 0u64;
            for entry_idx in bm.iter() {
                if let Some(entry) = reader.entry_at(entry_idx) {
                    live_raw_bytes = live_raw_bytes.saturating_add(entry.raw_len as u64);
                    let needs_re = chunk_needs_reencode(&entry, active_dict_id);
                    if needs_re {
                        reencode_chunks += 1;
                    } else {
                        verbatim_chunks += 1;
                    }
                }
            }

            let is_fully_dead = live == 0;
            let is_dead_compact =
                live > 0 && dead > 0 && (dead as f64 / total as f64) >= policy.repack_threshold;
            let is_recompress = live > 0 && reencode_chunks > 0;
            let is_small_live = live > 0 && pmeta.file_bytes < small_pack_limit;

            if is_small_live {
                small_live_count += 1;
            }
            if is_dead_compact || is_recompress {
                non_coalesce_compact_count += 1;
            }

            let dead_ratio_bps = if total == 0 {
                10_000
            } else {
                ((dead as u128 * 10_000) / (total as u128)) as u32
            };
            let fill_ratio_bps = ((pmeta.file_bytes as u128 * 10_000) / (target_pack_bytes as u128))
                .min(u32::MAX as u128) as u32;

            infos.push(PerPackInfo {
                meta: pmeta,
                live,
                dead,
                live_raw_bytes,
                verbatim_chunks,
                reencode_chunks,
                is_fully_dead,
                is_dead_compact,
                is_recompress,
                is_small_live,
                dead_ratio_bps,
                fill_ratio_bps,
            });
        }

        // Small live packs are coalescing candidates whenever >= 2 such packs exist,
        // or alongside any dead-compacted / recompressed pack.
        let coalesce_enabled =
            small_live_count >= 2 || (small_live_count >= 1 && non_coalesce_compact_count >= 1);

        let mut candidates: Vec<PackCandidate> = Vec::new();
        for (idx, info) in infos.iter().enumerate() {
            let eligible = info.is_fully_dead
                || info.is_dead_compact
                || info.is_recompress
                || (coalesce_enabled && info.is_small_live);
            if eligible {
                candidates.push(PackCandidate {
                    pack_idx: idx,
                    pack_id: info.meta.pack_id,
                    file_bytes: info.meta.file_bytes,
                    is_fully_dead: info.is_fully_dead,
                    is_dead_compact: info.is_dead_compact,
                    is_recompress: info.is_recompress,
                    is_small_live: info.is_small_live,
                    dead_ratio_bps: info.dead_ratio_bps,
                    fill_ratio_bps: info.fill_ratio_bps,
                });
            }
        }
        candidates.sort_by_key(PackCandidate::sort_key);

        let mut selected_indices: HashSet<usize> = HashSet::new();
        let mut selected_order: Vec<&PackCandidate> = Vec::new();
        let mut planned_input_bytes = 0u64;
        let mut budget_capped = false;

        for cand in &candidates {
            if let Some(budget) = policy.max_bytes_budget {
                let next_bytes = planned_input_bytes.saturating_add(cand.file_bytes);
                let must_admit_for_progress = selected_order.is_empty()
                    || (selected_order.len() == 1
                        && selected_order[0].is_pure_coalesce()
                        && cand.is_pure_coalesce());
                if !must_admit_for_progress && next_bytes > budget {
                    budget_capped = true;
                    break;
                }
            }
            selected_indices.insert(cand.pack_idx);
            selected_order.push(cand);
            planned_input_bytes = planned_input_bytes.saturating_add(cand.file_bytes);
        }

        // If budgeting happened to leave a lone pure-coalesce pack (e.g., 1 dead + 1 small pack
        // where only 1 small pack existed alongside a dead pack, no compaction needed, so nothing
        // to coalesce with), keep that small pack untouched.
        let selected_live_compact_count =
            selected_order.iter().filter(|c| !c.is_fully_dead).count();
        if selected_live_compact_count == 1 {
            if let Some(lone) = selected_order
                .iter()
                .find(|c| !c.is_fully_dead && c.is_pure_coalesce())
            {
                selected_indices.remove(&lone.pack_idx);
                planned_input_bytes = planned_input_bytes.saturating_sub(lone.file_bytes);
            }
        }

        let mut kept_packs: Vec<PackMeta> = Vec::new();
        let mut compact_pack_ids: Vec<u64> = Vec::new();
        let mut dead_pack_ids: Vec<u64> = Vec::new();
        let mut packs_to_keep = 0usize;
        let mut packs_to_compact = 0usize;
        let mut packs_to_coalesce = 0usize;
        let mut packs_to_delete = 0usize;
        let mut chunks_to_copy_verbatim = 0u64;
        let mut chunks_to_reencode = 0u64;
        let mut pack_entries: Vec<PackPlanEntry> = Vec::with_capacity(infos.len());

        // Track predicted retained dictionaries after repack (every entry of kept packs,
        // verbatim-copied entries of compacted packs, and `active_dict_id`).
        let mut predicted_retained_dicts: HashSet<u32> = HashSet::new();
        if let Some(aid) = self.manifest.active_dict_id {
            predicted_retained_dicts.insert(aid);
        }

        for (idx, info) in infos.iter().enumerate() {
            let pid = info.meta.pack_id;
            let action = if selected_indices.contains(&idx) {
                if info.is_fully_dead {
                    packs_to_delete += 1;
                    dead_pack_ids.push(pid);
                    PackPlanAction::Delete
                } else {
                    packs_to_compact += 1;
                    if info.is_small_live {
                        packs_to_coalesce += 1;
                    }
                    compact_pack_ids.push(pid);
                    chunks_to_copy_verbatim =
                        chunks_to_copy_verbatim.saturating_add(info.verbatim_chunks);
                    chunks_to_reencode = chunks_to_reencode.saturating_add(info.reencode_chunks);
                    // Only verbatim-copied ZstdDict chunks retain their existing dict_id.
                    let reader = &self.packs[&pid];
                    let bm = &mark.live_bitmaps[&pid];
                    for entry_idx in bm.iter() {
                        if let Some(e) = reader.entry_at(entry_idx) {
                            let reencoded = chunk_needs_reencode(&e, active_dict_id);
                            if !reencoded && e.codec == Codec::ZstdDict {
                                predicted_retained_dicts.insert(e.dict_id);
                            }
                        }
                    }
                    PackPlanAction::Compact
                }
            } else {
                packs_to_keep += 1;
                kept_packs.push(info.meta.clone());
                collect_all_pack_dict_ids(&self.packs[&pid], &mut predicted_retained_dicts);
                PackPlanAction::Keep
            };
            pack_entries.push(PackPlanEntry {
                pack_id: pid,
                filename: info.meta.filename.clone(),
                entry_count: info.meta.entry_count,
                live_entries: info.live as u32,
                dead_entries: info.dead as u32,
                file_bytes: info.meta.file_bytes,
                live_raw_bytes: info.live_raw_bytes,
                action,
            });
        }

        let predicted_dicts_removed_from_manifest = self
            .manifest
            .dictionaries
            .iter()
            .filter(|d| !predicted_retained_dicts.contains(&d.id))
            .count();
        let dicts_to_delete = if policy.sweep_orphans {
            predicted_dicts_removed_from_manifest + orphan_dict_files
        } else {
            predicted_dicts_removed_from_manifest
        };

        Ok(ComputedRepackPlan {
            plan: RepackPlan {
                packs_to_keep,
                packs_to_compact,
                packs_to_coalesce,
                packs_to_delete,
                planned_input_bytes,
                chunks_to_copy_verbatim,
                chunks_to_reencode,
                dicts_to_delete,
                orphaned_files,
                stale_temp_files,
                budget_capped,
                packs: pack_entries,
            },
            target_pack_bytes,
            kept_packs,
            compact_pack_ids,
            dead_pack_ids,
            predicted_dicts_removed_from_manifest,
        })
    }
}
