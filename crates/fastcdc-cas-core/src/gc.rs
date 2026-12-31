//! Crash-safe per-pack Roaring-bitmap reachability mark-sweep and pack-compaction GC.
//!
//! Safety protocol (2-phase commit):
//! 1. Acquire exclusive POSIX `flock(LOCK_EX)` and reload latest `CURRENT`.
//! 2. Mark reachable chunk ordinals in one `roaring::RoaringBitmap` per active pack
//!    using the exact same canonical chunk-owner precedence as `CasStore::get_chunk`.
//! 3. Retain every dictionary referenced by any entry (live or dead) in kept packs,
//!    any live entry copied into replacement packs, and `manifest.active_dict_id`.
//! 4. Compact partially-dead packs meeting `repack_threshold` into newly fsynced
//!    replacement packfile(s) by copying stored payloads verbatim (verifying CRC32C).
//! 5. Write + fsync new immutable manifest and atomically swap + fsync `CURRENT`.
//! 6. Only AFTER `CURRENT` is durable, unconditionally sweep retired/orphaned packs,
//!    snapshots, dicts, superseded manifests, and stale `.tmp-*` files across all
//!    directories and fsync each modified directory.

use crate::fsync::{generate_nonce, sync_dir, CrashHook, CrashPoint, NoopCrashHook, RepoLock};
use crate::manifest::{pack_filename, snapshot_filename, PackMeta};
use crate::pack::{Codec, PackReader, PackWriter, DEFAULT_MAX_WRITE_PACK_ENTRIES};
use crate::store::{
    compute_total_disk_bytes, load_snapshot_recipe, open_packs_and_dicts, read_current_pointer,
    write_manifest_and_swap_current, CasStore,
};
use crate::{Error, Result};
use roaring::RoaringBitmap;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::PathBuf;

/// Garbage collection compaction policy.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct GcPolicy {
    /// Minimum fraction of dead chunks in a partially-live pack required to
    /// trigger compaction (`0.0..=1.0`). Setting `0.0` compacts every pack with
    /// at least one dead chunk; default is `0.25`.
    pub repack_threshold: f64,
}

impl Default for GcPolicy {
    fn default() -> Self {
        Self {
            repack_threshold: 0.25,
        }
    }
}

impl GcPolicy {
    pub fn validate(&self) -> Result<()> {
        if self.repack_threshold.is_nan() || !(0.0..=1.0).contains(&self.repack_threshold) {
            return Err(Error::InvalidConfig(format!(
                "repack_threshold must be in 0.0..=1.0, got {}",
                self.repack_threshold
            )));
        }
        Ok(())
    }
}

/// Detailed statistics returned by [`CasStore::gc`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GcStats {
    pub live_chunks: u64,
    pub dead_chunks: u64,
    pub packs_kept: usize,
    pub packs_repacked: usize,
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

/// Reachability result produced by marking live chunks across all active packs.
pub(crate) struct ReachabilityMark {
    pub live_bitmaps: HashMap<u64, RoaringBitmap>,
    pub live_chunks: u64,
    pub dead_chunks: u64,
    pub roaring_bitmap_bytes: usize,
}

/// Insert every dictionary id referenced by any entry (live or dead) in `reader`.
pub(crate) fn collect_all_pack_dict_ids(reader: &PackReader, out: &mut HashSet<u32>) {
    for (_, entry) in reader.iter_entries() {
        if entry.codec == Codec::ZstdDict {
            out.insert(entry.dict_id);
        }
    }
}

impl CasStore {
    /// Mark all live chunk ordinals into one RoaringBitmap per active pack using
    /// canonical chunk-owner precedence (`self.chunk_index`, lowest `pack_id` wins).
    pub(crate) fn mark_live_chunks(&self) -> Result<ReachabilityMark> {
        let mut live_bitmaps: HashMap<u64, RoaringBitmap> = self
            .manifest
            .packs
            .iter()
            .map(|p| (p.pack_id, RoaringBitmap::new()))
            .collect();

        for smeta in &self.manifest.snapshots {
            let recipe = load_snapshot_recipe(&self.root, &smeta.id)?;
            for entry in &recipe.entries {
                for cid in &entry.chunks {
                    let &(pack_id, entry_idx) = self.chunk_index.get(cid).ok_or_else(|| {
                        Error::Corruption(format!(
                            "GC aborted: live snapshot {} references missing chunk {}",
                            smeta.id, cid
                        ))
                    })?;
                    let bm = live_bitmaps.get_mut(&pack_id).ok_or_else(|| {
                        Error::Corruption(format!(
                            "GC aborted: chunk {} points to non-active pack {pack_id}",
                            cid
                        ))
                    })?;
                    bm.insert(entry_idx);
                }
            }
        }

        let mut roaring_bitmap_bytes = 0usize;
        let mut live_chunks = 0u64;
        let mut dead_chunks = 0u64;

        let mut sorted_packs = self.manifest.packs.clone();
        sorted_packs.sort_by_key(|p| p.pack_id);

        for pmeta in &sorted_packs {
            let pid = pmeta.pack_id;
            let bm = &live_bitmaps[&pid];
            roaring_bitmap_bytes += bm.serialized_size();
            let total = pmeta.entry_count as u64;
            let live = bm.len();
            let dead = total.saturating_sub(live);
            live_chunks += live;
            dead_chunks += dead;
        }

        Ok(ReachabilityMark {
            live_bitmaps,
            live_chunks,
            dead_chunks,
            roaring_bitmap_bytes,
        })
    }

    /// Collect all sweepable orphaned files and stale `.tmp-*` files across every
    /// repository directory relative to the currently loaded manifest and `CURRENT`.
    pub(crate) fn collect_all_sweep_candidates(
        &self,
    ) -> Result<Vec<(PathBuf, PathBuf, SweepKind)>> {
        let current_ptr = read_current_pointer(&self.root)?;
        let active_manifest_file = current_ptr.manifest_filename()?;
        let active_pack_files: HashSet<String> = self
            .manifest
            .packs
            .iter()
            .map(|p| p.filename.clone())
            .collect();
        let active_dict_files: HashSet<String> = self
            .manifest
            .dictionaries
            .iter()
            .map(|d| d.filename.clone())
            .collect();
        let active_snap_files: HashSet<String> = self
            .manifest
            .snapshots
            .iter()
            .map(|s| snapshot_filename(&s.id))
            .collect();

        let mut to_unlink: Vec<(PathBuf, PathBuf, SweepKind)> = Vec::new();
        collect_sweep_candidates(
            &self.root.join("packs"),
            &active_pack_files,
            SweepKind::Pack,
            &mut to_unlink,
        )?;
        collect_sweep_candidates(
            &self.root.join("snapshots"),
            &active_snap_files,
            SweepKind::Snapshot,
            &mut to_unlink,
        )?;
        collect_sweep_candidates(
            &self.root.join("dicts"),
            &active_dict_files,
            SweepKind::Dict,
            &mut to_unlink,
        )?;
        let active_manifests: HashSet<String> = HashSet::from([active_manifest_file]);
        collect_sweep_candidates(
            &self.root.join("manifests"),
            &active_manifests,
            SweepKind::Manifest,
            &mut to_unlink,
        )?;
        // Root directory: ONLY sweep `.tmp-*` files (never touch CURRENT or LOCK!).
        if let Ok(rd) = fs::read_dir(&self.root) {
            let mut root_tmps = Vec::new();
            for entry in rd.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.starts_with(".tmp-") {
                    root_tmps.push((self.root.clone(), entry.path(), SweepKind::Temp));
                }
            }
            root_tmps.sort_by(|a, b| a.1.cmp(&b.1));
            to_unlink.extend(root_tmps);
        }

        Ok(to_unlink)
    }

    /// Run crash-safe Roaring-bitmap mark-sweep and pack-compaction GC.
    pub fn gc(&mut self, policy: GcPolicy) -> Result<GcStats> {
        self.gc_with_hook(policy, &NoopCrashHook)
    }

    /// Run crash-safe GC with an explicit failpoint/crash-injection hook.
    pub fn gc_with_hook(&mut self, policy: GcPolicy, hook: &dyn CrashHook) -> Result<GcStats> {
        policy.validate()?;
        let _lock = RepoLock::exclusive(&self.lock_path())?;
        self.reload_if_needed()?;

        let bytes_before = compute_total_disk_bytes(&self.root)?;

        // Phase 1: Mark reachable chunks in per-pack RoaringBitmaps using the
        // exact same canonical owner mapping (`self.chunk_index`) as reads.
        let mark = self.mark_live_chunks()?;
        let live_bitmaps = mark.live_bitmaps;
        let live_chunks = mark.live_chunks;
        let dead_chunks = mark.dead_chunks;
        let roaring_bitmap_bytes = mark.roaring_bitmap_bytes;

        let mut sorted_packs = self.manifest.packs.clone();
        sorted_packs.sort_by_key(|p| p.pack_id);

        let mut kept_packs: Vec<PackMeta> = Vec::new();
        let mut compact_pack_ids: Vec<u64> = Vec::new();
        let mut dead_pack_ids: Vec<u64> = Vec::new();

        for pmeta in &sorted_packs {
            let pid = pmeta.pack_id;
            let bm = &live_bitmaps[&pid];
            let total = pmeta.entry_count as u64;
            let live = bm.len();
            let dead = total.saturating_sub(live);

            if live == 0 {
                dead_pack_ids.push(pid);
            } else if dead > 0 && (dead as f64 / total as f64) >= policy.repack_threshold {
                compact_pack_ids.push(pid);
            } else {
                kept_packs.push(pmeta.clone());
            }
        }

        // Retain every dictionary referenced by any entry (live or dead) in a
        // kept pack, any live entry copied into replacement packs, and the active
        // dictionary. Kept packs remain fully indexed, so dropping a dictionary
        // still referenced by a dead entry would break future deduplication and
        // deep integrity verification.
        let mut retained_dicts: HashSet<u32> = HashSet::new();
        if let Some(active_id) = self.manifest.active_dict_id {
            retained_dicts.insert(active_id);
        }
        for pmeta in &kept_packs {
            collect_all_pack_dict_ids(&self.packs[&pmeta.pack_id], &mut retained_dicts);
        }
        for pid in &compact_pack_ids {
            let reader = &self.packs[pid];
            let bm = &live_bitmaps[pid];
            for entry_idx in bm.iter() {
                if let Some(e) = reader.entry_at(entry_idx) {
                    if e.codec == Codec::ZstdDict {
                        retained_dicts.insert(e.dict_id);
                    }
                }
            }
        }

        let live_dict_metas: Vec<_> = self
            .manifest
            .dictionaries
            .iter()
            .filter(|d| retained_dicts.contains(&d.id))
            .cloned()
            .collect();
        let dicts_removed_from_manifest = self
            .manifest
            .dictionaries
            .len()
            .saturating_sub(live_dict_metas.len());

        let manifest_needs_update = !dead_pack_ids.is_empty()
            || !compact_pack_ids.is_empty()
            || dicts_removed_from_manifest > 0;

        let mut packs_created = 0usize;
        let packs_repacked = compact_pack_ids.len();
        let packs_kept = kept_packs.len();

        // Phase 2 & 3: Compact partially-dead packs (verbatim copy with CRC32C check)
        // and perform atomic 2-phase manifest + CURRENT swap BEFORE any unlink!
        if manifest_needs_update {
            let mut next_manifest = self.manifest.clone();
            next_manifest.generation = next_manifest
                .generation
                .checked_add(1)
                .ok_or_else(|| Error::Corruption("manifest generation overflow".into()))?;

            let packs_dir = self.root.join("packs");
            let mut compacted_metas: Vec<PackMeta> = Vec::new();
            let mut current_writer: Option<PackWriter> = None;

            for pid in &compact_pack_ids {
                let reader = &self.packs[pid];
                let bm = &live_bitmaps[pid];
                for entry_idx in bm.iter() {
                    let entry = reader.entry_at(entry_idx).ok_or_else(|| {
                        Error::Corruption(format!(
                            "missing entry {entry_idx} during compaction of pack {pid}"
                        ))
                    })?;
                    let stored = reader.stored_slice(&entry)?;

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
                    let w = current_writer.as_mut().expect("compaction writer active");
                    w.add_precompressed_chunk(entry, stored)?;

                    if w.payload_bytes() >= next_manifest.pack_target_bytes
                        || w.entry_count() >= DEFAULT_MAX_WRITE_PACK_ENTRIES
                    {
                        let sealed = current_writer.take().unwrap();
                        let (meta, _reader) = seal_compacted_pack(sealed, hook)?;
                        compacted_metas.push(meta);
                        packs_created += 1;
                    }
                }
            }
            if let Some(sealed) = current_writer.take() {
                if sealed.entry_count() > 0 {
                    let (meta, _reader) = seal_compacted_pack(sealed, hook)?;
                    compacted_metas.push(meta);
                    packs_created += 1;
                }
            }

            let mut final_packs = kept_packs;
            final_packs.extend(compacted_metas);
            final_packs.sort_by_key(|p| p.pack_id);

            next_manifest.packs = final_packs;
            next_manifest.dictionaries = live_dict_metas;

            let (new_mname, manifest_blake3) =
                write_manifest_and_swap_current(&self.root, &next_manifest, hook)?;

            // Swap in-memory handles to new manifest so retired pack mmaps are released
            // cleanly before physical unlinking.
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

        // Phase 4: Unconditional physical sweep of retired/orphaned files and stale
        // `.tmp-*` files across all repository directories (runs even on no-op GC).
        let to_unlink = self.collect_all_sweep_candidates()?;
        let sweep_counts = execute_unlink_list(to_unlink, hook)?;

        let bytes_after = compute_total_disk_bytes(&self.root)?;
        let bytes_reclaimed = bytes_before.saturating_sub(bytes_after);

        Ok(GcStats {
            live_chunks,
            dead_chunks,
            packs_kept,
            packs_repacked,
            packs_created,
            packs_deleted: sweep_counts.packs_deleted,
            dicts_deleted: sweep_counts.dicts_deleted,
            snapshots_orphaned_deleted: sweep_counts.snapshots_orphaned_deleted,
            manifests_pruned: sweep_counts.manifests_pruned,
            temp_files_cleaned: sweep_counts.temp_files_cleaned,
            bytes_before,
            bytes_after,
            bytes_reclaimed,
            roaring_bitmap_bytes,
        })
    }
}

pub(crate) struct SweepCounts {
    pub packs_deleted: usize,
    pub dicts_deleted: usize,
    pub snapshots_orphaned_deleted: usize,
    pub manifests_pruned: usize,
    pub temp_files_cleaned: usize,
}

pub(crate) fn execute_unlink_list(
    to_unlink: Vec<(PathBuf, PathBuf, SweepKind)>,
    hook: &dyn CrashHook,
) -> Result<SweepCounts> {
    let mut counts = SweepCounts {
        packs_deleted: 0,
        dicts_deleted: 0,
        snapshots_orphaned_deleted: 0,
        manifests_pruned: 0,
        temp_files_cleaned: 0,
    };
    let mut dirty_dirs: HashSet<PathBuf> = HashSet::new();

    for (idx, (dir, path, kind)) in to_unlink.into_iter().enumerate() {
        hook.on_point(CrashPoint::BeforeUnlinkRetired(idx))?;
        match fs::remove_file(&path) {
            Ok(()) => {
                dirty_dirs.insert(dir);
                match kind {
                    SweepKind::Pack => counts.packs_deleted += 1,
                    SweepKind::Snapshot => counts.snapshots_orphaned_deleted += 1,
                    SweepKind::Dict => counts.dicts_deleted += 1,
                    SweepKind::Manifest => counts.manifests_pruned += 1,
                    SweepKind::Temp => counts.temp_files_cleaned += 1,
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(Error::Io(e)),
        }
        hook.on_point(CrashPoint::AfterUnlinkRetired(idx))?;
    }

    let mut sorted_dirs: Vec<PathBuf> = dirty_dirs.into_iter().collect();
    sorted_dirs.sort();
    for dir in sorted_dirs {
        sync_dir(&dir)?;
    }
    Ok(counts)
}

pub(crate) fn seal_compacted_pack(
    writer: PackWriter,
    hook: &dyn CrashHook,
) -> Result<(PackMeta, PackReader)> {
    let pid = writer.pack_id();
    let nonce = generate_nonce()?;
    let fname = pack_filename(pid, &nonce);
    let summary = writer.finish(&fname, hook)?;
    // Verify newly sealed pack opens cleanly before committing it to the manifest.
    let reader = PackReader::open(&summary.path)?;
    let meta = PackMeta {
        pack_id: summary.pack_id,
        filename: summary.filename,
        entry_count: summary.entry_count,
        file_bytes: summary.file_bytes,
        raw_bytes: summary.raw_bytes,
        index_blake3: summary.index_blake3,
    };
    Ok((meta, reader))
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum SweepKind {
    Pack,
    Snapshot,
    Dict,
    Manifest,
    Temp,
}

fn collect_sweep_candidates(
    dir: &std::path::Path,
    active: &HashSet<String>,
    orphan_kind: SweepKind,
    out: &mut Vec<(PathBuf, PathBuf, SweepKind)>,
) -> Result<()> {
    let mut items = Vec::new();
    let rd = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(Error::Io(e)),
    };
    for entry in rd {
        let entry = entry?;
        let path = entry.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(Error::Io(e)),
        };
        if !meta.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with(".tmp-") {
            items.push((dir.to_path_buf(), path, SweepKind::Temp));
        } else if !active.contains(&name) {
            items.push((dir.to_path_buf(), path, orphan_kind));
        }
    }
    items.sort_by(|a, b| a.1.cmp(&b.1));
    out.extend(items);
    Ok(())
}
