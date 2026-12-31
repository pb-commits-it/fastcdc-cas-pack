//! Content-addressed snapshot store (`CasStore`) with `fsync`-ordered atomic
//! manifest swaps, POSIX `flock(2)` process coordination, and path-safe
//! directory tree snapshots & restores.

use crate::chunker::{ChunkerConfig, FastCdcChunker, StreamChunker};
use crate::dict::{DictionaryMeta, DictionaryTrainer, PreparedDict};
use crate::fsync::{
    atomic_write_file, create_file_at_nofollow, generate_nonce, open_dir_nofollow,
    open_regular_file_at_nofollow, open_subdir_at, read_bounded, sync_dir, unlink_at, CrashHook,
    CrashPoint, NoopCrashHook, RepoLock, WriteCrashPoints,
};
use crate::hash::{bytes_to_hex, ChunkId, SnapshotId};
use crate::manifest::{
    decode_envelope, dict_filename, encode_envelope, manifest_filename, pack_filename,
    snapshot_filename, validate_rel_path, CurrentPointer, Manifest, PackMeta, SnapshotFileEntry,
    SnapshotKind, SnapshotMeta, SnapshotRecipe, FORMAT_VERSION, MANIFEST_ENVELOPE_MAGIC,
    SNAPSHOT_ENVELOPE_MAGIC,
};
use crate::merkle::{
    compute_snapshot_merkle_root, FileChangeKind, FileDiffEntry, MerkleProof, SnapshotDiff,
};
use crate::pack::{
    Codec, PackIndexEntry, PackReader, PackWriter, DEFAULT_MAX_WRITE_PACK_ENTRIES, PACK_HEADER_LEN,
};
use crate::scrub::{scrub_repository, ScrubConfig, ScrubReport};
use crate::{Error, Result, MAX_DICT_SIZE, MAX_METADATA_SIZE};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Configuration for creating a new [`CasStore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreConfig {
    pub chunker: ChunkerConfig,
    pub compression_level: i32,
    pub pack_target_bytes: u64,
}

impl Default for StoreConfig {
    fn default() -> Self {
        Self {
            chunker: ChunkerConfig::default(),
            compression_level: 3,
            pack_target_bytes: 16 * 1024 * 1024,
        }
    }
}

impl StoreConfig {
    pub fn validate(&self) -> Result<()> {
        self.chunker.validate()?;
        if !(-7..=22).contains(&self.compression_level) {
            return Err(Error::InvalidConfig(format!(
                "compression_level {} out of valid Zstd range -7..=22",
                self.compression_level
            )));
        }
        if self.pack_target_bytes < 1024 {
            return Err(Error::InvalidConfig(
                "pack_target_bytes must be >= 1024".into(),
            ));
        }
        Ok(())
    }
}

/// Statistics returned by [`CasStore::restore_directory`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreStats {
    pub snapshot_id: SnapshotId,
    pub files_restored: usize,
    pub bytes_restored: u64,
}

/// Summary report returned by [`CasStore::verify`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyReport {
    pub ok: bool,
    pub generation: u64,
    pub packs_verified: usize,
    pub dicts_verified: usize,
    pub snapshots_verified: usize,
    pub chunks_deep_verified: usize,
}

/// Per-codec entry count breakdown for an inspected packfile.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackCodecCounts {
    pub raw: usize,
    pub zstd: usize,
    pub zstd_dict: usize,
}

/// Detailed structural inspection of an active packfile returned by [`CasStore::inspect_pack`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackInspection {
    pub pack_id: u64,
    pub filename: String,
    pub created_seq: u64,
    pub entry_count: u32,
    pub file_bytes: u64,
    pub payload_bytes: u64,
    pub raw_bytes: u64,
    pub index_offset: u64,
    pub fanout_offset: u64,
    pub index_blake3: String,
    pub codec_counts: PackCodecCounts,
    pub entries_truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entries: Option<Vec<PackIndexEntry>>,
}

/// Repository storage statistics returned by [`CasStore::stats`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StoreStats {
    pub generation: u64,
    pub snapshot_count: usize,
    pub pack_count: usize,
    pub dict_count: usize,
    pub active_dict_id: Option<u32>,
    pub unique_chunk_count: usize,
    pub logical_bytes: u64,
    pub total_pack_bytes: u64,
    pub total_disk_bytes: u64,
    pub dedup_ratio: f64,
}

/// Embeddable crash-safe FastCDC content-addressed packfile store.
pub struct CasStore {
    pub(crate) root: PathBuf,
    pub(crate) manifest: Manifest,
    pub(crate) loaded_generation: u64,
    pub(crate) loaded_manifest_filename: String,
    pub(crate) loaded_manifest_blake3: String,
    pub(crate) packs: HashMap<u64, PackReader>,
    pub(crate) dicts: HashMap<u32, PreparedDict>,
    /// Canonical chunk owner mapping: `ChunkId -> (pack_id, entry_idx)`.
    /// Lowest `pack_id` always wins deterministically across reads and GC.
    pub(crate) chunk_index: HashMap<ChunkId, (u64, u32)>,
    pub(crate) chunker: FastCdcChunker,
}

impl CasStore {
    /// Initialize a brand-new repository at `root`, fsyncing all created
    /// subdirectories and `root` before swapping the initial `CURRENT`.
    pub fn create(root: &Path, config: StoreConfig) -> Result<Self> {
        config.validate()?;
        fs::create_dir_all(root)?;
        let lock_path = root.join("LOCK");
        let _lock = RepoLock::exclusive(&lock_path)?;

        let current_path = root.join("CURRENT");
        if current_path.exists() {
            return Err(Error::InvalidConfig(format!(
                "repository already exists at {}",
                root.display()
            )));
        }

        Self::init_locked(root, config)
    }

    /// Open an existing repository at `root` under a shared advisory lock.
    pub fn open(root: &Path) -> Result<Self> {
        let lock_path = root.join("LOCK");
        let _lock = RepoLock::shared(&lock_path)?;
        Self::load_unlocked(root)
    }

    /// Open an existing repository if `CURRENT` exists, otherwise create it
    /// atomically under `LOCK_EX` (safe against concurrent `open_or_create` races).
    pub fn open_or_create(root: &Path, config: StoreConfig) -> Result<Self> {
        if root.join("CURRENT").exists() {
            return Self::open(root);
        }
        config.validate()?;
        fs::create_dir_all(root)?;
        let lock_path = root.join("LOCK");
        let _lock = RepoLock::exclusive(&lock_path)?;
        if root.join("CURRENT").exists() {
            return Self::load_unlocked(root);
        }
        Self::init_locked(root, config)
    }

    fn init_locked(root: &Path, config: StoreConfig) -> Result<Self> {
        for sub in ["packs", "dicts", "snapshots", "manifests"] {
            let sub_path = root.join(sub);
            fs::create_dir_all(&sub_path)?;
            sync_dir(&sub_path)?;
        }
        sync_dir(root)?;

        let manifest = Manifest {
            version: FORMAT_VERSION,
            generation: 0,
            chunker: config.chunker,
            compression_level: config.compression_level,
            pack_target_bytes: config.pack_target_bytes,
            next_pack_id: 1,
            next_dict_id: 1,
            active_dict_id: None,
            packs: Vec::new(),
            dictionaries: Vec::new(),
            snapshots: Vec::new(),
        };

        let (mname, manifest_blake3) =
            write_manifest_and_swap_current(root, &manifest, &NoopCrashHook)?;
        let chunker = FastCdcChunker::new(config.chunker)?;

        Ok(Self {
            root: root.to_path_buf(),
            manifest,
            loaded_generation: 0,
            loaded_manifest_filename: mname,
            loaded_manifest_blake3: manifest_blake3,
            packs: HashMap::new(),
            dicts: HashMap::new(),
            chunk_index: HashMap::new(),
            chunker,
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn config(&self) -> StoreConfig {
        StoreConfig {
            chunker: self.manifest.chunker,
            compression_level: self.manifest.compression_level,
            pack_target_bytes: self.manifest.pack_target_bytes,
        }
    }

    pub(crate) fn lock_path(&self) -> PathBuf {
        self.root.join("LOCK")
    }

    fn load_unlocked(root: &Path) -> Result<Self> {
        let ptr = read_current_pointer(root)?;
        let mname = ptr.manifest_filename()?;
        let (manifest, manifest_blake3) = read_manifest_from_pointer(root, &ptr)?;
        let chunker = FastCdcChunker::new(manifest.chunker)?;
        let (packs, dicts, chunk_index) = open_packs_and_dicts(root, &manifest)?;
        Ok(Self {
            root: root.to_path_buf(),
            loaded_generation: manifest.generation,
            loaded_manifest_filename: mname,
            loaded_manifest_blake3: manifest_blake3,
            manifest,
            packs,
            dicts,
            chunk_index,
            chunker,
        })
    }

    /// Mandatory `CURRENT` reload under an already-held `LOCK_SH` or `LOCK_EX`.
    pub(crate) fn reload_if_needed(&mut self) -> Result<()> {
        let ptr = read_current_pointer(&self.root)?;
        if ptr.generation == self.loaded_generation
            && ptr.manifest_blake3 == self.loaded_manifest_blake3
        {
            return Ok(());
        }
        let fresh = Self::load_unlocked(&self.root)?;
        *self = fresh;
        Ok(())
    }

    /// Store an in-memory byte slice as a single-blob snapshot.
    pub fn put_bytes(&mut self, data: &[u8], tags: BTreeMap<String, String>) -> Result<SnapshotId> {
        self.put_bytes_with_hook(data, tags, &NoopCrashHook)
    }

    /// Store an in-memory byte slice with an optional crash-injection hook.
    pub fn put_bytes_with_hook(
        &mut self,
        data: &[u8],
        tags: BTreeMap<String, String>,
        hook: &dyn CrashHook,
    ) -> Result<SnapshotId> {
        let _lock = RepoLock::exclusive(&self.lock_path())?;
        self.reload_if_needed()?;

        let mut next_manifest = self.manifest.clone();
        let mut staging = PackStaging::new(
            &self.root,
            &mut next_manifest,
            &self.chunk_index,
            &self.dicts,
        );

        let mut chunk_ids = Vec::new();
        for c in self.chunker.chunk_iter(data) {
            let slice = &data[c.offset..c.offset + c.length];
            let id = ChunkId::from_bytes(slice);
            staging.ensure_chunk(id, slice, hook)?;
            chunk_ids.push(id);
        }
        let new_packs = staging.finish(hook)?;

        let content_blake3 = bytes_to_hex(blake3::hash(data).as_bytes());
        let now = now_epoch_ms();
        let mut recipe = SnapshotRecipe {
            version: FORMAT_VERSION,
            kind: SnapshotKind::Blob,
            total_bytes: data.len() as u64,
            content_blake3: content_blake3.clone(),
            entries: vec![SnapshotFileEntry {
                rel_path: String::new(),
                size: data.len() as u64,
                mode: 0o644,
                file_blake3: content_blake3,
                chunks: chunk_ids.clone(),
            }],
            created_at_epoch_ms: now,
            tags: tags.clone(),
            merkle_root: None,
        };
        let merkle_root = bytes_to_hex(&compute_snapshot_merkle_root(&recipe)?);
        recipe.merkle_root = Some(merkle_root.clone());
        let snap_id = persist_snapshot_recipe(&self.root, &recipe, hook)?;

        self.commit_snapshot_manifest(
            next_manifest,
            new_packs,
            SnapshotMeta {
                id: snap_id,
                kind: SnapshotKind::Blob,
                total_bytes: data.len() as u64,
                chunk_count: chunk_ids.len(),
                file_count: 1,
                created_at_epoch_ms: now,
                tags,
                merkle_root: Some(merkle_root),
            },
            hook,
        )?;
        Ok(snap_id)
    }

    /// Store multiple byte slices in a single atomic manifest generation (`generation + 1`).
    ///
    /// Acquires `LOCK_EX` once, deduplicates all chunks across the batch into shared
    /// `PackStaging` packs, persists each snapshot recipe durably, and swaps `CURRENT` once.
    pub fn put_bytes_batch<T: AsRef<[u8]>>(
        &mut self,
        items: &[T],
        tags: BTreeMap<String, String>,
    ) -> Result<Vec<SnapshotId>> {
        let _lock = RepoLock::exclusive(&self.lock_path())?;
        self.reload_if_needed()?;

        if items.is_empty() {
            return Ok(Vec::new());
        }

        let mut next_manifest = self.manifest.clone();
        let mut staging = PackStaging::new(
            &self.root,
            &mut next_manifest,
            &self.chunk_index,
            &self.dicts,
        );

        let now = now_epoch_ms();
        let mut prepared: Vec<(SnapshotRecipe, usize, String)> = Vec::with_capacity(items.len());

        for item in items {
            let data = item.as_ref();
            let mut chunk_ids = Vec::new();
            for c in self.chunker.chunk_iter(data) {
                let slice = &data[c.offset..c.offset + c.length];
                let id = ChunkId::from_bytes(slice);
                staging.ensure_chunk(id, slice, &NoopCrashHook)?;
                chunk_ids.push(id);
            }
            let content_blake3 = bytes_to_hex(blake3::hash(data).as_bytes());
            let chunk_count = chunk_ids.len();
            let mut recipe = SnapshotRecipe {
                version: FORMAT_VERSION,
                kind: SnapshotKind::Blob,
                total_bytes: data.len() as u64,
                content_blake3: content_blake3.clone(),
                entries: vec![SnapshotFileEntry {
                    rel_path: String::new(),
                    size: data.len() as u64,
                    mode: 0o644,
                    file_blake3: content_blake3,
                    chunks: chunk_ids,
                }],
                created_at_epoch_ms: now,
                tags: tags.clone(),
                merkle_root: None,
            };
            let merkle_root = bytes_to_hex(&compute_snapshot_merkle_root(&recipe)?);
            recipe.merkle_root = Some(merkle_root.clone());
            prepared.push((recipe, chunk_count, merkle_root));
        }

        let new_packs = staging.finish(&NoopCrashHook)?;

        let mut ids = Vec::with_capacity(prepared.len());
        let mut metas = Vec::with_capacity(prepared.len());
        for (recipe, chunk_count, merkle_root) in prepared {
            let total_bytes = recipe.total_bytes;
            let snap_id = persist_snapshot_recipe(&self.root, &recipe, &NoopCrashHook)?;
            ids.push(snap_id);
            metas.push(SnapshotMeta {
                id: snap_id,
                kind: SnapshotKind::Blob,
                total_bytes,
                chunk_count,
                file_count: 1,
                created_at_epoch_ms: now,
                tags: tags.clone(),
                merkle_root: Some(merkle_root),
            });
        }

        self.commit_snapshots_manifest(next_manifest, new_packs, metas, &NoopCrashHook)?;
        Ok(ids)
    }

    /// Stream a reader through [`StreamChunker`] and commit as a single-blob snapshot.
    pub fn put_reader<R: Read>(
        &mut self,
        mut reader: R,
        tags: BTreeMap<String, String>,
    ) -> Result<SnapshotId> {
        let _lock = RepoLock::exclusive(&self.lock_path())?;
        self.reload_if_needed()?;

        let mut next_manifest = self.manifest.clone();
        let mut staging = PackStaging::new(
            &self.root,
            &mut next_manifest,
            &self.chunk_index,
            &self.dicts,
        );
        let mut stream =
            StreamChunker::with_backend(self.manifest.chunker, self.chunker.backend())?;

        let mut total_bytes = 0u64;
        let mut hasher = blake3::Hasher::new();
        let mut chunk_ids = Vec::new();
        let mut io_buf = vec![0u8; 256 * 1024];
        let mut staging_err: Option<Error> = None;

        loop {
            let n = reader.read(&mut io_buf)?;
            if n == 0 {
                break;
            }
            let slice = &io_buf[..n];
            total_bytes = total_bytes
                .checked_add(n as u64)
                .ok_or_else(|| Error::Corruption("stream size overflow".into()))?;
            hasher.update(slice);
            stream.feed_with(slice, |chunk| {
                if staging_err.is_some() {
                    return;
                }
                let id = ChunkId::from_bytes(chunk);
                if let Err(e) = staging.ensure_chunk(id, chunk, &NoopCrashHook) {
                    staging_err = Some(e);
                } else {
                    chunk_ids.push(id);
                }
            });
            if let Some(e) = staging_err.take() {
                return Err(e);
            }
        }
        stream.finish_with(|chunk| {
            if staging_err.is_some() {
                return;
            }
            let id = ChunkId::from_bytes(chunk);
            if let Err(e) = staging.ensure_chunk(id, chunk, &NoopCrashHook) {
                staging_err = Some(e);
            } else {
                chunk_ids.push(id);
            }
        });
        if let Some(e) = staging_err.take() {
            return Err(e);
        }

        let new_packs = staging.finish(&NoopCrashHook)?;
        let content_blake3 = hasher.finalize().to_hex().to_string();
        let now = now_epoch_ms();
        let mut recipe = SnapshotRecipe {
            version: FORMAT_VERSION,
            kind: SnapshotKind::Blob,
            total_bytes,
            content_blake3: content_blake3.clone(),
            entries: vec![SnapshotFileEntry {
                rel_path: String::new(),
                size: total_bytes,
                mode: 0o644,
                file_blake3: content_blake3,
                chunks: chunk_ids.clone(),
            }],
            created_at_epoch_ms: now,
            tags: tags.clone(),
            merkle_root: None,
        };
        let merkle_root = bytes_to_hex(&compute_snapshot_merkle_root(&recipe)?);
        recipe.merkle_root = Some(merkle_root.clone());
        let snap_id = persist_snapshot_recipe(&self.root, &recipe, &NoopCrashHook)?;

        self.commit_snapshot_manifest(
            next_manifest,
            new_packs,
            SnapshotMeta {
                id: snap_id,
                kind: SnapshotKind::Blob,
                total_bytes,
                chunk_count: chunk_ids.len(),
                file_count: 1,
                created_at_epoch_ms: now,
                tags,
                merkle_root: Some(merkle_root),
            },
            &NoopCrashHook,
        )?;
        Ok(snap_id)
    }

    /// Recursively snapshot a directory tree (rejecting any symlinks for security).
    pub fn put_directory(
        &mut self,
        src_dir: &Path,
        tags: BTreeMap<String, String>,
    ) -> Result<SnapshotId> {
        self.put_directory_with_hook(src_dir, tags, &NoopCrashHook)
    }

    /// Recursively snapshot a directory tree with an optional crash-injection hook.
    pub fn put_directory_with_hook(
        &mut self,
        src_dir: &Path,
        tags: BTreeMap<String, String>,
        hook: &dyn CrashHook,
    ) -> Result<SnapshotId> {
        let root_meta = fs::symlink_metadata(src_dir)?;
        if root_meta.file_type().is_symlink() {
            return Err(Error::PathTraversal(format!(
                "source directory {} is a symlink",
                src_dir.display()
            )));
        }
        if !root_meta.is_dir() {
            return Err(Error::InvalidConfig(format!(
                "source path {} is not a directory",
                src_dir.display()
            )));
        }

        let src_root_fd = open_dir_nofollow(src_dir)?;
        let mut files: Vec<(String, PathBuf, u32)> = Vec::new();
        collect_dir_files(src_dir, "", &mut files)?;
        files.sort_by(|a, b| a.0.cmp(&b.0));

        let _lock = RepoLock::exclusive(&self.lock_path())?;
        self.reload_if_needed()?;

        let mut next_manifest = self.manifest.clone();
        let mut staging = PackStaging::new(
            &self.root,
            &mut next_manifest,
            &self.chunk_index,
            &self.dicts,
        );

        let mut entries = Vec::with_capacity(files.len());
        let mut total_bytes = 0u64;
        let mut total_chunks = 0usize;
        let mut tree_hasher = blake3::Hasher::new();

        for (rel_path, _full_path, _initial_mode) in files {
            validate_rel_path(&rel_path)?;
            // Walk every directory component anchored at `src_root_fd` via
            // `openat(O_DIRECTORY | O_NOFOLLOW)` and open the leaf with
            // `O_NOFOLLOW | O_NONBLOCK` + `fstat` regular-file verification
            // (defends against intermediate-dir swaps and FIFO hangs).
            let parts: Vec<&str> = rel_path.split('/').collect();
            let (mut file, mode) = open_file_under_root_fd(&src_root_fd, &parts)?;
            let mut file_bytes = Vec::new();
            file.read_to_end(&mut file_bytes)?;

            let file_hash = blake3::hash(&file_bytes).to_hex().to_string();
            let mut file_chunks = Vec::new();
            for c in self.chunker.chunk_iter(&file_bytes) {
                let slice = &file_bytes[c.offset..c.offset + c.length];
                let id = ChunkId::from_bytes(slice);
                staging.ensure_chunk(id, slice, hook)?;
                file_chunks.push(id);
            }

            let fsize = file_bytes.len() as u64;
            total_bytes = total_bytes
                .checked_add(fsize)
                .ok_or_else(|| Error::Corruption("directory total size overflow".into()))?;
            total_chunks += file_chunks.len();

            tree_hasher.update(rel_path.as_bytes());
            tree_hasher.update(b"\0");
            tree_hasher.update(&fsize.to_le_bytes());
            tree_hasher.update(&mode.to_le_bytes());
            tree_hasher.update(file_hash.as_bytes());

            entries.push(SnapshotFileEntry {
                rel_path,
                size: fsize,
                mode,
                file_blake3: file_hash,
                chunks: file_chunks,
            });
        }

        let new_packs = staging.finish(hook)?;
        let now = now_epoch_ms();
        let file_count = entries.len();
        let mut recipe = SnapshotRecipe {
            version: FORMAT_VERSION,
            kind: SnapshotKind::Directory,
            total_bytes,
            content_blake3: tree_hasher.finalize().to_hex().to_string(),
            entries,
            created_at_epoch_ms: now,
            tags: tags.clone(),
            merkle_root: None,
        };
        let merkle_root = bytes_to_hex(&compute_snapshot_merkle_root(&recipe)?);
        recipe.merkle_root = Some(merkle_root.clone());
        let snap_id = persist_snapshot_recipe(&self.root, &recipe, hook)?;

        self.commit_snapshot_manifest(
            next_manifest,
            new_packs,
            SnapshotMeta {
                id: snap_id,
                kind: SnapshotKind::Directory,
                total_bytes,
                chunk_count: total_chunks,
                file_count,
                created_at_epoch_ms: now,
                tags,
                merkle_root: Some(merkle_root),
            },
            hook,
        )?;
        Ok(snap_id)
    }

    /// Reconstruct a single-blob snapshot into memory.
    pub fn get_bytes(&mut self, snap_id: &SnapshotId) -> Result<Vec<u8>> {
        let _lock = RepoLock::shared(&self.lock_path())?;
        self.reload_if_needed()?;
        self.read_blob_unlocked(snap_id)
    }

    /// Reconstruct multiple single-blob snapshots under a single shared lock acquisition.
    pub fn get_bytes_batch(&mut self, snap_ids: &[SnapshotId]) -> Result<Vec<Vec<u8>>> {
        let _lock = RepoLock::shared(&self.lock_path())?;
        self.reload_if_needed()?;
        let mut out = Vec::with_capacity(snap_ids.len());
        for snap_id in snap_ids {
            out.push(self.read_blob_unlocked(snap_id)?);
        }
        Ok(out)
    }

    fn read_blob_unlocked(&self, snap_id: &SnapshotId) -> Result<Vec<u8>> {
        if !self.manifest.snapshots.iter().any(|s| &s.id == snap_id) {
            return Err(Error::SnapshotNotFound(snap_id.to_hex()));
        }
        let recipe = load_snapshot_recipe(&self.root, snap_id)?;
        if recipe.kind != SnapshotKind::Blob {
            return Err(Error::InvalidConfig(format!(
                "snapshot {snap_id} is a directory snapshot; use restore_directory"
            )));
        }
        let entry = &recipe.entries[0];
        // Bound initial preallocation to defend against crafted oversized `entry.size` values.
        const MAX_PREALLOC: usize = 64 * 1024 * 1024;
        let cap = usize::try_from(entry.size)
            .unwrap_or(MAX_PREALLOC)
            .min(MAX_PREALLOC);
        let mut out = Vec::with_capacity(cap);
        for cid in &entry.chunks {
            let chunk = self.read_chunk_unlocked(cid)?;
            out.extend_from_slice(&chunk);
        }
        if out.len() as u64 != entry.size {
            return Err(Error::Corruption(format!(
                "snapshot {snap_id} reconstructed length {} != recipe size {}",
                out.len(),
                entry.size
            )));
        }
        let actual_hash = blake3::hash(&out).to_hex().to_string();
        if actual_hash != entry.file_blake3 {
            return Err(Error::Corruption(format!(
                "snapshot {snap_id} reconstructed BLAKE3 mismatch: expected {}, got {actual_hash}",
                entry.file_blake3
            )));
        }
        Ok(out)
    }

    /// Stream a single-blob snapshot directly into `writer` while computing and verifying
    /// its end-to-end length and BLAKE3 digest.
    pub fn read_blob_to_writer<W: Write>(
        &mut self,
        snap_id: &SnapshotId,
        mut writer: W,
    ) -> Result<u64> {
        let _lock = RepoLock::shared(&self.lock_path())?;
        self.reload_if_needed()?;

        if !self.manifest.snapshots.iter().any(|s| &s.id == snap_id) {
            return Err(Error::SnapshotNotFound(snap_id.to_hex()));
        }
        let recipe = load_snapshot_recipe(&self.root, snap_id)?;
        if recipe.kind != SnapshotKind::Blob {
            return Err(Error::InvalidConfig(format!(
                "snapshot {snap_id} is a directory snapshot; use restore_directory"
            )));
        }
        let entry = &recipe.entries[0];
        let mut hasher = blake3::Hasher::new();
        let mut written = 0u64;
        for cid in &entry.chunks {
            let chunk = self.read_chunk_unlocked(cid)?;
            writer.write_all(&chunk)?;
            hasher.update(&chunk);
            written = written
                .checked_add(chunk.len() as u64)
                .ok_or_else(|| Error::Corruption("streamed blob size overflow".into()))?;
        }
        writer.flush()?;

        if written != entry.size {
            return Err(Error::Corruption(format!(
                "snapshot {snap_id} streamed length {written} != recipe size {}",
                entry.size
            )));
        }
        let actual_hash = hasher.finalize().to_hex().to_string();
        if actual_hash != entry.file_blake3 {
            return Err(Error::Corruption(format!(
                "snapshot {snap_id} streamed BLAKE3 mismatch: expected {}, got {actual_hash}",
                entry.file_blake3
            )));
        }
        Ok(written)
    }

    /// Return the verified 64-character lowercase hex BLAKE3 Merkle root for `snap_id`.
    ///
    /// Computes the root on-the-fly for v0.1 recipes that predate `merkle_root`.
    pub fn snapshot_merkle_root(&mut self, snap_id: &SnapshotId) -> Result<String> {
        let _lock = RepoLock::shared(&self.lock_path())?;
        self.reload_if_needed()?;

        if !self.manifest.snapshots.iter().any(|s| &s.id == snap_id) {
            return Err(Error::SnapshotNotFound(snap_id.to_hex()));
        }
        let recipe = load_snapshot_recipe(&self.root, snap_id)?;
        let root = compute_snapshot_merkle_root(&recipe)?;
        Ok(bytes_to_hex(&root))
    }

    /// Build a preimage- and position-bound Merkle inclusion proof for `rel_path` in `snap_id`.
    ///
    /// For blob snapshots, pass `rel_path = ""`.
    pub fn merkle_proof_for_entry(
        &mut self,
        snap_id: &SnapshotId,
        rel_path: &str,
    ) -> Result<MerkleProof> {
        let _lock = RepoLock::shared(&self.lock_path())?;
        self.reload_if_needed()?;

        if !self.manifest.snapshots.iter().any(|s| &s.id == snap_id) {
            return Err(Error::SnapshotNotFound(snap_id.to_hex()));
        }
        let recipe = load_snapshot_recipe(&self.root, snap_id)?;
        let idx = recipe
            .entries
            .iter()
            .position(|e| e.rel_path == rel_path)
            .ok_or_else(|| {
                Error::InvalidConfig(format!(
                    "entry {rel_path:?} not found in snapshot {snap_id}"
                ))
            })?;
        MerkleProof::build(&recipe, idx)
    }

    /// Compute a semantic file- and chunk-level diff between two snapshots of the same kind.
    pub fn diff_snapshots(
        &mut self,
        base_id: &SnapshotId,
        target_id: &SnapshotId,
    ) -> Result<SnapshotDiff> {
        let _lock = RepoLock::shared(&self.lock_path())?;
        self.reload_if_needed()?;

        if !self.manifest.snapshots.iter().any(|s| &s.id == base_id) {
            return Err(Error::SnapshotNotFound(base_id.to_hex()));
        }
        if !self.manifest.snapshots.iter().any(|s| &s.id == target_id) {
            return Err(Error::SnapshotNotFound(target_id.to_hex()));
        }

        let base_recipe = load_snapshot_recipe(&self.root, base_id)?;
        let target_recipe = load_snapshot_recipe(&self.root, target_id)?;
        if base_recipe.kind != target_recipe.kind {
            return Err(Error::InvalidConfig(format!(
                "cannot diff snapshots of different kinds ({:?} vs {:?})",
                base_recipe.kind, target_recipe.kind
            )));
        }

        let base_merkle_root = bytes_to_hex(&compute_snapshot_merkle_root(&base_recipe)?);
        let target_merkle_root = bytes_to_hex(&compute_snapshot_merkle_root(&target_recipe)?);

        let mut base_unique: HashSet<ChunkId> = HashSet::new();
        for e in &base_recipe.entries {
            for &cid in &e.chunks {
                base_unique.insert(cid);
            }
        }
        let mut target_unique: HashSet<ChunkId> = HashSet::new();
        for e in &target_recipe.entries {
            for &cid in &e.chunks {
                target_unique.insert(cid);
            }
        }

        let unique_chunks_base = base_unique.len();
        let unique_chunks_target = target_unique.len();
        let unique_chunks_shared = target_unique.intersection(&base_unique).count();
        let mut unique_chunks_only_in_target = 0usize;
        let mut bytes_to_transfer_incremental = 0u64;
        for cid in target_unique.difference(&base_unique) {
            unique_chunks_only_in_target += 1;
            bytes_to_transfer_incremental =
                bytes_to_transfer_incremental.saturating_add(self.chunk_raw_len_unlocked(cid)?);
        }

        let mut entries = Vec::new();
        let mut files_added = 0usize;
        let mut files_removed = 0usize;
        let mut files_modified = 0usize;
        let mut files_mode_changed = 0usize;
        let mut files_unchanged = 0usize;

        let mut bi = 0usize;
        let mut ti = 0usize;
        while bi < base_recipe.entries.len() || ti < target_recipe.entries.len() {
            match (base_recipe.entries.get(bi), target_recipe.entries.get(ti)) {
                (Some(be), Some(te)) => match be.rel_path.cmp(&te.rel_path) {
                    std::cmp::Ordering::Less => {
                        let old_set: HashSet<ChunkId> = be.chunks.iter().copied().collect();
                        files_removed += 1;
                        entries.push(FileDiffEntry {
                            rel_path: be.rel_path.clone(),
                            kind: FileChangeKind::Removed,
                            old_size: Some(be.size),
                            new_size: None,
                            old_mode: Some(be.mode),
                            new_mode: None,
                            shared_chunks: 0,
                            added_chunks: 0,
                            removed_chunks: old_set.len(),
                            delta_bytes_added: 0,
                            reused_bytes: 0,
                        });
                        bi += 1;
                    }
                    std::cmp::Ordering::Greater => {
                        let new_set: HashSet<ChunkId> = te.chunks.iter().copied().collect();
                        let mut added_bytes = 0u64;
                        for cid in &new_set {
                            added_bytes =
                                added_bytes.saturating_add(self.chunk_raw_len_unlocked(cid)?);
                        }
                        files_added += 1;
                        entries.push(FileDiffEntry {
                            rel_path: te.rel_path.clone(),
                            kind: FileChangeKind::Added,
                            old_size: None,
                            new_size: Some(te.size),
                            old_mode: None,
                            new_mode: Some(te.mode),
                            shared_chunks: 0,
                            added_chunks: new_set.len(),
                            removed_chunks: 0,
                            delta_bytes_added: added_bytes,
                            reused_bytes: 0,
                        });
                        ti += 1;
                    }
                    std::cmp::Ordering::Equal => {
                        if be.file_blake3 == te.file_blake3 && be.size == te.size {
                            if be.mode == te.mode {
                                files_unchanged += 1;
                            } else {
                                let new_set: HashSet<ChunkId> = te.chunks.iter().copied().collect();
                                let mut reused = 0u64;
                                for cid in &new_set {
                                    reused =
                                        reused.saturating_add(self.chunk_raw_len_unlocked(cid)?);
                                }
                                files_mode_changed += 1;
                                entries.push(FileDiffEntry {
                                    rel_path: te.rel_path.clone(),
                                    kind: FileChangeKind::ModeChanged,
                                    old_size: Some(be.size),
                                    new_size: Some(te.size),
                                    old_mode: Some(be.mode),
                                    new_mode: Some(te.mode),
                                    shared_chunks: new_set.len(),
                                    added_chunks: 0,
                                    removed_chunks: 0,
                                    delta_bytes_added: 0,
                                    reused_bytes: reused,
                                });
                            }
                        } else {
                            let old_set: HashSet<ChunkId> = be.chunks.iter().copied().collect();
                            let new_set: HashSet<ChunkId> = te.chunks.iter().copied().collect();
                            let mut shared_chunks = 0usize;
                            let mut added_chunks = 0usize;
                            let mut delta_bytes_added = 0u64;
                            let mut reused_bytes = 0u64;
                            for cid in &new_set {
                                let rlen = self.chunk_raw_len_unlocked(cid)?;
                                if old_set.contains(cid) {
                                    shared_chunks += 1;
                                    reused_bytes = reused_bytes.saturating_add(rlen);
                                } else {
                                    added_chunks += 1;
                                    delta_bytes_added = delta_bytes_added.saturating_add(rlen);
                                }
                            }
                            let removed_chunks = old_set.difference(&new_set).count();
                            files_modified += 1;
                            entries.push(FileDiffEntry {
                                rel_path: te.rel_path.clone(),
                                kind: FileChangeKind::Modified,
                                old_size: Some(be.size),
                                new_size: Some(te.size),
                                old_mode: Some(be.mode),
                                new_mode: Some(te.mode),
                                shared_chunks,
                                added_chunks,
                                removed_chunks,
                                delta_bytes_added,
                                reused_bytes,
                            });
                        }
                        bi += 1;
                        ti += 1;
                    }
                },
                (Some(be), None) => {
                    let old_set: HashSet<ChunkId> = be.chunks.iter().copied().collect();
                    files_removed += 1;
                    entries.push(FileDiffEntry {
                        rel_path: be.rel_path.clone(),
                        kind: FileChangeKind::Removed,
                        old_size: Some(be.size),
                        new_size: None,
                        old_mode: Some(be.mode),
                        new_mode: None,
                        shared_chunks: 0,
                        added_chunks: 0,
                        removed_chunks: old_set.len(),
                        delta_bytes_added: 0,
                        reused_bytes: 0,
                    });
                    bi += 1;
                }
                (None, Some(te)) => {
                    let new_set: HashSet<ChunkId> = te.chunks.iter().copied().collect();
                    let mut added_bytes = 0u64;
                    for cid in &new_set {
                        added_bytes = added_bytes.saturating_add(self.chunk_raw_len_unlocked(cid)?);
                    }
                    files_added += 1;
                    entries.push(FileDiffEntry {
                        rel_path: te.rel_path.clone(),
                        kind: FileChangeKind::Added,
                        old_size: None,
                        new_size: Some(te.size),
                        old_mode: None,
                        new_mode: Some(te.mode),
                        shared_chunks: 0,
                        added_chunks: new_set.len(),
                        removed_chunks: 0,
                        delta_bytes_added: added_bytes,
                        reused_bytes: 0,
                    });
                    ti += 1;
                }
                (None, None) => break,
            }
        }

        Ok(SnapshotDiff {
            base_id: *base_id,
            target_id: *target_id,
            kind: base_recipe.kind,
            base_merkle_root,
            target_merkle_root,
            files_added,
            files_removed,
            files_modified,
            files_mode_changed,
            files_unchanged,
            unique_chunks_base,
            unique_chunks_target,
            unique_chunks_shared,
            unique_chunks_only_in_target,
            bytes_to_transfer_incremental,
            entries,
        })
    }

    /// Restore a directory snapshot into `dest_dir` with strict fd-anchored
    /// (`openat` / `mkdirat` / `O_NOFOLLOW` / `fchmod`) path-traversal and
    /// symlink-escape enforcement.
    pub fn restore_directory(
        &mut self,
        snap_id: &SnapshotId,
        dest_dir: &Path,
    ) -> Result<RestoreStats> {
        let _lock = RepoLock::shared(&self.lock_path())?;
        self.reload_if_needed()?;

        if !self.manifest.snapshots.iter().any(|s| &s.id == snap_id) {
            return Err(Error::SnapshotNotFound(snap_id.to_hex()));
        }
        let recipe = load_snapshot_recipe(&self.root, snap_id)?;
        if recipe.kind != SnapshotKind::Directory {
            return Err(Error::InvalidConfig(format!(
                "snapshot {snap_id} is a blob snapshot; use get_bytes"
            )));
        }

        if !dest_dir.exists() {
            fs::create_dir_all(dest_dir)?;
        }
        // Anchor all subsequent directory/file operations at a verified O_DIRECTORY | O_NOFOLLOW fd.
        let dest_root_fd = open_dir_nofollow(dest_dir)?;

        let mut bytes_restored = 0u64;
        for entry in &recipe.entries {
            validate_rel_path(&entry.rel_path)?;
            let parts: Vec<&str> = entry.rel_path.split('/').collect();
            let leaf = parts[parts.len() - 1];

            // Walk every intermediate directory anchored at `dest_root_fd` via mkdirat + openat(O_NOFOLLOW).
            let mut owned_parent: Option<OwnedFd> = None;
            for dir_part in &parts[..parts.len() - 1] {
                let cur_fd = owned_parent.as_ref().unwrap_or(&dest_root_fd);
                owned_parent = Some(open_subdir_at(cur_fd, dir_part, true)?);
            }
            let parent_fd = owned_parent.as_ref().unwrap_or(&dest_root_fd);

            // Apply safe non-setuid POSIX permissions (0755 or 0644) via openat + fchmod on fd
            // (never path-based chmod after close).
            let safe_mode = if (entry.mode & 0o111) != 0 {
                0o755
            } else {
                0o644
            };
            let mut file = create_file_at_nofollow(parent_fd, leaf, safe_mode)?;

            let mut hasher = blake3::Hasher::new();
            let mut written = 0u64;
            for cid in &entry.chunks {
                let chunk = self.read_chunk_unlocked(cid)?;
                file.write_all(&chunk)?;
                hasher.update(&chunk);
                written += chunk.len() as u64;
            }
            file.flush()?;
            drop(file);

            let actual_hash = hasher.finalize().to_hex().to_string();
            if written != entry.size || actual_hash != entry.file_blake3 {
                unlink_at(parent_fd, leaf);
                return Err(Error::Corruption(format!(
                    "restored file {:?} failed integrity check",
                    entry.rel_path
                )));
            }
            bytes_restored += written;
        }

        Ok(RestoreStats {
            snapshot_id: *snap_id,
            files_restored: recipe.entries.len(),
            bytes_restored,
        })
    }

    /// Train a new Zstd dictionary over stored chunks, persist it atomically,
    /// and activate it in the manifest for subsequent commits.
    pub fn train_dictionary(
        &mut self,
        max_samples: usize,
        dict_size: usize,
    ) -> Result<DictionaryMeta> {
        let _lock = RepoLock::exclusive(&self.lock_path())?;
        self.reload_if_needed()?;

        let mut pack_ids: Vec<u64> = self.packs.keys().copied().collect();
        pack_ids.sort_unstable();

        // Collect unique chunk payloads deterministically up to a bounded cap.
        let sample_cap = max_samples.saturating_mul(4).max(256);
        let mut samples: Vec<Vec<u8>> = Vec::new();
        for pid in pack_ids {
            let reader = &self.packs[&pid];
            for (_, entry) in reader.iter_entries() {
                if samples.len() >= sample_cap {
                    break;
                }
                let plain = reader.read_entry(&entry, &self.dicts)?;
                samples.push(plain);
            }
            if samples.len() >= sample_cap {
                break;
            }
        }

        let trainer = DictionaryTrainer::new(max_samples, dict_size, 0x4449_4354_5341_4d50)?;
        let trained = trainer.train(&samples)?;

        let dict_id = self.manifest.next_dict_id;
        let nonce = generate_nonce()?;
        let filename = dict_filename(dict_id, &nonce);
        atomic_write_file(
            &self.root.join("dicts"),
            &filename,
            "dict",
            &trained.bytes,
            WriteCrashPoints {
                before_rename: Some(CrashPoint::AfterDictFsyncBeforeRename),
                ..Default::default()
            },
            &NoopCrashHook,
        )?;

        let prepared =
            PreparedDict::from_bytes(dict_id, &trained.bytes, self.manifest.compression_level)?;
        let meta = DictionaryMeta {
            id: dict_id,
            filename,
            blake3: trained.blake3,
            size_bytes: trained.bytes.len(),
            sample_count: trained.sample_count,
            created_at_epoch_ms: now_epoch_ms(),
        };

        let mut next_manifest = self.manifest.clone();
        next_manifest.generation = next_manifest
            .generation
            .checked_add(1)
            .ok_or_else(|| Error::Corruption("manifest generation overflow".into()))?;
        next_manifest.next_dict_id = dict_id
            .checked_add(1)
            .ok_or_else(|| Error::InvalidConfig("dictionary id overflow".into()))?;
        next_manifest.active_dict_id = Some(dict_id);
        next_manifest.dictionaries.push(meta.clone());

        let old_mname = self.loaded_manifest_filename.clone();
        let (new_mname, manifest_blake3) =
            write_manifest_and_swap_current(&self.root, &next_manifest, &NoopCrashHook)?;
        prune_superseded_manifest(&self.root, &old_mname, &new_mname);
        self.dicts.insert(dict_id, prepared);
        self.loaded_generation = next_manifest.generation;
        self.loaded_manifest_filename = new_mname;
        self.loaded_manifest_blake3 = manifest_blake3;
        self.manifest = next_manifest;

        Ok(meta)
    }

    /// List live snapshots recorded in the latest manifest.
    pub fn list_snapshots(&mut self) -> Result<Vec<SnapshotMeta>> {
        let _lock = RepoLock::shared(&self.lock_path())?;
        self.reload_if_needed()?;
        Ok(self.manifest.snapshots.clone())
    }

    /// Remove a snapshot reference from the manifest (reclaim space with GC).
    pub fn delete_snapshot(&mut self, snap_id: &SnapshotId) -> Result<()> {
        let _lock = RepoLock::exclusive(&self.lock_path())?;
        self.reload_if_needed()?;

        let pos = self
            .manifest
            .snapshots
            .iter()
            .position(|s| &s.id == snap_id)
            .ok_or_else(|| Error::SnapshotNotFound(snap_id.to_hex()))?;

        let mut next_manifest = self.manifest.clone();
        next_manifest.snapshots.remove(pos);
        next_manifest.generation = next_manifest
            .generation
            .checked_add(1)
            .ok_or_else(|| Error::Corruption("manifest generation overflow".into()))?;

        let old_mname = self.loaded_manifest_filename.clone();
        let (new_mname, manifest_blake3) =
            write_manifest_and_swap_current(&self.root, &next_manifest, &NoopCrashHook)?;
        prune_superseded_manifest(&self.root, &old_mname, &new_mname);
        self.loaded_generation = next_manifest.generation;
        self.loaded_manifest_filename = new_mname;
        self.loaded_manifest_blake3 = manifest_blake3;
        self.manifest = next_manifest;
        Ok(())
    }

    /// Verify repository integrity (`CURRENT`, manifest, dicts, snapshot recipes,
    /// pack indexes, and when `deep == true`, every chunk's CRC32C + BLAKE3).
    pub fn verify(&mut self, deep: bool) -> Result<VerifyReport> {
        let _lock = RepoLock::shared(&self.lock_path())?;
        // Always perform a fresh read from disk during verify so on-disk corruption is caught.
        let fresh = Self::load_unlocked(&self.root)?;
        *self = fresh;

        let mut snapshots_verified = 0usize;
        for smeta in &self.manifest.snapshots {
            let recipe = load_snapshot_recipe(&self.root, &smeta.id)?;
            for entry in &recipe.entries {
                for cid in &entry.chunks {
                    if !self.chunk_index.contains_key(cid) {
                        return Err(Error::Corruption(format!(
                            "snapshot {} references missing chunk {}",
                            smeta.id, cid
                        )));
                    }
                }
            }
            snapshots_verified += 1;
        }

        let mut chunks_deep_verified = 0usize;
        if deep {
            let mut pack_ids: Vec<u64> = self.packs.keys().copied().collect();
            pack_ids.sort_unstable();
            for pid in pack_ids {
                let reader = &self.packs[&pid];
                for (_, entry) in reader.iter_entries() {
                    let _ = reader.read_entry(&entry, &self.dicts)?;
                    chunks_deep_verified += 1;
                }
            }
        }

        Ok(VerifyReport {
            ok: true,
            generation: self.manifest.generation,
            packs_verified: self.packs.len(),
            dicts_verified: self.dicts.len(),
            snapshots_verified,
            chunks_deep_verified,
        })
    }

    /// Run a parallel, non-short-circuiting integrity scrub across the entire repository.
    pub fn scrub(&mut self, config: ScrubConfig) -> Result<ScrubReport> {
        scrub_repository(&self.root, config)
    }

    /// Inspect repository statistics (including total on-disk bytes across all metadata & packs).
    pub fn stats(&mut self) -> Result<StoreStats> {
        let _lock = RepoLock::shared(&self.lock_path())?;
        self.reload_if_needed()?;

        let logical_bytes: u64 = self.manifest.snapshots.iter().map(|s| s.total_bytes).sum();
        let total_pack_bytes: u64 = self.manifest.packs.iter().map(|p| p.file_bytes).sum();
        let total_disk_bytes = compute_total_disk_bytes(&self.root)?;
        let dedup_ratio = if total_disk_bytes == 0 {
            1.0
        } else {
            logical_bytes as f64 / total_disk_bytes as f64
        };

        Ok(StoreStats {
            generation: self.manifest.generation,
            snapshot_count: self.manifest.snapshots.len(),
            pack_count: self.manifest.packs.len(),
            dict_count: self.manifest.dictionaries.len(),
            active_dict_id: self.manifest.active_dict_id,
            unique_chunk_count: self.chunk_index.len(),
            logical_bytes,
            total_pack_bytes,
            total_disk_bytes,
            dedup_ratio,
        })
    }

    /// Return metadata for all active packs.
    pub fn list_packs(&mut self) -> Result<Vec<PackMeta>> {
        let _lock = RepoLock::shared(&self.lock_path())?;
        self.reload_if_needed()?;
        Ok(self.manifest.packs.clone())
    }

    /// Return metadata for all retained dictionaries in the latest manifest.
    pub fn list_dictionaries(&mut self) -> Result<Vec<DictionaryMeta>> {
        let _lock = RepoLock::shared(&self.lock_path())?;
        self.reload_if_needed()?;
        Ok(self.manifest.dictionaries.clone())
    }

    /// Return the currently active dictionary ID, if any.
    pub fn active_dict_id(&mut self) -> Result<Option<u32>> {
        let _lock = RepoLock::shared(&self.lock_path())?;
        self.reload_if_needed()?;
        Ok(self.manifest.active_dict_id)
    }

    /// Return a read-only snapshot of all verified prepared dictionaries in this repository.
    pub fn load_prepared_dictionaries(&mut self) -> Result<HashMap<u32, PreparedDict>> {
        let _lock = RepoLock::shared(&self.lock_path())?;
        self.reload_if_needed()?;
        Ok(self.dicts.clone())
    }

    /// Inspect an active packfile's geometry, codec breakdown, and optional bounded chunk table.
    ///
    /// - `chunk_limit == None`: omit `entries` (`entries: None`, `entries_truncated: false`).
    /// - `chunk_limit == Some(0)`: include all entries (`entries_truncated: false`).
    /// - `chunk_limit == Some(n)`: include at most `n` entries, setting `entries_truncated` if more exist.
    pub fn inspect_pack(
        &mut self,
        pack_id: u64,
        chunk_limit: Option<usize>,
    ) -> Result<PackInspection> {
        let _lock = RepoLock::shared(&self.lock_path())?;
        self.reload_if_needed()?;

        let pmeta = self
            .manifest
            .packs
            .iter()
            .find(|p| p.pack_id == pack_id)
            .ok_or_else(|| Error::InvalidConfig(format!("pack {pack_id} not found")))?
            .clone();
        let reader = self
            .packs
            .get(&pack_id)
            .ok_or_else(|| Error::Corruption(format!("active pack {pack_id} not loaded")))?;

        let mut codec_counts = PackCodecCounts::default();
        let mut entries_vec = match chunk_limit {
            None => None,
            Some(0) => Some(Vec::with_capacity(reader.entry_count() as usize)),
            Some(lim) => Some(Vec::with_capacity(lim.min(reader.entry_count() as usize))),
        };
        let mut entries_truncated = false;

        for (_, entry) in reader.iter_entries() {
            match entry.codec {
                Codec::Raw => codec_counts.raw += 1,
                Codec::Zstd => codec_counts.zstd += 1,
                Codec::ZstdDict => codec_counts.zstd_dict += 1,
            }
            if let Some(ref mut vec) = entries_vec {
                let lim = chunk_limit.unwrap_or(0);
                if lim == 0 || vec.len() < lim {
                    vec.push(entry);
                } else {
                    entries_truncated = true;
                }
            }
        }

        let index_offset = reader.index_offset() as u64;
        let payload_bytes = index_offset.saturating_sub(PACK_HEADER_LEN as u64);

        Ok(PackInspection {
            pack_id: pmeta.pack_id,
            filename: pmeta.filename,
            created_seq: reader.created_seq(),
            entry_count: reader.entry_count(),
            file_bytes: reader.file_bytes() as u64,
            payload_bytes,
            raw_bytes: pmeta.raw_bytes,
            index_offset,
            fanout_offset: reader.fanout_offset() as u64,
            index_blake3: bytes_to_hex(reader.index_blake3()),
            codec_counts,
            entries_truncated,
            entries: entries_vec,
        })
    }

    pub(crate) fn chunk_raw_len_unlocked(&self, id: &ChunkId) -> Result<u64> {
        let &(pack_id, entry_idx) = self
            .chunk_index
            .get(id)
            .ok_or_else(|| Error::ChunkNotFound(id.to_hex()))?;
        let reader = self
            .packs
            .get(&pack_id)
            .ok_or_else(|| Error::Corruption(format!("active pack {pack_id} not loaded")))?;
        let entry = reader.entry_at(entry_idx).ok_or_else(|| {
            Error::Corruption(format!("invalid entry_idx {entry_idx} in pack {pack_id}"))
        })?;
        Ok(entry.raw_len as u64)
    }

    pub(crate) fn read_chunk_unlocked(&self, id: &ChunkId) -> Result<Vec<u8>> {
        let &(pack_id, entry_idx) = self
            .chunk_index
            .get(id)
            .ok_or_else(|| Error::ChunkNotFound(id.to_hex()))?;
        let reader = self
            .packs
            .get(&pack_id)
            .ok_or_else(|| Error::Corruption(format!("active pack {pack_id} not loaded")))?;
        let entry = reader.entry_at(entry_idx).ok_or_else(|| {
            Error::Corruption(format!("invalid entry_idx {entry_idx} in pack {pack_id}"))
        })?;
        if entry.chunk_id != *id {
            return Err(Error::Corruption("chunk index ordinal mismatch".into()));
        }
        reader.read_entry(&entry, &self.dicts)
    }

    pub(crate) fn commit_snapshot_manifest(
        &mut self,
        next_manifest: Manifest,
        new_packs: Vec<(PackMeta, PackReader)>,
        snap_meta: SnapshotMeta,
        hook: &dyn CrashHook,
    ) -> Result<()> {
        self.commit_snapshots_manifest(next_manifest, new_packs, vec![snap_meta], hook)
    }

    fn commit_snapshots_manifest(
        &mut self,
        mut next_manifest: Manifest,
        new_packs: Vec<(PackMeta, PackReader)>,
        snap_metas: Vec<SnapshotMeta>,
        hook: &dyn CrashHook,
    ) -> Result<()> {
        next_manifest.generation = next_manifest
            .generation
            .checked_add(1)
            .ok_or_else(|| Error::Corruption("manifest generation overflow".into()))?;
        for (pmeta, _) in &new_packs {
            next_manifest.packs.push(pmeta.clone());
        }
        for snap_meta in snap_metas {
            if !next_manifest.snapshots.iter().any(|s| s.id == snap_meta.id) {
                next_manifest.snapshots.push(snap_meta);
            }
        }

        let old_mname = self.loaded_manifest_filename.clone();
        let (new_mname, manifest_blake3) =
            write_manifest_and_swap_current(&self.root, &next_manifest, hook)?;
        prune_superseded_manifest(&self.root, &old_mname, &new_mname);

        // Update in-memory state after durable swap.
        for (pmeta, reader) in new_packs {
            let pid = pmeta.pack_id;
            for (idx, entry) in reader.iter_entries() {
                self.chunk_index.entry(entry.chunk_id).or_insert((pid, idx));
            }
            self.packs.insert(pid, reader);
        }
        self.loaded_generation = next_manifest.generation;
        self.loaded_manifest_filename = new_mname;
        self.loaded_manifest_blake3 = manifest_blake3;
        self.manifest = next_manifest;
        Ok(())
    }
}

/// Stages new unique chunks into one or more packfiles (splitting at `pack_target_bytes`).
pub(crate) struct PackStaging<'a> {
    packs_dir: PathBuf,
    manifest: &'a mut Manifest,
    existing_index: &'a HashMap<ChunkId, (u64, u32)>,
    dicts: &'a HashMap<u32, PreparedDict>,
    staged_ids: HashSet<ChunkId>,
    current: Option<PackWriter>,
    finished: Vec<(PackMeta, PackReader)>,
}

impl<'a> PackStaging<'a> {
    pub(crate) fn new(
        root: &Path,
        manifest: &'a mut Manifest,
        existing_index: &'a HashMap<ChunkId, (u64, u32)>,
        dicts: &'a HashMap<u32, PreparedDict>,
    ) -> Self {
        Self {
            packs_dir: root.join("packs"),
            manifest,
            existing_index,
            dicts,
            staged_ids: HashSet::new(),
            current: None,
            finished: Vec::new(),
        }
    }

    pub(crate) fn ensure_chunk(
        &mut self,
        id: ChunkId,
        plaintext: &[u8],
        hook: &dyn CrashHook,
    ) -> Result<()> {
        if self.existing_index.contains_key(&id) || !self.staged_ids.insert(id) {
            return Ok(());
        }
        if self.current.is_none() {
            let pack_id = self.manifest.next_pack_id;
            self.manifest.next_pack_id = pack_id
                .checked_add(1)
                .ok_or_else(|| Error::Corruption("pack_id overflow".into()))?;
            let writer =
                PackWriter::create(&self.packs_dir, pack_id, self.manifest.generation + 1)?;
            self.current = Some(writer);
        }
        let active_dict = self
            .manifest
            .active_dict_id
            .and_then(|did| self.dicts.get(&did));
        let writer = self.current.as_mut().expect("pack writer initialized");
        writer.add_chunk(id, plaintext, self.manifest.compression_level, active_dict)?;

        if writer.payload_bytes() >= self.manifest.pack_target_bytes
            || writer.entry_count() >= DEFAULT_MAX_WRITE_PACK_ENTRIES
        {
            self.seal_current(hook)?;
        }
        Ok(())
    }

    fn seal_current(&mut self, hook: &dyn CrashHook) -> Result<()> {
        if let Some(writer) = self.current.take() {
            if writer.entry_count() == 0 {
                return Ok(());
            }
            let pid = writer.pack_id();
            let nonce = generate_nonce()?;
            let fname = pack_filename(pid, &nonce);
            let summary = writer.finish(&fname, hook)?;
            let reader = PackReader::open(&summary.path)?;
            let meta = PackMeta {
                pack_id: summary.pack_id,
                filename: summary.filename,
                entry_count: summary.entry_count,
                file_bytes: summary.file_bytes,
                raw_bytes: summary.raw_bytes,
                index_blake3: summary.index_blake3,
            };
            self.finished.push((meta, reader));
        }
        Ok(())
    }

    pub(crate) fn finish(mut self, hook: &dyn CrashHook) -> Result<Vec<(PackMeta, PackReader)>> {
        self.seal_current(hook)?;
        Ok(self.finished)
    }
}

pub(crate) fn read_current_pointer(root: &Path) -> Result<CurrentPointer> {
    let raw = read_bounded(&root.join("CURRENT"), MAX_METADATA_SIZE)?;
    let ptr: CurrentPointer = serde_json::from_slice(&raw)
        .map_err(|e| Error::Corruption(format!("malformed CURRENT pointer: {e}")))?;
    ptr.validate()?;
    Ok(ptr)
}

pub(crate) fn read_manifest_from_pointer(
    root: &Path,
    ptr: &CurrentPointer,
) -> Result<(Manifest, String)> {
    let mname = ptr.manifest_filename()?;
    let mpath = root.join("manifests").join(&mname);
    let raw = read_bounded(&mpath, MAX_METADATA_SIZE)?;
    let (payload, digest) =
        decode_envelope(MANIFEST_ENVELOPE_MAGIC, &raw, Some(&ptr.manifest_blake3))?;
    let manifest: Manifest = serde_json::from_slice(&payload)
        .map_err(|e| Error::Corruption(format!("malformed manifest JSON: {e}")))?;
    manifest.validate()?;
    if manifest.generation != ptr.generation {
        return Err(Error::Corruption(format!(
            "manifest generation {} != CURRENT generation {}",
            manifest.generation, ptr.generation
        )));
    }
    Ok((manifest, digest))
}

pub(crate) fn write_manifest_and_swap_current(
    root: &Path,
    manifest: &Manifest,
    hook: &dyn CrashHook,
) -> Result<(String, String)> {
    manifest.validate()?;
    let payload = serde_json::to_vec(manifest)
        .map_err(|e| Error::Serialization(format!("failed to serialize manifest: {e}")))?;
    let manifest_blake3 = bytes_to_hex(blake3::hash(&payload).as_bytes());
    let envelope = encode_envelope(MANIFEST_ENVELOPE_MAGIC, &payload);

    let nonce = generate_nonce()?;
    let mname = manifest_filename(manifest.generation, &nonce);
    atomic_write_file(
        &root.join("manifests"),
        &mname,
        "manifest",
        &envelope,
        WriteCrashPoints {
            before_fsync: Some(CrashPoint::AfterManifestWriteBeforeFsync),
            before_rename: Some(CrashPoint::AfterManifestFsyncBeforeRename),
            before_dir_fsync: None,
        },
        hook,
    )?;

    let ptr = CurrentPointer {
        version: FORMAT_VERSION,
        generation: manifest.generation,
        manifest_nonce: nonce,
        manifest_blake3: manifest_blake3.clone(),
    };
    let ptr_bytes = serde_json::to_vec_pretty(&ptr)
        .map_err(|e| Error::Serialization(format!("failed to serialize CURRENT: {e}")))?;

    atomic_write_file(
        root,
        "CURRENT",
        "current",
        &ptr_bytes,
        WriteCrashPoints {
            before_fsync: None,
            before_rename: Some(CrashPoint::AfterCurrentFsyncBeforeRename),
            before_dir_fsync: Some(CrashPoint::AfterCurrentRenameBeforeDirFsync),
        },
        hook,
    )?;

    Ok((mname, manifest_blake3))
}

/// Persist a verbatim `FCDCSNP1` recipe envelope durably.
///
/// When the target file already exists (for example, on retry after a crash between
/// `rename()` and `sync_dir(snapshots/)`), this verifies the existing envelope against
/// `snap_id` (atomically rewriting if corrupt) and explicitly fsyncs both the file
/// and `snapshots/` directory before returning.
pub(crate) fn persist_snapshot_recipe_raw(
    root: &Path,
    snap_id: &SnapshotId,
    raw_envelope: &[u8],
    hook: &dyn CrashHook,
) -> Result<()> {
    let expected_hex = snap_id.to_hex();
    let _ = decode_envelope(SNAPSHOT_ENVELOPE_MAGIC, raw_envelope, Some(&expected_hex))?;

    let snaps_dir = root.join("snapshots");
    let fname = snapshot_filename(snap_id);
    let final_path = snaps_dir.join(&fname);
    if final_path.exists() {
        let existing_valid = read_bounded(&final_path, MAX_METADATA_SIZE)
            .and_then(|raw| decode_envelope(SNAPSHOT_ENVELOPE_MAGIC, &raw, Some(&expected_hex)))
            .is_ok();
        if existing_valid {
            let f = fs::File::open(&final_path)?;
            f.sync_all()?;
            hook.on_point(CrashPoint::AfterSnapshotRenameBeforeDirFsync)?;
            sync_dir(&snaps_dir)?;
            return Ok(());
        }
    }

    atomic_write_file(
        &snaps_dir,
        &fname,
        "snap",
        raw_envelope,
        WriteCrashPoints {
            before_fsync: None,
            before_rename: Some(CrashPoint::AfterSnapshotFsyncBeforeRename),
            before_dir_fsync: Some(CrashPoint::AfterSnapshotRenameBeforeDirFsync),
        },
        hook,
    )?;
    Ok(())
}

pub(crate) fn persist_snapshot_recipe(
    root: &Path,
    recipe: &SnapshotRecipe,
    hook: &dyn CrashHook,
) -> Result<SnapshotId> {
    recipe.validate()?;
    let payload = serde_json::to_vec(recipe)
        .map_err(|e| Error::Serialization(format!("failed to serialize snapshot recipe: {e}")))?;
    let snap_id = SnapshotId::from_bytes(&payload);
    let envelope = encode_envelope(SNAPSHOT_ENVELOPE_MAGIC, &payload);
    persist_snapshot_recipe_raw(root, &snap_id, &envelope, hook)?;
    Ok(snap_id)
}

pub(crate) fn load_snapshot_recipe(root: &Path, snap_id: &SnapshotId) -> Result<SnapshotRecipe> {
    let path = root.join("snapshots").join(snapshot_filename(snap_id));
    let raw = read_bounded(&path, MAX_METADATA_SIZE)?;
    let (payload, _) = decode_envelope(SNAPSHOT_ENVELOPE_MAGIC, &raw, Some(&snap_id.to_hex()))?;
    let recipe: SnapshotRecipe = serde_json::from_slice(&payload)
        .map_err(|e| Error::Corruption(format!("malformed snapshot recipe: {e}")))?;
    recipe.validate()?;
    Ok(recipe)
}

#[allow(clippy::type_complexity)]
pub(crate) fn open_packs_and_dicts(
    root: &Path,
    manifest: &Manifest,
) -> Result<(
    HashMap<u64, PackReader>,
    HashMap<u32, PreparedDict>,
    HashMap<ChunkId, (u64, u32)>,
)> {
    let mut dicts = HashMap::with_capacity(manifest.dictionaries.len());
    for dmeta in &manifest.dictionaries {
        let path = root.join("dicts").join(&dmeta.filename);
        let raw = read_bounded(&path, MAX_DICT_SIZE)?;
        let prepared = PreparedDict::from_verified_bytes(
            dmeta.id,
            &raw,
            &dmeta.blake3,
            manifest.compression_level,
        )?;
        dicts.insert(dmeta.id, prepared);
    }

    let mut sorted_packs = manifest.packs.clone();
    sorted_packs.sort_by_key(|p| p.pack_id);

    let mut packs = HashMap::with_capacity(sorted_packs.len());
    let mut chunk_index = HashMap::new();
    for pmeta in &sorted_packs {
        let path = root.join("packs").join(&pmeta.filename);
        let reader = PackReader::open(&path)?;
        if reader.pack_id() != pmeta.pack_id {
            return Err(Error::Corruption(format!(
                "pack {} id mismatch: manifest={}, file={}",
                pmeta.filename,
                pmeta.pack_id,
                reader.pack_id()
            )));
        }
        let actual_hex = bytes_to_hex(reader.index_blake3());
        if actual_hex != pmeta.index_blake3 {
            return Err(Error::Corruption(format!(
                "pack {} index_blake3 mismatch vs manifest",
                pmeta.filename
            )));
        }
        // Single canonical owner precedence: lowest pack_id wins!
        for (entry_idx, entry) in reader.iter_entries() {
            chunk_index
                .entry(entry.chunk_id)
                .or_insert((pmeta.pack_id, entry_idx));
        }
        packs.insert(pmeta.pack_id, reader);
    }

    Ok((packs, dicts, chunk_index))
}

fn open_file_under_root_fd(root_fd: &OwnedFd, parts: &[&str]) -> Result<(fs::File, u32)> {
    let mut owned_parent: Option<OwnedFd> = None;
    for dir_part in &parts[..parts.len() - 1] {
        let cur_fd = owned_parent.as_ref().unwrap_or(root_fd);
        owned_parent = Some(open_subdir_at(cur_fd, dir_part, false)?);
    }
    let parent_fd = owned_parent.as_ref().unwrap_or(root_fd);
    open_regular_file_at_nofollow(parent_fd, parts[parts.len() - 1])
}

fn collect_dir_files(
    dir: &Path,
    prefix: &str,
    out: &mut Vec<(String, PathBuf, u32)>,
) -> Result<()> {
    let mut entries: Vec<_> = fs::read_dir(dir)?.collect::<std::io::Result<Vec<_>>>()?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            return Err(Error::PathTraversal(format!(
                "symlink rejected during snapshot ingest: {}",
                path.display()
            )));
        }
        let name = entry.file_name().into_string().map_err(|_| {
            Error::PathTraversal(format!("non-UTF-8 filename rejected: {}", path.display()))
        })?;
        let rel = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };
        if ft.is_dir() {
            collect_dir_files(&path, &rel, out)?;
        } else if ft.is_file() {
            out.push((rel, path, meta.permissions().mode() & 0o777));
        } else {
            return Err(Error::PathTraversal(format!(
                "unsupported special file type rejected: {}",
                path.display()
            )));
        }
    }
    Ok(())
}

pub(crate) fn compute_total_disk_bytes(root: &Path) -> Result<u64> {
    let mut total = 0u64;
    if let Ok(m) = fs::metadata(root.join("CURRENT")) {
        total = total.saturating_add(m.len());
    }
    for sub in ["packs", "dicts", "snapshots", "manifests"] {
        let dir = root.join(sub);
        if let Ok(rd) = fs::read_dir(&dir) {
            for entry in rd.flatten() {
                let name = entry.file_name();
                if name.to_string_lossy().starts_with(".tmp-") {
                    continue;
                }
                if let Ok(m) = entry.metadata() {
                    if m.is_file() {
                        total = total.saturating_add(m.len());
                    }
                }
            }
        }
    }
    Ok(total)
}

pub(crate) fn prune_superseded_manifest(root: &Path, old_name: &str, new_name: &str) {
    if old_name != new_name && !old_name.is_empty() {
        let dir = root.join("manifests");
        if fs::remove_file(dir.join(old_name)).is_ok() {
            let _ = sync_dir(&dir);
        }
    }
}

pub(crate) fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
