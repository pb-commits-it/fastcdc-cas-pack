//! Integrity-checked, self-certifying portable streaming backup/restore bundle
//! format (`FCDCBND1` / `FCDCBTR1`) supporting full and incremental delta exports.
//!
//! Wire layout (little-endian):
//! - Header (`112 B`): `magic="FCDCBND1"`, `version: u16 = 1`, `flags: u16` (`bit 0` = delta),
//!   `base_snapshot_id: [u8; 32]`, `target_snapshot_id: [u8; 32]`, `merkle_root: [u8; 32]`,
//!   `recipe_len: u32`.
//! - Recipe section (`recipe_len` B): verbatim `FCDCSNP1` integrity-checked recipe envelope.
//! - Chunk frames: tag `1u8` + `chunk_id: [u8; 32]` + `raw_len: u32` + `stored_len: u32`
//!   + `codec: u8` (`0=Raw` or `1=Zstd` only) + `flags: u8 = 0` + `reserved: u16 = 0`
//!   + `stored_crc32c: u32` + `payload: [u8; stored_len]`; terminated by sentinel `0u8`.
//! - Trailer (`40 B`): `stream_blake3: [u8; 32]` (BLAKE3 over bytes `0..=sentinel`)
//!   + `magic="FCDCBTR1"`.

use crate::dict::{compress_chunk, decompress_chunk};
use crate::fsync::{read_bounded, CrashHook, NoopCrashHook, RepoLock};
use crate::hash::{bytes_to_hex, ChunkId, SnapshotId};
use crate::manifest::{
    decode_envelope, snapshot_filename, SnapshotMeta, SnapshotRecipe, SNAPSHOT_ENVELOPE_MAGIC,
};
use crate::merkle::compute_snapshot_merkle_root;
use crate::pack::Codec;
use crate::store::{persist_snapshot_recipe_raw, CasStore, PackStaging};
use crate::{Error, Result, MAX_CHUNK_SIZE, MAX_METADATA_SIZE};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::io::{Read, Write};

pub const BUNDLE_HEADER_MAGIC: [u8; 8] = *b"FCDCBND1";
pub const BUNDLE_TRAILER_MAGIC: [u8; 8] = *b"FCDCBTR1";
pub const BUNDLE_FORMAT_VERSION: u16 = 1;
pub const BUNDLE_HEADER_LEN: usize = 112;
pub const BUNDLE_TRAILER_LEN: usize = 40;
pub const BUNDLE_FLAG_DELTA: u16 = 1 << 0;
pub const BUNDLE_FRAME_TAG_CHUNK: u8 = 1;
pub const BUNDLE_FRAME_TAG_END: u8 = 0;

/// Default cumulative raw chunk byte limit for [`CasStore::import_snapshot_stream`] (`4 GiB`).
pub const DEFAULT_MAX_IMPORT_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// Configuration options for [`CasStore::import_snapshot_stream`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportOptions {
    /// Optional pinned `SnapshotId` authenticated against the bundle header before
    /// reading the recipe or any chunk frames.
    pub expected_snapshot_id: Option<SnapshotId>,
    /// Cumulative raw chunk byte cap across all frames read from the bundle.
    ///
    /// Both `None` and `Some(0)` disable the cap (unlimited), matching the CLI
    /// `--max-total-bytes 0` and Python `max_total_bytes=0`/`None` conventions.
    /// Defaults to `Some(DEFAULT_MAX_IMPORT_BYTES)` (4 GiB).
    pub max_total_bytes: Option<u64>,
}

impl Default for ImportOptions {
    fn default() -> Self {
        Self {
            expected_snapshot_id: None,
            max_total_bytes: Some(DEFAULT_MAX_IMPORT_BYTES),
        }
    }
}

/// Statistics returned by [`CasStore::export_snapshot_stream`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportStats {
    pub snapshot_id: SnapshotId,
    pub base_snapshot_id: Option<SnapshotId>,
    pub merkle_root: String,
    pub chunks_exported: usize,
    pub chunks_skipped_from_base: usize,
    pub chunks_reencoded_portable: usize,
    pub stream_bytes: u64,
}

/// Statistics returned by [`CasStore::import_snapshot_stream`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportStats {
    pub snapshot_id: SnapshotId,
    pub merkle_root: String,
    pub chunks_imported: usize,
    pub chunks_reused_existing: usize,
    pub packs_created: usize,
    pub stream_bytes: u64,
}

struct HashingWriter<W> {
    inner: W,
    hasher: blake3::Hasher,
    bytes: u64,
}

impl<W: Write> HashingWriter<W> {
    fn new(inner: W) -> Self {
        Self {
            inner,
            hasher: blake3::Hasher::new(),
            bytes: 0,
        }
    }

    fn write_hashed(&mut self, buf: &[u8]) -> Result<()> {
        self.inner.write_all(buf)?;
        self.hasher.update(buf);
        self.bytes = self
            .bytes
            .checked_add(buf.len() as u64)
            .ok_or_else(|| Error::Corruption("bundle stream byte count overflow".into()))?;
        Ok(())
    }

    fn finish_with_trailer(mut self) -> Result<u64> {
        let digest = self.hasher.finalize();
        let mut trailer = [0u8; BUNDLE_TRAILER_LEN];
        trailer[0..32].copy_from_slice(digest.as_bytes());
        trailer[32..40].copy_from_slice(&BUNDLE_TRAILER_MAGIC);
        self.inner.write_all(&trailer)?;
        self.inner.flush()?;
        self.bytes = self
            .bytes
            .checked_add(BUNDLE_TRAILER_LEN as u64)
            .ok_or_else(|| Error::Corruption("bundle stream byte count overflow".into()))?;
        Ok(self.bytes)
    }
}

struct HashingReader<R> {
    inner: R,
    hasher: blake3::Hasher,
    bytes: u64,
}

impl<R: Read> HashingReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            hasher: blake3::Hasher::new(),
            bytes: 0,
        }
    }

    fn read_exact_hashed(&mut self, buf: &mut [u8], context: &str) -> Result<()> {
        read_exact_or_corrupt(&mut self.inner, buf, context)?;
        self.hasher.update(buf);
        self.bytes = self
            .bytes
            .checked_add(buf.len() as u64)
            .ok_or_else(|| Error::Corruption("bundle stream byte count overflow".into()))?;
        Ok(())
    }

    fn verify_trailer(mut self) -> Result<u64> {
        let expected_digest = *self.hasher.finalize().as_bytes();
        let mut trailer = [0u8; BUNDLE_TRAILER_LEN];
        read_exact_or_corrupt(&mut self.inner, &mut trailer, "bundle trailer")?;
        if trailer[32..40] != BUNDLE_TRAILER_MAGIC {
            return Err(Error::Corruption("invalid bundle trailer magic".into()));
        }
        if trailer[0..32] != expected_digest {
            return Err(Error::Corruption(format!(
                "bundle stream BLAKE3 mismatch: expected {}, got {}",
                bytes_to_hex(&expected_digest),
                bytes_to_hex(&trailer[0..32])
            )));
        }
        self.bytes = self
            .bytes
            .checked_add(BUNDLE_TRAILER_LEN as u64)
            .ok_or_else(|| Error::Corruption("bundle stream byte count overflow".into()))?;
        Ok(self.bytes)
    }
}

fn read_exact_or_corrupt<R: Read>(reader: &mut R, buf: &mut [u8], context: &str) -> Result<()> {
    match reader.read_exact(buf) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Err(Error::Corruption(format!(
            "truncated bundle stream while reading {context}"
        ))),
        Err(e) => Err(Error::Io(e)),
    }
}

impl CasStore {
    /// Export a snapshot as a self-certifying portable streaming bundle (`FCDCBND1`).
    ///
    /// When `base_id` is `Some`, chunks already referenced by `base_id` are omitted to
    /// produce an incremental delta bundle. Any `Codec::ZstdDict` chunk is re-encoded
    /// to portable `Codec::Zstd` / `Codec::Raw` so the bundle imports cleanly into
    /// repositories without the source dictionary.
    pub fn export_snapshot_stream<W: Write>(
        &mut self,
        snap_id: &SnapshotId,
        base_id: Option<&SnapshotId>,
        writer: W,
    ) -> Result<ExportStats> {
        let _lock = RepoLock::shared(&self.lock_path())?;
        self.reload_if_needed()?;

        if !self.manifest.snapshots.iter().any(|s| &s.id == snap_id) {
            return Err(Error::SnapshotNotFound(snap_id.to_hex()));
        }

        let mut base_chunks: HashSet<ChunkId> = HashSet::new();
        if let Some(bid) = base_id {
            if !self.manifest.snapshots.iter().any(|s| &s.id == bid) {
                return Err(Error::SnapshotNotFound(bid.to_hex()));
            }
            let base_recipe = crate::store::load_snapshot_recipe(&self.root, bid)?;
            for entry in &base_recipe.entries {
                for &cid in &entry.chunks {
                    base_chunks.insert(cid);
                }
            }
        }

        // Read verbatim FCDCSNP1 envelope bytes so the destination preserves the exact SnapshotId.
        let recipe_path = self.root.join("snapshots").join(snapshot_filename(snap_id));
        let raw_env = read_bounded(&recipe_path, MAX_METADATA_SIZE)?;
        let (payload, _) =
            decode_envelope(SNAPSHOT_ENVELOPE_MAGIC, &raw_env, Some(&snap_id.to_hex()))?;
        let target_recipe: SnapshotRecipe = serde_json::from_slice(&payload)
            .map_err(|e| Error::Corruption(format!("malformed snapshot recipe: {e}")))?;
        target_recipe.validate()?;

        let merkle_root_bytes = compute_snapshot_merkle_root(&target_recipe)?;
        let merkle_root_hex = bytes_to_hex(&merkle_root_bytes);

        let recipe_len = u32::try_from(raw_env.len())
            .map_err(|_| Error::Corruption("recipe envelope exceeds u32".into()))?;
        let flags: u16 = if base_id.is_some() {
            BUNDLE_FLAG_DELTA
        } else {
            0
        };
        let base_bytes = base_id.map_or([0u8; 32], |id| *id.as_bytes());

        let mut header = [0u8; BUNDLE_HEADER_LEN];
        header[0..8].copy_from_slice(&BUNDLE_HEADER_MAGIC);
        header[8..10].copy_from_slice(&BUNDLE_FORMAT_VERSION.to_le_bytes());
        header[10..12].copy_from_slice(&flags.to_le_bytes());
        header[12..44].copy_from_slice(&base_bytes);
        header[44..76].copy_from_slice(snap_id.as_bytes());
        header[76..108].copy_from_slice(&merkle_root_bytes);
        header[108..112].copy_from_slice(&recipe_len.to_le_bytes());

        let mut hw = HashingWriter::new(writer);
        hw.write_hashed(&header)?;
        hw.write_hashed(&raw_env)?;

        let mut seen: HashSet<ChunkId> = HashSet::new();
        let mut chunks_exported = 0usize;
        let mut chunks_skipped_from_base = 0usize;
        let mut chunks_reencoded_portable = 0usize;

        for entry in &target_recipe.entries {
            for &cid in &entry.chunks {
                if !seen.insert(cid) {
                    continue;
                }
                if base_chunks.contains(&cid) {
                    chunks_skipped_from_base += 1;
                    continue;
                }
                let &(pack_id, entry_idx) = self
                    .chunk_index
                    .get(&cid)
                    .ok_or_else(|| Error::ChunkNotFound(cid.to_hex()))?;
                let reader = self.packs.get(&pack_id).ok_or_else(|| {
                    Error::Corruption(format!("active pack {pack_id} not loaded"))
                })?;
                let pentry = reader.entry_at(entry_idx).ok_or_else(|| {
                    Error::Corruption(format!("invalid entry_idx {entry_idx} in pack {pack_id}"))
                })?;
                if pentry.chunk_id != cid {
                    return Err(Error::Corruption("chunk index ordinal mismatch".into()));
                }

                let (portable_bytes, portable_codec, portable_crc): (Vec<u8>, Codec, u32) =
                    if pentry.codec == Codec::ZstdDict {
                        let plain = reader.read_entry(&pentry, &self.dicts)?;
                        let (enc, codec, _) =
                            compress_chunk(&plain, self.manifest.compression_level, None)?;
                        let crc = crc32c::crc32c(&enc);
                        chunks_reencoded_portable += 1;
                        (enc, codec, crc)
                    } else {
                        let stored = reader.stored_slice(&pentry)?;
                        (stored.to_vec(), pentry.codec, pentry.stored_crc32c)
                    };

                let stored_len = u32::try_from(portable_bytes.len())
                    .map_err(|_| Error::Corruption("portable chunk exceeds u32".into()))?;
                let mut frame_hdr = [0u8; 49];
                frame_hdr[0] = BUNDLE_FRAME_TAG_CHUNK;
                frame_hdr[1..33].copy_from_slice(cid.as_bytes());
                frame_hdr[33..37].copy_from_slice(&pentry.raw_len.to_le_bytes());
                frame_hdr[37..41].copy_from_slice(&stored_len.to_le_bytes());
                frame_hdr[41] = portable_codec as u8;
                // flags (42) = 0, reserved (43..45) = 0
                frame_hdr[45..49].copy_from_slice(&portable_crc.to_le_bytes());

                hw.write_hashed(&frame_hdr)?;
                hw.write_hashed(&portable_bytes)?;
                chunks_exported += 1;
            }
        }

        hw.write_hashed(&[BUNDLE_FRAME_TAG_END])?;
        let stream_bytes = hw.finish_with_trailer()?;

        Ok(ExportStats {
            snapshot_id: *snap_id,
            base_snapshot_id: base_id.copied(),
            merkle_root: merkle_root_hex,
            chunks_exported,
            chunks_skipped_from_base,
            chunks_reencoded_portable,
            stream_bytes,
        })
    }

    /// Import a full or incremental delta bundle stream into this repository.
    ///
    /// Note: acquires the exclusive repository lock (`LOCK_EX`) for the duration
    /// of the stream. When importing from a slow or untrusted network source, spool
    /// the bundle to a bounded local temporary file before calling this method.
    pub fn import_snapshot_stream<R: Read>(
        &mut self,
        reader: R,
        opts: ImportOptions,
    ) -> Result<ImportStats> {
        self.import_snapshot_stream_with_hook(reader, opts, &NoopCrashHook)
    }

    /// Import a bundle stream with an explicit deterministic crash-injection hook.
    pub fn import_snapshot_stream_with_hook<R: Read>(
        &mut self,
        reader: R,
        opts: ImportOptions,
        hook: &dyn CrashHook,
    ) -> Result<ImportStats> {
        let _lock = RepoLock::exclusive(&self.lock_path())?;
        self.reload_if_needed()?;

        // Normalize `Some(0)` and `None` both to unlimited for cross-surface consistency.
        let effective_limit = opts.max_total_bytes.filter(|&b| b > 0);

        let mut hr = HashingReader::new(reader);

        // 1. Parse and validate 112-byte header.
        let mut hdr = [0u8; BUNDLE_HEADER_LEN];
        hr.read_exact_hashed(&mut hdr, "bundle header")?;
        if hdr[0..8] != BUNDLE_HEADER_MAGIC {
            return Err(Error::Corruption("invalid bundle header magic".into()));
        }
        let version = u16::from_le_bytes(hdr[8..10].try_into().unwrap());
        if version != BUNDLE_FORMAT_VERSION {
            return Err(Error::Corruption(format!(
                "unsupported bundle format version {version}"
            )));
        }
        let flags = u16::from_le_bytes(hdr[10..12].try_into().unwrap());
        if (flags & !BUNDLE_FLAG_DELTA) != 0 {
            return Err(Error::Corruption(format!(
                "unknown bundle header flags 0x{flags:04x}"
            )));
        }
        let mut base_raw = [0u8; 32];
        base_raw.copy_from_slice(&hdr[12..44]);
        if (flags & BUNDLE_FLAG_DELTA) == 0 && base_raw != [0u8; 32] {
            return Err(Error::Corruption(
                "full bundle header must have zero base_snapshot_id".into(),
            ));
        }

        let mut target_raw = [0u8; 32];
        target_raw.copy_from_slice(&hdr[44..76]);
        let target_id = SnapshotId::from_raw(target_raw);

        // Fail closed immediately on pinned SnapshotId mismatch before allocating recipe/frames.
        if let Some(expected_id) = opts.expected_snapshot_id {
            if target_id != expected_id {
                return Err(Error::Corruption(format!(
                    "bundle target_snapshot_id {target_id} != expected_snapshot_id {expected_id}"
                )));
            }
        }

        let mut hdr_merkle_root = [0u8; 32];
        hdr_merkle_root.copy_from_slice(&hdr[76..108]);
        let recipe_len = u32::from_le_bytes(hdr[108..112].try_into().unwrap()) as usize;
        if recipe_len == 0 || recipe_len > MAX_METADATA_SIZE {
            return Err(Error::Corruption(format!(
                "bundle recipe_len {recipe_len} out of bounds (1..={MAX_METADATA_SIZE})"
            )));
        }

        // 2. Read, authenticate, and validate verbatim FCDCSNP1 recipe envelope.
        let mut raw_env = vec![0u8; recipe_len];
        hr.read_exact_hashed(&mut raw_env, "bundle recipe envelope")?;
        let (recipe_payload, _) =
            decode_envelope(SNAPSHOT_ENVELOPE_MAGIC, &raw_env, Some(&target_id.to_hex()))?;
        let recipe: SnapshotRecipe = serde_json::from_slice(&recipe_payload)
            .map_err(|e| Error::Corruption(format!("malformed bundle snapshot recipe: {e}")))?;
        recipe.validate()?;

        let computed_merkle = compute_snapshot_merkle_root(&recipe)?;
        if computed_merkle != hdr_merkle_root {
            return Err(Error::Corruption(format!(
                "bundle merkle_root mismatch: header={}, computed={}",
                bytes_to_hex(&hdr_merkle_root),
                bytes_to_hex(&computed_merkle)
            )));
        }
        let merkle_root_hex = bytes_to_hex(&computed_merkle);

        // 3. Compute exact recipe chunk sets before reading any chunk frames.
        let mut recipe_unique_chunks: HashSet<ChunkId> = HashSet::new();
        let mut total_recipe_chunk_refs = 0usize;
        for entry in &recipe.entries {
            total_recipe_chunk_refs += entry.chunks.len();
            for &cid in &entry.chunks {
                recipe_unique_chunks.insert(cid);
            }
        }
        for &cid in &recipe_unique_chunks {
            if let Some(&(pack_id, entry_idx)) = self.chunk_index.get(&cid) {
                let reader = self.packs.get(&pack_id).ok_or_else(|| {
                    Error::Corruption(format!(
                        "import aborted: indexed chunk {cid} references non-active pack {pack_id}"
                    ))
                })?;
                let entry = reader.entry_at(entry_idx).ok_or_else(|| {
                    Error::Corruption(format!(
                        "import aborted: indexed chunk {cid} missing entry {entry_idx} in pack {pack_id}"
                    ))
                })?;
                if entry.codec == Codec::ZstdDict && !self.dicts.contains_key(&entry.dict_id) {
                    return Err(Error::Corruption(format!(
                        "import aborted: existing chunk {cid} in pack {pack_id} requires missing dictionary {}",
                        entry.dict_id
                    )));
                }
            }
        }
        let mut remaining: HashSet<ChunkId> = recipe_unique_chunks
            .iter()
            .copied()
            .filter(|cid| !self.chunk_index.contains_key(cid))
            .collect();
        let mut seen: HashSet<ChunkId> = HashSet::with_capacity(recipe_unique_chunks.len());

        let mut next_manifest = self.manifest.clone();
        let mut staging = PackStaging::new(
            &self.root,
            &mut next_manifest,
            &self.chunk_index,
            &self.dicts,
        );

        // 4. Stream and integrity-verify every chunk frame.
        let mut bytes_read_total = 0u64;
        let mut chunks_imported = 0usize;
        let mut chunks_reused_existing = 0usize;

        loop {
            let mut tag = [0u8; 1];
            hr.read_exact_hashed(&mut tag, "bundle frame tag")?;
            match tag[0] {
                BUNDLE_FRAME_TAG_END => break,
                BUNDLE_FRAME_TAG_CHUNK => {
                    let mut fhdr = [0u8; 48];
                    hr.read_exact_hashed(&mut fhdr, "bundle chunk frame header")?;

                    let mut cid_raw = [0u8; 32];
                    cid_raw.copy_from_slice(&fhdr[0..32]);
                    let chunk_id = ChunkId::from_raw(cid_raw);

                    let raw_len = u32::from_le_bytes(fhdr[32..36].try_into().unwrap());
                    let stored_len = u32::from_le_bytes(fhdr[36..40].try_into().unwrap());
                    let codec_byte = fhdr[40];
                    let frame_flags = fhdr[41];
                    let frame_reserved = u16::from_le_bytes(fhdr[42..44].try_into().unwrap());
                    let stored_crc32c = u32::from_le_bytes(fhdr[44..48].try_into().unwrap());

                    if frame_flags != 0 || frame_reserved != 0 {
                        return Err(Error::Corruption(
                            "non-zero flags or reserved field in bundle chunk frame".into(),
                        ));
                    }
                    let codec = match codec_byte {
                        0 => Codec::Raw,
                        1 => Codec::Zstd,
                        _ => {
                            return Err(Error::Corruption(format!(
                                "non-portable or unknown bundle chunk codec tag {codec_byte}"
                            )));
                        }
                    };
                    if (raw_len as usize) > MAX_CHUNK_SIZE || stored_len > raw_len {
                        return Err(Error::Corruption(format!(
                            "invalid bundle chunk lengths: stored={stored_len}, raw={raw_len}"
                        )));
                    }
                    if !recipe_unique_chunks.contains(&chunk_id) {
                        return Err(Error::Corruption(format!(
                            "bundle contains unreferenced chunk {chunk_id}"
                        )));
                    }
                    if !seen.insert(chunk_id) {
                        return Err(Error::Corruption(format!(
                            "bundle contains duplicate chunk frame {chunk_id}"
                        )));
                    }

                    bytes_read_total = bytes_read_total
                        .checked_add(raw_len as u64)
                        .ok_or_else(|| Error::Corruption("bundle raw byte sum overflow".into()))?;
                    if let Some(limit) = effective_limit {
                        if bytes_read_total > limit {
                            return Err(Error::InvalidConfig(format!(
                                "bundle cumulative raw bytes {bytes_read_total} exceeds max_total_bytes {limit}"
                            )));
                        }
                    }

                    let mut payload = vec![0u8; stored_len as usize];
                    hr.read_exact_hashed(&mut payload, "bundle chunk payload")?;

                    let actual_crc = crc32c::crc32c(&payload);
                    if actual_crc != stored_crc32c {
                        return Err(Error::Corruption(format!(
                            "bundle chunk {chunk_id} CRC32C mismatch: expected 0x{stored_crc32c:08x}, got 0x{actual_crc:08x}"
                        )));
                    }
                    let plain = decompress_chunk(&payload, raw_len as usize, codec, None)?;
                    let actual_id = ChunkId::from_bytes(&plain);
                    if actual_id != chunk_id {
                        return Err(Error::Corruption(format!(
                            "bundle chunk BLAKE3 mismatch: expected {chunk_id}, got {actual_id}"
                        )));
                    }

                    if remaining.remove(&chunk_id) {
                        staging.ensure_chunk(chunk_id, &plain, hook)?;
                        chunks_imported += 1;
                    } else {
                        chunks_reused_existing += 1;
                    }
                }
                other => {
                    return Err(Error::Corruption(format!(
                        "unknown bundle frame tag 0x{other:02x}"
                    )));
                }
            }
        }

        // 5. Verify FCDCBTR1 trailer & stream_blake3 AND full chunk coverage BEFORE sealing!
        let stream_bytes = hr.verify_trailer()?;
        if let Some(missing) = remaining.iter().next() {
            return Err(Error::ChunkNotFound(format!(
                "missing {} required chunk(s) (e.g. {missing}); delta base snapshot may be absent",
                remaining.len()
            )));
        }

        let new_packs = staging.finish(hook)?;
        let packs_created = new_packs.len();

        // 6. Persist verbatim raw FCDCSNP1 envelope (never re-serializing JSON!) and commit.
        persist_snapshot_recipe_raw(&self.root, &target_id, &raw_env, hook)?;

        let already_committed = self.manifest.snapshots.iter().any(|s| s.id == target_id);
        if !already_committed || !new_packs.is_empty() {
            let snap_meta = SnapshotMeta {
                id: target_id,
                kind: recipe.kind,
                total_bytes: recipe.total_bytes,
                chunk_count: total_recipe_chunk_refs,
                file_count: recipe.entries.len(),
                created_at_epoch_ms: recipe.created_at_epoch_ms,
                tags: recipe.tags,
                merkle_root: Some(merkle_root_hex.clone()),
            };
            self.commit_snapshot_manifest(next_manifest, new_packs, snap_meta, hook)?;
        }

        Ok(ImportStats {
            snapshot_id: target_id,
            merkle_root: merkle_root_hex,
            chunks_imported,
            chunks_reused_existing,
            packs_created,
            stream_bytes,
        })
    }
}
