//! Mmap-friendly index-at-tail content-addressed packfiles (`.pack`).
//!
//! Binary layout (all integers little-endian):
//! - Header (32 B): `magic="FCDCPCK1"`, `version: u16 = 1`, `flags: u16 = 0`,
//!   `reserved: u32 = 0`, `pack_id: u64`, `created_seq: u64`.
//! - Payload Section: contiguous raw/compressed chunks + `0..7` zero alignment
//!   padding bytes so `index_offset % 8 == 0`.
//! - Sorted Tail Index (`entry_count * 64` B): 64-byte cache-line entries sorted
//!   strictly ascending by `chunk_id`.
//! - Fanout Table (`1024` B): 256 `u32` prefix counts where `fanout[b]` is the
//!   number of entries with `chunk_id[0] <= b`.
//! - Footer (`72` B): `index_offset: u64`, `entry_count: u32`, `reserved: u32`,
//!   `fanout_offset: u64`, `pack_id: u64`, `index_blake3: [u8; 32]`,
//!   `magic="FCDCFTR1"`.

use crate::dict::{compress_chunk, decompress_chunk, DictLookup, PreparedDict};
use crate::fsync::{create_unique_temp, sync_dir, CrashHook, CrashPoint};
use crate::hash::ChunkId;
use crate::{Error, Result, MAX_CHUNK_SIZE};
use memmap2::Mmap;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

pub const PACK_HEADER_MAGIC: [u8; 8] = *b"FCDCPCK1";
pub const PACK_FOOTER_MAGIC: [u8; 8] = *b"FCDCFTR1";
pub const PACK_FORMAT_VERSION: u16 = 1;
pub const PACK_HEADER_LEN: usize = 32;
pub const PACK_ENTRY_LEN: usize = 64;
pub const PACK_FANOUT_LEN: usize = 256 * 4;
pub const PACK_FOOTER_LEN: usize = 72;
pub const MIN_PACK_LEN: usize = PACK_HEADER_LEN + PACK_FANOUT_LEN + PACK_FOOTER_LEN;

/// Default maximum number of chunk entries written into a single packfile before
/// writers (`PackStaging`, GC, repack) symmetrically rotate to a new packfile.
///
/// Repository readers (`PackReader::open`) intentionally impose no hard entry cap
/// so all legal v0.1 packfiles remain readable without migration.
pub const DEFAULT_MAX_WRITE_PACK_ENTRIES: usize = 1_000_000;

/// Detailed failure category returned when verifying a single packfile chunk entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChunkVerifyFailure {
    StoredCrc(String),
    MissingDictionary(String),
    Decompress(String),
    Blake3Mismatch(String),
}

/// Payload compression codec stored in each packfile index entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum Codec {
    Raw = 0,
    Zstd = 1,
    ZstdDict = 2,
}

impl Codec {
    pub fn from_u8(v: u8) -> Result<Self> {
        match v {
            0 => Ok(Self::Raw),
            1 => Ok(Self::Zstd),
            2 => Ok(Self::ZstdDict),
            _ => Err(Error::Corruption(format!("unknown chunk codec tag {v}"))),
        }
    }
}

/// Decoded 64-byte packfile tail index entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackIndexEntry {
    pub chunk_id: ChunkId,
    pub offset: u64,
    pub stored_len: u32,
    pub raw_len: u32,
    pub dict_id: u32,
    pub codec: Codec,
    pub flags: u8,
    pub stored_crc32c: u32,
}

impl PackIndexEntry {
    fn encode(&self) -> [u8; PACK_ENTRY_LEN] {
        let mut buf = [0u8; PACK_ENTRY_LEN];
        buf[0..32].copy_from_slice(self.chunk_id.as_bytes());
        buf[32..40].copy_from_slice(&self.offset.to_le_bytes());
        buf[40..44].copy_from_slice(&self.stored_len.to_le_bytes());
        buf[44..48].copy_from_slice(&self.raw_len.to_le_bytes());
        buf[48..52].copy_from_slice(&self.dict_id.to_le_bytes());
        buf[52] = self.codec as u8;
        buf[53] = self.flags;
        // bytes 54..56 reserved = 0
        buf[56..60].copy_from_slice(&self.stored_crc32c.to_le_bytes());
        // bytes 60..64 pad = 0
        buf
    }

    #[inline]
    fn decode(buf: &[u8]) -> Result<Self> {
        debug_assert_eq!(buf.len(), PACK_ENTRY_LEN);
        let mut raw_id = [0u8; 32];
        raw_id.copy_from_slice(&buf[0..32]);
        let offset = u64::from_le_bytes(buf[32..40].try_into().unwrap());
        let stored_len = u32::from_le_bytes(buf[40..44].try_into().unwrap());
        let raw_len = u32::from_le_bytes(buf[44..48].try_into().unwrap());
        let dict_id = u32::from_le_bytes(buf[48..52].try_into().unwrap());
        let codec = Codec::from_u8(buf[52])?;
        let flags = buf[53];
        let reserved = u16::from_le_bytes(buf[54..56].try_into().unwrap());
        let stored_crc32c = u32::from_le_bytes(buf[56..60].try_into().unwrap());
        let pad = u32::from_le_bytes(buf[60..64].try_into().unwrap());
        if reserved != 0 || pad != 0 {
            return Err(Error::Corruption(
                "non-zero reserved/padding field in pack index entry".into(),
            ));
        }
        Ok(Self {
            chunk_id: ChunkId::from_raw(raw_id),
            offset,
            stored_len,
            raw_len,
            dict_id,
            codec,
            flags,
            stored_crc32c,
        })
    }
}

/// Summary returned when [`PackWriter::finish`] seals and fsyncs a packfile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackSummary {
    pub pack_id: u64,
    pub filename: String,
    pub path: PathBuf,
    pub entry_count: u32,
    pub file_bytes: u64,
    pub payload_bytes: u64,
    pub raw_bytes: u64,
    pub index_offset: u64,
    pub index_blake3: String,
}

/// Streaming writer that seals immutable index-at-tail packfiles atomically.
pub struct PackWriter {
    dir: PathBuf,
    tmp_path: PathBuf,
    writer: Option<BufWriter<File>>,
    pack_id: u64,
    header_bytes: [u8; PACK_HEADER_LEN],
    cursor: u64,
    raw_bytes: u64,
    entries: Vec<PackIndexEntry>,
    seen: HashSet<ChunkId>,
    finished: bool,
}

impl PackWriter {
    /// Create a new packfile temp buffer inside `dir`.
    pub fn create(dir: &Path, pack_id: u64, created_seq: u64) -> Result<Self> {
        let (file, tmp_path) = create_unique_temp(dir, "pack")?;
        let mut header = [0u8; PACK_HEADER_LEN];
        header[0..8].copy_from_slice(&PACK_HEADER_MAGIC);
        header[8..10].copy_from_slice(&PACK_FORMAT_VERSION.to_le_bytes());
        // flags (10..12) = 0, reserved (12..16) = 0
        header[16..24].copy_from_slice(&pack_id.to_le_bytes());
        header[24..32].copy_from_slice(&created_seq.to_le_bytes());

        let mut writer = BufWriter::with_capacity(256 * 1024, file);
        writer.write_all(&header)?;

        Ok(Self {
            dir: dir.to_path_buf(),
            tmp_path,
            writer: Some(writer),
            pack_id,
            header_bytes: header,
            cursor: PACK_HEADER_LEN as u64,
            raw_bytes: 0,
            entries: Vec::new(),
            seen: HashSet::new(),
            finished: false,
        })
    }

    pub fn pack_id(&self) -> u64 {
        self.pack_id
    }

    pub fn entry_count(&self) -> usize {
        self.entries.len()
    }

    pub fn payload_bytes(&self) -> u64 {
        self.cursor.saturating_sub(PACK_HEADER_LEN as u64)
    }

    /// Compress and append a plaintext chunk if not already present in this pack.
    ///
    /// Returns `Ok(true)` if newly added, `Ok(false)` if deduplicated within this pack.
    pub fn add_chunk(
        &mut self,
        chunk_id: ChunkId,
        plaintext: &[u8],
        compression_level: i32,
        dict: Option<&PreparedDict>,
    ) -> Result<bool> {
        if plaintext.len() > MAX_CHUNK_SIZE {
            return Err(Error::InvalidConfig(format!(
                "chunk size {} exceeds MAX_CHUNK_SIZE ({MAX_CHUNK_SIZE})",
                plaintext.len()
            )));
        }
        if !self.seen.insert(chunk_id) {
            return Ok(false);
        }
        let (stored, codec, dict_id) = compress_chunk(plaintext, compression_level, dict)?;
        let crc = crc32c::crc32c(&stored);
        let offset = self.cursor;
        let stored_len = u32::try_from(stored.len())
            .map_err(|_| Error::InvalidConfig("stored chunk length exceeds u32".into()))?;
        let raw_len = u32::try_from(plaintext.len())
            .map_err(|_| Error::InvalidConfig("raw chunk length exceeds u32".into()))?;

        let w = self.writer.as_mut().expect("writer active before finish");
        w.write_all(&stored)?;
        self.cursor = self
            .cursor
            .checked_add(stored.len() as u64)
            .ok_or_else(|| Error::Corruption("packfile offset overflow".into()))?;
        self.raw_bytes = self.raw_bytes.saturating_add(plaintext.len() as u64);

        self.entries.push(PackIndexEntry {
            chunk_id,
            offset,
            stored_len,
            raw_len,
            dict_id,
            codec,
            flags: 0,
            stored_crc32c: crc,
        });
        Ok(true)
    }

    /// Copy an already-encoded chunk verbatim (used by GC compaction), verifying
    /// `stored_crc32c` before writing.
    pub fn add_precompressed_chunk(
        &mut self,
        meta: PackIndexEntry,
        stored_bytes: &[u8],
    ) -> Result<bool> {
        if stored_bytes.len() != meta.stored_len as usize {
            return Err(Error::Corruption(format!(
                "precompressed chunk len {} != metadata stored_len {}",
                stored_bytes.len(),
                meta.stored_len
            )));
        }
        if (meta.raw_len as usize) > MAX_CHUNK_SIZE || meta.stored_len > meta.raw_len {
            return Err(Error::Corruption(
                "invalid precompressed chunk size bounds".into(),
            ));
        }
        let actual_crc = crc32c::crc32c(stored_bytes);
        if actual_crc != meta.stored_crc32c {
            return Err(Error::Corruption(format!(
                "chunk {} stored CRC32C mismatch during compaction: expected 0x{:08x}, got 0x{:08x}",
                meta.chunk_id, meta.stored_crc32c, actual_crc
            )));
        }
        if !self.seen.insert(meta.chunk_id) {
            return Ok(false);
        }

        let offset = self.cursor;
        let w = self.writer.as_mut().expect("writer active before finish");
        w.write_all(stored_bytes)?;
        self.cursor = self
            .cursor
            .checked_add(stored_bytes.len() as u64)
            .ok_or_else(|| Error::Corruption("packfile offset overflow".into()))?;
        self.raw_bytes = self.raw_bytes.saturating_add(meta.raw_len as u64);

        self.entries.push(PackIndexEntry {
            chunk_id: meta.chunk_id,
            offset,
            stored_len: meta.stored_len,
            raw_len: meta.raw_len,
            dict_id: meta.dict_id,
            codec: meta.codec,
            flags: meta.flags,
            stored_crc32c: meta.stored_crc32c,
        });
        Ok(true)
    }

    /// Sort the tail index, write fanout + BLAKE3 footer, `fsync` file, atomically
    /// rename to `dir/final_name`, and `fsync` parent directory.
    pub fn finish(mut self, final_name: &str, hook: &dyn CrashHook) -> Result<PackSummary> {
        let entry_count = u32::try_from(self.entries.len())
            .map_err(|_| Error::InvalidConfig("pack entry_count exceeds u32::MAX".into()))?;
        let payload_bytes = self.payload_bytes();

        // 0..7 zero alignment padding so index_offset % 8 == 0.
        let pad_len = ((8 - (self.cursor % 8)) % 8) as usize;
        let index_offset = self
            .cursor
            .checked_add(pad_len as u64)
            .ok_or_else(|| Error::Corruption("packfile index_offset overflow".into()))?;

        self.entries.sort_unstable_by_key(|e| e.chunk_id);

        // Build encoded sorted index + 256-entry fanout table.
        let mut index_bytes = Vec::with_capacity(self.entries.len() * PACK_ENTRY_LEN);
        let mut bucket_counts = [0u32; 256];
        for e in &self.entries {
            index_bytes.extend_from_slice(&e.encode());
            bucket_counts[e.chunk_id.as_bytes()[0] as usize] += 1;
        }
        let mut fanout_bytes = [0u8; PACK_FANOUT_LEN];
        let mut running = 0u32;
        for (i, &c) in bucket_counts.iter().enumerate() {
            running += c;
            fanout_bytes[i * 4..i * 4 + 4].copy_from_slice(&running.to_le_bytes());
        }

        let fanout_offset = index_offset
            .checked_add(index_bytes.len() as u64)
            .ok_or_else(|| Error::Corruption("packfile fanout_offset overflow".into()))?;

        let mut footer = [0u8; PACK_FOOTER_LEN];
        footer[0..8].copy_from_slice(&index_offset.to_le_bytes());
        footer[8..12].copy_from_slice(&entry_count.to_le_bytes());
        // reserved (12..16) = 0
        footer[16..24].copy_from_slice(&fanout_offset.to_le_bytes());
        footer[24..32].copy_from_slice(&self.pack_id.to_le_bytes());

        let mut hasher = blake3::Hasher::new();
        hasher.update(&self.header_bytes);
        hasher.update(&index_bytes);
        hasher.update(&fanout_bytes);
        hasher.update(&footer[0..32]);
        let index_hash = hasher.finalize();
        footer[32..64].copy_from_slice(index_hash.as_bytes());
        footer[64..72].copy_from_slice(&PACK_FOOTER_MAGIC);

        let file_bytes = fanout_offset
            .checked_add((PACK_FANOUT_LEN + PACK_FOOTER_LEN) as u64)
            .ok_or_else(|| Error::Corruption("packfile total size overflow".into()))?;

        {
            let mut w = self.writer.take().expect("writer present");
            if pad_len > 0 {
                let zeros = [0u8; 8];
                w.write_all(&zeros[..pad_len])?;
            }
            w.write_all(&index_bytes)?;
            w.write_all(&fanout_bytes)?;
            w.write_all(&footer)?;
            w.flush()?;
            let file = w.into_inner().map_err(|e| Error::Io(e.into_error()))?;
            hook.on_point(CrashPoint::AfterPackWriteBeforeFsync)?;
            file.sync_all()?;
        }

        hook.on_point(CrashPoint::AfterPackFsyncBeforeRename)?;
        let final_path = self.dir.join(final_name);
        fs::rename(&self.tmp_path, &final_path)?;
        self.finished = true;

        hook.on_point(CrashPoint::AfterPackRenameBeforeDirFsync)?;
        sync_dir(&self.dir)?;

        Ok(PackSummary {
            pack_id: self.pack_id,
            filename: final_name.to_string(),
            path: final_path,
            entry_count,
            file_bytes,
            payload_bytes,
            raw_bytes: self.raw_bytes,
            index_offset,
            index_blake3: index_hash.to_hex().to_string(),
        })
    }
}

impl Drop for PackWriter {
    fn drop(&mut self) {
        if !self.finished {
            let _ = self.writer.take();
            let _ = fs::remove_file(&self.tmp_path);
        }
    }
}

struct ParsedPack {
    pack_id: u64,
    created_seq: u64,
    index_offset: usize,
    fanout_offset: usize,
    entry_count: u32,
    fanout: [u32; 256],
    index_blake3: [u8; 32],
}

/// Shared structural validator over an immutable packfile byte slice (`&[u8]`).
///
/// Geometry and BLAKE3 index authentication ALWAYS run before enforcing an optional
/// caller-supplied `max_entries` budget so a corrupt `entry_count` is reported as
/// `Error::Corruption` rather than `Error::InvalidConfig`.
fn parse_and_validate_pack_bytes(
    path: &Path,
    bytes: &[u8],
    max_entries: Option<u32>,
) -> Result<ParsedPack> {
    let file_len = bytes.len();
    if file_len < MIN_PACK_LEN {
        return Err(Error::Corruption(format!(
            "packfile {} truncated: {} bytes < minimum {}",
            path.display(),
            file_len,
            MIN_PACK_LEN
        )));
    }

    // Parse & validate 32-byte header.
    let hdr = &bytes[0..PACK_HEADER_LEN];
    if hdr[0..8] != PACK_HEADER_MAGIC {
        return Err(Error::Corruption("invalid packfile header magic".into()));
    }
    let version = u16::from_le_bytes(hdr[8..10].try_into().unwrap());
    if version != PACK_FORMAT_VERSION {
        return Err(Error::Corruption(format!(
            "unsupported packfile format version {version}"
        )));
    }
    let flags = u16::from_le_bytes(hdr[10..12].try_into().unwrap());
    let hdr_res = u32::from_le_bytes(hdr[12..16].try_into().unwrap());
    if flags != 0 || hdr_res != 0 {
        return Err(Error::Corruption(
            "non-zero header flags or reserved field".into(),
        ));
    }
    let pack_id = u64::from_le_bytes(hdr[16..24].try_into().unwrap());
    let created_seq = u64::from_le_bytes(hdr[24..32].try_into().unwrap());

    // Parse & validate 72-byte footer.
    let footer_start = file_len - PACK_FOOTER_LEN;
    let ftr = &bytes[footer_start..file_len];
    if ftr[64..72] != PACK_FOOTER_MAGIC {
        return Err(Error::Corruption("invalid packfile footer magic".into()));
    }
    let index_offset_u64 = u64::from_le_bytes(ftr[0..8].try_into().unwrap());
    let entry_count = u32::from_le_bytes(ftr[8..12].try_into().unwrap());
    let ftr_res = u32::from_le_bytes(ftr[12..16].try_into().unwrap());
    let fanout_offset_u64 = u64::from_le_bytes(ftr[16..24].try_into().unwrap());
    let ftr_pack_id = u64::from_le_bytes(ftr[24..32].try_into().unwrap());
    if ftr_res != 0 {
        return Err(Error::Corruption(
            "non-zero reserved field in packfile footer".into(),
        ));
    }
    if ftr_pack_id != pack_id {
        return Err(Error::Corruption(format!(
            "pack_id mismatch: header={pack_id} footer={ftr_pack_id}"
        )));
    }

    // Checked geometry validation (always before caller budget check).
    if index_offset_u64 < PACK_HEADER_LEN as u64 || (index_offset_u64 % 8) != 0 {
        return Err(Error::Corruption(format!(
            "invalid index_offset {index_offset_u64}"
        )));
    }
    let index_bytes_u64 = (entry_count as u64)
        .checked_mul(PACK_ENTRY_LEN as u64)
        .ok_or_else(|| Error::Corruption("index byte length overflow".into()))?;
    let expected_fanout_u64 = index_offset_u64
        .checked_add(index_bytes_u64)
        .ok_or_else(|| Error::Corruption("fanout_offset overflow".into()))?;
    if fanout_offset_u64 != expected_fanout_u64 {
        return Err(Error::Corruption(format!(
            "fanout_offset mismatch: got {fanout_offset_u64}, expected {expected_fanout_u64}"
        )));
    }
    let expected_footer_u64 = fanout_offset_u64
        .checked_add(PACK_FANOUT_LEN as u64)
        .ok_or_else(|| Error::Corruption("footer_offset overflow".into()))?;
    if expected_footer_u64 != footer_start as u64 {
        return Err(Error::Corruption(format!(
            "packfile length mismatch: fanout ends at {expected_footer_u64}, footer starts at {footer_start}"
        )));
    }

    let index_offset = index_offset_u64 as usize;
    let fanout_offset = fanout_offset_u64 as usize;

    // Verify BLAKE3 over header || index || fanout || footer[0..32].
    let mut expected_hash = [0u8; 32];
    expected_hash.copy_from_slice(&ftr[32..64]);
    let mut hasher = blake3::Hasher::new();
    hasher.update(hdr);
    hasher.update(&bytes[index_offset..fanout_offset]);
    hasher.update(&bytes[fanout_offset..footer_start]);
    hasher.update(&ftr[0..32]);
    if hasher.finalize().as_bytes() != &expected_hash {
        return Err(Error::Corruption(format!(
            "packfile {} index BLAKE3 authentication failed",
            path.display()
        )));
    }

    // Enforce optional standalone entry-count budget only after geometry & index hash pass.
    if let Some(limit) = max_entries {
        if entry_count > limit {
            return Err(Error::InvalidConfig(format!(
                "packfile {} entry_count {entry_count} exceeds --max-pack-entries budget ({limit})",
                path.display()
            )));
        }
    }

    // Validate 256-entry fanout monotonicity and total count.
    let mut fanout = [0u32; 256];
    let mut prev_count = 0u32;
    for (i, slot) in fanout.iter_mut().enumerate() {
        let off = fanout_offset + i * 4;
        let val = u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap());
        if val < prev_count {
            return Err(Error::Corruption(format!(
                "non-monotonic fanout table at bucket {i}"
            )));
        }
        *slot = val;
        prev_count = val;
    }
    if fanout[255] != entry_count {
        return Err(Error::Corruption(format!(
            "fanout[255] ({}) != entry_count ({entry_count})",
            fanout[255]
        )));
    }

    // Single-pass structural validation of all index entries: strict sort order,
    // fanout bucket membership, checked payload bounds, and codec/dict_id invariants.
    let mut prev_id: Option<ChunkId> = None;
    for idx in 0..entry_count {
        let start = index_offset + (idx as usize) * PACK_ENTRY_LEN;
        let entry = PackIndexEntry::decode(&bytes[start..start + PACK_ENTRY_LEN])?;

        if let Some(prev) = prev_id {
            if entry.chunk_id <= prev {
                return Err(Error::Corruption(format!(
                    "packfile index not strictly sorted at entry {idx}"
                )));
            }
        }
        prev_id = Some(entry.chunk_id);

        let bucket = entry.chunk_id.as_bytes()[0] as usize;
        let lo = if bucket == 0 { 0 } else { fanout[bucket - 1] };
        let hi = fanout[bucket];
        if idx < lo || idx >= hi {
            return Err(Error::Corruption(format!(
                "entry {idx} chunk_id prefix 0x{bucket:02x} outside fanout bucket [{lo}..{hi})"
            )));
        }

        if (entry.raw_len as usize) > MAX_CHUNK_SIZE || entry.stored_len > entry.raw_len {
            return Err(Error::Corruption(format!(
                "entry {idx} invalid lengths: stored={} raw={}",
                entry.stored_len, entry.raw_len
            )));
        }
        if entry.offset < PACK_HEADER_LEN as u64 {
            return Err(Error::Corruption(format!(
                "entry {idx} offset {} overlaps header",
                entry.offset
            )));
        }
        let end_off = entry
            .offset
            .checked_add(entry.stored_len as u64)
            .ok_or_else(|| Error::Corruption("entry payload end overflow".into()))?;
        if end_off > index_offset_u64 {
            return Err(Error::Corruption(format!(
                "entry {idx} payload [{}, {}) exceeds index_offset {index_offset_u64}",
                entry.offset, end_off
            )));
        }
        match entry.codec {
            Codec::Raw | Codec::Zstd => {
                if entry.dict_id != 0 {
                    return Err(Error::Corruption(format!(
                        "entry {idx} non-dict codec has dict_id={}",
                        entry.dict_id
                    )));
                }
            }
            Codec::ZstdDict => {
                if entry.dict_id == 0 {
                    return Err(Error::Corruption(format!(
                        "entry {idx} ZstdDict codec has dict_id=0"
                    )));
                }
            }
        }
    }

    Ok(ParsedPack {
        pack_id,
        created_seq,
        index_offset,
        fanout_offset,
        entry_count,
        fanout,
        index_blake3: expected_hash,
    })
}

fn stored_slice_from_bytes<'a>(
    bytes: &'a [u8],
    pack_id: u64,
    index_offset: usize,
    entry: &PackIndexEntry,
) -> Result<&'a [u8]> {
    let start = usize::try_from(entry.offset)
        .map_err(|_| Error::Corruption("entry offset exceeds usize".into()))?;
    let end = start
        .checked_add(entry.stored_len as usize)
        .ok_or_else(|| Error::Corruption("entry end offset overflow".into()))?;
    if end > index_offset {
        return Err(Error::Corruption("entry slice out of bounds".into()));
    }
    let slice = &bytes[start..end];
    let actual_crc = crc32c::crc32c(slice);
    if actual_crc != entry.stored_crc32c {
        return Err(Error::Corruption(format!(
            "chunk {} stored CRC32C mismatch in pack {pack_id}: expected 0x{:08x}, got 0x{:08x}",
            entry.chunk_id, entry.stored_crc32c, actual_crc
        )));
    }
    Ok(slice)
}

fn verify_entry_detailed_in_bytes(
    bytes: &[u8],
    pack_id: u64,
    index_offset: usize,
    entry: &PackIndexEntry,
    dicts: &dyn DictLookup,
) -> std::result::Result<usize, ChunkVerifyFailure> {
    let stored = stored_slice_from_bytes(bytes, pack_id, index_offset, entry)
        .map_err(|e| ChunkVerifyFailure::StoredCrc(e.to_string()))?;
    let dict = if entry.codec == Codec::ZstdDict {
        Some(dicts.get_dict(entry.dict_id).ok_or_else(|| {
            ChunkVerifyFailure::MissingDictionary(format!(
                "dictionary {} required by chunk {} in pack {pack_id} is not loaded",
                entry.dict_id, entry.chunk_id
            ))
        })?)
    } else {
        None
    };
    let plain = decompress_chunk(stored, entry.raw_len as usize, entry.codec, dict).map_err(
        |e| match e {
            Error::Dictionary(m) => ChunkVerifyFailure::MissingDictionary(m),
            other => ChunkVerifyFailure::Decompress(other.to_string()),
        },
    )?;
    let actual_id = ChunkId::from_bytes(&plain);
    if actual_id != entry.chunk_id {
        return Err(ChunkVerifyFailure::Blake3Mismatch(format!(
            "chunk BLAKE3 mismatch in pack {pack_id}: expected {}, got {actual_id}",
            entry.chunk_id
        )));
    }
    Ok(plain.len())
}

/// Zero-copy mmap-backed reader for an immutable finalized repository packfile.
pub struct PackReader {
    path: PathBuf,
    mmap: Mmap,
    pack_id: u64,
    created_seq: u64,
    index_offset: usize,
    fanout_offset: usize,
    entry_count: u32,
    fanout: [u32; 256],
    index_blake3: [u8; 32],
}

impl std::fmt::Debug for PackReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PackReader")
            .field("pack_id", &self.pack_id)
            .field("entry_count", &self.entry_count)
            .field("file_bytes", &self.mmap.len())
            .finish()
    }
}

impl PackReader {
    /// Open and structurally authenticate an immutable repository packfile via read-only `mmap`.
    ///
    /// Opens with `O_NONBLOCK | O_CLOEXEC` and verifies `fstat` `is_file()` prior to `mmap`
    /// so FIFOs, directories, sockets, and devices fail closed without blocking.
    pub fn open(path: &Path) -> Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(path)?;
        let meta = file.metadata()?;
        if !meta.file_type().is_file() {
            return Err(Error::Corruption(format!(
                "packfile {} is not a regular file",
                path.display()
            )));
        }
        let file_len_u64 = meta.len();
        if file_len_u64 < MIN_PACK_LEN as u64 {
            return Err(Error::Corruption(format!(
                "packfile {} truncated: {} bytes < minimum {}",
                path.display(),
                file_len_u64,
                MIN_PACK_LEN
            )));
        }
        let file_len = usize::try_from(file_len_u64)
            .map_err(|_| Error::Corruption("packfile exceeds addressable usize".into()))?;

        // SAFETY:
        // 1. Finalized repository packfiles are strictly write-once immutable after atomic rename.
        // 2. Callers coordinate concurrent GC unlinking via POSIX `flock(LOCK_SH/LOCK_EX)`.
        // 3. `meta.file_type().is_file()` and `file_len >= MIN_PACK_LEN > 0` were verified above.
        // 4. All accesses decode via bounds-checked Rust byte slices (no raw casts).
        let mmap = unsafe { Mmap::map(&file)? };
        if mmap.len() != file_len {
            return Err(Error::Corruption(
                "packfile size changed concurrently during open".into(),
            ));
        }

        let parsed = parse_and_validate_pack_bytes(path, &mmap, None)?;

        Ok(Self {
            path: path.to_path_buf(),
            mmap,
            pack_id: parsed.pack_id,
            created_seq: parsed.created_seq,
            index_offset: parsed.index_offset,
            fanout_offset: parsed.fanout_offset,
            entry_count: parsed.entry_count,
            fanout: parsed.fanout,
            index_blake3: parsed.index_blake3,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn pack_id(&self) -> u64 {
        self.pack_id
    }

    pub fn created_seq(&self) -> u64 {
        self.created_seq
    }

    pub fn entry_count(&self) -> u32 {
        self.entry_count
    }

    pub fn file_bytes(&self) -> usize {
        self.mmap.len()
    }

    pub fn index_offset(&self) -> usize {
        self.index_offset
    }

    pub fn fanout_offset(&self) -> usize {
        self.fanout_offset
    }

    pub fn index_blake3(&self) -> &[u8; 32] {
        &self.index_blake3
    }

    /// Decode entry at ordinal `idx` (`0..entry_count`).
    #[inline]
    pub fn entry_at(&self, idx: u32) -> Option<PackIndexEntry> {
        if idx >= self.entry_count {
            return None;
        }
        let start = self.index_offset + (idx as usize) * PACK_ENTRY_LEN;
        // Structurally validated during `open()`.
        PackIndexEntry::decode(&self.mmap[start..start + PACK_ENTRY_LEN]).ok()
    }

    /// Zero-allocation fanout-accelerated binary search directly over the mmap tail index.
    #[inline]
    pub fn find_entry(&self, target: &ChunkId) -> Option<(u32, PackIndexEntry)> {
        let target_bytes = target.as_bytes();
        let bucket = target_bytes[0] as usize;
        let mut lo = if bucket == 0 {
            0
        } else {
            self.fanout[bucket - 1]
        };
        let mut hi = self.fanout[bucket];

        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let start = self.index_offset + (mid as usize) * PACK_ENTRY_LEN;
            let mid_id = &self.mmap[start..start + 32];
            match mid_id.cmp(target_bytes) {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => {
                    let entry =
                        PackIndexEntry::decode(&self.mmap[start..start + PACK_ENTRY_LEN]).ok()?;
                    return Some((mid, entry));
                }
            }
        }
        None
    }

    /// Return the stored (raw or compressed) payload bytes for `entry`, verifying `stored_crc32c`.
    pub fn stored_slice(&self, entry: &PackIndexEntry) -> Result<&[u8]> {
        stored_slice_from_bytes(&self.mmap, self.pack_id, self.index_offset, entry)
    }

    /// Read, CRC-verify, bounded-decompress, and BLAKE3-authenticate a chunk by ID.
    pub fn read_chunk(&self, id: &ChunkId, dicts: &dyn DictLookup) -> Result<Option<Vec<u8>>> {
        let Some((_, entry)) = self.find_entry(id) else {
            return Ok(None);
        };
        let plain = self.read_entry(&entry, dicts)?;
        Ok(Some(plain))
    }

    /// Read and fully authenticate a chunk given a decoded [`PackIndexEntry`].
    pub fn read_entry(&self, entry: &PackIndexEntry, dicts: &dyn DictLookup) -> Result<Vec<u8>> {
        let stored = self.stored_slice(entry)?;
        let dict = if entry.codec == Codec::ZstdDict {
            Some(dicts.get_dict(entry.dict_id).ok_or_else(|| {
                Error::Dictionary(format!(
                    "dictionary {} required by chunk {} in pack {} is not loaded",
                    entry.dict_id, entry.chunk_id, self.pack_id
                ))
            })?)
        } else {
            None
        };
        let plain = decompress_chunk(stored, entry.raw_len as usize, entry.codec, dict)?;
        let actual_id = ChunkId::from_bytes(&plain);
        if actual_id != entry.chunk_id {
            return Err(Error::Corruption(format!(
                "chunk BLAKE3 mismatch in pack {}: expected {}, got {}",
                self.pack_id, entry.chunk_id, actual_id
            )));
        }
        Ok(plain)
    }

    /// Verify a single entry's `stored_crc32c`, dictionary availability, bounded decompression,
    /// and plaintext BLAKE3 digest, returning the raw byte length or structured failure reason.
    pub fn verify_entry_detailed(
        &self,
        entry: &PackIndexEntry,
        dicts: &dyn DictLookup,
    ) -> std::result::Result<usize, ChunkVerifyFailure> {
        verify_entry_detailed_in_bytes(&self.mmap, self.pack_id, self.index_offset, entry, dicts)
    }

    /// Iterate all entries in sorted index order.
    pub fn iter_entries(&self) -> impl Iterator<Item = (u32, PackIndexEntry)> + '_ {
        (0..self.entry_count).filter_map(|idx| self.entry_at(idx).map(|e| (idx, e)))
    }
}

/// Non-`mmap`, owned-buffer reader for arbitrary untrusted standalone `.pack` files.
///
/// Immune to concurrent file truncation (`SIGBUS`), concurrent mutation (aliasing UB /
/// CRC-decompress TOCTOU), FIFO hangs (`O_NONBLOCK`), and symlink escapes (`O_NOFOLLOW`).
pub struct PackBytesReader {
    path: PathBuf,
    bytes: Vec<u8>,
    pack_id: u64,
    created_seq: u64,
    index_offset: usize,
    fanout_offset: usize,
    entry_count: u32,
    fanout: [u32; 256],
    index_blake3: [u8; 32],
}

impl std::fmt::Debug for PackBytesReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PackBytesReader")
            .field("pack_id", &self.pack_id)
            .field("entry_count", &self.entry_count)
            .field("file_bytes", &self.bytes.len())
            .finish()
    }
}

impl PackBytesReader {
    /// Parse and structurally validate an in-memory packfile buffer with an optional
    /// caller-supplied `max_entries` budget.
    pub fn from_bytes(path: PathBuf, bytes: Vec<u8>, max_entries: Option<u32>) -> Result<Self> {
        let parsed = parse_and_validate_pack_bytes(&path, &bytes, max_entries)?;
        Ok(Self {
            path,
            bytes,
            pack_id: parsed.pack_id,
            created_seq: parsed.created_seq,
            index_offset: parsed.index_offset,
            fanout_offset: parsed.fanout_offset,
            entry_count: parsed.entry_count,
            fanout: parsed.fanout,
            index_blake3: parsed.index_blake3,
        })
    }

    /// Safely open and read an untrusted standalone `.pack` file without `mmap`.
    ///
    /// Uses `O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW`, verifies `fstat` regular-file
    /// type, enforces `max_bytes` via `File::take(max_bytes + 1)`, and validates structure
    /// with optional `max_entries` budget.
    pub fn open_untrusted(path: &Path, max_bytes: u64, max_entries: Option<u32>) -> Result<Self> {
        let file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open(path)
        {
            Ok(f) => f,
            Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
                return Err(Error::PathTraversal(format!(
                    "refusing symlink standalone packfile {}",
                    path.display()
                )));
            }
            Err(e) => return Err(Error::Io(e)),
        };

        let meta = file.metadata()?;
        if !meta.file_type().is_file() {
            return Err(Error::Corruption(format!(
                "standalone packfile {} is not a regular file",
                path.display()
            )));
        }
        if meta.len() > max_bytes {
            return Err(Error::InvalidConfig(format!(
                "packfile {} size {} bytes exceeds --max-pack-bytes budget ({max_bytes} bytes)",
                path.display(),
                meta.len()
            )));
        }

        let prealloc = usize::try_from(meta.len())
            .unwrap_or(0)
            .min(64 * 1024 * 1024);
        let mut bytes = Vec::with_capacity(prealloc);
        let read_limit = max_bytes.saturating_add(1);
        file.take(read_limit).read_to_end(&mut bytes)?;
        if (bytes.len() as u64) > max_bytes {
            return Err(Error::InvalidConfig(format!(
                "packfile {} size exceeds --max-pack-bytes budget ({max_bytes} bytes)",
                path.display()
            )));
        }

        Self::from_bytes(path.to_path_buf(), bytes, max_entries)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn pack_id(&self) -> u64 {
        self.pack_id
    }

    pub fn created_seq(&self) -> u64 {
        self.created_seq
    }

    pub fn entry_count(&self) -> u32 {
        self.entry_count
    }

    pub fn file_bytes(&self) -> usize {
        self.bytes.len()
    }

    pub fn index_offset(&self) -> usize {
        self.index_offset
    }

    pub fn fanout_offset(&self) -> usize {
        self.fanout_offset
    }

    pub fn index_blake3(&self) -> &[u8; 32] {
        &self.index_blake3
    }

    #[inline]
    pub fn entry_at(&self, idx: u32) -> Option<PackIndexEntry> {
        if idx >= self.entry_count {
            return None;
        }
        let start = self.index_offset + (idx as usize) * PACK_ENTRY_LEN;
        PackIndexEntry::decode(&self.bytes[start..start + PACK_ENTRY_LEN]).ok()
    }

    #[inline]
    pub fn find_entry(&self, target: &ChunkId) -> Option<(u32, PackIndexEntry)> {
        let target_bytes = target.as_bytes();
        let bucket = target_bytes[0] as usize;
        let mut lo = if bucket == 0 {
            0
        } else {
            self.fanout[bucket - 1]
        };
        let mut hi = self.fanout[bucket];

        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let start = self.index_offset + (mid as usize) * PACK_ENTRY_LEN;
            let mid_id = &self.bytes[start..start + 32];
            match mid_id.cmp(target_bytes) {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => {
                    let entry =
                        PackIndexEntry::decode(&self.bytes[start..start + PACK_ENTRY_LEN]).ok()?;
                    return Some((mid, entry));
                }
            }
        }
        None
    }

    pub fn stored_slice(&self, entry: &PackIndexEntry) -> Result<&[u8]> {
        stored_slice_from_bytes(&self.bytes, self.pack_id, self.index_offset, entry)
    }

    pub fn verify_entry_detailed(
        &self,
        entry: &PackIndexEntry,
        dicts: &dyn DictLookup,
    ) -> std::result::Result<usize, ChunkVerifyFailure> {
        verify_entry_detailed_in_bytes(&self.bytes, self.pack_id, self.index_offset, entry, dicts)
    }

    pub fn iter_entries(&self) -> impl Iterator<Item = (u32, PackIndexEntry)> + '_ {
        (0..self.entry_count).filter_map(|idx| self.entry_at(idx).map(|e| (idx, e)))
    }
}
