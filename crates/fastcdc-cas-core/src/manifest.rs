//! Authenticated manifest envelopes, typed `CURRENT` pointer, snapshot recipes,
//! and strict filename / relative-path security validation.

use crate::chunker::ChunkerConfig;
use crate::dict::DictionaryMeta;
use crate::hash::{bytes_to_hex, hex_to_bytes32, validate_hex_nonce, ChunkId, SnapshotId};
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const MANIFEST_ENVELOPE_MAGIC: &str = "FCDCMNF1";
pub const SNAPSHOT_ENVELOPE_MAGIC: &str = "FCDCSNP1";
pub const FORMAT_VERSION: u32 = 1;

/// Wrap raw canonical payload bytes in a BLAKE3-authenticated envelope:
/// `<MAGIC>\n<64-hex-blake3>\n<raw_payload_bytes>`.
pub fn encode_envelope(magic: &str, payload: &[u8]) -> Vec<u8> {
    let digest = bytes_to_hex(blake3::hash(payload).as_bytes());
    let mut out = Vec::with_capacity(magic.len() + 1 + 64 + 1 + payload.len());
    out.extend_from_slice(magic.as_bytes());
    out.push(b'\n');
    out.extend_from_slice(digest.as_bytes());
    out.push(b'\n');
    out.extend_from_slice(payload);
    out
}

/// Verify magic, raw-bytes BLAKE3 digest, and optional expected BLAKE3 BEFORE parsing JSON.
pub fn decode_envelope(
    expected_magic: &str,
    raw: &[u8],
    expected_blake3: Option<&str>,
) -> Result<(Vec<u8>, String)> {
    let Some(first_nl) = raw.iter().position(|&b| b == b'\n') else {
        return Err(Error::Corruption("envelope missing magic newline".into()));
    };
    let magic = std::str::from_utf8(&raw[..first_nl])
        .map_err(|_| Error::Corruption("envelope magic is not valid UTF-8".into()))?;
    if magic != expected_magic {
        return Err(Error::Corruption(format!(
            "envelope magic mismatch: expected {expected_magic}, got {magic:?}"
        )));
    }
    let rest = &raw[first_nl + 1..];
    let Some(second_nl) = rest.iter().position(|&b| b == b'\n') else {
        return Err(Error::Corruption("envelope missing digest newline".into()));
    };
    let header_hex = std::str::from_utf8(&rest[..second_nl])
        .map_err(|_| Error::Corruption("envelope digest is not valid UTF-8".into()))?;
    let header_bytes = hex_to_bytes32(header_hex)
        .map_err(|_| Error::Corruption("envelope digest is not valid 64-hex".into()))?;
    let payload = &rest[second_nl + 1..];

    let actual_bytes = *blake3::hash(payload).as_bytes();
    if actual_bytes != header_bytes {
        return Err(Error::Corruption(format!(
            "envelope BLAKE3 mismatch: header={header_hex}, actual={}",
            bytes_to_hex(&actual_bytes)
        )));
    }

    if let Some(exp) = expected_blake3 {
        let exp_bytes = hex_to_bytes32(exp)
            .map_err(|_| Error::Corruption("expected envelope digest invalid".into()))?;
        if actual_bytes != exp_bytes {
            return Err(Error::Corruption(format!(
                "envelope BLAKE3 does not match CURRENT pointer: expected {exp}, actual={}",
                bytes_to_hex(&actual_bytes)
            )));
        }
    }

    Ok((payload.to_vec(), header_hex.to_string()))
}

/// Typed `CURRENT` pointer stored at `<repo>/CURRENT`.
///
/// Manifest paths are always reconstructed strictly from `(generation, manifest_nonce)`
/// and never from a free-form path string.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CurrentPointer {
    pub version: u32,
    pub generation: u64,
    pub manifest_nonce: String,
    pub manifest_blake3: String,
}

impl CurrentPointer {
    pub fn validate(&self) -> Result<()> {
        if self.version != FORMAT_VERSION {
            return Err(Error::Corruption(format!(
                "unsupported CURRENT version {}",
                self.version
            )));
        }
        validate_hex_nonce(&self.manifest_nonce)?;
        hex_to_bytes32(&self.manifest_blake3)
            .map_err(|_| Error::Corruption("invalid manifest_blake3 in CURRENT".into()))?;
        Ok(())
    }

    pub fn manifest_filename(&self) -> Result<String> {
        self.validate()?;
        Ok(manifest_filename(self.generation, &self.manifest_nonce))
    }
}

pub fn manifest_filename(generation: u64, nonce: &str) -> String {
    format!("manifest-{generation:016x}-{nonce}.json")
}

pub fn pack_filename(pack_id: u64, nonce: &str) -> String {
    format!("pack-{pack_id:016x}-{nonce}.pack")
}

pub fn dict_filename(dict_id: u32, nonce: &str) -> String {
    format!("dict-{dict_id:08x}-{nonce}.zdict")
}

pub fn snapshot_filename(snap_id: &SnapshotId) -> String {
    format!("snap-{}.snap", snap_id.to_hex())
}

pub fn validate_pack_filename(pack_id: u64, name: &str) -> Result<()> {
    let prefix = format!("pack-{pack_id:016x}-");
    let rest = name
        .strip_prefix(&prefix)
        .and_then(|s| s.strip_suffix(".pack"))
        .ok_or_else(|| {
            Error::Corruption(format!(
                "invalid pack filename {name:?} for pack_id {pack_id}"
            ))
        })?;
    validate_hex_nonce(rest)
}

pub fn validate_dict_filename(dict_id: u32, name: &str) -> Result<()> {
    let prefix = format!("dict-{dict_id:08x}-");
    let rest = name
        .strip_prefix(&prefix)
        .and_then(|s| s.strip_suffix(".zdict"))
        .ok_or_else(|| {
            Error::Corruption(format!(
                "invalid dict filename {name:?} for dict_id {dict_id}"
            ))
        })?;
    validate_hex_nonce(rest)
}

/// Strictly validate a normalized POSIX relative path inside a directory snapshot.
///
/// Rejects empty paths, NUL bytes, backslashes, leading `/` or `~`, Windows drive
/// prefixes (`C:...`), `.` or `..` segments, empty `//` segments, or trailing `/`.
pub fn validate_rel_path(rel: &str) -> Result<()> {
    if rel.is_empty() {
        return Err(Error::PathTraversal("empty relative path".into()));
    }
    if rel.contains('\0') {
        return Err(Error::PathTraversal("path contains NUL byte".into()));
    }
    if rel.contains('\\') {
        return Err(Error::PathTraversal(format!(
            "path contains backslash: {rel:?}"
        )));
    }
    if rel.starts_with('/') || rel.ends_with('/') || rel.starts_with('~') {
        return Err(Error::PathTraversal(format!(
            "path must be normalized relative path: {rel:?}"
        )));
    }
    let bytes = rel.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(Error::PathTraversal(format!(
            "Windows drive prefix rejected: {rel:?}"
        )));
    }
    for segment in rel.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(Error::PathTraversal(format!(
                "unsafe path component {segment:?} in {rel:?}"
            )));
        }
    }
    Ok(())
}

/// Pack metadata entry recorded in the repository manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackMeta {
    pub pack_id: u64,
    pub filename: String,
    pub entry_count: u32,
    pub file_bytes: u64,
    pub raw_bytes: u64,
    pub index_blake3: String,
}

/// Kind of snapshot stored in the repository.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SnapshotKind {
    Blob,
    Directory,
}

/// Summary metadata for a live snapshot stored inside the manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotMeta {
    pub id: SnapshotId,
    pub kind: SnapshotKind,
    pub total_bytes: u64,
    pub chunk_count: usize,
    pub file_count: usize,
    pub created_at_epoch_ms: u64,
    pub tags: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merkle_root: Option<String>,
}

/// Immutable repository manifest at a given generation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    pub version: u32,
    pub generation: u64,
    pub chunker: ChunkerConfig,
    pub compression_level: i32,
    pub pack_target_bytes: u64,
    pub next_pack_id: u64,
    pub next_dict_id: u32,
    pub active_dict_id: Option<u32>,
    pub packs: Vec<PackMeta>,
    pub dictionaries: Vec<DictionaryMeta>,
    pub snapshots: Vec<SnapshotMeta>,
}

impl Manifest {
    pub fn validate(&self) -> Result<()> {
        if self.version != FORMAT_VERSION {
            return Err(Error::Corruption(format!(
                "unsupported manifest version {}",
                self.version
            )));
        }
        self.chunker.validate()?;
        if self.pack_target_bytes < 1024 {
            return Err(Error::Corruption("pack_target_bytes < 1024".into()));
        }
        for p in &self.packs {
            validate_pack_filename(p.pack_id, &p.filename)?;
            hex_to_bytes32(&p.index_blake3)
                .map_err(|_| Error::Corruption("invalid pack index_blake3".into()))?;
        }
        for d in &self.dictionaries {
            validate_dict_filename(d.id, &d.filename)?;
            hex_to_bytes32(&d.blake3)
                .map_err(|_| Error::Corruption("invalid dict blake3".into()))?;
        }
        if let Some(active_id) = self.active_dict_id {
            if !self.dictionaries.iter().any(|d| d.id == active_id) {
                return Err(Error::Corruption(format!(
                    "manifest active_dict_id {active_id} not present in dictionaries"
                )));
            }
        }
        Ok(())
    }
}

/// Single file (or single blob with `rel_path == ""`) inside a [`SnapshotRecipe`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotFileEntry {
    pub rel_path: String,
    pub size: u64,
    pub mode: u32,
    pub file_blake3: String,
    pub chunks: Vec<ChunkId>,
}

/// Immutable snapshot recipe stored at `snapshots/snap-<id>.snap`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotRecipe {
    pub version: u32,
    pub kind: SnapshotKind,
    pub total_bytes: u64,
    pub content_blake3: String,
    pub entries: Vec<SnapshotFileEntry>,
    pub created_at_epoch_ms: u64,
    pub tags: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merkle_root: Option<String>,
}

impl SnapshotRecipe {
    pub fn validate(&self) -> Result<()> {
        if self.version != FORMAT_VERSION {
            return Err(Error::Corruption(format!(
                "unsupported snapshot recipe version {}",
                self.version
            )));
        }
        hex_to_bytes32(&self.content_blake3)
            .map_err(|_| Error::Corruption("invalid content_blake3 in snapshot recipe".into()))?;

        match self.kind {
            SnapshotKind::Blob => {
                if self.entries.len() != 1 || !self.entries[0].rel_path.is_empty() {
                    return Err(Error::Corruption(
                        "blob snapshot must contain exactly one entry with empty rel_path".into(),
                    ));
                }
                hex_to_bytes32(&self.entries[0].file_blake3)
                    .map_err(|_| Error::Corruption("invalid blob file_blake3".into()))?;
                if self.entries[0].size != self.total_bytes {
                    return Err(Error::Corruption(
                        "blob entry size does not match snapshot total_bytes".into(),
                    ));
                }
            }
            SnapshotKind::Directory => {
                let mut sum: u64 = 0;
                let mut prev: Option<&str> = None;
                for entry in &self.entries {
                    validate_rel_path(&entry.rel_path)?;
                    hex_to_bytes32(&entry.file_blake3)
                        .map_err(|_| Error::Corruption("invalid file_blake3 in recipe".into()))?;
                    if let Some(p) = prev {
                        if entry.rel_path.as_str() <= p {
                            return Err(Error::PathTraversal(format!(
                                "duplicate or unsorted recipe path: {:?} after {:?}",
                                entry.rel_path, p
                            )));
                        }
                        if entry.rel_path.starts_with(p)
                            && entry.rel_path.as_bytes().get(p.len()) == Some(&b'/')
                        {
                            return Err(Error::PathTraversal(format!(
                                "conflicting file/directory paths in recipe: {:?} and {:?}",
                                p, entry.rel_path
                            )));
                        }
                    }
                    prev = Some(&entry.rel_path);
                    sum = sum
                        .checked_add(entry.size)
                        .ok_or_else(|| Error::Corruption("snapshot total_bytes overflow".into()))?;
                }
                if sum != self.total_bytes {
                    return Err(Error::Corruption(format!(
                        "directory snapshot size sum {sum} != total_bytes {}",
                        self.total_bytes
                    )));
                }
            }
        }
        if let Some(ref root_hex) = self.merkle_root {
            let expected = hex_to_bytes32(root_hex)
                .map_err(|_| Error::Corruption("invalid merkle_root in snapshot recipe".into()))?;
            let actual = crate::merkle::compute_snapshot_merkle_root(self)?;
            if actual != expected {
                return Err(Error::Corruption(format!(
                    "snapshot recipe merkle_root mismatch: stored={root_hex}, computed={}",
                    bytes_to_hex(&actual)
                )));
            }
        }
        Ok(())
    }
}
