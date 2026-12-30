//! Zstd dictionary training, prepared dictionary caching, and bounded
//! adaptive chunk compression/decompression.

use crate::hash::{bytes_to_hex, hex_to_bytes32};
use crate::pack::Codec;
use crate::{Error, Result, MAX_CHUNK_SIZE, MAX_DICT_SIZE};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use zstd_safe::{CCtx, CDict, DCtx, DDict, DParameter};

/// Maximum Zstd decompression window log (2^25 = 32 MiB) to defend against
/// crafted high-window frames attempting memory exhaustion.
const MAX_DECOMPRESS_WINDOW_LOG: u32 = 25;

/// Metadata recorded in the repository manifest for an immutable Zstd dictionary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DictionaryMeta {
    pub id: u32,
    pub filename: String,
    pub blake3: String,
    pub size_bytes: usize,
    pub sample_count: usize,
    pub created_at_epoch_ms: u64,
}

/// Result of training a Zstd dictionary over sampled chunks.
#[derive(Debug, Clone)]
pub struct TrainedDict {
    pub bytes: Vec<u8>,
    pub blake3: String,
    pub sample_count: usize,
}

/// Deterministic reservoir-sampled Zstd dictionary trainer.
#[derive(Debug, Clone)]
pub struct DictionaryTrainer {
    max_samples: usize,
    dict_size: usize,
    seed: u64,
}

impl DictionaryTrainer {
    pub fn new(max_samples: usize, dict_size: usize, seed: u64) -> Result<Self> {
        if max_samples < 8 {
            return Err(Error::InvalidConfig(
                "dictionary training requires max_samples >= 8".into(),
            ));
        }
        if !(256..=MAX_DICT_SIZE).contains(&dict_size) {
            return Err(Error::InvalidConfig(format!(
                "dict_size must be in 256..={MAX_DICT_SIZE}, got {dict_size}"
            )));
        }
        Ok(Self {
            max_samples,
            dict_size,
            seed,
        })
    }

    /// Deterministically reservoir-sample up to `max_samples` payloads (bounded to
    /// 64 MiB total sample buffer) and train a Zstd dictionary.
    pub fn train<T: AsRef<[u8]>>(&self, chunks: &[T]) -> Result<TrainedDict> {
        const MAX_TOTAL_SAMPLE_BYTES: usize = 64 * 1024 * 1024;

        let mut reservoir: Vec<&[u8]> = Vec::with_capacity(self.max_samples.min(chunks.len()));
        let mut total_bytes = 0usize;
        let mut seen = 0usize;
        let mut rng = self.seed;

        for item in chunks {
            let slice = item.as_ref();
            if slice.is_empty() {
                continue;
            }
            seen += 1;
            if reservoir.len() < self.max_samples {
                if total_bytes.saturating_add(slice.len()) <= MAX_TOTAL_SAMPLE_BYTES {
                    reservoir.push(slice);
                    total_bytes += slice.len();
                }
            } else {
                // Algorithm R deterministic reservoir replacement
                rng = splitmix64_next(rng);
                let j = (rng as usize) % seen;
                if j < self.max_samples {
                    let old_len = reservoir[j].len();
                    let next_total = total_bytes - old_len + slice.len();
                    if next_total <= MAX_TOTAL_SAMPLE_BYTES {
                        reservoir[j] = slice;
                        total_bytes = next_total;
                    }
                }
            }
        }

        if reservoir.len() < 8 {
            return Err(Error::Dictionary(format!(
                "insufficient non-empty chunk samples for dictionary training (got {}, need >= 8)",
                reservoir.len()
            )));
        }

        let sample_count = reservoir.len();
        let dict_bytes = zstd::dict::from_samples(&reservoir, self.dict_size)
            .map_err(|e| Error::Dictionary(format!("zstd dictionary training failed: {e}")))?;

        if dict_bytes.is_empty() || dict_bytes.len() > MAX_DICT_SIZE {
            return Err(Error::Dictionary(format!(
                "trained dictionary size {} out of bounds (1..={MAX_DICT_SIZE})",
                dict_bytes.len()
            )));
        }

        let blake3 = bytes_to_hex(blake3::hash(&dict_bytes).as_bytes());
        Ok(TrainedDict {
            bytes: dict_bytes,
            blake3,
            sample_count,
        })
    }
}

#[inline]
fn splitmix64_next(mut state: u64) -> u64 {
    state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// Thread-safe cached prepared Zstd compression & decompression dictionary.
#[derive(Clone)]
pub struct PreparedDict {
    id: u32,
    blake3: [u8; 32],
    cdict: Arc<CDict<'static>>,
    ddict: Arc<DDict<'static>>,
    level: i32,
}

impl std::fmt::Debug for PreparedDict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedDict")
            .field("id", &self.id)
            .field("level", &self.level)
            .field("blake3", &bytes_to_hex(&self.blake3))
            .finish()
    }
}

impl PreparedDict {
    /// Parse and prepare an immutable dictionary from raw bytes.
    pub fn from_bytes(id: u32, bytes: &[u8], level: i32) -> Result<Self> {
        if id == 0 {
            return Err(Error::InvalidConfig("dictionary id must be >= 1".into()));
        }
        if bytes.is_empty() || bytes.len() > MAX_DICT_SIZE {
            return Err(Error::Corruption(format!(
                "dictionary size {} out of bounds (1..={MAX_DICT_SIZE})",
                bytes.len()
            )));
        }
        let blake3 = *blake3::hash(bytes).as_bytes();
        let cdict = CDict::create(bytes, level);
        let ddict = DDict::create(bytes);
        Ok(Self {
            id,
            blake3,
            cdict: Arc::new(cdict),
            ddict: Arc::new(ddict),
            level,
        })
    }

    /// Parse and prepare a dictionary while verifying its expected 64-hex BLAKE3 digest.
    pub fn from_verified_bytes(
        id: u32,
        bytes: &[u8],
        expected_blake3_hex: &str,
        level: i32,
    ) -> Result<Self> {
        let expected = hex_to_bytes32(expected_blake3_hex)?;
        let actual = *blake3::hash(bytes).as_bytes();
        if actual != expected {
            return Err(Error::Corruption(format!(
                "dictionary {id} BLAKE3 mismatch: expected {expected_blake3_hex}, got {}",
                bytes_to_hex(&actual)
            )));
        }
        Self::from_bytes(id, bytes, level)
    }

    #[inline]
    pub fn id(&self) -> u32 {
        self.id
    }

    #[inline]
    pub fn blake3(&self) -> &[u8; 32] {
        &self.blake3
    }

    #[inline]
    pub fn level(&self) -> i32 {
        self.level
    }

    #[inline]
    pub(crate) fn cdict(&self) -> &CDict<'static> {
        &self.cdict
    }

    #[inline]
    pub(crate) fn ddict(&self) -> &DDict<'static> {
        &self.ddict
    }
}

/// Lookup trait for resolving `dict_id` during packfile chunk decompression.
pub trait DictLookup {
    fn get_dict(&self, dict_id: u32) -> Option<&PreparedDict>;
}

/// Empty dictionary lookup (for packs without dictionary-compressed chunks).
pub struct NoDicts;

impl DictLookup for NoDicts {
    #[inline]
    fn get_dict(&self, _dict_id: u32) -> Option<&PreparedDict> {
        None
    }
}

/// Single-dictionary lookup helper.
pub struct SingleDict<'a>(pub &'a PreparedDict);

impl DictLookup for SingleDict<'_> {
    #[inline]
    fn get_dict(&self, dict_id: u32) -> Option<&PreparedDict> {
        if self.0.id() == dict_id {
            Some(self.0)
        } else {
            None
        }
    }
}

impl DictLookup for HashMap<u32, PreparedDict> {
    #[inline]
    fn get_dict(&self, dict_id: u32) -> Option<&PreparedDict> {
        self.get(&dict_id)
    }
}

/// Compress a plaintext chunk adaptively: falls back to `Codec::Raw` whenever
/// compressed output is not strictly smaller than `raw`.
///
/// Uses a fresh per-call `CCtx` (never shared unsafely across threads).
pub fn compress_chunk(
    raw: &[u8],
    level: i32,
    dict: Option<&PreparedDict>,
) -> Result<(Vec<u8>, Codec, u32)> {
    if raw.len() > MAX_CHUNK_SIZE {
        return Err(Error::InvalidConfig(format!(
            "chunk length {} exceeds MAX_CHUNK_SIZE ({MAX_CHUNK_SIZE})",
            raw.len()
        )));
    }
    if raw.is_empty() {
        return Ok((Vec::new(), Codec::Raw, 0));
    }

    let bound = zstd_safe::compress_bound(raw.len());
    let mut dst = vec![0u8; bound];
    let mut cctx = CCtx::create();

    let (written, codec, dict_id) = match dict {
        Some(prepared) => {
            let n = cctx
                .compress_using_cdict(&mut dst, raw, prepared.cdict())
                .map_err(|code| {
                    Error::Dictionary(format!(
                        "zstd dict compression failed: {}",
                        zstd_safe::get_error_name(code)
                    ))
                })?;
            (n, Codec::ZstdDict, prepared.id())
        }
        None => {
            let n = cctx.compress(&mut dst, raw, level).map_err(|code| {
                Error::Io(std::io::Error::other(format!(
                    "zstd compression failed: {}",
                    zstd_safe::get_error_name(code)
                )))
            })?;
            (n, Codec::Zstd, 0)
        }
    };

    if written < raw.len() {
        dst.truncate(written);
        Ok((dst, codec, dict_id))
    } else {
        Ok((raw.to_vec(), Codec::Raw, 0))
    }
}

/// Decompress a stored chunk payload into an exact bounded buffer of size `raw_len`.
///
/// Defends against zip-bombs and crafted frames by validating
/// `stored.len() <= raw_len <= MAX_CHUNK_SIZE`, setting `WindowLogMax`, and
/// calling fixed-buffer `DCtx::decompress` / `decompress_using_ddict` instead
/// of unbounded `zstd::decode_all`.
pub fn decompress_chunk(
    stored: &[u8],
    raw_len: usize,
    codec: Codec,
    dict: Option<&PreparedDict>,
) -> Result<Vec<u8>> {
    if raw_len > MAX_CHUNK_SIZE {
        return Err(Error::Corruption(format!(
            "chunk raw_len {raw_len} exceeds MAX_CHUNK_SIZE ({MAX_CHUNK_SIZE})"
        )));
    }
    if stored.len() > raw_len {
        return Err(Error::Corruption(format!(
            "chunk stored_len {} exceeds raw_len {raw_len}",
            stored.len()
        )));
    }

    match codec {
        Codec::Raw => {
            if stored.len() != raw_len {
                return Err(Error::Corruption(format!(
                    "raw chunk stored_len {} != raw_len {raw_len}",
                    stored.len()
                )));
            }
            Ok(stored.to_vec())
        }
        Codec::Zstd => {
            let mut out = vec![0u8; raw_len];
            let mut dctx = DCtx::create();
            dctx.set_parameter(DParameter::WindowLogMax(MAX_DECOMPRESS_WINDOW_LOG))
                .map_err(|code| {
                    Error::Corruption(format!(
                        "failed to set zstd WindowLogMax: {}",
                        zstd_safe::get_error_name(code)
                    ))
                })?;
            let written = dctx.decompress(&mut out, stored).map_err(|code| {
                Error::Corruption(format!(
                    "zstd decompression failed: {}",
                    zstd_safe::get_error_name(code)
                ))
            })?;
            if written != raw_len {
                return Err(Error::Corruption(format!(
                    "zstd decompressed length {written} != expected raw_len {raw_len}"
                )));
            }
            Ok(out)
        }
        Codec::ZstdDict => {
            let prepared = dict.ok_or_else(|| {
                Error::Dictionary("missing Zstd dictionary required to decompress chunk".into())
            })?;
            let mut out = vec![0u8; raw_len];
            let mut dctx = DCtx::create();
            dctx.set_parameter(DParameter::WindowLogMax(MAX_DECOMPRESS_WINDOW_LOG))
                .map_err(|code| {
                    Error::Corruption(format!(
                        "failed to set zstd WindowLogMax: {}",
                        zstd_safe::get_error_name(code)
                    ))
                })?;
            let written = dctx
                .decompress_using_ddict(&mut out, stored, prepared.ddict())
                .map_err(|code| {
                    Error::Corruption(format!(
                        "zstd dict decompression failed: {}",
                        zstd_safe::get_error_name(code)
                    ))
                })?;
            if written != raw_len {
                return Err(Error::Corruption(format!(
                    "zstd dict decompressed length {written} != expected raw_len {raw_len}"
                )));
            }
            Ok(out)
        }
    }
}
