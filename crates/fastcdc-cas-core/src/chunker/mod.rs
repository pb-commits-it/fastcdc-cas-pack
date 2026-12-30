//! SIMD-accelerated normalized 2-threshold Gear-hash FastCDC chunker.

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
pub(crate) mod avx2;
#[cfg(all(any(target_arch = "x86", target_arch = "x86_64"), has_avx512_stdarch))]
pub(crate) mod avx512;
pub mod gear;
pub mod scalar;

use crate::{Error, Result, MAX_CHUNK_SIZE};
use gear::{avg_bits, compute_normal_size, mask_for_bits};
use serde::{Deserialize, Serialize};

/// Available FastCDC scanning backends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SimdBackend {
    Scalar,
    Avx2,
    Avx512,
}

impl SimdBackend {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Scalar => "scalar",
            Self::Avx2 => "avx2",
            Self::Avx512 => "avx512",
        }
    }
}

/// Returns whether a backend is supported on the current host CPU.
pub fn is_backend_supported(backend: SimdBackend) -> bool {
    match backend {
        SimdBackend::Scalar => true,
        SimdBackend::Avx2 => {
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            {
                std::is_x86_feature_detected!("avx2")
            }
            #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
            {
                false
            }
        }
        SimdBackend::Avx512 => {
            #[cfg(all(any(target_arch = "x86", target_arch = "x86_64"), has_avx512_stdarch))]
            {
                std::is_x86_feature_detected!("avx512f")
                    && std::is_x86_feature_detected!("avx512vl")
            }
            #[cfg(not(all(any(target_arch = "x86", target_arch = "x86_64"), has_avx512_stdarch)))]
            {
                false
            }
        }
    }
}

/// Returns the fastest SIMD backend supported by the host CPU.
pub fn active_backend() -> SimdBackend {
    if is_backend_supported(SimdBackend::Avx512) {
        SimdBackend::Avx512
    } else if is_backend_supported(SimdBackend::Avx2) {
        SimdBackend::Avx2
    } else {
        SimdBackend::Scalar
    }
}

/// Byte span of a content-defined chunk inside an input buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Chunk {
    pub offset: usize,
    pub length: usize,
}

/// Configuration for normalized 2-threshold Gear-hash FastCDC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkerConfig {
    pub min_size: usize,
    pub avg_size: usize,
    pub max_size: usize,
    pub normalization_level: u32,
}

impl Default for ChunkerConfig {
    fn default() -> Self {
        Self {
            min_size: 4 * 1024,
            avg_size: 16 * 1024,
            max_size: 64 * 1024,
            normalization_level: 2,
        }
    }
}

impl ChunkerConfig {
    pub fn new(
        min_size: usize,
        avg_size: usize,
        max_size: usize,
        normalization_level: u32,
    ) -> Result<Self> {
        let cfg = Self {
            min_size,
            avg_size,
            max_size,
            normalization_level,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        if self.min_size < 64 {
            return Err(Error::InvalidConfig("min_size must be >= 64".into()));
        }
        if !(self.min_size < self.avg_size && self.avg_size < self.max_size) {
            return Err(Error::InvalidConfig(
                "must satisfy min_size < avg_size < max_size".into(),
            ));
        }
        if self.max_size > MAX_CHUNK_SIZE {
            return Err(Error::InvalidConfig(format!(
                "max_size exceeds MAX_CHUNK_SIZE ({MAX_CHUNK_SIZE})"
            )));
        }
        if self.normalization_level > 3 {
            return Err(Error::InvalidConfig(
                "normalization_level must be in 0..=3".into(),
            ));
        }
        let bits = avg_bits(self.avg_size);
        if bits <= self.normalization_level {
            return Err(Error::InvalidConfig(format!(
                "log2(avg_size) ({bits}) must exceed normalization_level ({})",
                self.normalization_level
            )));
        }
        Ok(())
    }

    #[inline]
    pub fn normal_size(&self) -> usize {
        compute_normal_size(
            self.min_size,
            self.avg_size,
            self.max_size,
            self.normalization_level,
        )
    }
}

/// Normalized 2-threshold Gear-hash FastCDC chunker.
#[derive(Debug, Clone)]
pub struct FastCdcChunker {
    config: ChunkerConfig,
    backend: SimdBackend,
    normal_size: usize,
    mask_s: u64,
    mask_l: u64,
}

impl FastCdcChunker {
    /// Create a chunker using the fastest SIMD backend available on the host CPU.
    pub fn new(config: ChunkerConfig) -> Result<Self> {
        Self::with_backend(config, active_backend())
    }

    /// Create a chunker pinned to a specific backend.
    pub fn with_backend(config: ChunkerConfig, backend: SimdBackend) -> Result<Self> {
        config.validate()?;
        if !is_backend_supported(backend) {
            return Err(Error::InvalidConfig(format!(
                "backend {} not supported on this CPU",
                backend.as_str()
            )));
        }
        let bits = avg_bits(config.avg_size);
        let nc = config.normalization_level;
        let normal_size = config.normal_size();
        let mask_s = mask_for_bits(bits + nc);
        let mask_l = mask_for_bits(bits - nc);
        Ok(Self {
            config,
            backend,
            normal_size,
            mask_s,
            mask_l,
        })
    }

    pub fn config(&self) -> &ChunkerConfig {
        &self.config
    }

    pub fn backend(&self) -> SimdBackend {
        self.backend
    }

    /// Return the byte length of the next content-defined chunk at the start of `data`.
    #[inline]
    pub fn find_cut(&self, data: &[u8]) -> usize {
        if data.is_empty() {
            return 0;
        }
        match self.backend {
            SimdBackend::Scalar => scalar::find_cut_scalar(
                data,
                self.config.min_size,
                self.normal_size,
                self.config.max_size,
                self.mask_s,
                self.mask_l,
            ),
            SimdBackend::Avx2 => {
                #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
                {
                    // SAFETY: backend availability verified in `with_backend`.
                    unsafe {
                        avx2::find_cut_avx2(
                            data,
                            self.config.min_size,
                            self.normal_size,
                            self.config.max_size,
                            self.mask_s,
                            self.mask_l,
                        )
                    }
                }
                #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
                unreachable!("avx2 backend is unsupported on non-x86 targets")
            }
            SimdBackend::Avx512 => {
                #[cfg(all(any(target_arch = "x86", target_arch = "x86_64"), has_avx512_stdarch))]
                {
                    // SAFETY: backend availability verified in `with_backend`.
                    unsafe {
                        avx512::find_cut_avx512(
                            data,
                            self.config.min_size,
                            self.normal_size,
                            self.config.max_size,
                            self.mask_s,
                            self.mask_l,
                        )
                    }
                }
                #[cfg(not(all(
                    any(target_arch = "x86", target_arch = "x86_64"),
                    has_avx512_stdarch
                )))]
                unreachable!("avx512 backend requires x86/x86_64 and rustc >= 1.89")
            }
        }
    }

    /// Partition `data` into content-defined chunks.
    pub fn chunk_bytes(&self, data: &[u8]) -> Vec<Chunk> {
        let est = if data.is_empty() {
            0
        } else {
            (data.len() / self.config.avg_size).saturating_add(4)
        };
        let mut chunks = Vec::with_capacity(est);
        let mut offset = 0usize;
        while offset < data.len() {
            let length = self.find_cut(&data[offset..]);
            chunks.push(Chunk { offset, length });
            offset += length;
        }
        chunks
    }

    /// Zero-allocation iterator over chunk spans in `data`.
    pub fn chunk_iter<'a>(&'a self, data: &'a [u8]) -> ChunkIter<'a> {
        ChunkIter {
            chunker: self,
            data,
            offset: 0,
        }
    }
}

/// Iterator yielding [`Chunk`] spans from an in-memory byte slice.
pub struct ChunkIter<'a> {
    chunker: &'a FastCdcChunker,
    data: &'a [u8],
    offset: usize,
}

impl Iterator for ChunkIter<'_> {
    type Item = Chunk;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.offset >= self.data.len() {
            return None;
        }
        let length = self.chunker.find_cut(&self.data[self.offset..]);
        let chunk = Chunk {
            offset: self.offset,
            length,
        };
        self.offset += length;
        Some(chunk)
    }
}

/// Incremental streaming FastCDC chunker that emits bit-identical boundaries to
/// [`FastCdcChunker::chunk_bytes`] for any arbitrary input feed granularity.
#[derive(Debug, Clone)]
pub struct StreamChunker {
    chunker: FastCdcChunker,
    buf: Vec<u8>,
}

impl StreamChunker {
    pub fn new(config: ChunkerConfig) -> Result<Self> {
        Self::with_backend(config, active_backend())
    }

    pub fn with_backend(config: ChunkerConfig, backend: SimdBackend) -> Result<Self> {
        let chunker = FastCdcChunker::with_backend(config, backend)?;
        Ok(Self {
            buf: Vec::with_capacity(config.max_size.saturating_mul(2)),
            chunker,
        })
    }

    /// Feed incremental bytes; emits cuts strictly while buffered bytes `>= max_size`.
    pub fn feed_with<F: FnMut(&[u8])>(&mut self, bytes: &[u8], mut on_chunk: F) {
        self.buf.extend_from_slice(bytes);
        while self.buf.len() >= self.chunker.config.max_size {
            let cut = self.chunker.find_cut(&self.buf);
            on_chunk(&self.buf[..cut]);
            self.buf.drain(..cut);
        }
    }

    /// Finalize the stream, emitting remaining cuts while `buf.len() > min_size`,
    /// followed by any non-empty remainder.
    pub fn finish_with<F: FnMut(&[u8])>(mut self, mut on_chunk: F) {
        while self.buf.len() > self.chunker.config.min_size {
            let cut = self.chunker.find_cut(&self.buf);
            on_chunk(&self.buf[..cut]);
            self.buf.drain(..cut);
        }
        if !self.buf.is_empty() {
            on_chunk(&self.buf);
            self.buf.clear();
        }
    }

    pub fn feed(&mut self, bytes: &[u8]) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        self.feed_with(bytes, |c| out.push(c.to_vec()));
        out
    }

    pub fn finish(self) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        self.finish_with(|c| out.push(c.to_vec()));
        out
    }
}
