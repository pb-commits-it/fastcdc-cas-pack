//! Embeddable SIMD-accelerated Gear-hash FastCDC content-addressed packfile engine.

pub mod bundle;
pub mod chunker;
pub mod dict;
pub mod error;
pub mod fsync;
pub mod gc;
pub mod hash;
pub mod manifest;
pub mod merkle;
pub mod pack;
pub mod repack;
pub mod scrub;
pub mod store;

pub use bundle::{ExportStats, ImportOptions, ImportStats, DEFAULT_MAX_IMPORT_BYTES};
pub use chunker::{
    active_backend, is_backend_supported, Chunk, ChunkerConfig, FastCdcChunker, SimdBackend,
    StreamChunker,
};
pub use dict::{
    compress_chunk, decompress_chunk, DictLookup, DictionaryMeta, DictionaryTrainer, PreparedDict,
    TrainedDict,
};
pub use error::{Error, Result};
pub use fsync::{CrashHook, CrashPoint, NoopCrashHook, RepoLock, WriteCrashPoints};
pub use gc::{GcPolicy, GcStats};
pub use hash::{ChunkId, SnapshotId};
pub use manifest::{
    CurrentPointer, Manifest, PackMeta, SnapshotFileEntry, SnapshotKind, SnapshotMeta,
    SnapshotRecipe,
};
pub use merkle::{
    compute_chunks_merkle_root, compute_entry_leaf, compute_snapshot_merkle_root, FileChangeKind,
    FileDiffEntry, MerkleProof, SnapshotDiff,
};
pub use pack::{
    ChunkVerifyFailure, Codec, PackBytesReader, PackIndexEntry, PackReader, PackSummary,
    PackWriter, DEFAULT_MAX_WRITE_PACK_ENTRIES,
};
pub use repack::{GcPlan, PackPlanAction, PackPlanEntry, RepackPlan, RepackPolicy, RepackStats};
pub use scrub::{
    scrub_pack_file, PackScrubResult, ScrubCategory, ScrubConfig, ScrubFinding, ScrubReport,
    ScrubSeverity, StandaloneScrubOptions, DEFAULT_MAX_SCRUB_PACK_BYTES,
    DEFAULT_MAX_SCRUB_PACK_ENTRIES, MAX_SCRUB_THREADS,
};
pub use store::{
    CasStore, PackCodecCounts, PackInspection, RestoreStats, StoreConfig, StoreStats, VerifyReport,
};

/// Maximum permitted raw chunk size (16 MiB).
pub const MAX_CHUNK_SIZE: usize = 16 * 1024 * 1024;

/// Maximum permitted Zstd dictionary size (4 MiB).
pub const MAX_DICT_SIZE: usize = 4 * 1024 * 1024;

/// Maximum permitted metadata file size (64 MiB).
pub const MAX_METADATA_SIZE: usize = 64 * 1024 * 1024;
