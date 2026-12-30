use thiserror::Error;

/// Unified error type for `fastcdc-cas-core`.
#[derive(Debug, Error)]
pub enum Error {
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),

    #[error("data corruption detected: {0}")]
    Corruption(String),

    #[error("unsafe path rejected: {0}")]
    PathTraversal(String),

    #[error("snapshot not found: {0}")]
    SnapshotNotFound(String),

    #[error("chunk not found: {0}")]
    ChunkNotFound(String),

    #[error("dictionary error: {0}")]
    Dictionary(String),

    #[error("serialization error: {0}")]
    Serialization(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Crate result alias.
pub type Result<T> = std::result::Result<T, Error>;
