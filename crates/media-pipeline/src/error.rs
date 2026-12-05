//! Structured error types for the `media-pipeline` crate.

use thiserror::Error;

/// Unified error type returned by media sanitization and P2P chunk transfer routines.
#[derive(Debug, Error)]
pub enum MediaError {
    /// Input bytes could not be recognized as a supported JPEG, PNG, or WebP container.
    #[error("unsupported or malformed image container")]
    UnsupportedImageFormat,

    /// Image container metadata stripping failed.
    #[error("failed to strip image metadata: {0}")]
    MetadataStripFailed(String),

    /// Image decoding or WebP thumbnail generation failed.
    #[error("failed to generate WebP thumbnail: {0}")]
    ThumbnailGenerationFailed(String),

    /// Thumbnail could not be compressed below the strict 5 KiB inline preview budget.
    #[error("generated thumbnail ({size} bytes) exceeds {max} byte inline budget")]
    ThumbnailTooLarge { size: usize, max: usize },

    /// Thumbnail AEAD encryption or decryption failed.
    #[error("thumbnail AEAD cryptographic operation failed")]
    ThumbnailCryptoFailed,

    /// Underlying `crypto-core` streaming encryption, decryption, or integrity error.
    #[error("media cryptographic error: {0}")]
    Crypto(#[from] crypto_core::CryptoError),

    /// Requested file transfer or chunk range was rejected as unauthorized.
    #[error("peer is not authorized to access transfer {0}")]
    Unauthorized(String),

    /// Requested chunk range was empty, out of bounds, or exceeded the batch limit.
    #[error("invalid chunk range {start}..{end} (total chunks: {total})")]
    InvalidChunkRange { start: u32, end: u32, total: u32 },

    /// Received chunk sequence index did not match the expected sequential chunk.
    #[error("unexpected chunk index: expected {expected}, received {actual}")]
    UnexpectedChunkIndex { expected: u32, actual: u32 },

    /// Received encrypted chunk exceeded the maximum allowed frame size.
    #[error("media frame size {size} bytes exceeds maximum allowed {max} bytes")]
    FrameTooLarge { size: usize, max: usize },

    /// Per-chunk BLAKE3 digest did not match the transmitted encrypted payload.
    #[error("per-chunk BLAKE3 integrity verification failed for chunk {chunk_index}")]
    ChunkIntegrityFailed { chunk_index: u32 },

    /// Persisted checkpoint file was corrupted or belonged to a different transfer.
    #[error("resumable transfer checkpoint is invalid: {0}")]
    CorruptedCheckpoint(&'static str),

    /// Binary framing serialization/deserialization error on the media stream.
    #[error("media protocol framing error: {0}")]
    WireFormat(String),

    /// Iroh QUIC dial or stream transport error.
    #[error("P2P media transport error: {0}")]
    Transport(String),

    /// Network operation exceeded its deadline.
    #[error("media transfer timed out: {0}")]
    Timeout(&'static str),

    /// Filesystem or stream I/O error.
    #[error("media I/O error: {0}")]
    Io(#[from] std::io::Error),
}
