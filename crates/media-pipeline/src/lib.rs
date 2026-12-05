#![forbid(unsafe_code)]

//! Resumable, metadata-free file and video streaming pipeline for AnytimeChat.
//!
//! Strips EXIF, GPS, XMP, and camera serial metadata from images prior to encryption,
//! generates compact `< 5 KiB` `160x160` WebP inline previews, streams arbitrarily large
//! files in 64 KiB ChaCha20-Poly1305 (`BE32`) chunks using constant O(1) RAM, serves
//! authorized chunk ranges over a dedicated [`MEDIA_ALPN`] Iroh protocol handler, and
//! persists checkpoints so interrupted transfers resume seamlessly.

/// Secondary ALPN identifier dedicated to bulk encrypted media chunk transfers.
pub const MEDIA_ALPN: &[u8] = b"anytimechat/media/1";

pub mod error;
pub mod sanitizer;
pub mod transfer;

pub use error::MediaError;
pub use sanitizer::{
    MAX_THUMBNAIL_BYTES, MAX_THUMBNAIL_DIMENSION, decrypt_thumbnail_with_key,
    encrypt_thumbnail_with_key, generate_encrypted_thumbnail, sanitize_filename,
    strip_image_metadata,
};
pub use transfer::{
    AuthorizedFileGrant, ChunkRangeRequest, MediaTransferGrants, MediaTransferServer,
    TransferCheckpoint, TransferProgress, TransferStage, download_and_decrypt_media,
    prepare_outgoing_media, staged_encrypted_path,
};
