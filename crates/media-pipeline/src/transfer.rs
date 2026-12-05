//! Resumable, authorized 64 KiB chunked media staging, serving (`MEDIA_ALPN`),
//! and checkpointed downloading/decryption.

use std::collections::HashMap;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Cursor, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use bincode::Options;
use crypto_core::{
    ENCRYPTED_CHUNK_SIZE, STREAM_CHUNK_SIZE, StreamKey, decrypt_stream, encrypt_stream,
    generate_stream_nonce,
};
use iroh::endpoint::{Connection, RecvStream, SendStream};
use iroh::protocol::{AcceptError, ProtocolHandler};
use iroh::{Endpoint, EndpointId};
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use shared_proto::{FileOfferMetadata, MediaChunkResponse};
use tokio::sync::watch;
use zeroize::Zeroizing;

use crate::MEDIA_ALPN;
use crate::error::MediaError;
use crate::sanitizer::{encrypt_thumbnail_with_key, sanitize_filename, strip_image_metadata};

/// Maximum number of 64 KiB chunks requested per bidirectional QUIC stream batch (1 MiB).
const CHUNKS_PER_STREAM_BATCH: u32 = 16;

/// Hard maximum chunk count allowed in a single inbound `ChunkRangeRequest`.
const MAX_CHUNKS_PER_REQUEST: u32 = 64;

/// Hard upper bound for a single framed media chunk response (`65_552` bytes ciphertext + metadata).
const MAX_MEDIA_FRAME_BYTES: usize = ENCRYPTED_CHUNK_SIZE + 1_024;

/// Maximum serialized size of a `ChunkRangeRequest` frame.
const MAX_RANGE_REQUEST_BYTES: usize = 256;

/// Network timeouts for media QUIC dials and chunk stream I/O.
const MEDIA_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const MEDIA_IO_TIMEOUT: Duration = Duration::from_secs(30);

/// Request sent over [`MEDIA_ALPN`] asking a sender for encrypted chunks `start_chunk..end_chunk`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkRangeRequest {
    /// Transfer identifier matching a prior [`FileOfferMetadata::transfer_id`].
    pub transfer_id: [u8; 16],
    /// Inclusive zero-based starting chunk index.
    pub start_chunk: u32,
    /// Exclusive ending chunk index (`start_chunk < end_chunk <= total_chunks`).
    pub end_chunk: u32,
}

/// Wire status header returned by [`MediaTransferServer`] before streaming chunks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum ChunkRangeStatus {
    /// Peer is authorized and the requested chunk range will follow immediately.
    Authorized { chunk_count: u32 },
    /// Peer does not hold an active [`FileOfferMetadata`] grant for `transfer_id`.
    Unauthorized,
    /// Requested chunk range was invalid or out of bounds.
    InvalidRange { total_chunks: u32 },
    /// Server failed to read the staged encrypted file.
    InternalError,
}

/// Lifecycle phase reported via [`TransferProgress`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferStage {
    /// Fetching and verifying encrypted 64 KiB chunks from the remote peer.
    Downloading,
    /// All encrypted chunks received; running O(1) RAM AEAD decryption and BLAKE3 verification.
    DecryptingAndVerifying,
    /// Decrypted file atomically committed to `output_path`.
    Completed,
}

/// Real-time progress snapshot emitted over `tokio::sync::watch::Sender<TransferProgress>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransferProgress {
    pub transfer_id: [u8; 16],
    pub completed_chunks: u32,
    pub total_chunks: u32,
    pub encrypted_bytes_downloaded: u64,
    pub stage: TransferStage,
}

/// On-disk checkpoint enabling automatic resume from the last verified 64 KiB chunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferCheckpoint {
    pub transfer_id: [u8; 16],
    pub next_chunk_index: u32,
    pub total_chunks: u32,
    pub encrypted_bytes_downloaded: u64,
    pub expected_root_blake3: [u8; 32],
}

/// Active authorization grant binding a specific remote peer to a staged encrypted file.
#[derive(Debug, Clone)]
pub struct AuthorizedFileGrant {
    pub staged_path: PathBuf,
    pub total_chunks: u32,
    pub encrypted_size_bytes: u64,
}

/// Thread-safe registry of active `(EndpointId, transfer_id)` media download grants.
///
/// Ensures random peers connecting to [`MEDIA_ALPN`] cannot scrape staged files
/// unless the local user explicitly offered that file to them.
#[derive(Debug, Clone, Default)]
pub struct MediaTransferGrants {
    grants: Arc<RwLock<HashMap<(EndpointId, [u8; 16]), AuthorizedFileGrant>>>,
}

impl MediaTransferGrants {
    /// Creates an empty media authorization registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Authorizes `peer_id` to download encrypted chunks for `transfer_id` from `staged_path`.
    pub fn grant_access(
        &self,
        peer_id: EndpointId,
        transfer_id: [u8; 16],
        grant: AuthorizedFileGrant,
    ) {
        if let Ok(mut guard) = self.grants.write() {
            guard.insert((peer_id, transfer_id), grant);
        }
    }

    /// Revokes `peer_id`'s download authorization for `transfer_id`.
    pub fn revoke_access(&self, peer_id: EndpointId, transfer_id: [u8; 16]) -> bool {
        self.grants
            .write()
            .map(|mut guard| guard.remove(&(peer_id, transfer_id)).is_some())
            .unwrap_or(false)
    }

    /// Looks up an active authorization grant for `(peer_id, transfer_id)`.
    #[must_use]
    pub fn get_grant(
        &self,
        peer_id: EndpointId,
        transfer_id: [u8; 16],
    ) -> Option<AuthorizedFileGrant> {
        self.grants
            .read()
            .ok()
            .and_then(|guard| guard.get(&(peer_id, transfer_id)).cloned())
    }
}

/// Formats a 16-byte transfer ID as 32 lowercase hex characters for staging filenames.
fn format_transfer_id(id: &[u8; 16]) -> String {
    let mut hex = String::with_capacity(32);
    for byte in id {
        let _ = fmt::Write::write_fmt(&mut hex, format_args!("{byte:02x}"));
    }
    hex
}

/// Detects MIME type and whether the file is a supported image format for metadata stripping.
fn detect_mime_and_image_flag(path: &Path) -> (&'static str, bool) {
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .map(str::to_ascii_lowercase);

    match ext.as_deref() {
        Some("jpg" | "jpeg") => ("image/jpeg", true),
        Some("png") => ("image/png", true),
        Some("webp") => ("image/webp", true),
        Some("mp4" | "m4v") => ("video/mp4", false),
        Some("webm") => ("video/webm", false),
        Some("mov") => ("video/quicktime", false),
        Some("mkv") => ("video/x-matroska", false),
        Some("pdf") => ("application/pdf", false),
        Some("txt") => ("text/plain", false),
        _ => ("application/octet-stream", false),
    }
}

/// Returns the staged encrypted file path for a given `transfer_id` inside `staging_dir`.
#[must_use]
pub fn staged_encrypted_path(staging_dir: &Path, transfer_id: &[u8; 16]) -> PathBuf {
    staging_dir.join(format!("{}.enc", format_transfer_id(transfer_id)))
}

/// Prepares a local file or video for zero-trust P2P transfer:
/// 1. Sanitizes the filename against path traversal.
/// 2. If the file is a JPEG/PNG/WebP image, strips EXIF/GPS/XMP/camera serial metadata
///    via [`strip_image_metadata`] and generates an AEAD-encrypted `< 5 KiB` WebP thumbnail.
/// 3. Generates a fresh random 256-bit `FileKey` (wrapped in [`Zeroizing`]) and 7-byte nonce.
/// 4. Streams the file in 64 KiB (`65_536`-byte) ChaCha20-Poly1305 (`BE32`) chunks into
///    `staging_dir` using constant O(1) RAM while computing the encrypted BLAKE3 root digest.
///
/// Returns `(FileOfferMetadata, FileKey)` ready to send over the Double Ratchet control channel.
pub fn prepare_outgoing_media(
    source_path: &Path,
    staging_dir: &Path,
) -> Result<(FileOfferMetadata, Zeroizing<[u8; 32]>), MediaError> {
    fs::create_dir_all(staging_dir)?;

    let mut transfer_id = [0u8; 16];
    OsRng.fill_bytes(&mut transfer_id);

    let stream_key = StreamKey::generate();
    let file_key = Zeroizing::new(*stream_key.as_bytes());
    let stream_nonce = generate_stream_nonce();

    let sanitized_name = sanitize_filename(source_path);
    let (mime_type, is_image) = detect_mime_and_image_flag(source_path);
    let staged_path = staged_encrypted_path(staging_dir, &transfer_id);

    let (enc_result, encrypted_thumbnail) = if is_image {
        let raw_bytes = fs::read(source_path)?;
        let clean_bytes = strip_image_metadata(&raw_bytes)?;
        let enc_thumb = encrypt_thumbnail_with_key(&clean_bytes, &file_key, &stream_nonce)?;

        let out_file = File::create(&staged_path)?;
        let res = encrypt_stream(
            Cursor::new(&clean_bytes),
            out_file,
            &stream_key,
            &stream_nonce,
        )?;
        (res, Some(enc_thumb))
    } else {
        // Multi-gigabyte videos and arbitrary binaries stream directly in O(1) RAM.
        let src_file = File::open(source_path)?;
        let out_file = File::create(&staged_path)?;
        let res = encrypt_stream(src_file, out_file, &stream_key, &stream_nonce)?;
        (res, None)
    };

    let metadata = FileOfferMetadata {
        transfer_id,
        file_name: sanitized_name,
        mime_type: mime_type.to_owned(),
        total_size_bytes: enc_result.plaintext_bytes,
        chunk_size_bytes: u32::try_from(STREAM_CHUNK_SIZE).unwrap_or(65_536),
        total_chunks: enc_result.total_chunks,
        content_blake3: enc_result.encrypted_blake3,
        stream_key: *file_key,
        stream_nonce,
        encrypted_thumbnail,
    };

    Ok((metadata, file_key))
}

#[inline]
fn media_bincode_options(limit: usize) -> impl Options {
    bincode::DefaultOptions::new()
        .with_big_endian()
        .with_fixint_encoding()
        .with_limit(limit as u64)
        .reject_trailing_bytes()
}

async fn write_framed_message<T: Serialize>(
    send: &mut SendStream,
    value: &T,
    max_bytes: usize,
) -> Result<(), MediaError> {
    let payload = media_bincode_options(max_bytes)
        .serialize(value)
        .map_err(|err| MediaError::WireFormat(err.to_string()))?;

    if payload.len() > max_bytes {
        return Err(MediaError::FrameTooLarge {
            size: payload.len(),
            max: max_bytes,
        });
    }

    let len_u32 = u32::try_from(payload.len()).map_err(|_| MediaError::FrameTooLarge {
        size: payload.len(),
        max: max_bytes,
    })?;

    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&len_u32.to_be_bytes());
    frame.extend_from_slice(&payload);

    tokio::time::timeout(MEDIA_IO_TIMEOUT, send.write_all(&frame))
        .await
        .map_err(|_| MediaError::Timeout("writing media frame"))?
        .map_err(|err| MediaError::Transport(err.to_string()))?;

    Ok(())
}

async fn read_framed_message<T: for<'de> Deserialize<'de>>(
    recv: &mut RecvStream,
    max_bytes: usize,
) -> Result<T, MediaError> {
    let mut header = [0u8; 4];
    tokio::time::timeout(MEDIA_IO_TIMEOUT, recv.read_exact(&mut header))
        .await
        .map_err(|_| MediaError::Timeout("reading media frame header"))?
        .map_err(|err| MediaError::Transport(err.to_string()))?;

    let declared_len = u32::from_be_bytes(header) as usize;
    if declared_len == 0 || declared_len > max_bytes {
        return Err(MediaError::FrameTooLarge {
            size: declared_len,
            max: max_bytes,
        });
    }

    let mut payload = vec![0u8; declared_len];
    tokio::time::timeout(MEDIA_IO_TIMEOUT, recv.read_exact(&mut payload))
        .await
        .map_err(|_| MediaError::Timeout("reading media frame payload"))?
        .map_err(|err| MediaError::Transport(err.to_string()))?;

    let mut cursor: &[u8] = &payload;
    let decoded: T = media_bincode_options(max_bytes)
        .deserialize_from(&mut cursor)
        .map_err(|err| MediaError::WireFormat(err.to_string()))?;

    if !cursor.is_empty() {
        return Err(MediaError::WireFormat(
            "trailing garbage bytes in media frame".to_owned(),
        ));
    }

    Ok(decoded)
}

/// Reads a single encrypted chunk at zero-based `chunk_index` from a staged `.enc` file
/// in O(1) seek time and O(1) RAM.
fn read_staged_chunk(
    staged_path: &Path,
    chunk_index: u32,
    total_chunks: u32,
    transfer_id: [u8; 16],
) -> Result<MediaChunkResponse, MediaError> {
    let mut file = File::open(staged_path)?;
    let offset = u64::from(chunk_index) * (ENCRYPTED_CHUNK_SIZE as u64);
    file.seek(SeekFrom::Start(offset))?;

    let mut buf = vec![0u8; ENCRYPTED_CHUNK_SIZE];
    let mut read_total = 0usize;
    while read_total < buf.len() {
        match file.read(&mut buf[read_total..]) {
            Ok(0) => break,
            Ok(n) => read_total += n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(MediaError::Io(err)),
        }
    }
    buf.truncate(read_total);

    let chunk_blake3 = *blake3::hash(&buf).as_bytes();
    let is_final = chunk_index + 1 >= total_chunks;

    Ok(MediaChunkResponse {
        transfer_id,
        chunk_index,
        chunk_blake3,
        encrypted_data: buf,
        is_final,
    })
}

/// Secondary Iroh [`ProtocolHandler`] registered under [`MEDIA_ALPN`] (`b"anytimechat/media/1"`).
///
/// Serves authorized 64 KiB encrypted chunk ranges (`start_chunk..end_chunk`) on demand
/// while rejecting unauthorized peers before touching the filesystem.
#[derive(Debug, Clone)]
pub struct MediaTransferServer {
    grants: MediaTransferGrants,
}

impl MediaTransferServer {
    /// Creates a new media protocol handler backed by `grants`.
    #[must_use]
    pub fn new(grants: MediaTransferGrants) -> Self {
        Self { grants }
    }

    /// Returns a handle to the underlying authorization grants registry.
    #[must_use]
    pub fn grants(&self) -> &MediaTransferGrants {
        &self.grants
    }

    async fn serve_range_stream(
        &self,
        remote_peer: EndpointId,
        send: &mut SendStream,
        recv: &mut RecvStream,
    ) -> Result<(), MediaError> {
        let req: ChunkRangeRequest = read_framed_message(recv, MAX_RANGE_REQUEST_BYTES).await?;

        let Some(grant) = self.grants.get_grant(remote_peer, req.transfer_id) else {
            let _ =
                write_framed_message(send, &ChunkRangeStatus::Unauthorized, MAX_RANGE_REQUEST_BYTES)
                    .await;
            let _ = send.finish();
            return Err(MediaError::Unauthorized(format_transfer_id(
                &req.transfer_id,
            )));
        };

        let requested_count = req.end_chunk.saturating_sub(req.start_chunk);
        if req.start_chunk >= req.end_chunk
            || req.end_chunk > grant.total_chunks
            || requested_count > MAX_CHUNKS_PER_REQUEST
        {
            let _ = write_framed_message(
                send,
                &ChunkRangeStatus::InvalidRange {
                    total_chunks: grant.total_chunks,
                },
                MAX_RANGE_REQUEST_BYTES,
            )
            .await;
            let _ = send.finish();
            return Err(MediaError::InvalidChunkRange {
                start: req.start_chunk,
                end: req.end_chunk,
                total: grant.total_chunks,
            });
        }

        write_framed_message(
            send,
            &ChunkRangeStatus::Authorized {
                chunk_count: requested_count,
            },
            MAX_RANGE_REQUEST_BYTES,
        )
        .await?;

        for chunk_index in req.start_chunk..req.end_chunk {
            let staged_path = grant.staged_path.clone();
            let total_chunks = grant.total_chunks;
            let transfer_id = req.transfer_id;

            let chunk = tokio::task::spawn_blocking(move || {
                read_staged_chunk(&staged_path, chunk_index, total_chunks, transfer_id)
            })
            .await
            .map_err(|_| MediaError::Transport("chunk read worker panicked".to_owned()))?;

            match chunk {
                Ok(resp) => {
                    write_framed_message(send, &resp, MAX_MEDIA_FRAME_BYTES).await?;
                }
                Err(err) => {
                    let _ = write_framed_message(
                        send,
                        &ChunkRangeStatus::InternalError,
                        MAX_RANGE_REQUEST_BYTES,
                    )
                    .await;
                    let _ = send.finish();
                    return Err(err);
                }
            }
        }

        send.finish()
            .map_err(|err| MediaError::Transport(err.to_string()))?;
        Ok(())
    }
}

impl ProtocolHandler for MediaTransferServer {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        let remote_peer = connection.remote_id();

        loop {
            let (mut send, mut recv) = match connection.accept_bi().await {
                Ok(streams) => streams,
                Err(_) => return Ok(()),
            };

            if let Err(err) = self
                .serve_range_stream(remote_peer, &mut send, &mut recv)
                .await
            {
                if matches!(err, MediaError::Unauthorized(_)) {
                    connection.close(403u32.into(), b"unauthorized media request");
                }
                return Err(AcceptError::from_err(err));
            }
        }
    }
}

fn checkpoint_paths(checkpoint_dir: &Path, transfer_id: &[u8; 16]) -> (PathBuf, PathBuf) {
    let id_hex = format_transfer_id(transfer_id);
    (
        checkpoint_dir.join(format!("{id_hex}.part")),
        checkpoint_dir.join(format!("{id_hex}.ckpt")),
    )
}

/// Persists a [`TransferCheckpoint`] atomically via temp-file + rename.
fn save_checkpoint_atomic(ckpt_path: &Path, ckpt: &TransferCheckpoint) -> Result<(), MediaError> {
    let encoded = media_bincode_options(MAX_RANGE_REQUEST_BYTES)
        .serialize(ckpt)
        .map_err(|err| MediaError::WireFormat(err.to_string()))?;

    let tmp_path = ckpt_path.with_extension("ckpt.tmp");
    {
        let mut f = File::create(&tmp_path)?;
        f.write_all(&encoded)?;
        f.sync_all()?;
    }
    fs::rename(&tmp_path, ckpt_path)?;
    Ok(())
}

/// Loads and validates an existing resumable checkpoint (truncating any torn tail bytes
/// on `.part` if the previous run crashed mid-write).
fn load_or_init_checkpoint(
    part_path: &Path,
    ckpt_path: &Path,
    offer: &FileOfferMetadata,
) -> Result<TransferCheckpoint, MediaError> {
    if ckpt_path.exists() && part_path.exists() {
        let bytes = fs::read(ckpt_path)?;
        let mut cursor: &[u8] = &bytes;
        if let Ok(ckpt) =
            media_bincode_options(MAX_RANGE_REQUEST_BYTES).deserialize_from::<_, TransferCheckpoint>(
                &mut cursor,
            )
        {
            if cursor.is_empty()
                && ckpt.transfer_id == offer.transfer_id
                && ckpt.total_chunks == offer.total_chunks
                && ckpt.expected_root_blake3 == offer.content_blake3
                && ckpt.next_chunk_index <= offer.total_chunks
            {
                let expected_part_len = ckpt.encrypted_bytes_downloaded;
                let file_len = fs::metadata(part_path)?.len();
                if file_len >= expected_part_len {
                    if file_len > expected_part_len {
                        // Trim torn trailing bytes from an interrupted write.
                        let f = OpenOptions::new().write(true).open(part_path)?;
                        f.set_len(expected_part_len)?;
                    }
                    return Ok(ckpt);
                }
            }
        }
    }

    // Start fresh if no valid checkpoint matches this transfer.
    let _ = fs::remove_file(part_path);
    let _ = fs::remove_file(ckpt_path);
    let fresh = TransferCheckpoint {
        transfer_id: offer.transfer_id,
        next_chunk_index: 0,
        total_chunks: offer.total_chunks,
        encrypted_bytes_downloaded: 0,
        expected_root_blake3: offer.content_blake3,
    };
    save_checkpoint_atomic(ckpt_path, &fresh)?;
    Ok(fresh)
}

/// Downloads encrypted 64 KiB chunks from `sender_peer` over [`MEDIA_ALPN`] with
/// automatic checkpoint resume, verifies every chunk's BLAKE3 digest, emits real-time
/// [`TransferProgress`] updates on `progress_tx`, and performs constant-memory O(1) RAM
/// ChaCha20-Poly1305 (`DecryptorBE32`) decryption + whole-stream BLAKE3 verification.
pub async fn download_and_decrypt_media(
    endpoint: &Endpoint,
    sender_peer: EndpointId,
    offer: &FileOfferMetadata,
    file_key: &Zeroizing<[u8; 32]>,
    output_path: &Path,
    checkpoint_dir: &Path,
    progress_tx: watch::Sender<TransferProgress>,
) -> Result<PathBuf, MediaError> {
    fs::create_dir_all(checkpoint_dir)?;
    if let Some(parent) = output_path.parent() {
        fs::create_dir_all(parent)?;
    }

    let (part_path, ckpt_path) = checkpoint_paths(checkpoint_dir, &offer.transfer_id);
    let mut ckpt = load_or_init_checkpoint(&part_path, &ckpt_path, offer)?;

    let _ = progress_tx.send(TransferProgress {
        transfer_id: offer.transfer_id,
        completed_chunks: ckpt.next_chunk_index,
        total_chunks: offer.total_chunks,
        encrypted_bytes_downloaded: ckpt.encrypted_bytes_downloaded,
        stage: TransferStage::Downloading,
    });

    if ckpt.next_chunk_index < offer.total_chunks {
        let connection = tokio::time::timeout(
            MEDIA_CONNECT_TIMEOUT,
            endpoint.connect(sender_peer, MEDIA_ALPN),
        )
        .await
        .map_err(|_| MediaError::Timeout("connecting to media peer"))?
        .map_err(|err| MediaError::Transport(err.to_string()))?;

        while ckpt.next_chunk_index < offer.total_chunks {
            let start_chunk = ckpt.next_chunk_index;
            let end_chunk = start_chunk
                .saturating_add(CHUNKS_PER_STREAM_BATCH)
                .min(offer.total_chunks);

            let (mut send, mut recv) =
                tokio::time::timeout(MEDIA_IO_TIMEOUT, connection.open_bi())
                    .await
                    .map_err(|_| MediaError::Timeout("opening media chunk stream"))?
                    .map_err(|err| MediaError::Transport(err.to_string()))?;

            let req = ChunkRangeRequest {
                transfer_id: offer.transfer_id,
                start_chunk,
                end_chunk,
            };
            write_framed_message(&mut send, &req, MAX_RANGE_REQUEST_BYTES).await?;
            send.finish()
                .map_err(|err| MediaError::Transport(err.to_string()))?;

            let status: ChunkRangeStatus =
                read_framed_message(&mut recv, MAX_RANGE_REQUEST_BYTES).await?;
            match status {
                ChunkRangeStatus::Authorized { chunk_count }
                    if chunk_count == end_chunk - start_chunk => {}
                ChunkRangeStatus::Unauthorized => {
                    return Err(MediaError::Unauthorized(format_transfer_id(
                        &offer.transfer_id,
                    )));
                }
                ChunkRangeStatus::InvalidRange { total_chunks } => {
                    return Err(MediaError::InvalidChunkRange {
                        start: start_chunk,
                        end: end_chunk,
                        total: total_chunks,
                    });
                }
                _ => {
                    return Err(MediaError::Transport(
                        "remote media server reported an internal error".to_owned(),
                    ));
                }
            }

            for expected_idx in start_chunk..end_chunk {
                let resp: MediaChunkResponse =
                    read_framed_message(&mut recv, MAX_MEDIA_FRAME_BYTES).await?;

                if resp.transfer_id != offer.transfer_id {
                    return Err(MediaError::WireFormat(
                        "mismatched transfer_id in chunk response".to_owned(),
                    ));
                }
                if resp.chunk_index != expected_idx {
                    return Err(MediaError::UnexpectedChunkIndex {
                        expected: expected_idx,
                        actual: resp.chunk_index,
                    });
                }

                // Verify per-chunk BLAKE3 digest BEFORE persisting to `.part`.
                let computed_chunk_hash = *blake3::hash(&resp.encrypted_data).as_bytes();
                if computed_chunk_hash != resp.chunk_blake3 {
                    return Err(MediaError::ChunkIntegrityFailed {
                        chunk_index: expected_idx,
                    });
                }

                let part_path_clone = part_path.clone();
                let ckpt_path_clone = ckpt_path.clone();
                let chunk_len = resp.encrypted_data.len() as u64;
                let next_ckpt = TransferCheckpoint {
                    transfer_id: offer.transfer_id,
                    next_chunk_index: expected_idx + 1,
                    total_chunks: offer.total_chunks,
                    encrypted_bytes_downloaded: ckpt.encrypted_bytes_downloaded + chunk_len,
                    expected_root_blake3: offer.content_blake3,
                };

                tokio::task::spawn_blocking(move || -> Result<(), MediaError> {
                    let mut part_file = OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(&part_path_clone)?;
                    part_file.write_all(&resp.encrypted_data)?;
                    part_file.flush()?;
                    save_checkpoint_atomic(&ckpt_path_clone, &next_ckpt)?;
                    Ok(())
                })
                .await
                .map_err(|_| MediaError::Transport("checkpoint write task panicked".to_owned()))??;

                ckpt = next_ckpt;
                let _ = progress_tx.send(TransferProgress {
                    transfer_id: offer.transfer_id,
                    completed_chunks: ckpt.next_chunk_index,
                    total_chunks: offer.total_chunks,
                    encrypted_bytes_downloaded: ckpt.encrypted_bytes_downloaded,
                    stage: TransferStage::Downloading,
                });
            }
        }
    }

    let _ = progress_tx.send(TransferProgress {
        transfer_id: offer.transfer_id,
        completed_chunks: offer.total_chunks,
        total_chunks: offer.total_chunks,
        encrypted_bytes_downloaded: ckpt.encrypted_bytes_downloaded,
        stage: TransferStage::DecryptingAndVerifying,
    });

    // Stream-decrypt `.part` into a temporary file, authenticating every AEAD tag
    // and verifying the whole-stream BLAKE3 root digest in O(1) RAM.
    let tmp_output = output_path.with_extension("decrypting.tmp");
    let part_for_dec = part_path.clone();
    let tmp_for_dec = tmp_output.clone();
    let stream_key = StreamKey::new(**file_key);
    let stream_nonce = offer.stream_nonce;
    let expected_root = offer.content_blake3;

    tokio::task::spawn_blocking(move || -> Result<(), MediaError> {
        let encrypted_reader = File::open(&part_for_dec)?;
        let plaintext_writer = File::create(&tmp_for_dec)?;
        decrypt_stream(
            encrypted_reader,
            plaintext_writer,
            &stream_key,
            &stream_nonce,
            Some(&expected_root),
        )?;
        Ok(())
    })
    .await
    .map_err(|_| MediaError::Transport("decrypt task panicked".to_owned()))??;

    fs::rename(&tmp_output, output_path)?;
    let _ = fs::remove_file(&part_path);
    let _ = fs::remove_file(&ckpt_path);

    let _ = progress_tx.send(TransferProgress {
        transfer_id: offer.transfer_id,
        completed_chunks: offer.total_chunks,
        total_chunks: offer.total_chunks,
        encrypted_bytes_downloaded: ckpt.encrypted_bytes_downloaded,
        stage: TransferStage::Completed,
    });

    Ok(output_path.to_path_buf())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use image::{ImageBuffer, ImageFormat, Rgb};
    use img_parts::jpeg::Jpeg;
    use img_parts::{Bytes, ImageEXIF};
    use iroh::SecretKey;

    use super::*;
    use crate::sanitizer::{MAX_THUMBNAIL_BYTES, decrypt_thumbnail_with_key};

    static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(1);

    struct TempWorkDir {
        dir: PathBuf,
    }

    impl TempWorkDir {
        fn new(label: &str) -> Self {
            let n = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "anytimechat_media_{label}_{}_{}",
                std::process::id(),
                n
            ));
            fs::create_dir_all(&dir).unwrap();
            Self { dir }
        }

        fn path(&self) -> &Path {
            &self.dir
        }
    }

    impl Drop for TempWorkDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn prepare_outgoing_media_strips_exif_and_encrypts_inline_thumbnail() {
        let work = TempWorkDir::new("prepare_img");
        let src_path = work.path().join("vacation_gps.jpg");
        let staging_dir = work.path().join("staging");

        let img = ImageBuffer::from_fn(240, 180, |x, y| Rgb([(x % 255) as u8, (y % 255) as u8, 80]));
        let mut raw_jpg = Vec::new();
        image::DynamicImage::ImageRgb8(img)
            .write_to(&mut Cursor::new(&mut raw_jpg), ImageFormat::Jpeg)
            .unwrap();

        let mut jpeg = Jpeg::from_bytes(Bytes::from(raw_jpg)).unwrap();
        jpeg.set_exif(Some(Bytes::from_static(b"Exif\0\0GPS_COORDS_SECRET_12345")));
        let mut dirty_jpg = Vec::new();
        jpeg.encoder().write_to(&mut dirty_jpg).unwrap();
        fs::write(&src_path, &dirty_jpg).unwrap();

        let (offer, file_key) =
            prepare_outgoing_media(&src_path, &staging_dir).expect("prepare image succeeds");

        assert_eq!(offer.file_name, "vacation_gps.jpg");
        assert_eq!(offer.mime_type, "image/jpeg");
        assert_eq!(offer.chunk_size_bytes as usize, STREAM_CHUNK_SIZE);
        assert!(offer.total_chunks >= 1);

        // Decrypt the inline thumbnail and verify it is valid < 5 KB WebP.
        let enc_thumb = offer
            .encrypted_thumbnail
            .as_ref()
            .expect("image offer includes encrypted thumbnail");
        let webp_thumb = decrypt_thumbnail_with_key(enc_thumb, &file_key, &offer.stream_nonce)
            .expect("thumbnail decrypts cleanly");
        assert!(webp_thumb.len() < MAX_THUMBNAIL_BYTES);
        assert_eq!(&webp_thumb[0..4], b"RIFF");
        assert_eq!(&webp_thumb[8..12], b"WEBP");

        // Decrypt staged file and verify EXIF GPS metadata is completely absent.
        let staged_file = staged_encrypted_path(&staging_dir, &offer.transfer_id);
        let mut recovered = Vec::new();
        decrypt_stream(
            File::open(&staged_file).unwrap(),
            &mut recovered,
            &StreamKey::new(*file_key),
            &offer.stream_nonce,
            Some(&offer.content_blake3),
        )
        .expect("staged file decrypts and verifies BLAKE3 root");

        assert!(!recovered.windows(10).any(|w| w == b"GPS_COORDS"));
        assert!(image::load_from_memory(&recovered).is_ok());
    }

    #[test]
    fn resumable_checkpoint_recovers_after_simulated_interruption_and_torn_write() {
        let work = TempWorkDir::new("resume_video");
        let src_path = work.path().join("clip.mp4");
        let staging_dir = work.path().join("staging");
        let ckpt_dir = work.path().join("checkpoints");
        fs::create_dir_all(&ckpt_dir).unwrap();

        // Create a 210 KiB pseudo-video payload spanning 4 chunks (3 full 64 KiB + 1 tail).
        let original_video: Vec<u8> = (0..(STREAM_CHUNK_SIZE * 3 + 13_312))
            .map(|i| ((i * 19 + 7) % 251) as u8)
            .collect();
        fs::write(&src_path, &original_video).unwrap();

        let (offer, file_key) =
            prepare_outgoing_media(&src_path, &staging_dir).expect("prepare video succeeds");
        assert_eq!(offer.total_chunks, 4);
        assert!(offer.encrypted_thumbnail.is_none());

        let staged = staged_encrypted_path(&staging_dir, &offer.transfer_id);
        let (part_path, ckpt_path) = checkpoint_paths(&ckpt_dir, &offer.transfer_id);

        // Simulate receiving chunks 0 and 1, followed by a crash with 77 torn trailing bytes.
        let c0 = read_staged_chunk(&staged, 0, offer.total_chunks, offer.transfer_id).unwrap();
        let c1 = read_staged_chunk(&staged, 1, offer.total_chunks, offer.transfer_id).unwrap();
        {
            let mut part = File::create(&part_path).unwrap();
            part.write_all(&c0.encrypted_data).unwrap();
            part.write_all(&c1.encrypted_data).unwrap();
            part.write_all(&[0xDE; 77]).unwrap(); // Torn write tail!
        }
        let saved = TransferCheckpoint {
            transfer_id: offer.transfer_id,
            next_chunk_index: 2,
            total_chunks: offer.total_chunks,
            encrypted_bytes_downloaded: (c0.encrypted_data.len() + c1.encrypted_data.len()) as u64,
            expected_root_blake3: offer.content_blake3,
        };
        save_checkpoint_atomic(&ckpt_path, &saved).unwrap();

        // Resuming trims the 77 torn bytes and starts cleanly at chunk 2.
        let resumed = load_or_init_checkpoint(&part_path, &ckpt_path, &offer).unwrap();
        assert_eq!(resumed.next_chunk_index, 2);
        assert_eq!(
            fs::metadata(&part_path).unwrap().len(),
            saved.encrypted_bytes_downloaded
        );

        // Append remaining chunks 2 and 3 and verify full AEAD + BLAKE3 decryption.
        {
            let mut part = OpenOptions::new().append(true).open(&part_path).unwrap();
            for idx in resumed.next_chunk_index..offer.total_chunks {
                let chunk =
                    read_staged_chunk(&staged, idx, offer.total_chunks, offer.transfer_id).unwrap();
                assert_eq!(*blake3::hash(&chunk.encrypted_data).as_bytes(), chunk.chunk_blake3);
                part.write_all(&chunk.encrypted_data).unwrap();
            }
        }

        let mut recovered = Vec::new();
        decrypt_stream(
            File::open(&part_path).unwrap(),
            &mut recovered,
            &StreamKey::new(*file_key),
            &offer.stream_nonce,
            Some(&offer.content_blake3),
        )
        .expect("resumed stream decrypts cleanly");

        assert_eq!(recovered, original_video);
    }

    #[test]
    fn authorization_grants_block_unlisted_peers_from_scraping_files() {
        let grants = MediaTransferGrants::new();
        let allowed_peer = SecretKey::from_bytes(&[0x11; 32]).public();
        let attacker_peer = SecretKey::from_bytes(&[0x99; 32]).public();
        let transfer_id = [0xAB; 16];

        grants.grant_access(
            allowed_peer,
            transfer_id,
            AuthorizedFileGrant {
                staged_path: PathBuf::from("/tmp/example.enc"),
                total_chunks: 10,
                encrypted_size_bytes: 655_520,
            },
        );

        assert!(grants.get_grant(allowed_peer, transfer_id).is_some());
        assert!(grants.get_grant(attacker_peer, transfer_id).is_none());

        assert!(grants.revoke_access(allowed_peer, transfer_id));
        assert!(grants.get_grant(allowed_peer, transfer_id).is_none());
    }
}
