#![forbid(unsafe_code)]

//! Binary control-plane wire protocol for AnytimeChat.
//!
//! All control messages are wrapped in a versioned [`WireEnvelope`], serialized
//! deterministically with big-endian fixed-width `bincode`, and framed with a
//! 4-byte big-endian unsigned payload length prefix:
//!
//! ```text
//! +------------------------+----------------------------------------+
//! | payload_len: u32 (BE)  | bincode(WireEnvelope) [1..=65_536 B]   |
//! +------------------------+----------------------------------------+
//! ```
//!
//! Frames exceeding [`MAX_CONTROL_FRAME_BYTES`] or containing trailing bytes are
//! rejected unconditionally to guard against memory exhaustion and smuggling attacks.

use bincode::Options;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroize;

/// Hard upper bound (64 KiB) for any single control-plane frame payload.
///
/// Enforced before allocation during both encoding and decoding to prevent
/// denial-of-service via memory exhaustion.
pub const MAX_CONTROL_FRAME_BYTES: usize = 65_536;

/// Size in bytes of the big-endian `u32` frame length prefix.
pub const FRAME_LENGTH_PREFIX_BYTES: usize = 4;

/// Active binary wire protocol version.
pub const PROTOCOL_VERSION: u16 = 1;

/// Errors returned while framing, encoding, or decoding wire protocol messages.
#[derive(Debug, Error)]
pub enum ProtoError {
    /// Input buffer is shorter than the 4-byte big-endian length prefix.
    #[error("frame header truncated: got {actual} bytes, expected at least {expected}")]
    TruncatedHeader { actual: usize, expected: usize },

    /// Frame length prefix declared zero payload bytes.
    #[error("frame payload is empty (declared length 0)")]
    EmptyFrame,

    /// Serialized or declared frame payload exceeds [`MAX_CONTROL_FRAME_BYTES`].
    #[error("frame payload size {size} bytes exceeds maximum allowed {max} bytes")]
    FrameTooLarge { size: usize, max: usize },

    /// Input buffer contains fewer payload bytes than declared by the length prefix.
    #[error("incomplete frame payload: expected {expected} bytes, got {actual} bytes")]
    IncompleteFrame { expected: usize, actual: usize },

    /// Input buffer or declared payload contains unconsumed trailing garbage bytes.
    #[error("trailing garbage detected: expected {expected} payload bytes, got {actual} bytes")]
    TrailingBytes { expected: usize, actual: usize },

    /// Envelope declares an unsupported wire protocol version.
    #[error("unsupported protocol version {found} (expected {expected})")]
    UnsupportedVersion { found: u16, expected: u16 },

    /// Deterministic binary serialization failed.
    #[error("wire serialization failed: {0}")]
    Serialization(#[source] bincode::Error),

    /// Deterministic binary deserialization failed (corrupted data or limit exceeded).
    #[error("wire deserialization failed: {0}")]
    Deserialization(#[source] bincode::Error),
}

/// Fixed-size 64-byte Ed25519 signature wrapper with canonical fixed-length
/// `serde` serialization (no length prefix overhead on the wire).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ed25519Signature(pub [u8; 64]);

impl Serialize for Ed25519Signature {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use serde::ser::SerializeTuple;
        let mut tuple = serializer.serialize_tuple(64)?;
        for byte in &self.0 {
            tuple.serialize_element(byte)?;
        }
        tuple.end()
    }
}

impl<'de> Deserialize<'de> for Ed25519Signature {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct SignatureVisitor;

        impl<'de> serde::de::Visitor<'de> for SignatureVisitor {
            type Value = Ed25519Signature;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a fixed 64-byte Ed25519 signature")
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                let mut bytes = [0u8; 64];
                for (index, slot) in bytes.iter_mut().enumerate() {
                    *slot = seq
                        .next_element()?
                        .ok_or_else(|| serde::de::Error::invalid_length(index, &self))?;
                }
                Ok(Ed25519Signature(bytes))
            }
        }

        deserializer.deserialize_tuple(64, SignatureVisitor)
    }
}

/// Top-level versioned envelope transmitted over every control-plane frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireEnvelope {
    /// Wire protocol version; must equal [`PROTOCOL_VERSION`].
    pub version: u16,
    /// Globally unique 128-bit message/correlation identifier.
    pub message_id: [u8; 16],
    /// UTC Unix timestamp in milliseconds when the envelope was created.
    pub timestamp_ms: u64,
    /// Concrete control-plane message variant.
    pub payload: ControlMessage,
}

impl WireEnvelope {
    /// Constructs a new [`WireEnvelope`] tagged with [`PROTOCOL_VERSION`].
    #[must_use]
    pub const fn new(message_id: [u8; 16], timestamp_ms: u64, payload: ControlMessage) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            message_id,
            timestamp_ms,
            payload,
        }
    }
}

/// Discriminated union of all AnytimeChat control-plane protocol messages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ControlMessage {
    /// Public key material used to establish an asynchronous X3DH/Olm session.
    PreKeyBundle(PreKeyBundlePayload),
    /// End-to-end encrypted Double Ratchet / Olm message ciphertext.
    RatchetMessage(RatchetCiphertext),
    /// Metadata announcing an encrypted chunked media/file transfer.
    FileOffer(FileOfferMetadata),
    /// Pull request for a specific encrypted media chunk by index.
    MediaChunkRequest(MediaChunkRequest),
    /// Response carrying an encrypted media chunk and its BLAKE3 digest.
    MediaChunkResponse(MediaChunkResponse),
    /// Explicit delivery, read, or rejection acknowledgement for a prior message.
    DeliveryAck(DeliveryAck),
    /// Liveness probe carrying a caller-chosen nonce.
    Ping { nonce: u64 },
    /// Liveness reply echoing the nonce from a [`ControlMessage::Ping`].
    Pong { nonce: u64 },
}

/// Cryptographic pre-key bundle published by a peer for session initiation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreKeyBundlePayload {
    /// Long-term Ed25519 identity verifying key.
    pub identity_ed25519_key: [u8; 32],
    /// Long-term Curve25519 Diffie-Hellman identity key.
    pub identity_curve25519_key: [u8; 32],
    /// Medium-term Curve25519 signed pre-key.
    pub signed_prekey: [u8; 32],
    /// Ed25519 signature over `signed_prekey` produced by `identity_ed25519_key`.
    pub signed_prekey_signature: Ed25519Signature,
    /// Optional single-use Curve25519 one-time pre-key.
    pub one_time_prekey: Option<[u8; 32]>,
    /// Identifier of `one_time_prekey` when present.
    pub one_time_prekey_id: Option<u32>,
}

/// Distinguishes initial Olm pre-key handshake ciphertexts from steady-state ratchet messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RatchetMessageType {
    /// Initial session-establishing pre-key ciphertext (`vodozemac` PreKey message).
    PreKey,
    /// Subsequent Double Ratchet ciphertext (`vodozemac` Normal message).
    Normal,
}

/// Encrypted payload produced by the `crypto-core` Double Ratchet engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RatchetCiphertext {
    /// Ratchet message classification (`PreKey` vs `Normal`).
    pub message_type: RatchetMessageType,
    /// Sender's 32-byte device/node public key identifier.
    pub sender_device_id: [u8; 32],
    /// Opaque 128-bit session identifier for fast local lookup.
    pub session_id: [u8; 16],
    /// Raw serialized ciphertext bytes from the ratchet session.
    pub ciphertext: Vec<u8>,
}

/// Announcement metadata for a chunked, stream-encrypted file transfer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
pub struct FileOfferMetadata {
    /// Unique 128-bit transfer identifier.
    pub transfer_id: [u8; 16],
    /// Sanitized display file name (e.g., `"photo.webp"`).
    pub file_name: String,
    /// MIME media type (e.g., `"image/webp"`).
    pub mime_type: String,
    /// Unencrypted total file length in bytes.
    pub total_size_bytes: u64,
    /// Nominal chunk size in bytes used during streaming encryption.
    pub chunk_size_bytes: u32,
    /// Total number of chunks in the transfer.
    pub total_chunks: u32,
    /// BLAKE3 digest covering the complete plaintext file.
    pub content_blake3: [u8; 32],
    /// Symmetric 256-bit ChaCha20-Poly1305 content encryption key.
    pub stream_key: [u8; 32],
    /// 7-byte nonce prefix for `chacha20poly1305::aead::stream::StreamBE32`.
    pub stream_nonce: [u8; 7],
    /// Optional AEAD-encrypted `< 5 KiB` WebP thumbnail for instant inline previews.
    pub encrypted_thumbnail: Option<Vec<u8>>,
}

/// Request from a receiver to pull a single chunk of an active file transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct MediaChunkRequest {
    /// Transfer identifier matching a prior [`FileOfferMetadata`].
    pub transfer_id: [u8; 16],
    /// Zero-based chunk sequence index.
    pub chunk_index: u32,
}

/// Response containing one encrypted media chunk and its integrity hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaChunkResponse {
    /// Transfer identifier matching a prior [`FileOfferMetadata`].
    pub transfer_id: [u8; 16],
    /// Zero-based chunk sequence index.
    pub chunk_index: u32,
    /// BLAKE3 digest of `encrypted_data` for per-chunk authenticity before decryption.
    pub chunk_blake3: [u8; 32],
    /// AEAD-encrypted chunk ciphertext bytes.
    pub encrypted_data: Vec<u8>,
    /// Indicates whether this is the terminal chunk of the transfer.
    pub is_final: bool,
}

/// Terminal disposition reported in a [`DeliveryAck`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AckStatus {
    /// Message was received and durably persisted by the recipient device.
    Delivered,
    /// Message was rendered/read by the recipient user.
    Read,
    /// Message could not be processed (e.g., unknown session or policy rejection).
    Rejected { reason_code: u16 },
}

/// Explicit acknowledgement referencing a previously received [`WireEnvelope::message_id`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DeliveryAck {
    /// `message_id` of the acknowledged [`WireEnvelope`].
    pub acked_message_id: [u8; 16],
    /// Resulting delivery/read status.
    pub status: AckStatus,
    /// Recipient UTC Unix timestamp in milliseconds.
    pub received_at_ms: u64,
}

/// Canonical bincode configuration used for wire encoding and decoding.
///
/// Big-endian fixed-width integers keep framing canonical across platforms,
/// `.with_limit(MAX_CONTROL_FRAME_BYTES as u64)` blocks OOM allocation attacks
/// from forged collection length prefixes, and `.reject_trailing_bytes()`
/// prevents payload smuggling.
#[inline]
fn bincode_wire_options() -> impl Options {
    bincode::DefaultOptions::new()
        .with_big_endian()
        .with_fixint_encoding()
        .with_limit(MAX_CONTROL_FRAME_BYTES as u64)
        .reject_trailing_bytes()
}

/// Unbounded size-computation configuration matching [`bincode_wire_options`].
///
/// Used exclusively with `Options::serialized_size` (which performs zero heap
/// allocation) so [`encode_frame`] can report the exact offending byte count in
/// [`ProtoError::FrameTooLarge`] before allocating a buffer.
#[inline]
fn bincode_size_options() -> impl Options {
    bincode::DefaultOptions::new()
        .with_big_endian()
        .with_fixint_encoding()
        .with_no_limit()
}

/// Parses and validates a 4-byte big-endian frame length prefix before reading
/// the payload body from a network stream.
pub fn decode_frame_length(
    header: [u8; FRAME_LENGTH_PREFIX_BYTES],
) -> Result<usize, ProtoError> {
    let declared_len = u32::from_be_bytes(header) as usize;
    if declared_len == 0 {
        return Err(ProtoError::EmptyFrame);
    }
    if declared_len > MAX_CONTROL_FRAME_BYTES {
        return Err(ProtoError::FrameTooLarge {
            size: declared_len,
            max: MAX_CONTROL_FRAME_BYTES,
        });
    }
    Ok(declared_len)
}

/// Serializes a [`WireEnvelope`] into a length-prefixed binary frame.
///
/// Output layout: `[payload_len: 4-byte big-endian u32][bincode payload]`.
///
/// # Errors
///
/// Returns:
/// - [`ProtoError::UnsupportedVersion`] if `envelope.version != PROTOCOL_VERSION`.
/// - [`ProtoError::FrameTooLarge`] if the serialized payload exceeds [`MAX_CONTROL_FRAME_BYTES`].
/// - [`ProtoError::Serialization`] if `bincode` fails to serialize the envelope.
pub fn encode_frame(envelope: &WireEnvelope) -> Result<Vec<u8>, ProtoError> {
    if envelope.version != PROTOCOL_VERSION {
        return Err(ProtoError::UnsupportedVersion {
            found: envelope.version,
            expected: PROTOCOL_VERSION,
        });
    }

    let serialized_size = bincode_size_options()
        .serialized_size(envelope)
        .map_err(ProtoError::Serialization)?;

    let payload_len = usize::try_from(serialized_size).map_err(|_| ProtoError::FrameTooLarge {
        size: usize::MAX,
        max: MAX_CONTROL_FRAME_BYTES,
    })?;

    if payload_len == 0 {
        return Err(ProtoError::EmptyFrame);
    }

    if payload_len > MAX_CONTROL_FRAME_BYTES {
        return Err(ProtoError::FrameTooLarge {
            size: payload_len,
            max: MAX_CONTROL_FRAME_BYTES,
        });
    }

    let payload_len_u32 = u32::try_from(payload_len).map_err(|_| ProtoError::FrameTooLarge {
        size: payload_len,
        max: MAX_CONTROL_FRAME_BYTES,
    })?;

    let mut frame = Vec::with_capacity(FRAME_LENGTH_PREFIX_BYTES + payload_len);
    frame.extend_from_slice(&payload_len_u32.to_be_bytes());

    bincode_wire_options()
        .serialize_into(&mut frame, envelope)
        .map_err(ProtoError::Serialization)?;

    Ok(frame)
}

/// Validates and decodes a single length-prefixed binary frame into a [`WireEnvelope`].
///
/// Rejects truncated headers, zero-length frames, frames exceeding
/// [`MAX_CONTROL_FRAME_BYTES`], incomplete payloads, trailing garbage bytes
/// (both outside and inside the declared length), corrupted bincode payloads,
/// forged oversized collection length prefixes, and unsupported protocol versions.
///
/// # Errors
///
/// Returns a structured [`ProtoError`] describing why the frame was rejected.
pub fn decode_frame(frame: &[u8]) -> Result<WireEnvelope, ProtoError> {
    if frame.len() < FRAME_LENGTH_PREFIX_BYTES {
        return Err(ProtoError::TruncatedHeader {
            actual: frame.len(),
            expected: FRAME_LENGTH_PREFIX_BYTES,
        });
    }

    let header = [frame[0], frame[1], frame[2], frame[3]];
    let declared_len = decode_frame_length(header)?;

    let actual_payload_len = frame.len() - FRAME_LENGTH_PREFIX_BYTES;
    if actual_payload_len < declared_len {
        return Err(ProtoError::IncompleteFrame {
            expected: declared_len,
            actual: actual_payload_len,
        });
    }
    if actual_payload_len > declared_len {
        return Err(ProtoError::TrailingBytes {
            expected: declared_len,
            actual: actual_payload_len,
        });
    }

    let payload = &frame[FRAME_LENGTH_PREFIX_BYTES..];
    let mut cursor = payload;
    let envelope: WireEnvelope = bincode_wire_options()
        .deserialize_from(&mut cursor)
        .map_err(ProtoError::Deserialization)?;

    if !cursor.is_empty() {
        return Err(ProtoError::TrailingBytes {
            expected: payload.len() - cursor.len(),
            actual: payload.len(),
        });
    }

    if envelope.version != PROTOCOL_VERSION {
        return Err(ProtoError::UnsupportedVersion {
            found: envelope.version,
            expected: PROTOCOL_VERSION,
        });
    }

    Ok(envelope)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn sample_envelope(payload: ControlMessage) -> WireEnvelope {
        WireEnvelope::new([0x42; 16], 1_765_000_000_000, payload)
    }

    #[test]
    fn round_trip_all_control_message_variants() {
        let cases = vec![
            sample_envelope(ControlMessage::PreKeyBundle(PreKeyBundlePayload {
                identity_ed25519_key: [0x11; 32],
                identity_curve25519_key: [0x22; 32],
                signed_prekey: [0x33; 32],
                signed_prekey_signature: Ed25519Signature([0x44; 64]),
                one_time_prekey: Some([0x55; 32]),
                one_time_prekey_id: Some(7),
            })),
            sample_envelope(ControlMessage::PreKeyBundle(PreKeyBundlePayload {
                identity_ed25519_key: [0x12; 32],
                identity_curve25519_key: [0x23; 32],
                signed_prekey: [0x34; 32],
                signed_prekey_signature: Ed25519Signature([0x45; 64]),
                one_time_prekey: None,
                one_time_prekey_id: None,
            })),
            sample_envelope(ControlMessage::RatchetMessage(RatchetCiphertext {
                message_type: RatchetMessageType::PreKey,
                sender_device_id: [0xAA; 32],
                session_id: [0xBB; 16],
                ciphertext: vec![0xDE, 0xAD, 0xBE, 0xEF],
            })),
            sample_envelope(ControlMessage::RatchetMessage(RatchetCiphertext {
                message_type: RatchetMessageType::Normal,
                sender_device_id: [0xCC; 32],
                session_id: [0xDD; 16],
                ciphertext: vec![0x01; 512],
            })),
            sample_envelope(ControlMessage::FileOffer(FileOfferMetadata {
                transfer_id: [0x99; 16],
                file_name: "architecture.pdf".to_owned(),
                mime_type: "application/pdf".to_owned(),
                total_size_bytes: 10_485_760,
                chunk_size_bytes: 32_768,
                total_chunks: 320,
                content_blake3: [0x77; 32],
                stream_key: [0x88; 32],
                stream_nonce: [0x66; 7],
                encrypted_thumbnail: Some(vec![0x52, 0x49, 0x46, 0x46]),
            })),
            sample_envelope(ControlMessage::MediaChunkRequest(MediaChunkRequest {
                transfer_id: [0x99; 16],
                chunk_index: 42,
            })),
            sample_envelope(ControlMessage::MediaChunkResponse(MediaChunkResponse {
                transfer_id: [0x99; 16],
                chunk_index: 42,
                chunk_blake3: [0xEE; 32],
                encrypted_data: vec![0x5A; 16_384],
                is_final: true,
            })),
            sample_envelope(ControlMessage::DeliveryAck(DeliveryAck {
                acked_message_id: [0x10; 16],
                status: AckStatus::Delivered,
                received_at_ms: 1_765_000_000_123,
            })),
            sample_envelope(ControlMessage::DeliveryAck(DeliveryAck {
                acked_message_id: [0x11; 16],
                status: AckStatus::Read,
                received_at_ms: 1_765_000_000_456,
            })),
            sample_envelope(ControlMessage::DeliveryAck(DeliveryAck {
                acked_message_id: [0x12; 16],
                status: AckStatus::Rejected { reason_code: 403 },
                received_at_ms: 1_765_000_000_789,
            })),
            sample_envelope(ControlMessage::Ping {
                nonce: 0x0123_4567_89AB_CDEF,
            }),
            sample_envelope(ControlMessage::Pong {
                nonce: 0x0123_4567_89AB_CDEF,
            }),
        ];

        for expected in cases {
            let encoded = encode_frame(&expected).expect("valid envelope must encode");
            assert!(encoded.len() > FRAME_LENGTH_PREFIX_BYTES);

            let declared_len =
                u32::from_be_bytes([encoded[0], encoded[1], encoded[2], encoded[3]]) as usize;
            assert_eq!(declared_len, encoded.len() - FRAME_LENGTH_PREFIX_BYTES);

            let decoded = decode_frame(&encoded).expect("valid frame must decode");
            assert_eq!(decoded, expected);
        }
    }

    #[test]
    fn accepts_frame_at_exact_max_control_frame_bytes_boundary() {
        let base_envelope = sample_envelope(ControlMessage::RatchetMessage(RatchetCiphertext {
            message_type: RatchetMessageType::Normal,
            sender_device_id: [0x01; 32],
            session_id: [0x02; 16],
            ciphertext: Vec::new(),
        }));

        let base_payload_len =
            encode_frame(&base_envelope).unwrap().len() - FRAME_LENGTH_PREFIX_BYTES;
        let max_ciphertext_len = MAX_CONTROL_FRAME_BYTES - base_payload_len;

        let exact_max_envelope =
            sample_envelope(ControlMessage::RatchetMessage(RatchetCiphertext {
                message_type: RatchetMessageType::Normal,
                sender_device_id: [0x01; 32],
                session_id: [0x02; 16],
                ciphertext: vec![0xAB; max_ciphertext_len],
            }));

        let encoded = encode_frame(&exact_max_envelope).expect("exact 64 KiB frame must succeed");
        assert_eq!(
            encoded.len(),
            FRAME_LENGTH_PREFIX_BYTES + MAX_CONTROL_FRAME_BYTES
        );

        let decoded = decode_frame(&encoded).expect("exact 64 KiB frame must decode");
        assert_eq!(decoded, exact_max_envelope);
    }

    #[test]
    fn rejects_oversized_frame_on_encode() {
        let base_envelope = sample_envelope(ControlMessage::RatchetMessage(RatchetCiphertext {
            message_type: RatchetMessageType::Normal,
            sender_device_id: [0x01; 32],
            session_id: [0x02; 16],
            ciphertext: Vec::new(),
        }));
        let base_payload_len =
            encode_frame(&base_envelope).unwrap().len() - FRAME_LENGTH_PREFIX_BYTES;
        let one_byte_over = MAX_CONTROL_FRAME_BYTES - base_payload_len + 1;

        let oversized = sample_envelope(ControlMessage::RatchetMessage(RatchetCiphertext {
            message_type: RatchetMessageType::Normal,
            sender_device_id: [0x01; 32],
            session_id: [0x02; 16],
            ciphertext: vec![0xCD; one_byte_over],
        }));

        let err = encode_frame(&oversized).unwrap_err();
        assert!(matches!(
            err,
            ProtoError::FrameTooLarge {
                size,
                max: MAX_CONTROL_FRAME_BYTES
            } if size == MAX_CONTROL_FRAME_BYTES + 1
        ));
    }

    #[test]
    fn rejects_oversized_length_prefix_on_decode() {
        let just_over_header = ((MAX_CONTROL_FRAME_BYTES as u32) + 1).to_be_bytes();
        let err = decode_frame(&just_over_header).unwrap_err();
        assert!(matches!(
            err,
            ProtoError::FrameTooLarge {
                size,
                max: MAX_CONTROL_FRAME_BYTES
            } if size == MAX_CONTROL_FRAME_BYTES + 1
        ));

        let gigabyte_dos_header = u32::MAX.to_be_bytes();
        let err = decode_frame(&gigabyte_dos_header).unwrap_err();
        assert!(matches!(
            err,
            ProtoError::FrameTooLarge {
                size,
                max: MAX_CONTROL_FRAME_BYTES
            } if size == u32::MAX as usize
        ));
    }

    #[test]
    fn rejects_truncated_empty_and_incomplete_frames() {
        assert!(matches!(
            decode_frame(&[]),
            Err(ProtoError::TruncatedHeader {
                actual: 0,
                expected: FRAME_LENGTH_PREFIX_BYTES
            })
        ));
        assert!(matches!(
            decode_frame(&[0x00, 0x00, 0x01]),
            Err(ProtoError::TruncatedHeader {
                actual: 3,
                expected: FRAME_LENGTH_PREFIX_BYTES
            })
        ));
        assert!(matches!(
            decode_frame(&[0x00, 0x00, 0x00, 0x00]),
            Err(ProtoError::EmptyFrame)
        ));

        let valid = encode_frame(&sample_envelope(ControlMessage::Ping { nonce: 99 })).unwrap();
        let truncated = &valid[..valid.len() - 1];
        assert!(matches!(
            decode_frame(truncated),
            Err(ProtoError::IncompleteFrame { expected, actual }) if actual + 1 == expected
        ));
    }

    #[test]
    fn rejects_trailing_garbage_outside_declared_length() {
        let mut frame =
            encode_frame(&sample_envelope(ControlMessage::Ping { nonce: 1234 })).unwrap();
        let declared_len = frame.len() - FRAME_LENGTH_PREFIX_BYTES;
        frame.extend_from_slice(&[0xFF, 0x00]);

        let err = decode_frame(&frame).unwrap_err();
        assert!(matches!(
            err,
            ProtoError::TrailingBytes { expected, actual }
                if expected == declared_len && actual == declared_len + 2
        ));
    }

    #[test]
    fn rejects_trailing_garbage_hidden_inside_declared_length() {
        let mut frame =
            encode_frame(&sample_envelope(ControlMessage::Pong { nonce: 5678 })).unwrap();
        let original_payload_len = frame.len() - FRAME_LENGTH_PREFIX_BYTES;
        frame.extend_from_slice(&[0xDE, 0xAD]);

        // Inflate the 4-byte length prefix so the extra bytes appear inside the frame boundary.
        let inflated_len = (original_payload_len + 2) as u32;
        frame[..FRAME_LENGTH_PREFIX_BYTES].copy_from_slice(&inflated_len.to_be_bytes());

        let err = decode_frame(&frame).unwrap_err();
        assert!(matches!(
            err,
            ProtoError::TrailingBytes { expected, actual }
                if expected == original_payload_len && actual == original_payload_len + 2
        ));
    }

    #[test]
    fn rejects_corrupted_enum_discriminant_and_invalid_utf8() {
        // Corrupt the ControlMessage discriminant (bytes 26..30 of payload).
        let mut bad_discriminant =
            encode_frame(&sample_envelope(ControlMessage::Ping { nonce: 1 })).unwrap();
        let discriminant_offset = FRAME_LENGTH_PREFIX_BYTES + 2 + 16 + 8;
        bad_discriminant[discriminant_offset..discriminant_offset + 4]
            .copy_from_slice(&u32::MAX.to_be_bytes());

        assert!(matches!(
            decode_frame(&bad_discriminant),
            Err(ProtoError::Deserialization(_))
        ));

        // Corrupt UTF-8 bytes inside FileOfferMetadata::file_name.
        let mut bad_utf8 = encode_frame(&sample_envelope(ControlMessage::FileOffer(
            FileOfferMetadata {
                transfer_id: [0x01; 16],
                file_name: "abcd".to_owned(),
                mime_type: "text/plain".to_owned(),
                total_size_bytes: 4,
                chunk_size_bytes: 4,
                total_chunks: 1,
                content_blake3: [0x02; 32],
                stream_key: [0x03; 32],
                stream_nonce: [0x04; 7],
                encrypted_thumbnail: None,
            },
        )))
        .unwrap();
        // Locate ASCII "abcd" and overwrite with invalid UTF-8 sequence.
        let pos = bad_utf8
            .windows(4)
            .position(|window| window == b"abcd")
            .expect("serialized frame must contain file_name bytes");
        bad_utf8[pos..pos + 4].copy_from_slice(&[0xFF, 0xFE, 0xFD, 0xFC]);

        assert!(matches!(
            decode_frame(&bad_utf8),
            Err(ProtoError::Deserialization(_))
        ));
    }

    #[test]
    fn rejects_forged_vec_length_memory_exhaustion_payload() {
        let mut frame = encode_frame(&sample_envelope(ControlMessage::RatchetMessage(
            RatchetCiphertext {
                message_type: RatchetMessageType::Normal,
                sender_device_id: [0x01; 32],
                session_id: [0x02; 16],
                ciphertext: vec![0xAA, 0xBB, 0xCC, 0xDD],
            },
        )))
        .unwrap();

        // In big-endian fixint layout, the 8-byte Vec<u8> length sits immediately
        // before the final 4 ciphertext bytes. Forge u64::MAX to simulate an OOM attack.
        let len_offset = frame.len() - 4 - 8;
        frame[len_offset..len_offset + 8].copy_from_slice(&u64::MAX.to_be_bytes());

        assert!(matches!(
            decode_frame(&frame),
            Err(ProtoError::Deserialization(_))
        ));
    }

    #[test]
    fn rejects_unsupported_protocol_version() {
        let mut future_envelope = sample_envelope(ControlMessage::Ping { nonce: 7 });
        future_envelope.version = 99;

        assert!(matches!(
            encode_frame(&future_envelope),
            Err(ProtoError::UnsupportedVersion {
                found: 99,
                expected: PROTOCOL_VERSION
            })
        ));

        // Manually construct a wire frame with version = 99 to test decode_frame rejection.
        let payload = bincode_wire_options().serialize(&future_envelope).unwrap();
        let mut raw_frame = Vec::with_capacity(FRAME_LENGTH_PREFIX_BYTES + payload.len());
        raw_frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        raw_frame.extend_from_slice(&payload);

        assert!(matches!(
            decode_frame(&raw_frame),
            Err(ProtoError::UnsupportedVersion {
                found: 99,
                expected: PROTOCOL_VERSION
            })
        ));
    }
}
