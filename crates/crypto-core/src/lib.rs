#![forbid(unsafe_code)]

//! Zero-trust cryptographic engine and SQLCipher encrypted storage vault for AnytimeChat.
//!
//! Provides:
//! - [`identity`]: Long-term Ed25519/Curve25519 identity management, signed pre-key
//!   bundles, one-time pre-keys, and 60-digit MITM-resistant Safety Numbers.
//! - [`ratchet`]: 1-to-1 Double Ratchet sessions via `vodozemac::olm::Session` with
//!   encrypted state pickling backed by [`zeroize::Zeroizing`] keys.
//! - [`file_stream`]: Constant-memory O(1) RAM streaming authenticated encryption
//!   using ChaCha20-Poly1305 (`EncryptorBE32`/`DecryptorBE32`) in 64 KiB chunks with
//!   incremental BLAKE3 root and per-chunk integrity digests.
//! - [`vault`]: Local SQLCipher encrypted database (`PRAGMA cipher_memory_security = ON`,
//!   `WAL` mode), Argon2id key derivation, and atomic store-and-forward offline outbox.
//! - [`error`]: Structured, secret-redacted [`CryptoError`] definitions.

pub mod error;
pub mod file_stream;
pub mod identity;
pub mod ratchet;
pub mod vault;

pub use error::CryptoError;
pub use file_stream::{
    AEAD_TAG_SIZE, ENCRYPTED_CHUNK_SIZE, EncryptedChunk, STREAM_CHUNK_SIZE, STREAM_KEY_BYTES,
    STREAM_NONCE_BYTES, StreamChunkDecryptor, StreamChunkEncryptor, StreamDecryptResult,
    StreamEncryptResult, StreamKey, decrypt_stream, encrypt_stream, generate_stream_nonce,
};
pub use identity::{IdentityManager, generate_safety_number};
pub use ratchet::{PickleKey, RatchetSession};
pub use vault::{
    ContactRecord, EncryptedVault, MessageContentType, MessageDirection, MessageStatus,
    OutboxPacket, StoredMessage, VAULT_ARGON2_M_COST, VAULT_ARGON2_P_COST, VAULT_ARGON2_T_COST,
    derive_vault_key,
};
