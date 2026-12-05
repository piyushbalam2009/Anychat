//! Secret-safe error definitions for `crypto-core`.
//!
//! All variants intentionally omit raw key material, plaintexts, and encrypted
//! pickle blobs from both `Display` and `Debug` representations.

use thiserror::Error;

/// Unified error type returned by AnytimeChat's cryptographic primitives.
#[derive(Debug, Error)]
pub enum CryptoError {
    /// A key or nonce buffer did not match its required fixed byte length.
    #[error("invalid key material length: expected {expected} bytes, got {actual} bytes")]
    InvalidKeyLength { expected: usize, actual: usize },

    /// Supplied public key bytes failed cryptographic curve/point validation.
    #[error("invalid public key: {0}")]
    InvalidPublicKey(&'static str),

    /// Ed25519 signature verification failed for a pre-key bundle or signed payload.
    #[error("Ed25519 signature verification failed")]
    SignatureVerificationFailed,

    /// No usable pre-key was available to publish or initiate a session.
    #[error("no pre-key available in identity account")]
    MissingPreKey,

    /// Failed to establish an outbound or inbound Olm Double Ratchet session.
    #[error("ratchet session creation failed: {0}")]
    SessionCreationFailed(String),

    /// Failed to encrypt a plaintext payload with the active Double Ratchet session.
    #[error("ratchet encryption failed: {0}")]
    RatchetEncryptionFailed(String),

    /// Failed to decrypt or authenticate an incoming Double Ratchet ciphertext.
    #[error("ratchet decryption failed: {0}")]
    RatchetDecryptionFailed(String),

    /// Incoming wire ciphertext could not be decoded into a valid Olm message.
    #[error("invalid Olm ciphertext framing: {0}")]
    InvalidOlmMessage(String),

    /// Inbound session creation received a normal ratchet message instead of a pre-key message.
    #[error("expected a PreKey ratchet message to initialize an inbound session")]
    ExpectedPreKeyMessage,

    /// Encrypted account or session pickle failed authentication or decryption.
    #[error("encrypted state pickle could not be decrypted (wrong key or corrupted state)")]
    PickleDecryptionFailed,

    /// Passphrase-based key derivation via Argon2 failed.
    #[error("key derivation failed: {0}")]
    KeyDerivationFailed(String),

    /// Streaming AEAD encryption failed.
    #[error("streaming AEAD encryption failed")]
    StreamEncryptionFailed,

    /// Streaming AEAD decryption failed due to tampering, truncation, or chunk reordering.
    #[error("streaming AEAD decryption failed (authentication tag mismatch or truncated stream)")]
    StreamDecryptionFailed,

    /// Computed BLAKE3 digest did not match the expected chunk or stream root digest.
    #[error("BLAKE3 integrity digest mismatch")]
    IntegrityDigestMismatch,

    /// Underlying I/O error occurred while streaming encrypted media.
    #[error("streaming I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// SQLCipher database key verification failed (wrong passphrase or corrupted file).
    #[error("encrypted vault authentication failed (wrong passphrase or corrupted database)")]
    VaultAuthFailed,

    /// SQLite/SQLCipher storage operation failed.
    #[error("encrypted vault storage error: {0}")]
    VaultStorageError(String),

    /// A persisted vault record contained malformed key bytes or enum discriminants.
    #[error("encrypted vault record corrupted: {0}")]
    VaultDataCorrupted(&'static str),

    /// The internal vault connection mutex was poisoned by a panicked thread.
    #[error("encrypted vault connection lock poisoned")]
    VaultLockPoisoned,

    /// A blocking vault repository task failed to complete.
    #[error("encrypted vault background task failed")]
    VaultTaskFailed,
}
