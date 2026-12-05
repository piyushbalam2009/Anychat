//! Constant-memory O(1) RAM streaming authenticated file encryption and decryption.
//!
//! Uses `ChaCha20Poly1305` in STREAM `BE32` mode (`EncryptorBE32` / `DecryptorBE32`)
//! with `65_536`-byte (64 KiB) plaintext chunks and computes an incremental
//! `blake3::Hasher` root digest across the encrypted stream so receivers can
//! verify both per-chunk and whole-stream integrity without buffering multi-gigabyte
//! media files in RAM.

use std::fmt;
use std::io::{Read, Write};

use chacha20poly1305::aead::stream::{DecryptorBE32, EncryptorBE32};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit};
use rand::RngCore;
use rand::rngs::OsRng;
use zeroize::Zeroizing;

use crate::error::CryptoError;

/// Plaintext chunk size (64 KiB) processed per streaming AEAD frame.
pub const STREAM_CHUNK_SIZE: usize = 65_536;

/// Poly1305 authentication tag overhead per encrypted chunk (16 bytes).
pub const AEAD_TAG_SIZE: usize = 16;

/// Exact byte length of every full non-final encrypted chunk (`65_536 + 16`).
pub const ENCRYPTED_CHUNK_SIZE: usize = STREAM_CHUNK_SIZE + AEAD_TAG_SIZE;

/// Byte length of the symmetric ChaCha20-Poly1305 content encryption key.
pub const STREAM_KEY_BYTES: usize = 32;

/// Byte length of the `StreamBE32<ChaCha20Poly1305>` base nonce prefix.
///
/// The remaining 5 bytes of ChaCha20-Poly1305's 12-byte nonce hold the 32-bit
/// big-endian chunk counter and 1-byte final-block flag.
pub const STREAM_NONCE_BYTES: usize = 7;

/// Symmetric 256-bit key for streaming file encryption, wiped from RAM on drop.
#[derive(Clone)]
pub struct StreamKey(Zeroizing<[u8; STREAM_KEY_BYTES]>);

impl fmt::Debug for StreamKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StreamKey([REDACTED])")
    }
}

impl StreamKey {
    /// Wraps an existing 32-byte key in a [`Zeroizing`] buffer.
    #[must_use]
    pub fn new(bytes: [u8; STREAM_KEY_BYTES]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Generates a fresh cryptographically random 256-bit stream key.
    #[must_use]
    pub fn generate() -> Self {
        let mut bytes = Zeroizing::new([0u8; STREAM_KEY_BYTES]);
        OsRng.fill_bytes(&mut *bytes);
        Self(bytes)
    }

    /// Borrows the underlying 32-byte key slice.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; STREAM_KEY_BYTES] {
        &self.0
    }
}

/// Generates a fresh random 7-byte base nonce for `StreamBE32<ChaCha20Poly1305>`.
#[must_use]
pub fn generate_stream_nonce() -> [u8; STREAM_NONCE_BYTES] {
    let mut nonce = [0u8; STREAM_NONCE_BYTES];
    OsRng.fill_bytes(&mut nonce);
    nonce
}

/// Summary returned after streaming encryption completes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamEncryptResult {
    /// Total plaintext bytes read from the input stream.
    pub plaintext_bytes: u64,
    /// Total authenticated ciphertext bytes written to the output stream.
    pub ciphertext_bytes: u64,
    /// Total number of AEAD chunks emitted (at least 1, even for empty inputs).
    pub total_chunks: u32,
    /// BLAKE3 root digest computed across the entire encrypted output stream.
    pub encrypted_blake3: [u8; 32],
}

/// Summary returned after streaming decryption completes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamDecryptResult {
    /// Total authenticated plaintext bytes written to the output stream.
    pub plaintext_bytes: u64,
    /// Total encrypted ciphertext bytes read from the input stream.
    pub ciphertext_bytes: u64,
    /// Total number of AEAD chunks verified and decrypted.
    pub total_chunks: u32,
    /// BLAKE3 root digest computed across the entire encrypted input stream.
    pub encrypted_blake3: [u8; 32],
}

/// Single authenticated encrypted chunk accompanied by its per-chunk BLAKE3 digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedChunk {
    /// Zero-based sequence index of this chunk.
    pub chunk_index: u32,
    /// BLAKE3 digest of `ciphertext` for per-chunk network integrity verification.
    pub chunk_blake3: [u8; 32],
    /// ChaCha20-Poly1305 authenticated ciphertext bytes.
    pub ciphertext: Vec<u8>,
    /// True if this chunk sealed the STREAM (`encrypt_last`).
    pub is_final: bool,
}

/// Stateful chunk-by-chunk encryptor using `EncryptorBE32<ChaCha20Poly1305>` and
/// incremental `blake3::Hasher` root hashing.
pub struct StreamChunkEncryptor {
    encryptor: EncryptorBE32<ChaCha20Poly1305>,
    root_hasher: blake3::Hasher,
    next_index: u32,
}

impl fmt::Debug for StreamChunkEncryptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamChunkEncryptor")
            .field("next_index", &self.next_index)
            .finish()
    }
}

impl StreamChunkEncryptor {
    /// Initializes a new chunked STREAM encryptor with the given key and 7-byte nonce.
    pub fn new(
        key: &StreamKey,
        nonce: &[u8; STREAM_NONCE_BYTES],
    ) -> Result<Self, CryptoError> {
        let cipher = ChaCha20Poly1305::new_from_slice(key.as_bytes()).map_err(|_| {
            CryptoError::InvalidKeyLength {
                expected: STREAM_KEY_BYTES,
                actual: key.as_bytes().len(),
            }
        })?;
        let encryptor = EncryptorBE32::from_aead(cipher, nonce.into());

        Ok(Self {
            encryptor,
            root_hasher: blake3::Hasher::new(),
            next_index: 0,
        })
    }

    /// Encrypts an intermediate (non-final) plaintext chunk and updates the root BLAKE3 hash.
    pub fn encrypt_next_chunk(&mut self, plaintext: &[u8]) -> Result<EncryptedChunk, CryptoError> {
        let ciphertext = self
            .encryptor
            .encrypt_next(plaintext)
            .map_err(|_| CryptoError::StreamEncryptionFailed)?;

        self.root_hasher.update(&ciphertext);
        let chunk_blake3 = *blake3::hash(&ciphertext).as_bytes();
        let chunk_index = self.next_index;
        self.next_index = self.next_index.saturating_add(1);

        Ok(EncryptedChunk {
            chunk_index,
            chunk_blake3,
            ciphertext,
            is_final: false,
        })
    }

    /// Encrypts the terminal plaintext chunk, sealing the STREAM and returning both
    /// the final [`EncryptedChunk`] and the whole-stream encrypted BLAKE3 root digest.
    pub fn encrypt_final_chunk(
        mut self,
        plaintext: &[u8],
    ) -> Result<(EncryptedChunk, [u8; 32]), CryptoError> {
        let ciphertext = self
            .encryptor
            .encrypt_last(plaintext)
            .map_err(|_| CryptoError::StreamEncryptionFailed)?;

        self.root_hasher.update(&ciphertext);
        let chunk_blake3 = *blake3::hash(&ciphertext).as_bytes();
        let root_blake3 = *self.root_hasher.finalize().as_bytes();

        let chunk = EncryptedChunk {
            chunk_index: self.next_index,
            chunk_blake3,
            ciphertext,
            is_final: true,
        };

        Ok((chunk, root_blake3))
    }
}

/// Stateful chunk-by-chunk decryptor using `DecryptorBE32<ChaCha20Poly1305>` and
/// incremental `blake3::Hasher` verification.
pub struct StreamChunkDecryptor {
    decryptor: DecryptorBE32<ChaCha20Poly1305>,
    root_hasher: blake3::Hasher,
    next_index: u32,
}

impl fmt::Debug for StreamChunkDecryptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamChunkDecryptor")
            .field("next_index", &self.next_index)
            .finish()
    }
}

impl StreamChunkDecryptor {
    /// Initializes a new chunked STREAM decryptor with the given key and 7-byte nonce.
    pub fn new(
        key: &StreamKey,
        nonce: &[u8; STREAM_NONCE_BYTES],
    ) -> Result<Self, CryptoError> {
        let cipher = ChaCha20Poly1305::new_from_slice(key.as_bytes()).map_err(|_| {
            CryptoError::InvalidKeyLength {
                expected: STREAM_KEY_BYTES,
                actual: key.as_bytes().len(),
            }
        })?;
        let decryptor = DecryptorBE32::from_aead(cipher, nonce.into());

        Ok(Self {
            decryptor,
            root_hasher: blake3::Hasher::new(),
            next_index: 0,
        })
    }

    /// Verifies an optional per-chunk BLAKE3 digest and decrypts an intermediate chunk.
    pub fn decrypt_next_chunk(
        &mut self,
        ciphertext: &[u8],
        expected_chunk_blake3: Option<&[u8; 32]>,
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        if let Some(expected) = expected_chunk_blake3 {
            let actual = *blake3::hash(ciphertext).as_bytes();
            if actual != *expected {
                return Err(CryptoError::IntegrityDigestMismatch);
            }
        }

        let plaintext = self
            .decryptor
            .decrypt_next(ciphertext)
            .map_err(|_| CryptoError::StreamDecryptionFailed)?;

        self.root_hasher.update(ciphertext);
        self.next_index = self.next_index.saturating_add(1);
        Ok(Zeroizing::new(plaintext))
    }

    /// Verifies optional per-chunk and whole-stream BLAKE3 digests and decrypts the
    /// final sealed chunk of the STREAM.
    pub fn decrypt_final_chunk(
        mut self,
        ciphertext: &[u8],
        expected_chunk_blake3: Option<&[u8; 32]>,
        expected_root_blake3: Option<&[u8; 32]>,
    ) -> Result<(Zeroizing<Vec<u8>>, [u8; 32]), CryptoError> {
        if let Some(expected) = expected_chunk_blake3 {
            let actual = *blake3::hash(ciphertext).as_bytes();
            if actual != *expected {
                return Err(CryptoError::IntegrityDigestMismatch);
            }
        }

        let plaintext = self
            .decryptor
            .decrypt_last(ciphertext)
            .map_err(|_| CryptoError::StreamDecryptionFailed)?;

        self.root_hasher.update(ciphertext);
        let root_blake3 = *self.root_hasher.finalize().as_bytes();

        if let Some(expected_root) = expected_root_blake3 {
            if root_blake3 != *expected_root {
                return Err(CryptoError::IntegrityDigestMismatch);
            }
        }

        Ok((Zeroizing::new(plaintext), root_blake3))
    }
}

/// Fills `buf` completely unless true EOF is encountered (`read` returns `0`).
///
/// Prevents short reads from pipes or buffered sources from being mistaken for EOF.
fn read_chunk_exact_or_eof<R: Read>(reader: &mut R, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut total = 0;
    while total < buf.len() {
        match reader.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(total)
}

/// Encrypts an arbitrary-size stream in `65_536`-byte (64 KiB) chunks using constant
/// O(1) RAM and computes the BLAKE3 root digest across the encrypted output.
///
/// Uses a two-buffer lookahead so exact multiples of `65_536` bytes are sealed cleanly
/// with `encrypt_last` without emitting an extra empty trailing chunk.
pub fn encrypt_stream<R: Read, W: Write>(
    mut reader: R,
    mut writer: W,
    key: &StreamKey,
    nonce: &[u8; STREAM_NONCE_BYTES],
) -> Result<StreamEncryptResult, CryptoError> {
    let cipher = ChaCha20Poly1305::new_from_slice(key.as_bytes()).map_err(|_| {
        CryptoError::InvalidKeyLength {
            expected: STREAM_KEY_BYTES,
            actual: key.as_bytes().len(),
        }
    })?;
    let mut encryptor = EncryptorBE32::from_aead(cipher, nonce.into());
    let mut root_hasher = blake3::Hasher::new();

    let mut current = Zeroizing::new(vec![0u8; STREAM_CHUNK_SIZE]);
    let mut next = Zeroizing::new(vec![0u8; STREAM_CHUNK_SIZE]);

    let mut current_len = read_chunk_exact_or_eof(&mut reader, &mut current)?;
    if current_len == 0 {
        // Seal an empty stream with a single authenticated 16-byte final tag.
        let ciphertext = encryptor
            .encrypt_last(&[][..])
            .map_err(|_| CryptoError::StreamEncryptionFailed)?;
        root_hasher.update(&ciphertext);
        writer.write_all(&ciphertext)?;
        writer.flush()?;

        return Ok(StreamEncryptResult {
            plaintext_bytes: 0,
            ciphertext_bytes: ciphertext.len() as u64,
            total_chunks: 1,
            encrypted_blake3: *root_hasher.finalize().as_bytes(),
        });
    }

    let mut plaintext_bytes: u64 = 0;
    let mut ciphertext_bytes: u64 = 0;
    let mut total_chunks: u32 = 0;

    loop {
        let next_len = read_chunk_exact_or_eof(&mut reader, &mut next)?;
        if next_len == 0 {
            let ciphertext = encryptor
                .encrypt_last(&current[..current_len])
                .map_err(|_| CryptoError::StreamEncryptionFailed)?;
            root_hasher.update(&ciphertext);
            writer.write_all(&ciphertext)?;
            plaintext_bytes += current_len as u64;
            ciphertext_bytes += ciphertext.len() as u64;
            total_chunks = total_chunks.saturating_add(1);
            break;
        }

        let ciphertext = encryptor
            .encrypt_next(&current[..current_len])
            .map_err(|_| CryptoError::StreamEncryptionFailed)?;
        root_hasher.update(&ciphertext);
        writer.write_all(&ciphertext)?;
        plaintext_bytes += current_len as u64;
        ciphertext_bytes += ciphertext.len() as u64;
        total_chunks = total_chunks.saturating_add(1);

        std::mem::swap(&mut current, &mut next);
        current_len = next_len;
    }

    writer.flush()?;

    Ok(StreamEncryptResult {
        plaintext_bytes,
        ciphertext_bytes,
        total_chunks,
        encrypted_blake3: *root_hasher.finalize().as_bytes(),
    })
}

/// Decrypts an arbitrary-size stream produced by [`encrypt_stream`] in constant O(1) RAM,
/// authenticating every chunk with `DecryptorBE32` and verifying the whole-stream
/// BLAKE3 root digest when provided.
pub fn decrypt_stream<R: Read, W: Write>(
    mut reader: R,
    mut writer: W,
    key: &StreamKey,
    nonce: &[u8; STREAM_NONCE_BYTES],
    expected_encrypted_blake3: Option<&[u8; 32]>,
) -> Result<StreamDecryptResult, CryptoError> {
    let cipher = ChaCha20Poly1305::new_from_slice(key.as_bytes()).map_err(|_| {
        CryptoError::InvalidKeyLength {
            expected: STREAM_KEY_BYTES,
            actual: key.as_bytes().len(),
        }
    })?;
    let mut decryptor = DecryptorBE32::from_aead(cipher, nonce.into());
    let mut root_hasher = blake3::Hasher::new();

    let mut current = vec![0u8; ENCRYPTED_CHUNK_SIZE];
    let mut next = vec![0u8; ENCRYPTED_CHUNK_SIZE];

    let mut current_len = read_chunk_exact_or_eof(&mut reader, &mut current)?;
    if current_len < AEAD_TAG_SIZE {
        return Err(CryptoError::StreamDecryptionFailed);
    }

    let mut plaintext_bytes: u64 = 0;
    let mut ciphertext_bytes: u64 = 0;
    let mut total_chunks: u32 = 0;

    loop {
        let next_len = read_chunk_exact_or_eof(&mut reader, &mut next)?;
        let chunk = &current[..current_len];
        root_hasher.update(chunk);

        if next_len == 0 {
            let plaintext = Zeroizing::new(
                decryptor
                    .decrypt_last(chunk)
                    .map_err(|_| CryptoError::StreamDecryptionFailed)?,
            );
            writer.write_all(&plaintext)?;
            plaintext_bytes += plaintext.len() as u64;
            ciphertext_bytes += current_len as u64;
            total_chunks = total_chunks.saturating_add(1);
            break;
        }

        let plaintext = Zeroizing::new(
            decryptor
                .decrypt_next(chunk)
                .map_err(|_| CryptoError::StreamDecryptionFailed)?,
        );
        writer.write_all(&plaintext)?;
        plaintext_bytes += plaintext.len() as u64;
        ciphertext_bytes += current_len as u64;
        total_chunks = total_chunks.saturating_add(1);

        std::mem::swap(&mut current, &mut next);
        current_len = next_len;
    }

    writer.flush()?;
    let encrypted_blake3 = *root_hasher.finalize().as_bytes();

    if let Some(expected) = expected_encrypted_blake3 {
        if encrypted_blake3 != *expected {
            return Err(CryptoError::IntegrityDigestMismatch);
        }
    }

    Ok(StreamDecryptResult {
        plaintext_bytes,
        ciphertext_bytes,
        total_chunks,
        encrypted_blake3,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::io::Cursor;

    use super::*;

    /// Test reader that yields at most `max_step` bytes per `read()` call
    /// to verify correct reassembly across short reads.
    struct ShortReader<'a> {
        data: &'a [u8],
        pos: usize,
        max_step: usize,
    }

    impl Read for ShortReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let remaining = self.data.len().saturating_sub(self.pos);
            if remaining == 0 {
                return Ok(0);
            }
            let n = remaining.min(buf.len()).min(self.max_step);
            buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
    }

    fn make_pattern(len: usize) -> Vec<u8> {
        (0..len).map(|i| ((i * 31 + 17) % 251) as u8).collect()
    }

    #[test]
    fn stream_roundtrip_across_empty_small_exact_boundary_and_multi_chunk() {
        let sizes = [
            (0usize, 1u32),
            (17, 1),
            (STREAM_CHUNK_SIZE, 1),
            (STREAM_CHUNK_SIZE + 1, 2),
            (STREAM_CHUNK_SIZE * 2, 2),
            (STREAM_CHUNK_SIZE * 3 + 4_097, 4),
        ];

        for (size, expected_chunks) in sizes {
            let key = StreamKey::generate();
            let nonce = generate_stream_nonce();
            let plaintext = make_pattern(size);

            let mut encrypted = Vec::new();
            let enc_res = encrypt_stream(Cursor::new(&plaintext), &mut encrypted, &key, &nonce)
                .expect("stream encryption succeeds");

            assert_eq!(enc_res.plaintext_bytes, size as u64);
            assert_eq!(enc_res.total_chunks, expected_chunks);
            assert_eq!(
                enc_res.ciphertext_bytes,
                (size + (expected_chunks as usize) * AEAD_TAG_SIZE) as u64
            );

            let mut decrypted = Vec::new();
            let dec_res = decrypt_stream(
                Cursor::new(&encrypted),
                &mut decrypted,
                &key,
                &nonce,
                Some(&enc_res.encrypted_blake3),
            )
            .expect("stream decryption succeeds");

            assert_eq!(dec_res.plaintext_bytes, size as u64);
            assert_eq!(dec_res.total_chunks, expected_chunks);
            assert_eq!(dec_res.encrypted_blake3, enc_res.encrypted_blake3);
            assert_eq!(decrypted, plaintext);
        }
    }

    #[test]
    fn stream_handles_fragmented_short_reads() {
        let key = StreamKey::generate();
        let nonce = generate_stream_nonce();
        let plaintext = make_pattern(STREAM_CHUNK_SIZE * 2 + 5_000);

        let mut encrypted = Vec::new();
        let enc_res = encrypt_stream(
            ShortReader {
                data: &plaintext,
                pos: 0,
                max_step: 137,
            },
            &mut encrypted,
            &key,
            &nonce,
        )
        .expect("short-read encryption succeeds");

        let mut decrypted = Vec::new();
        decrypt_stream(
            ShortReader {
                data: &encrypted,
                pos: 0,
                max_step: 211,
            },
            &mut decrypted,
            &key,
            &nonce,
            Some(&enc_res.encrypted_blake3),
        )
        .expect("short-read decryption succeeds");

        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn stream_detects_bit_flip_truncation_reordering_and_digest_mismatch() {
        let key = StreamKey::generate();
        let nonce = generate_stream_nonce();
        let plaintext = make_pattern(STREAM_CHUNK_SIZE * 2 + 128);

        let mut encrypted = Vec::new();
        let enc_res = encrypt_stream(Cursor::new(&plaintext), &mut encrypted, &key, &nonce).unwrap();

        // 1. Single-bit flip in the second chunk fails AEAD authentication.
        let mut flipped = encrypted.clone();
        flipped[ENCRYPTED_CHUNK_SIZE + 10] ^= 0x01;
        let mut out = Vec::new();
        assert!(matches!(
            decrypt_stream(Cursor::new(&flipped), &mut out, &key, &nonce, None),
            Err(CryptoError::StreamDecryptionFailed)
        ));

        // 2. Truncating the final chunk fails STREAM final-block tag check.
        let truncated = &encrypted[..ENCRYPTED_CHUNK_SIZE * 2];
        out.clear();
        assert!(matches!(
            decrypt_stream(Cursor::new(truncated), &mut out, &key, &nonce, None),
            Err(CryptoError::StreamDecryptionFailed)
        ));

        // 3. Swapping chunk 0 and chunk 1 fails BE32 nonce counter verification.
        let mut swapped = Vec::with_capacity(encrypted.len());
        swapped.extend_from_slice(&encrypted[ENCRYPTED_CHUNK_SIZE..ENCRYPTED_CHUNK_SIZE * 2]);
        swapped.extend_from_slice(&encrypted[..ENCRYPTED_CHUNK_SIZE]);
        swapped.extend_from_slice(&encrypted[ENCRYPTED_CHUNK_SIZE * 2..]);
        out.clear();
        assert!(matches!(
            decrypt_stream(Cursor::new(&swapped), &mut out, &key, &nonce, None),
            Err(CryptoError::StreamDecryptionFailed)
        ));

        // 4. Wrong expected BLAKE3 root digest fails integrity verification.
        let mut wrong_digest = enc_res.encrypted_blake3;
        wrong_digest[0] ^= 0xFF;
        out.clear();
        assert!(matches!(
            decrypt_stream(
                Cursor::new(&encrypted),
                &mut out,
                &key,
                &nonce,
                Some(&wrong_digest),
            ),
            Err(CryptoError::IntegrityDigestMismatch)
        ));
    }

    #[test]
    fn chunk_by_chunk_encryptor_and_decryptor_verify_per_chunk_and_root_blake3() {
        let key = StreamKey::generate();
        let nonce = generate_stream_nonce();
        let p0 = make_pattern(STREAM_CHUNK_SIZE);
        let p1 = make_pattern(12_345);

        let mut enc = StreamChunkEncryptor::new(&key, &nonce).unwrap();
        let c0 = enc.encrypt_next_chunk(&p0).unwrap();
        let (c1, root_digest) = enc.encrypt_final_chunk(&p1).unwrap();

        assert_eq!(c0.chunk_index, 0);
        assert!(!c0.is_final);
        assert_eq!(c1.chunk_index, 1);
        assert!(c1.is_final);

        // Tampered per-chunk digest is rejected before AEAD decryption.
        let mut bad_dec = StreamChunkDecryptor::new(&key, &nonce).unwrap();
        let mut bad_chunk_hash = c0.chunk_blake3;
        bad_chunk_hash[31] ^= 0x01;
        assert!(matches!(
            bad_dec.decrypt_next_chunk(&c0.ciphertext, Some(&bad_chunk_hash)),
            Err(CryptoError::IntegrityDigestMismatch)
        ));

        // Valid chunk-by-chunk decryption recovers exact plaintext and root digest.
        let mut dec = StreamChunkDecryptor::new(&key, &nonce).unwrap();
        let d0 = dec
            .decrypt_next_chunk(&c0.ciphertext, Some(&c0.chunk_blake3))
            .unwrap();
        let (d1, verified_root) = dec
            .decrypt_final_chunk(&c1.ciphertext, Some(&c1.chunk_blake3), Some(&root_digest))
            .unwrap();

        assert_eq!(d0.as_slice(), p0.as_slice());
        assert_eq!(d1.as_slice(), p1.as_slice());
        assert_eq!(verified_root, root_digest);
    }
}
