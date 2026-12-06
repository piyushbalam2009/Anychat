//! Identity key management, signed pre-key bundles, and MITM-resistant Safety Numbers.

use std::fmt;

use shared_proto::{Ed25519Signature as WireSignature, PreKeyBundlePayload};
use vodozemac::olm::{Account, AccountPickle};
use vodozemac::{Curve25519PublicKey, Ed25519PublicKey, Ed25519Signature};

use crate::error::CryptoError;
use crate::ratchet::PickleKey;

/// Default batch size when replenishing one-time pre-keys.
const DEFAULT_ONE_TIME_KEY_BATCH: usize = 32;

/// Domain separation context for BLAKE3 Safety Number derivation.
const SAFETY_NUMBER_CONTEXT: &str = "anytimechat safety-number v1";

/// Number of 5-digit decimal groups in a Safety Number (12 × 5 = 60 digits).
const SAFETY_NUMBER_GROUPS: usize = 12;

/// Number of XOF bytes consumed per 5-digit decimal group (40 bits per group).
const BYTES_PER_SAFETY_GROUP: usize = 5;

/// Manages a local device's permanent Olm cryptographic identity.
///
/// Wraps [`vodozemac::olm::Account`] to own the permanent Curve25519 DH key,
/// permanent Ed25519 signing key, signed pre-key (Olm fallback key), and
/// single-use one-time pre-keys.
pub struct IdentityManager {
    account: Account,
    signed_prekey: Option<([u8; 32], WireSignature)>,
    next_otk_id: u32,
}

impl fmt::Debug for IdentityManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentityManager")
            .field("ed25519_public", &self.ed25519_key_bytes())
            .field("curve25519_public", &self.curve25519_key_bytes())
            .field("unpublished_one_time_keys", &self.account.one_time_keys().len())
            .field("has_signed_prekey", &self.signed_prekey.is_some())
            .finish()
    }
}

impl Default for IdentityManager {
    fn default() -> Self {
        Self::new()
    }
}

impl IdentityManager {
    /// Generates a fresh cryptographic identity with a signed pre-key and an
    /// initial batch of one-time pre-keys.
    #[must_use]
    pub fn new() -> Self {
        let mut manager = Self {
            account: Account::new(),
            signed_prekey: None,
            next_otk_id: 1,
        };
        manager.rotate_signed_prekey();
        manager.generate_one_time_keys(DEFAULT_ONE_TIME_KEY_BATCH);
        manager
    }

    /// Returns this device's permanent Ed25519 verifying key.
    #[must_use]
    pub fn ed25519_key(&self) -> Ed25519PublicKey {
        self.account.ed25519_key()
    }

    /// Returns the raw 32-byte Ed25519 verifying key.
    #[must_use]
    pub fn ed25519_key_bytes(&self) -> [u8; 32] {
        *self.account.ed25519_key().as_bytes()
    }

    /// Returns this device's permanent Curve25519 Diffie-Hellman identity key.
    #[must_use]
    pub fn curve25519_key(&self) -> Curve25519PublicKey {
        self.account.curve25519_key()
    }

    /// Returns the raw 32-byte Curve25519 identity key.
    #[must_use]
    pub fn curve25519_key_bytes(&self) -> [u8; 32] {
        self.account.curve25519_key().to_bytes()
    }

    /// Signs arbitrary bytes using this device's permanent Ed25519 identity key.
    #[must_use]
    pub fn sign(&self, message: &[u8]) -> WireSignature {
        WireSignature(self.account.sign(message).to_bytes())
    }

    /// Rotates the Curve25519 signed pre-key (backed by the Olm fallback key)
    /// and signs its public bytes with the permanent Ed25519 identity key.
    pub fn rotate_signed_prekey(&mut self) -> Option<([u8; 32], WireSignature)> {
        self.account.generate_fallback_key();
        let fallback_pub = self.account.fallback_key().into_values().next()?;
        let spk_bytes = fallback_pub.to_bytes();
        let sig = self.sign(&spk_bytes);
        self.signed_prekey = Some((spk_bytes, sig));
        self.signed_prekey
    }

    /// Generates up to `count` new single-use Curve25519 one-time pre-keys
    /// (capped by the account's maximum key capacity).
    pub fn generate_one_time_keys(&mut self, count: usize) {
        let max_keys = self.account.max_number_of_one_time_keys();
        let bounded = count.min(max_keys);
        if bounded > 0 {
            self.account.generate_one_time_keys(bounded);
        }
    }

    /// Returns the count of currently unpublished one-time pre-keys.
    #[must_use]
    pub fn unpublished_one_time_key_count(&self) -> usize {
        self.account.one_time_keys().len()
    }

    /// Exports a wire-ready [`PreKeyBundlePayload`] containing our identity keys,
    /// signed pre-key, Ed25519 signature, and an optional one-time pre-key.
    ///
    /// Automatically replenishes one-time pre-keys when depleted and marks
    /// published keys on the underlying [`Account`].
    pub fn export_prekey_bundle(&mut self) -> Result<PreKeyBundlePayload, CryptoError> {
        let (signed_prekey, signed_prekey_signature) = match self.signed_prekey {
            Some(pair) => pair,
            None => self
                .rotate_signed_prekey()
                .ok_or(CryptoError::MissingPreKey)?,
        };

        if self.account.one_time_keys().is_empty() {
            self.generate_one_time_keys(DEFAULT_ONE_TIME_KEY_BATCH);
        }

        let one_time_prekey = self
            .account
            .one_time_keys()
            .into_values()
            .next()
            .map(|k| k.to_bytes());

        let one_time_prekey_id = if one_time_prekey.is_some() {
            let id = self.next_otk_id;
            self.next_otk_id = self.next_otk_id.wrapping_add(1);
            Some(id)
        } else {
            None
        };

        self.account.mark_keys_as_published();

        Ok(PreKeyBundlePayload {
            identity_ed25519_key: self.ed25519_key_bytes(),
            identity_curve25519_key: self.curve25519_key_bytes(),
            signed_prekey,
            signed_prekey_signature,
            one_time_prekey,
            one_time_prekey_id,
        })
    }

    /// Verifies that a peer's [`PreKeyBundlePayload`] carries a valid Ed25519
    /// signature over its `signed_prekey` under `identity_ed25519_key`.
    pub fn verify_prekey_bundle(bundle: &PreKeyBundlePayload) -> Result<(), CryptoError> {
        let verifying_key = Ed25519PublicKey::from_slice(&bundle.identity_ed25519_key)
            .map_err(|_| CryptoError::InvalidPublicKey("malformed Ed25519 identity key"))?;
        let signature = Ed25519Signature::from_slice(&bundle.signed_prekey_signature.0)
            .map_err(|_| CryptoError::SignatureVerificationFailed)?;

        verifying_key
            .verify(&bundle.signed_prekey, &signature)
            .map_err(|_| CryptoError::SignatureVerificationFailed)
    }

    /// Encrypts and serializes this identity account using the supplied [`PickleKey`].
    #[must_use]
    pub fn pickle(&self, key: &PickleKey) -> String {
        self.account.pickle().encrypt(key.as_bytes())
    }

    /// Decrypts and restores an [`IdentityManager`] from an encrypted pickle string.
    ///
    /// Also re-establishes a signed pre-key if none is cached after restoration.
    pub fn unpickle(encrypted_pickle: &str, key: &PickleKey) -> Result<Self, CryptoError> {
        let account_pickle = AccountPickle::from_encrypted(encrypted_pickle, key.as_bytes())
            .map_err(|_| CryptoError::PickleDecryptionFailed)?;
        let account = Account::from_pickle(account_pickle);
        let mut manager = Self {
            account,
            signed_prekey: None,
            next_otk_id: 1,
        };
        if let Some(fallback_pub) = manager.account.fallback_key().into_values().next() {
            let spk_bytes = fallback_pub.to_bytes();
            let sig = manager.sign(&spk_bytes);
            manager.signed_prekey = Some((spk_bytes, sig));
        }
        Ok(manager)
    }

    /// Computes the symmetric 60-digit Safety Number between this identity and a peer.
    #[must_use]
    pub fn safety_number_with(&self, peer_ed25519: &[u8; 32]) -> String {
        generate_safety_number(&self.ed25519_key_bytes(), peer_ed25519)
    }

    #[inline]
    pub(crate) fn account(&self) -> &Account {
        &self.account
    }

    #[inline]
    pub(crate) fn account_mut(&mut self) -> &mut Account {
        &mut self.account
    }
}

/// Derives a deterministic, symmetric 60-digit Safety Number from two Ed25519
/// identity public keys for out-of-band QR or voice verification against MITM attacks.
///
/// Both public keys are sorted lexicographically prior to domain-separated
/// BLAKE3 XOF hashing so `generate_safety_number(a, b) == generate_safety_number(b, a)`.
/// The output consists of 12 space-separated groups of 5 zero-padded decimal digits.
#[must_use]
pub fn generate_safety_number(our_ed25519: &[u8; 32], their_ed25519: &[u8; 32]) -> String {
    let (first, second) = if our_ed25519 <= their_ed25519 {
        (our_ed25519, their_ed25519)
    } else {
        (their_ed25519, our_ed25519)
    };

    let mut hasher = blake3::Hasher::new_derive_key(SAFETY_NUMBER_CONTEXT);
    hasher.update(first);
    hasher.update(second);

    let mut xof_bytes = [0u8; SAFETY_NUMBER_GROUPS * BYTES_PER_SAFETY_GROUP];
    hasher.finalize_xof().fill(&mut xof_bytes);

    let mut out = String::with_capacity(SAFETY_NUMBER_GROUPS * 6 - 1);
    for (idx, chunk) in xof_bytes.chunks_exact(BYTES_PER_SAFETY_GROUP).enumerate() {
        if idx > 0 {
            out.push(' ');
        }
        let value = (u64::from(chunk[0]) << 32)
            | (u64::from(chunk[1]) << 24)
            | (u64::from(chunk[2]) << 16)
            | (u64::from(chunk[3]) << 8)
            | u64::from(chunk[4]);
        let group = value % 100_000;
        let _ = fmt::Write::write_fmt(&mut out, format_args!("{group:05}"));
    }

    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn safety_number_is_symmetric_and_formatted_as_12_groups_of_5_digits() {
        let alice = IdentityManager::new();
        let bob = IdentityManager::new();
        let mallory = IdentityManager::new();

        let sn_ab = generate_safety_number(&alice.ed25519_key_bytes(), &bob.ed25519_key_bytes());
        let sn_ba = generate_safety_number(&bob.ed25519_key_bytes(), &alice.ed25519_key_bytes());
        assert_eq!(sn_ab, sn_ba);

        let groups: Vec<&str> = sn_ab.split(' ').collect();
        assert_eq!(groups.len(), 12);
        for group in &groups {
            assert_eq!(group.len(), 5);
            assert!(group.bytes().all(|b| b.is_ascii_digit()));
        }
        let total_digits: usize = groups.iter().map(|g| g.len()).sum();
        assert_eq!(total_digits, 60);

        // Substituting a MITM key changes the safety number.
        let sn_am =
            generate_safety_number(&alice.ed25519_key_bytes(), &mallory.ed25519_key_bytes());
        assert_ne!(sn_ab, sn_am);
    }

    #[test]
    fn prekey_bundle_export_and_signature_verification() {
        let mut alice = IdentityManager::new();
        let bundle = alice.export_prekey_bundle().expect("bundle export succeeds");
        assert!(bundle.one_time_prekey.is_some());
        assert!(bundle.one_time_prekey_id.is_some());

        IdentityManager::verify_prekey_bundle(&bundle).expect("valid bundle verifies");

        let mut tampered_spk = bundle.clone();
        tampered_spk.signed_prekey[0] ^= 0x01;
        assert!(matches!(
            IdentityManager::verify_prekey_bundle(&tampered_spk),
            Err(CryptoError::SignatureVerificationFailed)
        ));

        let mut tampered_sig = bundle;
        tampered_sig.signed_prekey_signature.0[0] ^= 0x80;
        assert!(matches!(
            IdentityManager::verify_prekey_bundle(&tampered_sig),
            Err(CryptoError::SignatureVerificationFailed)
        ));
    }

    #[test]
    fn identity_pickle_roundtrip_and_wrong_key_rejection() {
        let alice = IdentityManager::new();
        let key = PickleKey::generate();
        let wrong_key = PickleKey::generate();

        let encrypted = alice.pickle(&key);
        let restored = IdentityManager::unpickle(&encrypted, &key).expect("unpickle succeeds");

        assert_eq!(alice.ed25519_key_bytes(), restored.ed25519_key_bytes());
        assert_eq!(alice.curve25519_key_bytes(), restored.curve25519_key_bytes());

        let err = IdentityManager::unpickle(&encrypted, &wrong_key).unwrap_err();
        assert!(matches!(err, CryptoError::PickleDecryptionFailed));
        let rendered = format!("{err:?} {err}");
        assert!(!rendered.contains(&encrypted));
    }
}
