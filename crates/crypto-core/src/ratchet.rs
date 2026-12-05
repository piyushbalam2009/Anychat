//! 1-to-1 Double Ratchet session management powered by `vodozemac::olm::Session`.

use std::fmt;

use argon2::Argon2;
use rand::RngCore;
use rand::rngs::OsRng;
use shared_proto::{PreKeyBundlePayload, RatchetCiphertext, RatchetMessageType};
use vodozemac::Curve25519PublicKey;
use vodozemac::olm::{
    InboundCreationResult, OlmMessage, Session, SessionConfig, SessionPickle,
};
use zeroize::Zeroizing;

use crate::error::CryptoError;
use crate::identity::IdentityManager;

/// Olm wire message type tag for initial pre-key messages.
const OLM_PREKEY_MESSAGE_TYPE: usize = 0;

/// Olm wire message type tag for steady-state normal ratchet messages.
const OLM_NORMAL_MESSAGE_TYPE: usize = 1;

/// 32-byte symmetric key used to encrypt serialized identity and ratchet states.
///
/// Automatically zeroized from RAM on drop via [`Zeroizing`] and redacted in
/// [`fmt::Debug`] so raw secret bytes can never leak into logs.
#[derive(Clone)]
pub struct PickleKey(Zeroizing<[u8; 32]>);

impl fmt::Debug for PickleKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PickleKey([REDACTED])")
    }
}

impl PickleKey {
    /// Wraps an existing 32-byte key in a [`Zeroizing`] container.
    #[must_use]
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Generates a cryptographically random 256-bit pickle key from the OS CSPRNG.
    #[must_use]
    pub fn generate() -> Self {
        let mut bytes = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *bytes);
        Self(bytes)
    }

    /// Derives a 256-bit pickle key from a user passphrase and 16-byte random salt
    /// using Argon2id with default memory-hard parameters.
    pub fn derive_from_passphrase(
        passphrase: &[u8],
        salt: &[u8; 16],
    ) -> Result<Self, CryptoError> {
        let mut key = Zeroizing::new([0u8; 32]);
        Argon2::default()
            .hash_password_into(passphrase, salt, &mut *key)
            .map_err(|err| CryptoError::KeyDerivationFailed(err.to_string()))?;
        Ok(Self(key))
    }

    /// Borrows the underlying 32-byte key slice for cryptographic operations.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Derives a fixed 128-bit wire session ID from a `vodozemac` session ID string.
fn derive_wire_session_id(session: &Session) -> [u8; 16] {
    let hash = blake3::hash(session.session_id().as_bytes());
    let mut id = [0u8; 16];
    id.copy_from_slice(&hash.as_bytes()[..16]);
    id
}

/// Active 1-to-1 Double Ratchet session providing forward secrecy and
/// post-compromise security over untrusted P2P links.
pub struct RatchetSession {
    session: Session,
    local_device_id: [u8; 32],
    peer_identity_key: [u8; 32],
    session_id: [u8; 16],
}

impl fmt::Debug for RatchetSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RatchetSession")
            .field("session_id", &self.session_id)
            .field("local_device_id", &self.local_device_id)
            .field("peer_identity_key", &self.peer_identity_key)
            .finish()
    }
}

impl RatchetSession {
    /// Initiates a new outbound Double Ratchet session using a peer's verified
    /// [`PreKeyBundlePayload`].
    ///
    /// Verifies the Ed25519 signature over `peer_bundle.signed_prekey` before
    /// deriving any shared secret, preferring `one_time_prekey` when present and
    /// falling back to `signed_prekey` otherwise.
    pub fn create_outbound_session(
        identity: &IdentityManager,
        peer_bundle: &PreKeyBundlePayload,
    ) -> Result<Self, CryptoError> {
        IdentityManager::verify_prekey_bundle(peer_bundle)?;

        let peer_identity = Curve25519PublicKey::from_bytes(peer_bundle.identity_curve25519_key);
        let peer_prekey_bytes = peer_bundle
            .one_time_prekey
            .unwrap_or(peer_bundle.signed_prekey);
        let peer_prekey = Curve25519PublicKey::from_bytes(peer_prekey_bytes);

        let session = identity
            .account()
            .create_outbound_session(SessionConfig::version_1(), peer_identity, peer_prekey)
            .map_err(|err| CryptoError::SessionCreationFailed(err.to_string()))?;

        let session_id = derive_wire_session_id(&session);
        Ok(Self {
            session,
            local_device_id: identity.curve25519_key_bytes(),
            peer_identity_key: peer_bundle.identity_curve25519_key,
            session_id,
        })
    }

    /// Accepts an incoming [`RatchetMessageType::PreKey`] ciphertext, creates a
    /// matching inbound Double Ratchet session, and returns both the session and
    /// the decrypted initial plaintext wrapped in [`Zeroizing`].
    pub fn create_inbound_session(
        identity: &mut IdentityManager,
        initial_ciphertext: &RatchetCiphertext,
    ) -> Result<(Self, Zeroizing<Vec<u8>>), CryptoError> {
        if initial_ciphertext.message_type != RatchetMessageType::PreKey {
            return Err(CryptoError::ExpectedPreKeyMessage);
        }

        let olm_message =
            OlmMessage::from_parts(OLM_PREKEY_MESSAGE_TYPE, &initial_ciphertext.ciphertext)
                .map_err(|err| CryptoError::InvalidOlmMessage(err.to_string()))?;

        let OlmMessage::PreKey(pre_key_message) = olm_message else {
            return Err(CryptoError::ExpectedPreKeyMessage);
        };

        let their_identity = Curve25519PublicKey::from_bytes(initial_ciphertext.sender_device_id);
        let InboundCreationResult { session, plaintext } = identity
            .account_mut()
            .create_inbound_session(SessionConfig::version_1(), their_identity, &pre_key_message)
            .map_err(|err| CryptoError::SessionCreationFailed(err.to_string()))?;

        let session_id = derive_wire_session_id(&session);
        let ratchet = Self {
            session,
            local_device_id: identity.curve25519_key_bytes(),
            peer_identity_key: initial_ciphertext.sender_device_id,
            session_id,
        };

        Ok((ratchet, Zeroizing::new(plaintext)))
    }

    /// Returns the deterministic 128-bit wire session identifier.
    #[must_use]
    pub const fn session_id(&self) -> [u8; 16] {
        self.session_id
    }

    /// Returns the peer's 32-byte Curve25519 identity key associated with this session.
    #[must_use]
    pub const fn peer_identity_key(&self) -> [u8; 32] {
        self.peer_identity_key
    }

    /// Encrypts plaintext bytes and advances the sending Double Ratchet chain.
    pub fn encrypt_text(&mut self, plaintext: &[u8]) -> Result<RatchetCiphertext, CryptoError> {
        let olm_message = self
            .session
            .encrypt(plaintext)
            .map_err(|err| CryptoError::RatchetEncryptionFailed(err.to_string()))?;

        let (msg_type_num, ciphertext) = olm_message.to_parts();
        let message_type = match msg_type_num {
            OLM_PREKEY_MESSAGE_TYPE => RatchetMessageType::PreKey,
            OLM_NORMAL_MESSAGE_TYPE => RatchetMessageType::Normal,
            _ => {
                return Err(CryptoError::InvalidOlmMessage(
                    "unexpected Olm message type discriminant".to_owned(),
                ));
            }
        };

        Ok(RatchetCiphertext {
            message_type,
            sender_device_id: self.local_device_id,
            session_id: self.session_id,
            ciphertext,
        })
    }

    /// Decrypts and authenticates an incoming [`RatchetCiphertext`], returning
    /// the recovered plaintext wrapped in [`Zeroizing`] so it is wiped on drop.
    pub fn decrypt_text(
        &mut self,
        ciphertext: &RatchetCiphertext,
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let msg_type_num = match ciphertext.message_type {
            RatchetMessageType::PreKey => OLM_PREKEY_MESSAGE_TYPE,
            RatchetMessageType::Normal => OLM_NORMAL_MESSAGE_TYPE,
        };

        let olm_message = OlmMessage::from_parts(msg_type_num, &ciphertext.ciphertext)
            .map_err(|err| CryptoError::InvalidOlmMessage(err.to_string()))?;

        let plaintext = self
            .session
            .decrypt(&olm_message)
            .map_err(|err| CryptoError::RatchetDecryptionFailed(err.to_string()))?;

        Ok(Zeroizing::new(plaintext))
    }

    /// Exports the current Double Ratchet state encrypted under `key`.
    #[must_use]
    pub fn pickle(&self, key: &PickleKey) -> String {
        self.session.pickle().encrypt(key.as_bytes())
    }

    /// Restores a [`RatchetSession`] from an encrypted pickle string using `key`.
    pub fn unpickle(
        encrypted_pickle: &str,
        key: &PickleKey,
        local_device_id: [u8; 32],
        peer_identity_key: [u8; 32],
    ) -> Result<Self, CryptoError> {
        let session_pickle = SessionPickle::from_encrypted(encrypted_pickle, key.as_bytes())
            .map_err(|_| CryptoError::PickleDecryptionFailed)?;
        let session = Session::from_pickle(session_pickle);
        let session_id = derive_wire_session_id(&session);

        Ok(Self {
            session,
            local_device_id,
            peer_identity_key,
            session_id,
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn establish_pair() -> (
        IdentityManager,
        IdentityManager,
        RatchetSession,
        RatchetSession,
    ) {
        let alice_id = IdentityManager::new();
        let mut bob_id = IdentityManager::new();
        let bob_bundle = bob_id.export_prekey_bundle().expect("bundle export");

        let mut alice_session = RatchetSession::create_outbound_session(&alice_id, &bob_bundle)
            .expect("outbound session creation");

        let init_ct = alice_session
            .encrypt_text(b"bootstrap handshake")
            .expect("initial encrypt");
        assert_eq!(init_ct.message_type, RatchetMessageType::PreKey);

        let (bob_session, init_pt) =
            RatchetSession::create_inbound_session(&mut bob_id, &init_ct)
                .expect("inbound session creation");
        assert_eq!(init_pt.as_slice(), b"bootstrap handshake");

        (alice_id, bob_id, alice_session, bob_session)
    }

    #[test]
    fn double_ratchet_bidirectional_messaging() {
        let (_alice_id, _bob_id, mut alice, mut bob) = establish_pair();

        // Bob replies, advancing the DH ratchet so Alice transitions to Normal messages.
        let bob_reply = bob.encrypt_text(b"Hello Alice!").expect("bob encrypt");
        assert_eq!(bob_reply.message_type, RatchetMessageType::Normal);
        let alice_pt = alice.decrypt_text(&bob_reply).expect("alice decrypt");
        assert_eq!(alice_pt.as_slice(), b"Hello Alice!");

        // Multi-turn bidirectional conversation.
        let turns: &[(&str, &[u8])] = &[
            ("alice", b"Message 1 from Alice"),
            ("alice", b"Message 2 from Alice"),
            ("bob", b"Reply 1 from Bob"),
            ("alice", b"Follow-up from Alice"),
            ("bob", b"Final ack from Bob"),
        ];

        for (sender, msg) in turns {
            if *sender == "alice" {
                let ct = alice.encrypt_text(msg).expect("alice encrypt");
                assert_eq!(ct.message_type, RatchetMessageType::Normal);
                let pt = bob.decrypt_text(&ct).expect("bob decrypt");
                assert_eq!(pt.as_slice(), *msg);
            } else {
                let ct = bob.encrypt_text(msg).expect("bob encrypt");
                assert_eq!(ct.message_type, RatchetMessageType::Normal);
                let pt = alice.decrypt_text(&ct).expect("alice decrypt");
                assert_eq!(pt.as_slice(), *msg);
            }
        }
    }

    #[test]
    fn double_ratchet_out_of_order_message_decryption_and_replay_rejection() {
        let (_alice_id, _bob_id, mut alice, mut bob) = establish_pair();

        // Complete one reply from Bob so the session is in steady-state Normal mode.
        let ack = bob.encrypt_text(b"ready").unwrap();
        assert_eq!(alice.decrypt_text(&ack).unwrap().as_slice(), b"ready");

        // Alice sends 4 consecutive messages before Bob receives any of them.
        let m1 = alice.encrypt_text(b"packet-1").unwrap();
        let m2 = alice.encrypt_text(b"packet-2").unwrap();
        let m3 = alice.encrypt_text(b"packet-3").unwrap();
        let m4 = alice.encrypt_text(b"packet-4").unwrap();

        // Bob receives and decrypts them strictly out of order: 3, 1, 4, 2.
        assert_eq!(bob.decrypt_text(&m3).unwrap().as_slice(), b"packet-3");
        assert_eq!(bob.decrypt_text(&m1).unwrap().as_slice(), b"packet-1");
        assert_eq!(bob.decrypt_text(&m4).unwrap().as_slice(), b"packet-4");
        assert_eq!(bob.decrypt_text(&m2).unwrap().as_slice(), b"packet-2");

        // Replaying an already-consumed message key must fail.
        assert!(matches!(
            bob.decrypt_text(&m2),
            Err(CryptoError::RatchetDecryptionFailed(_))
        ));
    }

    #[test]
    fn session_pickle_roundtrip_and_secret_redaction() {
        let (alice_id, bob_id, mut alice, mut bob) = establish_pair();
        let pickle_key = PickleKey::generate();
        let wrong_key = PickleKey::generate();

        // PickleKey Debug must never leak raw bytes.
        assert_eq!(format!("{pickle_key:?}"), "PickleKey([REDACTED])");

        let alice_pickle = alice.pickle(&pickle_key);
        let mut alice_restored = RatchetSession::unpickle(
            &alice_pickle,
            &pickle_key,
            alice_id.curve25519_key_bytes(),
            bob_id.curve25519_key_bytes(),
        )
        .expect("unpickle succeeds");

        assert_eq!(alice.session_id(), alice_restored.session_id());

        // Restored session seamlessly continues ratcheting with Bob.
        let ct = bob.encrypt_text(b"after restart").unwrap();
        let pt = alice_restored.decrypt_text(&ct).unwrap();
        assert_eq!(pt.as_slice(), b"after restart");

        let reply = alice_restored.encrypt_text(b"still synced").unwrap();
        assert_eq!(bob.decrypt_text(&reply).unwrap().as_slice(), b"still synced");

        // Wrong pickle key is rejected without leaking ciphertext.
        let err = RatchetSession::unpickle(
            &alice_pickle,
            &wrong_key,
            alice_id.curve25519_key_bytes(),
            bob_id.curve25519_key_bytes(),
        )
        .unwrap_err();
        assert!(matches!(err, CryptoError::PickleDecryptionFailed));
        assert!(!format!("{err:?}").contains(&alice_pickle));
    }

    #[test]
    fn pickle_key_argon2_derivation_is_deterministic_and_salt_sensitive() {
        let salt_a = [0x11; 16];
        let salt_b = [0x22; 16];

        let k1 = PickleKey::derive_from_passphrase(b"correct horse battery staple", &salt_a)
            .expect("argon2 derivation");
        let k2 = PickleKey::derive_from_passphrase(b"correct horse battery staple", &salt_a)
            .expect("argon2 derivation");
        let k3 = PickleKey::derive_from_passphrase(b"correct horse battery staple", &salt_b)
            .expect("argon2 derivation");

        assert_eq!(k1.as_bytes(), k2.as_bytes());
        assert_ne!(k1.as_bytes(), k3.as_bytes());
    }
}
