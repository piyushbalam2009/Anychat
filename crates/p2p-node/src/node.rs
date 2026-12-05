//! Serverless Iroh P2P node, ALPN [`ProtocolHandler`], and Double Ratchet message transport.

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crypto_core::{
    ContactRecord, CryptoError, EncryptedVault, IdentityManager, MessageContentType,
    MessageDirection, MessageStatus, PickleKey, RatchetSession, StoredMessage,
};
use iroh::endpoint::{Connection, RecvStream, SendStream, presets};
use iroh::protocol::{AcceptError, ProtocolHandler, Router};
use iroh::{Endpoint, EndpointId, SecretKey};
use rand::RngCore;
use rand::rngs::OsRng;
use shared_proto::{
    AckStatus, ControlMessage, DeliveryAck, FRAME_LENGTH_PREFIX_BYTES, FileOfferMetadata,
    PreKeyBundlePayload, ProtoError, RatchetMessageType, WireEnvelope, decode_frame,
    decode_frame_length, encode_frame,
};
use thiserror::Error;
use tokio::sync::{Mutex, broadcast};
use zeroize::Zeroizing;

use crate::ANYTIMECHAT_ALPN;

/// Timeout for dialing a remote peer over QUIC + relay fallback.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Timeout for reading or writing a single control-plane frame on a stream.
const STREAM_IO_TIMEOUT: Duration = Duration::from_secs(15);

/// Capacity of the in-process broadcast event channel for UI / CLI consumers.
const EVENT_CHANNEL_CAPACITY: usize = 256;

/// Errors returned by [`AnytimeNode`] networking and message delivery routines.
#[derive(Debug, Error)]
pub enum NodeError {
    /// Failed to bind the local Iroh QUIC endpoint.
    #[error("failed to bind Iroh endpoint: {0}")]
    EndpointBind(String),

    /// Failed to establish a QUIC connection to a remote peer.
    #[error("failed to connect to peer {peer}: {reason}")]
    ConnectFailed { peer: String, reason: String },

    /// Bidirectional QUIC stream I/O error.
    #[error("QUIC stream I/O error: {0}")]
    StreamIo(String),

    /// Network dial or stream read/write exceeded its deadline.
    #[error("network operation timed out: {0}")]
    Timeout(&'static str),

    /// Binary wire framing or validation error.
    #[error("wire protocol error: {0}")]
    Protocol(#[from] ProtoError),

    /// Cryptographic engine or SQLCipher vault error.
    #[error("cryptographic/vault error: {0}")]
    Crypto(#[from] CryptoError),

    /// Remote peer identifier string could not be parsed as an [`EndpointId`].
    #[error("invalid peer EndpointId: {0}")]
    InvalidPeerId(String),

    /// Attempted to initiate a Double Ratchet session before exchanging pre-key bundles.
    #[error("no verified pre-key bundle cached for peer {0}; add contact first")]
    UnknownContact(String),

    /// Peer replied with an unexpected frame instead of a matching `DeliveryAck`.
    #[error("unexpected acknowledgement: expected message {expected}, received {actual}")]
    UnexpectedAck { expected: String, actual: String },

    /// Remote peer explicitly rejected the envelope with a protocol reason code.
    #[error("remote peer rejected message with reason code {reason_code}")]
    PeerRejected { reason_code: u16 },

    /// Router or endpoint shutdown failed.
    #[error("node shutdown error: {0}")]
    Shutdown(String),
}

/// Outcome of a high-level outbound encrypted text send operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SendOutcome {
    /// Delivered live over QUIC and acknowledged with `DeliveryAck`.
    Delivered { msg_id: String },
    /// Peer was unreachable; encrypted packet was persisted into `pending_outbox`.
    QueuedOffline { msg_id: String },
}

/// Events emitted by [`AnytimeNode`] for UI/CLI consumers.
#[derive(Clone)]
pub enum IncomingEvent {
    /// A decrypted end-to-end encrypted text message arrived from a peer.
    TextMessage {
        msg_id: String,
        peer_id: EndpointId,
        plaintext: Zeroizing<Vec<u8>>,
        timestamp_ms: u64,
    },
    /// A verified [`PreKeyBundlePayload`] was received and saved for a peer.
    ContactPreKeyBundle {
        peer_id: EndpointId,
        safety_number: String,
    },
    /// A previously sent or queued message was acknowledged by the recipient.
    DeliveryConfirmed {
        msg_id: String,
        peer_id: EndpointId,
        status: AckStatus,
    },
    /// A peer announced an incoming encrypted media transfer.
    FileOfferReceived {
        peer_id: EndpointId,
        metadata: FileOfferMetadata,
    },
}

impl fmt::Debug for IncomingEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TextMessage {
                msg_id,
                peer_id,
                plaintext,
                timestamp_ms,
            } => f
                .debug_struct("IncomingEvent::TextMessage")
                .field("msg_id", msg_id)
                .field("peer_id", peer_id)
                .field("plaintext_len", &plaintext.len())
                .field("timestamp_ms", timestamp_ms)
                .finish(),
            Self::ContactPreKeyBundle {
                peer_id,
                safety_number,
            } => f
                .debug_struct("IncomingEvent::ContactPreKeyBundle")
                .field("peer_id", peer_id)
                .field("safety_number", safety_number)
                .finish(),
            Self::DeliveryConfirmed {
                msg_id,
                peer_id,
                status,
            } => f
                .debug_struct("IncomingEvent::DeliveryConfirmed")
                .field("msg_id", msg_id)
                .field("peer_id", peer_id)
                .field("status", status)
                .finish(),
            Self::FileOfferReceived { peer_id, metadata } => f
                .debug_struct("IncomingEvent::FileOfferReceived")
                .field("peer_id", peer_id)
                .field("file_name", &metadata.file_name)
                .field("total_size_bytes", &metadata.total_size_bytes)
                .finish(),
        }
    }
}

/// Shared state accessed by both [`AnytimeNode`] and [`AnytimeProtocolHandler`].
struct NodeState {
    vault: EncryptedVault,
    identity: Mutex<IdentityManager>,
    pickle_key: PickleKey,
    /// In-memory verified peer pre-key bundles received during contact handshakes.
    peer_bundles: Mutex<HashMap<EndpointId, PreKeyBundlePayload>>,
    events_tx: broadcast::Sender<IncomingEvent>,
}

/// Serverless global P2P node managing an Iroh QUIC [`Endpoint`], ALPN [`Router`],
/// cryptographic identity, Double Ratchet sessions, and SQLCipher offline outbox.
#[derive(Clone)]
pub struct AnytimeNode {
    endpoint: Endpoint,
    router: Arc<Router>,
    state: Arc<NodeState>,
}

impl fmt::Debug for AnytimeNode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AnytimeNode")
            .field("endpoint_id", &self.endpoint.id())
            .finish()
    }
}

/// Generates a random 128-bit message/correlation identifier.
pub(crate) fn generate_message_id() -> [u8; 16] {
    let mut id = [0u8; 16];
    OsRng.fill_bytes(&mut id);
    id
}

/// Formats a 128-bit wire message ID as a lowercase 32-character hex string for SQL storage.
pub(crate) fn format_msg_id(id: &[u8; 16]) -> String {
    let mut hex = String::with_capacity(32);
    for byte in id {
        let _ = fmt::Write::write_fmt(&mut hex, format_args!("{byte:02x}"));
    }
    hex
}

/// Returns the current UTC Unix timestamp in milliseconds.
pub(crate) fn current_timestamp_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// Reads a single strictly bounded (`<= 64 KiB`) length-prefixed [`WireEnvelope`]
/// from a QUIC receive stream.
///
/// Validates the 4-byte big-endian length prefix via [`decode_frame_length`] BEFORE
/// allocating any payload buffer, then decodes via [`decode_frame`].
async fn read_wire_frame(recv: &mut RecvStream) -> Result<WireEnvelope, NodeError> {
    let mut header = [0u8; FRAME_LENGTH_PREFIX_BYTES];
    tokio::time::timeout(STREAM_IO_TIMEOUT, recv.read_exact(&mut header))
        .await
        .map_err(|_| NodeError::Timeout("reading frame header"))?
        .map_err(|err| NodeError::StreamIo(err.to_string()))?;

    let payload_len = decode_frame_length(header)?;

    let mut frame = vec![0u8; FRAME_LENGTH_PREFIX_BYTES + payload_len];
    frame[..FRAME_LENGTH_PREFIX_BYTES].copy_from_slice(&header);

    tokio::time::timeout(
        STREAM_IO_TIMEOUT,
        recv.read_exact(&mut frame[FRAME_LENGTH_PREFIX_BYTES..]),
    )
    .await
    .map_err(|_| NodeError::Timeout("reading frame payload"))?
    .map_err(|err| NodeError::StreamIo(err.to_string()))?;

    let envelope = decode_frame(&frame)?;
    Ok(envelope)
}

/// Writes an already-encoded frame to a QUIC send stream and half-closes it cleanly.
async fn write_raw_frame(send: &mut SendStream, frame: &[u8]) -> Result<(), NodeError> {
    tokio::time::timeout(STREAM_IO_TIMEOUT, send.write_all(frame))
        .await
        .map_err(|_| NodeError::Timeout("writing frame bytes"))?
        .map_err(|err| NodeError::StreamIo(err.to_string()))?;

    send.finish()
        .map_err(|err| NodeError::StreamIo(err.to_string()))?;
    Ok(())
}

/// Encodes and writes a [`WireEnvelope`] to a QUIC send stream and finishes the stream.
async fn write_wire_frame(send: &mut SendStream, envelope: &WireEnvelope) -> Result<(), NodeError> {
    let frame = encode_frame(envelope)?;
    write_raw_frame(send, &frame).await
}

/// Iroh [`ProtocolHandler`] registered under [`ANYTIMECHAT_ALPN`].
#[derive(Clone)]
struct AnytimeProtocolHandler {
    state: Arc<NodeState>,
}

impl fmt::Debug for AnytimeProtocolHandler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AnytimeProtocolHandler")
    }
}

impl AnytimeProtocolHandler {
    async fn handle_envelope(
        &self,
        remote_peer: EndpointId,
        envelope: WireEnvelope,
    ) -> WireEnvelope {
        let now = current_timestamp_ms();
        let reply_id = generate_message_id();
        let peer_str = remote_peer.to_string();

        match envelope.payload {
            ControlMessage::PreKeyBundle(bundle) => {
                if IdentityManager::verify_prekey_bundle(&bundle).is_err() {
                    return WireEnvelope::new(
                        reply_id,
                        now,
                        ControlMessage::DeliveryAck(DeliveryAck {
                            acked_message_id: envelope.message_id,
                            status: AckStatus::Rejected { reason_code: 401 },
                            received_at_ms: now,
                        }),
                    );
                }

                let contact = ContactRecord {
                    peer_id: peer_str,
                    ed25519_key: bundle.identity_ed25519_key,
                    curve25519_key: bundle.identity_curve25519_key,
                    alias: None,
                    verified: false,
                };

                if self.state.vault.upsert_contact(contact).await.is_err() {
                    return WireEnvelope::new(
                        reply_id,
                        now,
                        ControlMessage::DeliveryAck(DeliveryAck {
                            acked_message_id: envelope.message_id,
                            status: AckStatus::Rejected { reason_code: 500 },
                            received_at_ms: now,
                        }),
                    );
                }

                let safety_number = {
                    let identity = self.state.identity.lock().await;
                    identity.safety_number_with(&bundle.identity_ed25519_key)
                };

                {
                    let mut bundles = self.state.peer_bundles.lock().await;
                    bundles.insert(remote_peer, bundle);
                }

                let _ = self
                    .state
                    .events_tx
                    .send(IncomingEvent::ContactPreKeyBundle {
                        peer_id: remote_peer,
                        safety_number,
                    });

                WireEnvelope::new(
                    reply_id,
                    now,
                    ControlMessage::DeliveryAck(DeliveryAck {
                        acked_message_id: envelope.message_id,
                        status: AckStatus::Delivered,
                        received_at_ms: now,
                    }),
                )
            }

            ControlMessage::RatchetMessage(ciphertext) => {
                let decrypted = self
                    .decrypt_and_persist_ratchet_message(
                        remote_peer,
                        envelope.message_id,
                        envelope.timestamp_ms,
                        &ciphertext,
                    )
                    .await;

                match decrypted {
                    Ok(plaintext) => {
                        let _ = self.state.events_tx.send(IncomingEvent::TextMessage {
                            msg_id: format_msg_id(&envelope.message_id),
                            peer_id: remote_peer,
                            plaintext,
                            timestamp_ms: envelope.timestamp_ms,
                        });

                        WireEnvelope::new(
                            reply_id,
                            now,
                            ControlMessage::DeliveryAck(DeliveryAck {
                                acked_message_id: envelope.message_id,
                                status: AckStatus::Delivered,
                                received_at_ms: now,
                            }),
                        )
                    }
                    Err(_) => WireEnvelope::new(
                        reply_id,
                        now,
                        ControlMessage::DeliveryAck(DeliveryAck {
                            acked_message_id: envelope.message_id,
                            status: AckStatus::Rejected { reason_code: 400 },
                            received_at_ms: now,
                        }),
                    ),
                }
            }

            ControlMessage::DeliveryAck(ack) => {
                let status = match ack.status {
                    AckStatus::Delivered => MessageStatus::Delivered,
                    AckStatus::Read => MessageStatus::Read,
                    AckStatus::Rejected { .. } => MessageStatus::Failed,
                };
                let acked_id_hex = format_msg_id(&ack.acked_message_id);
                let _ = self
                    .state
                    .vault
                    .drain_acked_packet(acked_id_hex.clone(), status)
                    .await;

                let _ = self.state.events_tx.send(IncomingEvent::DeliveryConfirmed {
                    msg_id: acked_id_hex,
                    peer_id: remote_peer,
                    status: ack.status,
                });

                WireEnvelope::new(
                    reply_id,
                    now,
                    ControlMessage::DeliveryAck(DeliveryAck {
                        acked_message_id: envelope.message_id,
                        status: AckStatus::Delivered,
                        received_at_ms: now,
                    }),
                )
            }

            ControlMessage::FileOffer(metadata) => {
                let _ = self.state.events_tx.send(IncomingEvent::FileOfferReceived {
                    peer_id: remote_peer,
                    metadata,
                });

                WireEnvelope::new(
                    reply_id,
                    now,
                    ControlMessage::DeliveryAck(DeliveryAck {
                        acked_message_id: envelope.message_id,
                        status: AckStatus::Delivered,
                        received_at_ms: now,
                    }),
                )
            }

            ControlMessage::Ping { nonce } => {
                WireEnvelope::new(reply_id, now, ControlMessage::Pong { nonce })
            }

            ControlMessage::Pong { .. }
            | ControlMessage::MediaChunkRequest(_)
            | ControlMessage::MediaChunkResponse(_) => WireEnvelope::new(
                reply_id,
                now,
                ControlMessage::DeliveryAck(DeliveryAck {
                    acked_message_id: envelope.message_id,
                    status: AckStatus::Delivered,
                    received_at_ms: now,
                }),
            ),
        }
    }

    /// Decrypts an incoming [`shared_proto::RatchetCiphertext`], updates the pickled
    /// Double Ratchet session (and identity account if a one-time key was consumed),
    /// and persists the decrypted message in [`EncryptedVault`].
    async fn decrypt_and_persist_ratchet_message(
        &self,
        remote_peer: EndpointId,
        message_id: [u8; 16],
        timestamp_ms: u64,
        ciphertext: &shared_proto::RatchetCiphertext,
    ) -> Result<Zeroizing<Vec<u8>>, NodeError> {
        let peer_str = remote_peer.to_string();
        let now_i64 = i64::try_from(current_timestamp_ms()).unwrap_or(i64::MAX);
        let ts_i64 = i64::try_from(timestamp_ms).unwrap_or(i64::MAX);

        let existing_pickle = self
            .state
            .vault
            .load_ratchet_session(peer_str.clone())
            .await?;

        let (plaintext, updated_session_pickle, updated_account_pickle) = {
            let mut identity = self.state.identity.lock().await;
            let local_curve = identity.curve25519_key_bytes();

            let existing_attempt = if let Some(pickle_bytes) = existing_pickle {
                let pickle_str = String::from_utf8(pickle_bytes.to_vec())
                    .map_err(|_| CryptoError::PickleDecryptionFailed)?;
                let mut session = RatchetSession::unpickle(
                    &pickle_str,
                    &self.state.pickle_key,
                    local_curve,
                    ciphertext.sender_device_id,
                )?;
                match session.decrypt_text(ciphertext) {
                    Ok(pt) => Some((pt, session.pickle(&self.state.pickle_key), None)),
                    Err(_) if ciphertext.message_type == RatchetMessageType::PreKey => None,
                    Err(err) => return Err(NodeError::Crypto(err)),
                }
            } else {
                None
            };

            if let Some(res) = existing_attempt {
                res
            } else {
                let (session, pt) =
                    RatchetSession::create_inbound_session(&mut identity, ciphertext)?;
                let session_pickle = session.pickle(&self.state.pickle_key);
                let account_pickle = identity.pickle(&self.state.pickle_key);
                (pt, session_pickle, Some(account_pickle))
            }
        };

        self.state
            .vault
            .save_ratchet_session(peer_str.clone(), updated_session_pickle.into_bytes(), now_i64)
            .await?;

        if let Some(account_pickle) = updated_account_pickle {
            self.state
                .vault
                .save_account_state(account_pickle.into_bytes(), now_i64)
                .await?;
        }

        let stored = StoredMessage {
            msg_id: format_msg_id(&message_id),
            peer_id: peer_str,
            direction: MessageDirection::Incoming,
            content_type: MessageContentType::Text,
            plaintext_body: plaintext.clone(),
            media_path: None,
            timestamp: ts_i64,
            status: MessageStatus::Delivered,
        };
        self.state.vault.store_message(stored).await?;

        Ok(plaintext)
    }
}

impl ProtocolHandler for AnytimeProtocolHandler {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        let remote_peer = connection.remote_id();

        loop {
            let (mut send, mut recv) = match connection.accept_bi().await {
                Ok(streams) => streams,
                Err(_) => {
                    // Remote peer closed the QUIC connection cleanly or dropped.
                    return Ok(());
                }
            };

            let envelope = match read_wire_frame(&mut recv).await {
                Ok(env) => env,
                Err(err) => {
                    connection.close(1u32.into(), b"invalid wire frame");
                    return Err(AcceptError::from_err(err));
                }
            };

            let reply = self.handle_envelope(remote_peer, envelope).await;

            if let Err(err) = write_wire_frame(&mut send, &reply).await {
                return Err(AcceptError::from_err(err));
            }
        }
    }
}

impl AnytimeNode {
    /// Binds a new serverless global Iroh QUIC endpoint using `presets::N0`
    /// (automatic NAT traversal + public relay fallback) and mounts the
    /// [`ANYTIMECHAT_ALPN`] protocol handler on an [`iroh::protocol::Router`].
    pub async fn bind(
        vault: EncryptedVault,
        identity: IdentityManager,
        pickle_key: PickleKey,
    ) -> Result<Self, NodeError> {
        let endpoint = Endpoint::bind(presets::N0)
            .await
            .map_err(|err| NodeError::EndpointBind(err.to_string()))?;
        Self::from_endpoint(endpoint, vault, identity, pickle_key).await
    }

    /// Binds a persistent Iroh QUIC endpoint using a deterministic [`SecretKey`]
    /// so the node retains the exact same [`EndpointId`] across restarts (enabling
    /// offline queue delivery when a peer reconnects).
    pub async fn bind_with_secret_key(
        secret_key: SecretKey,
        vault: EncryptedVault,
        identity: IdentityManager,
        pickle_key: PickleKey,
    ) -> Result<Self, NodeError> {
        let endpoint = Endpoint::builder(presets::N0)
            .secret_key(secret_key)
            .bind()
            .await
            .map_err(|err| NodeError::EndpointBind(err.to_string()))?;
        Self::from_endpoint(endpoint, vault, identity, pickle_key).await
    }

    /// Binds a persistent Iroh QUIC endpoint with both [`ANYTIMECHAT_ALPN`] and a
    /// secondary protocol handler (such as `media_pipeline::MediaTransferServer` on
    /// `MEDIA_ALPN`) mounted onto the same [`iroh::protocol::Router`].
    pub async fn bind_with_secret_key_and_protocol<P: ProtocolHandler>(
        secret_key: SecretKey,
        vault: EncryptedVault,
        identity: IdentityManager,
        pickle_key: PickleKey,
        extra_alpn: &'static [u8],
        extra_handler: P,
    ) -> Result<Self, NodeError> {
        let endpoint = Endpoint::builder(presets::N0)
            .secret_key(secret_key)
            .bind()
            .await
            .map_err(|err| NodeError::EndpointBind(err.to_string()))?;

        let (events_tx, _) = broadcast::channel(EVENT_CHANNEL_CAPACITY);
        let state = Arc::new(NodeState {
            vault,
            identity: Mutex::new(identity),
            pickle_key,
            peer_bundles: Mutex::new(HashMap::new()),
            events_tx,
        });

        let handler = AnytimeProtocolHandler {
            state: Arc::clone(&state),
        };

        let router = Router::builder(endpoint.clone())
            .accept(ANYTIMECHAT_ALPN, handler)
            .accept(extra_alpn, extra_handler)
            .spawn();

        endpoint.online().await;

        Ok(Self {
            endpoint,
            router: Arc::new(router),
            state,
        })
    }

    async fn from_endpoint(
        endpoint: Endpoint,
        vault: EncryptedVault,
        identity: IdentityManager,
        pickle_key: PickleKey,
    ) -> Result<Self, NodeError> {
        let (events_tx, _) = broadcast::channel(EVENT_CHANNEL_CAPACITY);
        let state = Arc::new(NodeState {
            vault,
            identity: Mutex::new(identity),
            pickle_key,
            peer_bundles: Mutex::new(HashMap::new()),
            events_tx,
        });

        let handler = AnytimeProtocolHandler {
            state: Arc::clone(&state),
        };

        let router = Router::builder(endpoint.clone())
            .accept(ANYTIMECHAT_ALPN, handler)
            .spawn();

        // Wait until relay connectivity and global discovery publishing come online.
        endpoint.online().await;

        Ok(Self {
            endpoint,
            router: Arc::new(router),
            state,
        })
    }

    /// Returns this node's globally routable cryptographic [`EndpointId`].
    #[must_use]
    pub fn endpoint_id(&self) -> EndpointId {
        self.endpoint.id()
    }

    /// Returns a reference to the underlying Iroh QUIC [`Endpoint`] (used for
    /// secondary protocols such as `media-pipeline` downloads).
    #[must_use]
    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    /// Returns this node's permanent 32-byte Ed25519 identity public key.
    pub async fn local_ed25519_key(&self) -> [u8; 32] {
        let identity = self.state.identity.lock().await;
        identity.ed25519_key_bytes()
    }

    /// Probes whether `target_peer` is currently reachable over P2P QUIC / relay
    /// by sending a lightweight `ControlMessage::Ping` frame.
    pub async fn ping_peer(&self, target_peer: EndpointId) -> bool {
        let mut nonce_bytes = [0u8; 8];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = u64::from_be_bytes(nonce_bytes);
        let msg_id = generate_message_id();
        let envelope = WireEnvelope::new(msg_id, current_timestamp_ms(), ControlMessage::Ping { nonce });
        let Ok(frame) = encode_frame(&envelope) else {
            return false;
        };
        self.transmit_raw_frame_and_await_ack(target_peer, &frame, msg_id)
            .await
            .is_ok()
    }

    /// Returns a cloned handle to the underlying SQLCipher [`EncryptedVault`].
    #[must_use]
    pub fn vault(&self) -> &EncryptedVault {
        &self.state.vault
    }

    /// Subscribes to real-time incoming protocol events (decrypted messages,
    /// contact handshakes, delivery confirmations, and file offers).
    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<IncomingEvent> {
        self.state.events_tx.subscribe()
    }

    /// Exports our signed [`PreKeyBundlePayload`] and sends it to `target_peer`
    /// so the peer can verify our identity and establish Double Ratchet sessions.
    pub async fn publish_prekey_bundle_to_peer(
        &self,
        target_peer: EndpointId,
    ) -> Result<(), NodeError> {
        let (bundle, updated_account_pickle) = {
            let mut identity = self.state.identity.lock().await;
            let bundle = identity.export_prekey_bundle()?;
            let pickled = identity.pickle(&self.state.pickle_key);
            (bundle, pickled)
        };

        let now = current_timestamp_ms();
        self.state
            .vault
            .save_account_state(
                updated_account_pickle.into_bytes(),
                i64::try_from(now).unwrap_or(i64::MAX),
            )
            .await?;

        let envelope = WireEnvelope::new(
            generate_message_id(),
            now,
            ControlMessage::PreKeyBundle(bundle),
        );
        self.send_envelope(target_peer, envelope).await
    }

    /// Encrypts plaintext using the peer's Double Ratchet session (creating an
    /// outbound session from their verified [`PreKeyBundlePayload`] on first contact),
    /// persists the message and updated ratchet state in [`EncryptedVault`], and
    /// delivers it live over QUIC — automatically queuing into `pending_outbox` if
    /// the peer is currently offline.
    pub async fn send_text_message(
        &self,
        target_peer: EndpointId,
        plaintext: &[u8],
    ) -> Result<SendOutcome, NodeError> {
        let peer_str = target_peer.to_string();
        let now = current_timestamp_ms();
        let now_i64 = i64::try_from(now).unwrap_or(i64::MAX);
        let msg_id_bytes = generate_message_id();
        let msg_id_hex = format_msg_id(&msg_id_bytes);

        let existing_pickle = self
            .state
            .vault
            .load_ratchet_session(peer_str.clone())
            .await?;

        let (ciphertext, updated_session_pickle) = {
            let identity = self.state.identity.lock().await;
            let mut session = if let Some(pickle_bytes) = existing_pickle {
                let contact = self
                    .state
                    .vault
                    .get_contact(peer_str.clone())
                    .await?
                    .ok_or_else(|| NodeError::UnknownContact(peer_str.clone()))?;
                let pickle_str = String::from_utf8(pickle_bytes.to_vec())
                    .map_err(|_| CryptoError::PickleDecryptionFailed)?;
                RatchetSession::unpickle(
                    &pickle_str,
                    &self.state.pickle_key,
                    identity.curve25519_key_bytes(),
                    contact.curve25519_key,
                )?
            } else {
                let bundle = {
                    let bundles = self.state.peer_bundles.lock().await;
                    bundles
                        .get(&target_peer)
                        .cloned()
                        .ok_or_else(|| NodeError::UnknownContact(peer_str.clone()))?
                };
                RatchetSession::create_outbound_session(&identity, &bundle)?
            };

            let ct = session.encrypt_text(plaintext)?;
            let pickled = session.pickle(&self.state.pickle_key);
            (ct, pickled)
        };

        let envelope = WireEnvelope::new(msg_id_bytes, now, ControlMessage::RatchetMessage(ciphertext));
        let frame = encode_frame(&envelope)?;

        let stored = StoredMessage {
            msg_id: msg_id_hex.clone(),
            peer_id: peer_str.clone(),
            direction: MessageDirection::Outgoing,
            content_type: MessageContentType::Text,
            plaintext_body: Zeroizing::new(plaintext.to_vec()),
            media_path: None,
            timestamp: now_i64,
            status: MessageStatus::Pending,
        };

        // Atomically persist message, advanced ratchet state, and offline outbox packet
        // BEFORE hitting the network so crashes or disconnections never desync the ratchet.
        self.state
            .vault
            .atomic_store_and_enqueue_outgoing(
                stored,
                frame.clone(),
                Some(updated_session_pickle.into_bytes()),
            )
            .await?;

        match self
            .transmit_raw_frame_and_await_ack(target_peer, &frame, msg_id_bytes)
            .await
        {
            Ok(ack_status) => {
                let status = match ack_status {
                    AckStatus::Delivered => MessageStatus::Delivered,
                    AckStatus::Read => MessageStatus::Read,
                    AckStatus::Rejected { reason_code } => {
                        let _ = self
                            .state
                            .vault
                            .drain_acked_packet(msg_id_hex, MessageStatus::Failed)
                            .await;
                        return Err(NodeError::PeerRejected { reason_code });
                    }
                };
                self.state
                    .vault
                    .drain_acked_packet(msg_id_hex.clone(), status)
                    .await?;
                Ok(SendOutcome::Delivered { msg_id: msg_id_hex })
            }
            Err(_) => {
                // Already durably persisted in `pending_outbox`; `sync_worker` will flush it.
                Ok(SendOutcome::QueuedOffline { msg_id: msg_id_hex })
            }
        }
    }

    /// Dials `target_peer` over QUIC, sends the length-prefixed [`WireEnvelope`],
    /// and awaits a matching [`DeliveryAck`].
    ///
    /// If the peer is offline or unreachable, the serialized frame is automatically
    /// persisted into [`EncryptedVault`]'s `pending_outbox` for background retry.
    pub async fn send_envelope(
        &self,
        target_peer: EndpointId,
        envelope: WireEnvelope,
    ) -> Result<(), NodeError> {
        let frame = encode_frame(&envelope)?;
        let msg_id_hex = format_msg_id(&envelope.message_id);

        match self
            .transmit_raw_frame_and_await_ack(target_peer, &frame, envelope.message_id)
            .await
        {
            Ok(AckStatus::Delivered) => {
                let _ = self
                    .state
                    .vault
                    .drain_acked_packet(msg_id_hex, MessageStatus::Delivered)
                    .await;
                Ok(())
            }
            Ok(AckStatus::Read) => {
                let _ = self
                    .state
                    .vault
                    .drain_acked_packet(msg_id_hex, MessageStatus::Read)
                    .await;
                Ok(())
            }
            Ok(AckStatus::Rejected { reason_code }) => {
                Err(NodeError::PeerRejected { reason_code })
            }
            Err(_) => {
                // Peer is offline or unreachable; persist into `pending_outbox`.
                let created_at = i64::try_from(envelope.timestamp_ms).unwrap_or(i64::MAX);
                let enqueue_result = self
                    .state
                    .vault
                    .enqueue_outbox(msg_id_hex, target_peer.to_string(), frame, created_at)
                    .await;

                // Treat duplicate enqueue as idempotent when packet is already queued.
                match enqueue_result {
                    Ok(_) => Ok(()),
                    Err(CryptoError::VaultStorageError(ref msg))
                        if msg.contains("UNIQUE constraint failed") =>
                    {
                        Ok(())
                    }
                    Err(err) => Err(NodeError::Crypto(err)),
                }
            }
        }
    }

    /// Transmits an already-framed wire packet over a fresh bidirectional QUIC stream
    /// and waits for the recipient's [`DeliveryAck`]. Used by both live sends and the
    /// background [`crate::sync_worker`].
    pub(crate) async fn transmit_raw_frame_and_await_ack(
        &self,
        target_peer: EndpointId,
        frame: &[u8],
        expected_msg_id: [u8; 16],
    ) -> Result<AckStatus, NodeError> {
        let connection = tokio::time::timeout(
            CONNECT_TIMEOUT,
            self.endpoint.connect(target_peer, ANYTIMECHAT_ALPN),
        )
        .await
        .map_err(|_| NodeError::Timeout("connecting to remote peer"))?
        .map_err(|err| NodeError::ConnectFailed {
            peer: target_peer.to_string(),
            reason: err.to_string(),
        })?;

        let (mut send, mut recv) =
            tokio::time::timeout(STREAM_IO_TIMEOUT, connection.open_bi())
                .await
                .map_err(|_| NodeError::Timeout("opening bidirectional QUIC stream"))?
                .map_err(|err| NodeError::StreamIo(err.to_string()))?;

        write_raw_frame(&mut send, frame).await?;
        let response = read_wire_frame(&mut recv).await?;

        match response.payload {
            ControlMessage::DeliveryAck(ack) => {
                if ack.acked_message_id != expected_msg_id {
                    return Err(NodeError::UnexpectedAck {
                        expected: format_msg_id(&expected_msg_id),
                        actual: format_msg_id(&ack.acked_message_id),
                    });
                }
                Ok(ack.status)
            }
            ControlMessage::Pong { .. } => Ok(AckStatus::Delivered),
            _ => Err(NodeError::UnexpectedAck {
                expected: format_msg_id(&expected_msg_id),
                actual: "non-ack control frame".to_owned(),
            }),
        }
    }

    /// Broadcasts a delivery acknowledgement event when the background sync worker
    /// drains a previously queued offline packet.
    pub(crate) fn notify_delivery_confirmed(
        &self,
        msg_id: String,
        peer_id: EndpointId,
        status: AckStatus,
    ) {
        let _ = self.state.events_tx.send(IncomingEvent::DeliveryConfirmed {
            msg_id,
            peer_id,
            status,
        });
    }

    /// Gracefully shuts down the Iroh protocol router and underlying QUIC endpoint.
    pub async fn shutdown(&self) -> Result<(), NodeError> {
        self.router
            .shutdown()
            .await
            .map_err(|err| NodeError::Shutdown(err.to_string()))
    }
}
