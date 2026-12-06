//! Reactive Dioxus global state (`AppState`), Tokio runtime bridge, and backend
//! integration with `crypto-core`, `p2p-node`, and `media-pipeline`.

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crypto_core::{
    ContactRecord, EncryptedVault, IdentityManager, MessageContentType, MessageDirection,
    MessageStatus, PickleKey, StoredMessage, derive_vault_key, generate_safety_number,
};
use dioxus::prelude::*;
use iroh::{EndpointId, SecretKey};
use media_pipeline::{
    AuthorizedFileGrant, MEDIA_ALPN, MediaTransferGrants, MediaTransferServer, TransferProgress,
    TransferStage, decrypt_thumbnail_with_key, download_and_decrypt_media, prepare_outgoing_media,
    sanitize_filename, staged_encrypted_path,
};
use p2p_node::{
    AnytimeNode, IncomingEvent, OutboxSyncConfig, OutboxSyncHandle, SendOutcome,
    spawn_outbox_sync_worker,
};
use qrcode::QrCode;
use qrcode::render::svg;
use rand::RngCore;
use rand::rngs::OsRng;
use shared_proto::{AckStatus, ControlMessage, FileOfferMetadata, WireEnvelope};
use tokio::runtime::{Builder as TokioRuntimeBuilder, Handle as TokioHandle, Runtime as TokioRuntime};
use tokio::sync::{Mutex, RwLock, mpsc, watch};
use zeroize::Zeroizing;

/// Maximum decrypted image size (8 MiB) auto-loaded into an inline data URI for sharp preview.
const MAX_INLINE_SHARP_PREVIEW_BYTES: u64 = 8 * 1024 * 1024;

/// Global reactive application state read and mutated on the Dioxus UI runtime.
pub static APP_STATE: GlobalSignal<AppState> = Signal::global(AppState::initial);

/// Dedicated multi-threaded Tokio runtime driving Iroh QUIC sockets, SQLCipher blocking
/// workers, Argon2id key derivation, and chunked media streams.
static TOKIO_RUNTIME: OnceLock<TokioRuntime> = OnceLock::new();

/// Active unlocked backend session (vault, Iroh node, media grants, sync worker).
static BACKEND_SESSION: OnceLock<RwLock<Option<Arc<ClientBackend>>>> = OnceLock::new();

/// Bridge channel carrying background P2P/media events from Tokio tasks to the Dioxus UI loop.
static UI_EVENT_CHANNEL: OnceLock<UiEventBridge> = OnceLock::new();

struct UiEventBridge {
    tx: mpsc::UnboundedSender<UiUpdate>,
    rx: Mutex<Option<mpsc::UnboundedReceiver<UiUpdate>>>,
}

fn backend_slot() -> &'static RwLock<Option<Arc<ClientBackend>>> {
    BACKEND_SESSION.get_or_init(|| RwLock::new(None))
}

fn ui_bridge() -> &'static UiEventBridge {
    UI_EVENT_CHANNEL.get_or_init(|| {
        let (tx, rx) = mpsc::unbounded_channel();
        UiEventBridge {
            tx,
            rx: Mutex::new(Some(rx)),
        }
    })
}

/// Initializes the shared multi-threaded Tokio runtime before launching Dioxus.
pub fn init_tokio_runtime() -> Result<(), String> {
    if TOKIO_RUNTIME.get().is_some() {
        return Ok(());
    }
    let runtime = TokioRuntimeBuilder::new_multi_thread()
        .enable_all()
        .thread_name("anytimechat-tokio")
        .build()
        .map_err(|err| format!("failed to start Tokio runtime: {err}"))?;
    let _ = TOKIO_RUNTIME.set(runtime);
    Ok(())
}

/// Returns a handle to the initialized multi-threaded Tokio runtime.
pub fn tokio_handle() -> Result<TokioHandle, String> {
    TOKIO_RUNTIME
        .get()
        .map(|rt| rt.handle().clone())
        .ok_or_else(|| "Tokio runtime is not initialized".to_owned())
}

/// Runs a `Send` future on the multi-threaded Tokio runtime and awaits its result from Dioxus.
pub async fn run_on_tokio<F, T>(future: F) -> Result<T, String>
where
    F: Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    let handle = tokio_handle()?;
    handle
        .spawn(future)
        .await
        .map_err(|err| format!("background task failed: {err}"))
}

/// Takes the single UI-side receiver used by the root Dioxus `use_future` event bridge.
pub async fn take_ui_update_receiver() -> Option<mpsc::UnboundedReceiver<UiUpdate>> {
    let mut guard = ui_bridge().rx.lock().await;
    guard.take()
}

/// Sends a reactive state update from any background Tokio task to the Dioxus UI thread.
fn push_ui_update(update: UiUpdate) {
    let _ = ui_bridge().tx.send(update);
}

/// Unlocked live backend holding the SQLCipher vault, Iroh P2P node, media grants,
/// and background outbox sync worker.
struct ClientBackend {
    node: AnytimeNode,
    vault: EncryptedVault,
    media_grants: MediaTransferGrants,
    staging_dir: PathBuf,
    downloads_dir: PathBuf,
    checkpoints_dir: PathBuf,
    our_ed25519_key: [u8; 32],
    _sync_handle: Mutex<Option<OutboxSyncHandle>>,
}

impl fmt::Debug for ClientBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientBackend")
            .field("endpoint_id", &self.node.endpoint_id())
            .finish()
    }
}

/// Delivery status rendered inside encrypted chat message bubbles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryBadge {
    QueuedOutbox,
    Sent,
    Delivered,
    Read,
    Failed,
}

impl DeliveryBadge {
    /// Human-readable label shown inside message footers.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::QueuedOutbox => "Queued in Outbox",
            Self::Sent => "Sent",
            Self::Delivered => "Delivered",
            Self::Read => "Read",
            Self::Failed => "Failed",
        }
    }

    /// CSS modifier class for color-coding message status.
    #[must_use]
    pub fn css_class(self) -> &'static str {
        match self {
            Self::QueuedOutbox => "queued",
            Self::Sent => "sent",
            Self::Delivered | Self::Read => "delivered",
            Self::Failed => "failed",
        }
    }
}

impl From<MessageStatus> for DeliveryBadge {
    fn from(status: MessageStatus) -> Self {
        match status {
            MessageStatus::Pending => Self::QueuedOutbox,
            MessageStatus::Sent => Self::Sent,
            MessageStatus::Delivered => Self::Delivered,
            MessageStatus::Read => Self::Read,
            MessageStatus::Failed => Self::Failed,
        }
    }
}

/// Inline media attachment metadata and blurred-to-sharp preview state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaAttachmentCard {
    pub transfer_id_hex: String,
    pub offer: FileOfferMetadata,
    pub is_image: bool,
    pub is_video: bool,
    /// Decrypted `< 5 KiB` WebP thumbnail (`data:image/webp;base64,...`) displayed blurred initially.
    pub thumbnail_data_uri: Option<String>,
    /// Local path once full encrypted file has been downloaded, verified, and decrypted.
    pub local_decrypted_path: Option<PathBuf>,
    /// Full sharp decrypted image (`data:<mime>;base64,...`) once download completes.
    pub full_media_data_uri: Option<String>,
}

/// Single rendered message in a peer conversation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UiMessage {
    pub msg_id: String,
    pub peer_id: String,
    pub direction: MessageDirection,
    pub body: String,
    pub timestamp_ms: i64,
    pub status: DeliveryBadge,
    pub media: Option<MediaAttachmentCard>,
}

/// Contact entry shown in the left sidebar and Contact/Safety Number modal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContactItem {
    pub peer_id: String,
    pub alias: Option<String>,
    pub ed25519_key: [u8; 32],
    pub safety_number: String,
    pub verified: bool,
    pub online: bool,
    pub unread_count: u32,
    pub last_preview: Option<String>,
}

impl ContactItem {
    /// Returns the preferred human-readable display label for this contact.
    #[must_use]
    pub fn display_name(&self) -> String {
        if let Some(alias) = self.alias.as_deref() {
            let trimmed = alias.trim();
            if !trimmed.is_empty() {
                return trimmed.to_owned();
            }
        }
        abbreviate_endpoint_id(&self.peer_id)
    }

    /// Returns 1-2 uppercase initials for the sidebar avatar badge.
    #[must_use]
    pub fn initials(&self) -> String {
        let name = self.display_name();
        let mut chars = name.chars().filter(|c| c.is_alphanumeric());
        let first = chars.next().unwrap_or('?').to_ascii_uppercase();
        let second = chars.next().map(|c| c.to_ascii_uppercase());
        match second {
            Some(s) => format!("{first}{s}"),
            None => first.to_string(),
        }
    }
}

/// Transfer lifecycle stage shown on media progress bars.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UiTransferStage {
    Downloading,
    DecryptingAndVerifying,
    Completed,
    Failed,
}

/// Live file/video download progress tracked per `transfer_id_hex`.
#[derive(Debug, Clone, PartialEq)]
pub struct UiTransferProgress {
    pub transfer_id_hex: String,
    pub file_name: String,
    pub completed_chunks: u32,
    pub total_chunks: u32,
    pub bytes_downloaded: u64,
    pub total_bytes: u64,
    pub speed_mb_per_sec: f64,
    pub stage: UiTransferStage,
    pub error: Option<String>,
}

impl UiTransferProgress {
    /// Returns completion percentage clamped to `[0.0, 100.0]`.
    #[must_use]
    pub fn percent(&self) -> f64 {
        if self.total_chunks == 0 {
            return if self.stage == UiTransferStage::Completed {
                100.0
            } else {
                0.0
            };
        }
        ((f64::from(self.completed_chunks) / f64::from(self.total_chunks)) * 100.0)
            .clamp(0.0, 100.0)
    }
}

/// Global reactive UI state held in [`APP_STATE`].
#[derive(Debug, Clone, Default)]
pub struct AppState {
    pub unlocked: bool,
    pub vault_exists: bool,
    pub our_endpoint_id: Option<EndpointId>,
    pub our_ed25519_key: Option<[u8; 32]>,
    pub contacts: Vec<ContactItem>,
    pub active_peer: Option<String>,
    pub messages: HashMap<String, Vec<UiMessage>>,
    pub transfers: HashMap<String, UiTransferProgress>,
    pub show_contact_modal: bool,
    pub modal_inspect_peer: Option<String>,
    pub status_banner: Option<String>,
}

impl AppState {
    /// Initializes state by checking whether an encrypted SQLCipher vault already exists on disk.
    #[must_use]
    pub fn initial() -> Self {
        let vault_exists = default_data_dir().join("vault.db").exists();
        Self {
            vault_exists,
            ..Self::default()
        }
    }

    /// Selects a peer as the active conversation and clears its unread badge.
    pub fn select_peer(&mut self, peer_id: &str) {
        self.active_peer = Some(peer_id.to_owned());
        if let Some(contact) = self.contacts.iter_mut().find(|c| c.peer_id == peer_id) {
            contact.unread_count = 0;
        }
    }

    /// Returns the currently selected contact, if any.
    #[must_use]
    pub fn active_contact(&self) -> Option<&ContactItem> {
        let active = self.active_peer.as_deref()?;
        self.contacts.iter().find(|c| c.peer_id == active)
    }
}

/// Updates pushed from background Tokio P2P/media tasks to the Dioxus UI event loop.
#[derive(Debug)]
pub enum UiUpdate {
    IncomingText {
        msg_id: String,
        peer_id: String,
        body: String,
        timestamp_ms: i64,
    },
    ContactBundleVerified {
        peer_id: String,
        ed25519_key: [u8; 32],
        safety_number: String,
    },
    DeliveryUpdated {
        msg_id: String,
        peer_id: String,
        status: DeliveryBadge,
    },
    IncomingFileOffer {
        peer_id: String,
        offer: FileOfferMetadata,
        thumbnail_data_uri: Option<String>,
        timestamp_ms: i64,
    },
    PeerPresence {
        peer_id: String,
        online: bool,
    },
    TransferProgress(UiTransferProgress),
    TransferFinished {
        peer_id: String,
        transfer_id_hex: String,
        local_path: PathBuf,
        full_media_data_uri: Option<String>,
    },
    StatusNotice(String),
}

/// Applies a background [`UiUpdate`] to [`APP_STATE`] on the Dioxus UI thread.
pub fn apply_ui_update(state: &mut AppState, update: UiUpdate) {
    match update {
        UiUpdate::IncomingText {
            msg_id,
            peer_id,
            body,
            timestamp_ms,
        } => {
            let is_active = state.active_peer.as_deref() == Some(peer_id.as_str());
            if let Some(contact) = state.contacts.iter_mut().find(|c| c.peer_id == peer_id) {
                contact.online = true;
                contact.last_preview = Some(body.clone());
                if !is_active {
                    contact.unread_count = contact.unread_count.saturating_add(1);
                }
            } else {
                state.contacts.push(ContactItem {
                    peer_id: peer_id.clone(),
                    alias: None,
                    ed25519_key: [0u8; 32],
                    safety_number: String::new(),
                    verified: false,
                    online: true,
                    unread_count: if is_active { 0 } else { 1 },
                    last_preview: Some(body.clone()),
                });
            }

            let entry = state.messages.entry(peer_id.clone()).or_default();
            if !entry.iter().any(|m| m.msg_id == msg_id) {
                entry.push(UiMessage {
                    msg_id,
                    peer_id,
                    direction: MessageDirection::Incoming,
                    body,
                    timestamp_ms,
                    status: DeliveryBadge::Delivered,
                    media: None,
                });
            }
        }
        UiUpdate::ContactBundleVerified {
            peer_id,
            ed25519_key,
            safety_number,
        } => {
            if let Some(contact) = state.contacts.iter_mut().find(|c| c.peer_id == peer_id) {
                contact.ed25519_key = ed25519_key;
                contact.safety_number = safety_number;
                contact.online = true;
            } else {
                state.contacts.push(ContactItem {
                    peer_id: peer_id.clone(),
                    alias: None,
                    ed25519_key,
                    safety_number,
                    verified: false,
                    online: true,
                    unread_count: 0,
                    last_preview: Some("E2EE PreKey handshake complete".to_owned()),
                });
            }
            if state.active_peer.is_none() {
                state.active_peer = Some(peer_id);
            }
        }
        UiUpdate::DeliveryUpdated {
            msg_id,
            peer_id,
            status,
        } => {
            if let Some(list) = state.messages.get_mut(&peer_id) {
                if let Some(msg) = list.iter_mut().find(|m| m.msg_id == msg_id) {
                    msg.status = status;
                }
            }
            if matches!(status, DeliveryBadge::Delivered | DeliveryBadge::Read) {
                if let Some(contact) = state.contacts.iter_mut().find(|c| c.peer_id == peer_id) {
                    contact.online = true;
                }
            }
        }
        UiUpdate::IncomingFileOffer {
            peer_id,
            offer,
            thumbnail_data_uri,
            timestamp_ms,
        } => {
            let transfer_id_hex = format_hex_16(&offer.transfer_id);
            let is_image = offer.mime_type.starts_with("image/");
            let is_video = offer.mime_type.starts_with("video/");
            let preview_label = format!("Attachment: {}", offer.file_name);
            let is_active = state.active_peer.as_deref() == Some(peer_id.as_str());

            if let Some(contact) = state.contacts.iter_mut().find(|c| c.peer_id == peer_id) {
                contact.online = true;
                contact.last_preview = Some(preview_label.clone());
                if !is_active {
                    contact.unread_count = contact.unread_count.saturating_add(1);
                }
            } else {
                state.contacts.push(ContactItem {
                    peer_id: peer_id.clone(),
                    alias: None,
                    ed25519_key: [0u8; 32],
                    safety_number: String::new(),
                    verified: false,
                    online: true,
                    unread_count: if is_active { 0 } else { 1 },
                    last_preview: Some(preview_label.clone()),
                });
            }

            let msg_id = format!("media-{transfer_id_hex}");
            let entry = state.messages.entry(peer_id.clone()).or_default();
            if !entry.iter().any(|m| m.msg_id == msg_id) {
                entry.push(UiMessage {
                    msg_id,
                    peer_id,
                    direction: MessageDirection::Incoming,
                    body: preview_label,
                    timestamp_ms,
                    status: DeliveryBadge::Delivered,
                    media: Some(MediaAttachmentCard {
                        transfer_id_hex,
                        offer,
                        is_image,
                        is_video,
                        thumbnail_data_uri,
                        local_decrypted_path: None,
                        full_media_data_uri: None,
                    }),
                });
            }
        }
        UiUpdate::PeerPresence { peer_id, online } => {
            if let Some(contact) = state.contacts.iter_mut().find(|c| c.peer_id == peer_id) {
                contact.online = online;
            }
        }
        UiUpdate::TransferProgress(progress) => {
            state
                .transfers
                .insert(progress.transfer_id_hex.clone(), progress);
        }
        UiUpdate::TransferFinished {
            peer_id,
            transfer_id_hex,
            local_path,
            full_media_data_uri,
        } => {
            if let Some(list) = state.messages.get_mut(&peer_id) {
                for msg in list.iter_mut() {
                    if let Some(media) = msg.media.as_mut() {
                        if media.transfer_id_hex == transfer_id_hex {
                            media.local_decrypted_path = Some(local_path.clone());
                            if full_media_data_uri.is_some() {
                                media.full_media_data_uri = full_media_data_uri.clone();
                            }
                        }
                    }
                }
            }
        }
        UiUpdate::StatusNotice(notice) => {
            state.status_banner = Some(notice);
        }
    }
}

/// Snapshot returned after unlocking the vault and bootstrapping the Iroh P2P node.
#[derive(Debug)]
pub struct UnlockedSnapshot {
    pub our_endpoint_id: EndpointId,
    pub our_ed25519_key: [u8; 32],
    pub contacts: Vec<ContactItem>,
    pub messages: HashMap<String, Vec<UiMessage>>,
}

/// Derives the SQLCipher key with Argon2id, unlocks (or initializes) the encrypted vault,
/// mounts both `ANYTIMECHAT_ALPN` and `MEDIA_ALPN` onto a unified Iroh `Endpoint`,
/// starts the background outbox sync worker, and wires incoming event streams.
pub async fn unlock_or_create_vault(passphrase: Zeroizing<String>) -> Result<UnlockedSnapshot, String> {
    run_on_tokio(async move {
        let data_dir = default_data_dir();
        let staging_dir = data_dir.join("staging");
        let downloads_dir = data_dir.join("downloads");
        let checkpoints_dir = data_dir.join("checkpoints");

        std::fs::create_dir_all(&data_dir)
            .map_err(|err| format!("failed to create data directory: {err}"))?;
        std::fs::create_dir_all(&staging_dir)
            .map_err(|err| format!("failed to create staging directory: {err}"))?;
        std::fs::create_dir_all(&downloads_dir)
            .map_err(|err| format!("failed to create downloads directory: {err}"))?;
        std::fs::create_dir_all(&checkpoints_dir)
            .map_err(|err| format!("failed to create checkpoints directory: {err}"))?;

        let salt_path = data_dir.join("vault.salt");
        let salt = load_or_create_salt(&salt_path)?;

        // Run memory-hard Argon2id (64 MiB, 3 iterations, 4 lanes) on Tokio's blocking pool.
        let vault_key = tokio::task::spawn_blocking(move || derive_vault_key(&passphrase, &salt))
            .await
            .map_err(|_| "Argon2id worker panicked".to_owned())?
            .map_err(|err| err.to_string())?;

        let vault_path = data_dir.join("vault.db");
        let vault = EncryptedVault::open(&vault_path, vault_key.clone())
            .await
            .map_err(|err| err.to_string())?;

        let pickle_key_bytes =
            Zeroizing::new(blake3::derive_key("anytimechat pickle-key v1", &*vault_key));
        let pickle_key = PickleKey::new(*pickle_key_bytes);

        let identity = match vault
            .load_account_state()
            .await
            .map_err(|err| err.to_string())?
        {
            Some(pickled_bytes) => {
                let pickled_str = String::from_utf8(pickled_bytes.to_vec())
                    .map_err(|_| "corrupted identity pickle in vault".to_owned())?;
                IdentityManager::unpickle(&pickled_str, &pickle_key)
                    .map_err(|err| err.to_string())?
            }
            None => {
                let fresh = IdentityManager::new();
                let pickled = fresh.pickle(&pickle_key);
                vault
                    .save_account_state(pickled.into_bytes(), current_timestamp_ms())
                    .await
                    .map_err(|err| err.to_string())?;
                fresh
            }
        };

        let our_ed25519_key = identity.ed25519_key_bytes();

        // Derive a persistent Iroh SecretKey from the Argon2id vault key so the user's
        // EndpointId stays identical across restarts with zero plaintext key files on disk.
        let iroh_secret_bytes = Zeroizing::new(blake3::derive_key(
            "anytimechat iroh-endpoint-secret v1",
            &*vault_key,
        ));
        let secret_key = SecretKey::from_bytes(&iroh_secret_bytes);

        let media_grants = MediaTransferGrants::new();
        let media_server = MediaTransferServer::new(media_grants.clone());

        let node = AnytimeNode::bind_with_secret_key_and_protocol(
            secret_key,
            vault.clone(),
            identity,
            pickle_key,
            MEDIA_ALPN,
            media_server,
        )
        .await
        .map_err(|err| format!("failed to start P2P node: {err}"))?;

        let our_endpoint_id = node.endpoint_id();
        let sync_handle = spawn_outbox_sync_worker(node.clone(), OutboxSyncConfig::default());

        // Hydrate persisted contacts and message histories from SQLCipher.
        let stored_contacts = vault
            .list_contacts()
            .await
            .map_err(|err| err.to_string())?;

        let mut contacts = Vec::with_capacity(stored_contacts.len());
        let mut messages: HashMap<String, Vec<UiMessage>> = HashMap::new();

        for rec in stored_contacts {
            let safety_number = if rec.ed25519_key == [0u8; 32] {
                String::new()
            } else {
                generate_safety_number(&our_ed25519_key, &rec.ed25519_key)
            };

            let history = vault
                .get_messages_for_peer(rec.peer_id.clone(), 200)
                .await
                .map_err(|err| err.to_string())?;

            let mut ui_msgs = Vec::with_capacity(history.len());
            for m in history {
                let body = String::from_utf8_lossy(&m.plaintext_body).into_owned();
                ui_msgs.push(UiMessage {
                    msg_id: m.msg_id,
                    peer_id: m.peer_id,
                    direction: m.direction,
                    body,
                    timestamp_ms: m.timestamp,
                    status: DeliveryBadge::from(m.status),
                    media: None,
                });
            }

            let last_preview = ui_msgs.last().map(|m| m.body.clone());
            messages.insert(rec.peer_id.clone(), ui_msgs);

            contacts.push(ContactItem {
                peer_id: rec.peer_id,
                alias: rec.alias,
                ed25519_key: rec.ed25519_key,
                safety_number,
                verified: rec.verified,
                online: false,
                unread_count: 0,
                last_preview,
            });
        }

        let backend = Arc::new(ClientBackend {
            node: node.clone(),
            vault: vault.clone(),
            media_grants,
            staging_dir,
            downloads_dir,
            checkpoints_dir,
            our_ed25519_key,
            _sync_handle: Mutex::new(Some(sync_handle)),
        });

        {
            let mut slot = backend_slot().write().await;
            *slot = Some(Arc::clone(&backend));
        }

        // Spawn background P2P event bridge and periodic presence prober on Tokio.
        spawn_node_event_bridge(Arc::clone(&backend));
        spawn_presence_prober(Arc::clone(&backend));

        Ok(UnlockedSnapshot {
            our_endpoint_id,
            our_ed25519_key,
            contacts,
            messages,
        })
    })
    .await?
}

/// Forwards live `AnytimeNode` incoming events to the Dioxus UI event bridge.
fn spawn_node_event_bridge(backend: Arc<ClientBackend>) {
    let Ok(handle) = tokio_handle() else {
        return;
    };
    let mut rx = backend.node.subscribe();
    handle.spawn(async move {
        loop {
            match rx.recv().await {
                Ok(IncomingEvent::TextMessage {
                    msg_id,
                    peer_id,
                    plaintext,
                    timestamp_ms,
                }) => {
                    let body = String::from_utf8_lossy(&plaintext).into_owned();
                    push_ui_update(UiUpdate::IncomingText {
                        msg_id,
                        peer_id: peer_id.to_string(),
                        body,
                        timestamp_ms: i64::try_from(timestamp_ms).unwrap_or(i64::MAX),
                    });
                }
                Ok(IncomingEvent::ContactPreKeyBundle {
                    peer_id,
                    safety_number,
                }) => {
                    let peer_str = peer_id.to_string();
                    let ed_key = backend
                        .vault
                        .get_contact(peer_str.clone())
                        .await
                        .ok()
                        .flatten()
                        .map(|c| c.ed25519_key)
                        .unwrap_or([0u8; 32]);
                    push_ui_update(UiUpdate::ContactBundleVerified {
                        peer_id: peer_str,
                        ed25519_key: ed_key,
                        safety_number,
                    });
                }
                Ok(IncomingEvent::DeliveryConfirmed {
                    msg_id,
                    peer_id,
                    status,
                }) => {
                    let badge = match status {
                        AckStatus::Delivered => DeliveryBadge::Delivered,
                        AckStatus::Read => DeliveryBadge::Read,
                        AckStatus::Rejected { .. } => DeliveryBadge::Failed,
                    };
                    push_ui_update(UiUpdate::DeliveryUpdated {
                        msg_id,
                        peer_id: peer_id.to_string(),
                        status: badge,
                    });
                }
                Ok(IncomingEvent::FileOfferReceived { peer_id, metadata }) => {
                    let thumb_uri = metadata.encrypted_thumbnail.as_deref().and_then(|enc| {
                        let webp = decrypt_thumbnail_with_key(
                            enc,
                            &metadata.stream_key,
                            &metadata.stream_nonce,
                        )
                        .ok()?;
                        Some(format!("data:image/webp;base64,{}", encode_base64(&webp)))
                    });
                    push_ui_update(UiUpdate::IncomingFileOffer {
                        peer_id: peer_id.to_string(),
                        offer: metadata,
                        thumbnail_data_uri: thumb_uri,
                        timestamp_ms: current_timestamp_ms(),
                    });
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            }
        }
    });
}

/// Periodically pings persisted contacts over QUIC so the sidebar displays accurate
/// real-time P2P online/offline presence indicators.
fn spawn_presence_prober(backend: Arc<ClientBackend>) {
    let Ok(handle) = tokio_handle() else {
        return;
    };
    handle.spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(20));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            let Ok(contacts) = backend.vault.list_contacts().await else {
                continue;
            };
            for contact in contacts {
                if let Ok(peer_id) = EndpointId::from_str(&contact.peer_id) {
                    let online = backend.node.ping_peer(peer_id).await;
                    push_ui_update(UiUpdate::PeerPresence {
                        peer_id: contact.peer_id,
                        online,
                    });
                }
            }
        }
    });
}

async fn get_backend() -> Result<Arc<ClientBackend>, String> {
    let guard = backend_slot().read().await;
    guard
        .clone()
        .ok_or_else(|| "Vault is locked. Unlock your vault first.".to_owned())
}

/// Adds a friend by their Iroh [`EndpointId`], persists the contact in SQLCipher,
/// transmits our signed PreKeyBundle for E2EE Double Ratchet setup, and probes presence.
pub async fn add_or_handshake_contact(
    peer_id_input: String,
    alias: Option<String>,
) -> Result<ContactItem, String> {
    run_on_tokio(async move {
        let trimmed = peer_id_input.trim();
        let target_peer =
            EndpointId::from_str(trimmed).map_err(|err| format!("Invalid EndpointId: {err}"))?;
        let backend = get_backend().await?;
        let peer_str = target_peer.to_string();

        if target_peer == backend.node.endpoint_id() {
            return Err("Cannot add your own EndpointId as a remote contact.".to_owned());
        }

        let cleaned_alias = alias
            .map(|a| a.trim().to_owned())
            .filter(|a| !a.is_empty());

        let existing = backend
            .vault
            .get_contact(peer_str.clone())
            .await
            .map_err(|err| err.to_string())?;

        let record = match existing {
            Some(mut rec) => {
                if cleaned_alias.is_some() {
                    rec.alias = cleaned_alias.clone();
                }
                rec
            }
            None => ContactRecord {
                peer_id: peer_str.clone(),
                ed25519_key: *target_peer.as_bytes(),
                curve25519_key: [0u8; 32],
                alias: cleaned_alias.clone(),
                verified: false,
            },
        };

        backend
            .vault
            .upsert_contact(record.clone())
            .await
            .map_err(|err| err.to_string())?;

        // Send our signed PreKeyBundle (auto-queued into offline outbox if peer is offline).
        let _ = backend
            .node
            .publish_prekey_bundle_to_peer(target_peer)
            .await;

        let online = backend.node.ping_peer(target_peer).await;
        let safety_number = generate_safety_number(&backend.our_ed25519_key, &record.ed25519_key);

        Ok(ContactItem {
            peer_id: peer_str,
            alias: record.alias,
            ed25519_key: record.ed25519_key,
            safety_number,
            verified: record.verified,
            online,
            unread_count: 0,
            last_preview: Some("PreKey bundle sent".to_owned()),
        })
    })
    .await?
}

/// Persists a contact's out-of-band Safety Number verification toggle to SQLCipher.
pub async fn set_contact_verified(peer_id: String, verified: bool) -> Result<(), String> {
    run_on_tokio(async move {
        let backend = get_backend().await?;
        backend
            .vault
            .set_contact_verified(peer_id, verified)
            .await
            .map_err(|err| err.to_string())?;
        Ok(())
    })
    .await?
}

/// Encrypts and transmits a Double Ratchet text message to `peer_id_str`, falling back
/// transparently to the SQLCipher `pending_outbox` if the peer is currently offline.
pub async fn send_encrypted_text(peer_id_str: String, text: String) -> Result<UiMessage, String> {
    run_on_tokio(async move {
        let target_peer = EndpointId::from_str(&peer_id_str)
            .map_err(|err| format!("Invalid peer EndpointId: {err}"))?;
        let backend = get_backend().await?;
        let timestamp_ms = current_timestamp_ms();

        let outcome = backend
            .node
            .send_text_message(target_peer, text.as_bytes())
            .await
            .map_err(|err| err.to_string())?;

        let (msg_id, status) = match outcome {
            SendOutcome::Delivered { msg_id } => (msg_id, DeliveryBadge::Delivered),
            SendOutcome::QueuedOffline { msg_id } => (msg_id, DeliveryBadge::QueuedOutbox),
        };

        Ok(UiMessage {
            msg_id,
            peer_id: peer_id_str,
            direction: MessageDirection::Outgoing,
            body: text,
            timestamp_ms,
            status,
            media: None,
        })
    })
    .await?
}

/// Strips image metadata (EXIF/GPS/camera serials), generates an encrypted `< 5 KiB`
/// WebP thumbnail, encrypts the file in 64 KiB ChaCha20-Poly1305 chunks, authorizes the
/// target peer on `MEDIA_ALPN`, and sends the `FileOfferMetadata` envelope.
pub async fn send_encrypted_media(
    peer_id_str: String,
    source_path: PathBuf,
) -> Result<UiMessage, String> {
    run_on_tokio(async move {
        let target_peer = EndpointId::from_str(&peer_id_str)
            .map_err(|err| format!("Invalid peer EndpointId: {err}"))?;
        let backend = get_backend().await?;

        let staging_dir = backend.staging_dir.clone();
        let src_for_worker = source_path.clone();

        let (offer, _file_key) = tokio::task::spawn_blocking(move || {
            prepare_outgoing_media(&src_for_worker, &staging_dir)
        })
        .await
        .map_err(|_| "media staging task panicked".to_owned())?
        .map_err(|err| err.to_string())?;

        let staged_path = staged_encrypted_path(&backend.staging_dir, &offer.transfer_id);
        let encrypted_size_bytes = std::fs::metadata(&staged_path)
            .map(|m| m.len())
            .unwrap_or(offer.total_size_bytes);

        backend.media_grants.grant_access(
            target_peer,
            offer.transfer_id,
            AuthorizedFileGrant {
                staged_path,
                total_chunks: offer.total_chunks,
                encrypted_size_bytes,
            },
        );

        let now_u64 = u64::try_from(current_timestamp_ms()).unwrap_or(0);
        let mut msg_id_bytes = [0u8; 16];
        OsRng.fill_bytes(&mut msg_id_bytes);
        let envelope = WireEnvelope::new(
            msg_id_bytes,
            now_u64,
            ControlMessage::FileOffer(offer.clone()),
        );

        backend
            .node
            .send_envelope(target_peer, envelope)
            .await
            .map_err(|err| err.to_string())?;

        let is_image = offer.mime_type.starts_with("image/");
        let is_video = offer.mime_type.starts_with("video/");
        let transfer_id_hex = format_hex_16(&offer.transfer_id);
        let label = format!("Sent file: {}", offer.file_name);

        let thumb_uri = offer.encrypted_thumbnail.as_deref().and_then(|enc| {
            let webp =
                decrypt_thumbnail_with_key(enc, &offer.stream_key, &offer.stream_nonce).ok()?;
            Some(format!("data:image/webp;base64,{}", encode_base64(&webp)))
        });

        let full_uri = if is_image {
            load_file_data_uri(&source_path, &offer.mime_type)
        } else {
            None
        };

        let msg_id = format!("media-{transfer_id_hex}");
        let stored = StoredMessage {
            msg_id: msg_id.clone(),
            peer_id: peer_id_str.clone(),
            direction: MessageDirection::Outgoing,
            content_type: MessageContentType::Media,
            plaintext_body: Zeroizing::new(label.as_bytes().to_vec()),
            media_path: Some(source_path.to_string_lossy().into_owned()),
            timestamp: current_timestamp_ms(),
            status: MessageStatus::Sent,
        };
        let _ = backend.vault.store_message(stored).await;

        Ok(UiMessage {
            msg_id,
            peer_id: peer_id_str,
            direction: MessageDirection::Outgoing,
            body: label,
            timestamp_ms: current_timestamp_ms(),
            status: DeliveryBadge::Delivered,
            media: Some(MediaAttachmentCard {
                transfer_id_hex,
                offer,
                is_image,
                is_video,
                thumbnail_data_uri: thumb_uri,
                local_decrypted_path: Some(source_path),
                full_media_data_uri: full_uri,
            }),
        })
    })
    .await?
}

/// Starts or resumes a checkpointed 64 KiB chunk download over `MEDIA_ALPN`, streaming
/// real-time MB/s progress updates to [`APP_STATE`] and decoding sharp inline previews on completion.
pub async fn start_media_download(
    peer_id_str: String,
    offer: FileOfferMetadata,
) -> Result<(), String> {
    let handle = tokio_handle()?;
    handle.spawn(async move {
        let transfer_id_hex = format_hex_16(&offer.transfer_id);
        let Ok(sender_peer) = EndpointId::from_str(&peer_id_str) else {
            push_ui_update(UiUpdate::StatusNotice(
                "Invalid sender EndpointId for media download".to_owned(),
            ));
            return;
        };
        let Ok(backend) = get_backend().await else {
            return;
        };

        let safe_name = sanitize_filename(Path::new(&offer.file_name));
        let output_path = backend
            .downloads_dir
            .join(format!("{}_{}", &transfer_id_hex[..8], safe_name));
        let file_key = Zeroizing::new(offer.stream_key);

        let initial = TransferProgress {
            transfer_id: offer.transfer_id,
            completed_chunks: 0,
            total_chunks: offer.total_chunks,
            encrypted_bytes_downloaded: 0,
            stage: TransferStage::Downloading,
        };
        let (progress_tx, mut progress_rx) = watch::channel(initial);

        let watcher_tid = transfer_id_hex.clone();
        let watcher_name = offer.file_name.clone();
        let total_plain_bytes = offer.total_size_bytes;

        let watcher_task = tokio::spawn(async move {
            let started = Instant::now();
            loop {
                let snap = *progress_rx.borrow();
                let elapsed_secs = started.elapsed().as_secs_f64().max(0.05);
                let speed_mb_per_sec =
                    (snap.encrypted_bytes_downloaded as f64 / (1024.0 * 1024.0)) / elapsed_secs;

                let stage = match snap.stage {
                    TransferStage::Downloading => UiTransferStage::Downloading,
                    TransferStage::DecryptingAndVerifying => {
                        UiTransferStage::DecryptingAndVerifying
                    }
                    TransferStage::Completed => UiTransferStage::Completed,
                };

                push_ui_update(UiUpdate::TransferProgress(UiTransferProgress {
                    transfer_id_hex: watcher_tid.clone(),
                    file_name: watcher_name.clone(),
                    completed_chunks: snap.completed_chunks,
                    total_chunks: snap.total_chunks,
                    bytes_downloaded: snap.encrypted_bytes_downloaded,
                    total_bytes: total_plain_bytes,
                    speed_mb_per_sec,
                    stage,
                    error: None,
                }));

                if snap.stage == TransferStage::Completed {
                    break;
                }
                if progress_rx.changed().await.is_err() {
                    break;
                }
            }
        });

        let result = download_and_decrypt_media(
            backend.node.endpoint(),
            sender_peer,
            &offer,
            &file_key,
            &output_path,
            &backend.checkpoints_dir,
            progress_tx,
        )
        .await;

        let _ = watcher_task.await;

        match result {
            Ok(saved_path) => {
                let full_uri = if offer.mime_type.starts_with("image/") {
                    load_file_data_uri(&saved_path, &offer.mime_type)
                } else {
                    None
                };
                push_ui_update(UiUpdate::TransferFinished {
                    peer_id: peer_id_str,
                    transfer_id_hex,
                    local_path: saved_path,
                    full_media_data_uri: full_uri,
                });
            }
            Err(err) => {
                push_ui_update(UiUpdate::TransferProgress(UiTransferProgress {
                    transfer_id_hex,
                    file_name: offer.file_name,
                    completed_chunks: 0,
                    total_chunks: offer.total_chunks,
                    bytes_downloaded: 0,
                    total_bytes: offer.total_size_bytes,
                    speed_mb_per_sec: 0.0,
                    stage: UiTransferStage::Failed,
                    error: Some(err.to_string()),
                }));
            }
        }
    });
    Ok(())
}

/// Evaluates passphrase strength into `(score 0..=4, label, css_class)` for the onboarding meter.
#[must_use]
pub fn evaluate_passphrase_strength(passphrase: &str) -> (u8, &'static str, &'static str) {
    if passphrase.is_empty() {
        return (0, "Enter a passphrase", "");
    }

    let len = passphrase.chars().count();
    let has_lower = passphrase.chars().any(|c| c.is_ascii_lowercase());
    let has_upper = passphrase.chars().any(|c| c.is_ascii_uppercase());
    let has_digit = passphrase.chars().any(|c| c.is_ascii_digit());
    let has_symbol = passphrase.chars().any(|c| !c.is_alphanumeric());

    let classes = u8::from(has_lower)
        + u8::from(has_upper)
        + u8::from(has_digit)
        + u8::from(has_symbol);

    let score = match (len, classes) {
        (0..=7, _) => 1,
        (8..=11, 0..=2) => 2,
        (8..=11, _) => 3,
        (12..=15, 0..=2) => 3,
        (12..=15, _) => 4,
        (_, _) => 4,
    };

    match score {
        1 => (1, "Weak — use 12+ characters", "weak"),
        2 => (2, "Fair — add symbols or length", "fair"),
        3 => (3, "Good — strong Argon2id protection", "good"),
        _ => (4, "Excellent — high-entropy vault key", "strong"),
    }
}

/// Renders an [`EndpointId`] string as a crisp, scannable SVG QR code.
#[must_use]
pub fn render_endpoint_qr_svg(endpoint_id: &str) -> Option<String> {
    let code = QrCode::new(endpoint_id.as_bytes()).ok()?;
    let markup = code
        .render::<svg::Color>()
        .min_dimensions(180, 180)
        .dark_color(svg::Color("#090d14"))
        .light_color(svg::Color("#ffffff"))
        .quiet_zone(true)
        .build();
    Some(markup)
}

/// Shortens a long `EndpointId` to a readable `abc123...xyz890` badge.
#[must_use]
pub fn abbreviate_endpoint_id(id: &str) -> String {
    if id.len() <= 16 {
        return id.to_owned();
    }
    format!("{}…{}", &id[..8], &id[id.len() - 6..])
}

/// Formats a byte count into a clean human-readable string (`B`, `KiB`, `MiB`, `GiB`).
#[must_use]
pub fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;

    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.2} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

/// Formats a Unix millisecond timestamp into `HH:MM` UTC for compact message footers.
#[must_use]
pub fn format_hh_mm(timestamp_ms: i64) -> String {
    let total_secs = (timestamp_ms / 1000).rem_euclid(86_400);
    let hours = total_secs / 3_600;
    let minutes = (total_secs % 3_600) / 60;
    format!("{hours:02}:{minutes:02}")
}

/// Formats a 16-byte ID into 32 lowercase hex characters.
#[must_use]
pub fn format_hex_16(id: &[u8; 16]) -> String {
    let mut out = String::with_capacity(32);
    for byte in id {
        let _ = fmt::Write::write_fmt(&mut out, format_args!("{byte:02x}"));
    }
    out
}

fn current_timestamp_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// Fallback Android package identifier matching `crates/client-app/Dioxus.toml`.
#[cfg_attr(not(any(target_os = "android", test)), allow(dead_code))]
const DEFAULT_ANDROID_PACKAGE_ID: &str = "com.anytimechat.app";

/// Extracts and validates the Android application package name from `/proc/self/cmdline`
/// (NUL-terminated process name, e.g. `com.anytimechat.app\0...`) without `unsafe` FFI/JNI.
#[cfg_attr(not(any(target_os = "android", test)), allow(dead_code))]
fn parse_android_package_from_cmdline(raw: &str) -> Option<String> {
    let process_name = raw.split('\0').next()?.trim();
    // Strip optional `:service` process suffix if present.
    let package_id = process_name.split(':').next()?.trim();
    if package_id.is_empty() || !package_id.contains('.') || package_id.contains("..") {
        return None;
    }
    if package_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_')
    {
        Some(package_id.to_owned())
    } else {
        None
    }
}

/// Resolves a writable, platform-native directory for SQLCipher (`vault.db`),
/// `vault.salt`, media staging, downloads, and transfer checkpoints.
///
/// - Respects `ANYTIMECHAT_DATA_DIR` override when explicitly set.
/// - On **Android**: resolves the app's private internal storage directory
///   (`/data/user/0/<package_id>/files/anytimechat`, falling back to
///   `/data/data/<package_id>/files/anytimechat`) which is owned by the app UID
///   and requires zero runtime storage permissions.
/// - On **Windows / macOS / Linux**: uses `dirs::data_local_dir()`
///   (`%LOCALAPPDATA%\AnytimeChat` on Windows, `~/Library/Application Support/AnytimeChat`
///   on macOS, `~/.local/share/AnytimeChat` on Linux).
#[must_use]
pub fn default_data_dir() -> PathBuf {
    if let Ok(custom) = std::env::var("ANYTIMECHAT_DATA_DIR") {
        let trimmed = custom.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }

    #[cfg(target_os = "android")]
    {
        let package_id = std::fs::read_to_string("/proc/self/cmdline")
            .ok()
            .and_then(|raw| parse_android_package_from_cmdline(&raw))
            .unwrap_or_else(|| DEFAULT_ANDROID_PACKAGE_ID.to_owned());

        let user_zero_files = PathBuf::from("/data/user/0")
            .join(&package_id)
            .join("files");
        if user_zero_files.exists() || std::fs::create_dir_all(&user_zero_files).is_ok() {
            return user_zero_files.join("anytimechat");
        }

        let legacy_files = PathBuf::from("/data/data").join(&package_id).join("files");
        if legacy_files.exists() || std::fs::create_dir_all(&legacy_files).is_ok() {
            return legacy_files.join("anytimechat");
        }

        if let Some(local) = dirs::data_local_dir() {
            return local.join("AnytimeChat");
        }

        user_zero_files.join("anytimechat")
    }

    #[cfg(not(target_os = "android"))]
    {
        if let Some(local_data) = dirs::data_local_dir() {
            return local_data.join("AnytimeChat");
        }
        if let Some(home) = dirs::home_dir() {
            return home.join(".anytimechat");
        }
        std::env::temp_dir().join("AnytimeChat")
    }
}

fn load_or_create_salt(salt_path: &Path) -> Result<[u8; 16], String> {
    if salt_path.exists() {
        let bytes = std::fs::read(salt_path)
            .map_err(|err| format!("failed to read vault salt: {err}"))?;
        let salt: [u8; 16] = bytes
            .try_into()
            .map_err(|_| "corrupted vault.salt length (expected 16 bytes)".to_owned())?;
        return Ok(salt);
    }

    let mut salt = [0u8; 16];
    OsRng.fill_bytes(&mut salt);
    std::fs::write(salt_path, salt)
        .map_err(|err| format!("failed to write vault salt: {err}"))?;
    Ok(salt)
}

fn load_file_data_uri(path: &Path, mime_type: &str) -> Option<String> {
    let meta = std::fs::metadata(path).ok()?;
    if meta.len() > MAX_INLINE_SHARP_PREVIEW_BYTES {
        return None;
    }
    let bytes = std::fs::read(path).ok()?;
    Some(format!("data:{mime_type};base64,{}", encode_base64(&bytes)))
}

/// Panic-free RFC 4648 standard Base64 encoder for inline image data URIs.
#[must_use]
pub fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut chunks = input.chunks_exact(3);

    for chunk in &mut chunks {
        let n = (u32::from(chunk[0]) << 16) | (u32::from(chunk[1]) << 8) | u32::from(chunk[2]);
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        out.push(TABLE[(n & 0x3F) as usize] as char);
    }

    let rem = chunks.remainder();
    match rem.len() {
        1 => {
            let n = u32::from(rem[0]) << 16;
            out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
            out.push('=');
            out.push('=');
        }
        2 => {
            let n = (u32::from(rem[0]) << 16) | (u32::from(rem[1]) << 8);
            out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
            out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
            out.push('=');
        }
        _ => {}
    }

    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn passphrase_strength_tiers_scale_with_entropy() {
        assert_eq!(evaluate_passphrase_strength("").0, 0);
        assert_eq!(evaluate_passphrase_strength("short").0, 1);
        assert_eq!(evaluate_passphrase_strength("lowercase1").0, 2);
        assert_eq!(evaluate_passphrase_strength("BetterPass9!").0, 4);
        assert_eq!(evaluate_passphrase_strength("correct-horse-battery-staple").0, 4);
    }

    #[test]
    fn endpoint_qr_svg_renders_valid_svg_markup() {
        let svg = render_endpoint_qr_svg("7e9c2b8f4a1d6e5c3b2a1908f7e6d5c4")
            .expect("QR SVG renders cleanly");
        assert!(svg.contains("<svg"));
        assert!(svg.contains("</svg>"));
    }

    #[test]
    fn rfc4648_base64_encoder_matches_standard_vectors() {
        assert_eq!(encode_base64(b""), "");
        assert_eq!(encode_base64(b"f"), "Zg==");
        assert_eq!(encode_base64(b"fo"), "Zm8=");
        assert_eq!(encode_base64(b"foo"), "Zm9v");
        assert_eq!(encode_base64(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn android_package_parser_accepts_valid_ids_and_rejects_traversal() {
        assert_eq!(
            parse_android_package_from_cmdline("com.anytimechat.app\0--arg"),
            Some("com.anytimechat.app".to_owned())
        );
        assert_eq!(
            parse_android_package_from_cmdline("com.anytimechat.app:sync\0"),
            Some("com.anytimechat.app".to_owned())
        );
        assert_eq!(parse_android_package_from_cmdline("../../etc/passwd\0"), None);
        assert_eq!(parse_android_package_from_cmdline("no_dots_here\0"), None);
        assert_eq!(parse_android_package_from_cmdline(""), None);
    }
}
