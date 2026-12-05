//! Local SQLCipher-encrypted storage vault and atomic offline outbox queue.
//!
//! Derives a 256-bit database encryption key via Argon2id (`m_cost = 65_536 KiB`,
//! `t_cost = 3`, `p_cost = 4`), enforces SQLCipher `PRAGMA cipher_memory_security = ON`
//! and `WAL` journaling, and exposes async-safe repository methods backed by
//! `tokio::task::spawn_blocking` and an `Arc<Mutex<rusqlite::Connection>>`.

use std::fmt;
use std::path::Path;
use std::sync::{Arc, Mutex};

use argon2::{Algorithm, Argon2, Params, Version};
use rusqlite::{Connection, OptionalExtension, params};
use zeroize::Zeroizing;

use crate::error::CryptoError;

/// Argon2id memory cost in KiB (64 MiB).
pub const VAULT_ARGON2_M_COST: u32 = 65_536;

/// Argon2id iteration count.
pub const VAULT_ARGON2_T_COST: u32 = 3;

/// Argon2id parallelism degree (lanes).
pub const VAULT_ARGON2_P_COST: u32 = 4;

/// SQLite schema initialized inside the encrypted SQLCipher database.
const VAULT_SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS account_state (
    id INTEGER PRIMARY KEY,
    pickled_account BLOB NOT NULL,
    updated_at INTEGER
);

CREATE TABLE IF NOT EXISTS contacts (
    peer_id TEXT PRIMARY KEY,
    ed25519_key BLOB NOT NULL,
    curve25519_key BLOB NOT NULL,
    alias TEXT,
    verified INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS ratchet_sessions (
    peer_id TEXT PRIMARY KEY,
    pickled_session BLOB NOT NULL,
    updated_at INTEGER
);

CREATE TABLE IF NOT EXISTS messages (
    msg_id TEXT PRIMARY KEY,
    peer_id TEXT NOT NULL,
    direction INTEGER NOT NULL,
    content_type INTEGER NOT NULL,
    plaintext_body BLOB NOT NULL,
    media_path TEXT,
    timestamp INTEGER NOT NULL,
    status INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS pending_outbox (
    queue_id INTEGER PRIMARY KEY AUTOINCREMENT,
    msg_id TEXT UNIQUE NOT NULL,
    peer_id TEXT NOT NULL,
    serialized_envelope BLOB NOT NULL,
    created_at INTEGER NOT NULL,
    retry_count INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_messages_peer_timestamp
    ON messages (peer_id, timestamp);

CREATE INDEX IF NOT EXISTS idx_pending_outbox_peer_queue
    ON pending_outbox (peer_id, queue_id);
"#;

/// Derives a 32-byte SQLCipher vault encryption key from a user passphrase and
/// 16-byte random salt using Argon2id (`m_cost = 65536`, `t_cost = 3`, `p_cost = 4`).
pub fn derive_vault_key(
    passphrase: &Zeroizing<String>,
    salt: &[u8; 16],
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let params = Params::new(
        VAULT_ARGON2_M_COST,
        VAULT_ARGON2_T_COST,
        VAULT_ARGON2_P_COST,
        Some(32),
    )
    .map_err(|err| CryptoError::KeyDerivationFailed(err.to_string()))?;

    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, &mut *key)
        .map_err(|err| CryptoError::KeyDerivationFailed(err.to_string()))?;

    Ok(key)
}

/// Direction of a persisted chat message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(i64)]
pub enum MessageDirection {
    /// Sent by the local device.
    Outgoing = 0,
    /// Received from a remote peer.
    Incoming = 1,
}

impl TryFrom<i64> for MessageDirection {
    type Error = CryptoError;

    fn try_from(value: i64) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Outgoing),
            1 => Ok(Self::Incoming),
            _ => Err(CryptoError::VaultDataCorrupted("invalid message direction")),
        }
    }
}

/// Content classification of a persisted chat message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(i64)]
pub enum MessageContentType {
    /// UTF-8 text payload.
    Text = 0,
    /// Encrypted media attachment reference.
    Media = 1,
    /// System/security event notice (e.g., Safety Number changed).
    System = 2,
}

impl TryFrom<i64> for MessageContentType {
    type Error = CryptoError;

    fn try_from(value: i64) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Text),
            1 => Ok(Self::Media),
            2 => Ok(Self::System),
            _ => Err(CryptoError::VaultDataCorrupted(
                "invalid message content_type",
            )),
        }
    }
}

/// Delivery lifecycle state of a persisted message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(i64)]
pub enum MessageStatus {
    /// Queued locally in `pending_outbox` awaiting peer delivery.
    Pending = 0,
    /// Transmitted over the P2P link, awaiting peer ACK.
    Sent = 1,
    /// Explicitly acknowledged as delivered by the recipient.
    Delivered = 2,
    /// Explicitly acknowledged as read by the recipient.
    Read = 3,
    /// Permanently failed or rejected by the peer.
    Failed = 4,
}

impl TryFrom<i64> for MessageStatus {
    type Error = CryptoError;

    fn try_from(value: i64) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Pending),
            1 => Ok(Self::Sent),
            2 => Ok(Self::Delivered),
            3 => Ok(Self::Read),
            4 => Ok(Self::Failed),
            _ => Err(CryptoError::VaultDataCorrupted("invalid message status")),
        }
    }
}

/// Persisted contact public identity record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContactRecord {
    pub peer_id: String,
    pub ed25519_key: [u8; 32],
    pub curve25519_key: [u8; 32],
    pub alias: Option<String>,
    pub verified: bool,
}

/// Persisted message record decrypted inside the SQLCipher vault.
///
/// `plaintext_body` is wrapped in [`Zeroizing`] and redacted from [`fmt::Debug`].
#[derive(Clone, PartialEq, Eq)]
pub struct StoredMessage {
    pub msg_id: String,
    pub peer_id: String,
    pub direction: MessageDirection,
    pub content_type: MessageContentType,
    pub plaintext_body: Zeroizing<Vec<u8>>,
    pub media_path: Option<String>,
    pub timestamp: i64,
    pub status: MessageStatus,
}

impl fmt::Debug for StoredMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredMessage")
            .field("msg_id", &self.msg_id)
            .field("peer_id", &self.peer_id)
            .field("direction", &self.direction)
            .field("content_type", &self.content_type)
            .field("plaintext_len", &self.plaintext_body.len())
            .field("media_path", &self.media_path)
            .field("timestamp", &self.timestamp)
            .field("status", &self.status)
            .finish()
    }
}

/// Serialized outbound wire frame queued for store-and-forward offline delivery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboxPacket {
    pub queue_id: i64,
    pub msg_id: String,
    pub peer_id: String,
    pub serialized_envelope: Vec<u8>,
    pub created_at: i64,
    pub retry_count: i64,
}

/// Thread-safe, async-ready handle to the local SQLCipher encrypted database.
#[derive(Clone)]
pub struct EncryptedVault {
    conn: Arc<Mutex<Connection>>,
}

impl fmt::Debug for EncryptedVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EncryptedVault([SQLCipher WAL])")
    }
}

fn vec_to_key32(bytes: Vec<u8>, label: &'static str) -> Result<[u8; 32], CryptoError> {
    bytes
        .try_into()
        .map_err(|_| CryptoError::VaultDataCorrupted(label))
}

/// Formats `PRAGMA key = "x'<hex_key>'";` inside a [`Zeroizing`] string and
/// initializes SQLCipher security pragmas, key verification, WAL mode, and schema.
fn initialize_sqlcipher_connection(
    conn: &Connection,
    vault_key: &Zeroizing<[u8; 32]>,
) -> Result<(), CryptoError> {
    let mut pragma_key = Zeroizing::new(String::with_capacity(84));
    pragma_key.push_str("PRAGMA key = \"x'");
    for byte in vault_key.iter() {
        let _ = fmt::Write::write_fmt(&mut *pragma_key, format_args!("{byte:02x}"));
    }
    pragma_key.push_str("'\";");

    conn.execute_batch(&pragma_key)
        .map_err(|_| CryptoError::VaultAuthFailed)?;

    conn.execute_batch("PRAGMA cipher_memory_security = ON;")
        .map_err(|err| CryptoError::VaultStorageError(err.to_string()))?;

    // Touching `sqlite_master` forces SQLCipher to decrypt page 1 immediately so
    // an incorrect passphrase fails fast with `VaultAuthFailed`.
    conn.query_row("SELECT count(*) FROM sqlite_master;", [], |row| {
        row.get::<_, i64>(0)
    })
    .map_err(|_| CryptoError::VaultAuthFailed)?;

    conn.execute_batch("PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON;")
        .map_err(|err| CryptoError::VaultStorageError(err.to_string()))?;

    conn.execute_batch(VAULT_SCHEMA_SQL)
        .map_err(|err| CryptoError::VaultStorageError(err.to_string()))?;

    Ok(())
}

impl EncryptedVault {
    /// Opens (or creates) a SQLCipher-encrypted vault at `path` synchronously.
    pub fn open_sync<P: AsRef<Path>>(
        path: P,
        vault_key: &Zeroizing<[u8; 32]>,
    ) -> Result<Self, CryptoError> {
        let conn = Connection::open(path)
            .map_err(|err| CryptoError::VaultStorageError(err.to_string()))?;
        initialize_sqlcipher_connection(&conn, vault_key)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Opens (or creates) a SQLCipher-encrypted vault at `path` without blocking
    /// the Tokio async executor.
    pub async fn open<P: AsRef<Path>>(
        path: P,
        vault_key: Zeroizing<[u8; 32]>,
    ) -> Result<Self, CryptoError> {
        let owned_path = path.as_ref().to_path_buf();
        tokio::task::spawn_blocking(move || Self::open_sync(owned_path, &vault_key))
            .await
            .map_err(|_| CryptoError::VaultTaskFailed)?
    }

    /// Executes a closure against the locked SQLite connection on Tokio's blocking pool.
    async fn with_conn<T, F>(&self, op: F) -> Result<T, CryptoError>
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection) -> Result<T, CryptoError> + Send + 'static,
    {
        let conn = Arc::clone(&self.conn);
        tokio::task::spawn_blocking(move || {
            let mut guard = conn.lock().map_err(|_| CryptoError::VaultLockPoisoned)?;
            op(&mut guard)
        })
        .await
        .map_err(|_| CryptoError::VaultTaskFailed)?
    }

    /// Persists or updates the singleton pickled local identity account (`id = 1`).
    pub async fn save_account_state(
        &self,
        pickled_account: Vec<u8>,
        updated_at: i64,
    ) -> Result<(), CryptoError> {
        self.with_conn(move |conn| {
            conn.execute(
                "INSERT INTO account_state (id, pickled_account, updated_at)
                 VALUES (1, ?1, ?2)
                 ON CONFLICT(id) DO UPDATE SET
                    pickled_account = excluded.pickled_account,
                    updated_at = excluded.updated_at",
                params![pickled_account, updated_at],
            )
            .map_err(|err| CryptoError::VaultStorageError(err.to_string()))?;
            Ok(())
        })
        .await
    }

    /// Loads the pickled local identity account bytes, if initialized.
    pub async fn load_account_state(&self) -> Result<Option<Zeroizing<Vec<u8>>>, CryptoError> {
        self.with_conn(move |conn| {
            let result = conn
                .query_row(
                    "SELECT pickled_account FROM account_state WHERE id = 1",
                    [],
                    |row| row.get::<_, Vec<u8>>(0),
                )
                .optional()
                .map_err(|err| CryptoError::VaultStorageError(err.to_string()))?;
            Ok(result.map(Zeroizing::new))
        })
        .await
    }

    /// Inserts or updates a peer's cryptographic contact record.
    pub async fn upsert_contact(&self, contact: ContactRecord) -> Result<(), CryptoError> {
        self.with_conn(move |conn| {
            conn.execute(
                "INSERT INTO contacts (peer_id, ed25519_key, curve25519_key, alias, verified)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(peer_id) DO UPDATE SET
                    ed25519_key = excluded.ed25519_key,
                    curve25519_key = excluded.curve25519_key,
                    alias = excluded.alias,
                    verified = excluded.verified",
                params![
                    contact.peer_id,
                    contact.ed25519_key.as_slice(),
                    contact.curve25519_key.as_slice(),
                    contact.alias,
                    i64::from(contact.verified),
                ],
            )
            .map_err(|err| CryptoError::VaultStorageError(err.to_string()))?;
            Ok(())
        })
        .await
    }

    /// Retrieves a persisted contact record by `peer_id`.
    pub async fn get_contact(&self, peer_id: String) -> Result<Option<ContactRecord>, CryptoError> {
        self.with_conn(move |conn| {
            let row = conn
                .query_row(
                    "SELECT peer_id, ed25519_key, curve25519_key, alias, verified
                     FROM contacts WHERE peer_id = ?1",
                    params![peer_id],
                    |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, Vec<u8>>(1)?,
                            row.get::<_, Vec<u8>>(2)?,
                            row.get::<_, Option<String>>(3)?,
                            row.get::<_, i64>(4)?,
                        ))
                    },
                )
                .optional()
                .map_err(|err| CryptoError::VaultStorageError(err.to_string()))?;

            match row {
                Some((peer_id, ed_bytes, curve_bytes, alias, verified)) => Ok(Some(ContactRecord {
                    peer_id,
                    ed25519_key: vec_to_key32(ed_bytes, "contact ed25519_key")?,
                    curve25519_key: vec_to_key32(curve_bytes, "contact curve25519_key")?,
                    alias,
                    verified: verified != 0,
                })),
                None => Ok(None),
            }
        })
        .await
    }

    /// Updates a contact's out-of-band Safety Number verification flag.
    pub async fn set_contact_verified(
        &self,
        peer_id: String,
        verified: bool,
    ) -> Result<bool, CryptoError> {
        self.with_conn(move |conn| {
            let affected = conn
                .execute(
                    "UPDATE contacts SET verified = ?1 WHERE peer_id = ?2",
                    params![i64::from(verified), peer_id],
                )
                .map_err(|err| CryptoError::VaultStorageError(err.to_string()))?;
            Ok(affected > 0)
        })
        .await
    }

    /// Lists all persisted contacts ordered by display alias (or `peer_id`).
    pub async fn list_contacts(&self) -> Result<Vec<ContactRecord>, CryptoError> {
        self.with_conn(move |conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT peer_id, ed25519_key, curve25519_key, alias, verified
                     FROM contacts
                     ORDER BY COALESCE(alias, peer_id) ASC",
                )
                .map_err(|err| CryptoError::VaultStorageError(err.to_string()))?;

            let rows = stmt
                .query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, Vec<u8>>(1)?,
                        row.get::<_, Vec<u8>>(2)?,
                        row.get::<_, Option<String>>(3)?,
                        row.get::<_, i64>(4)?,
                    ))
                })
                .map_err(|err| CryptoError::VaultStorageError(err.to_string()))?;

            let mut contacts = Vec::new();
            for row in rows {
                let (peer_id, ed_bytes, curve_bytes, alias, verified) =
                    row.map_err(|err| CryptoError::VaultStorageError(err.to_string()))?;
                contacts.push(ContactRecord {
                    peer_id,
                    ed25519_key: vec_to_key32(ed_bytes, "contact ed25519_key")?,
                    curve25519_key: vec_to_key32(curve_bytes, "contact curve25519_key")?,
                    alias,
                    verified: verified != 0,
                });
            }
            Ok(contacts)
        })
        .await
    }

    /// Persists or updates a peer's encrypted Double Ratchet session pickle.
    pub async fn save_ratchet_session(
        &self,
        peer_id: String,
        pickled_session: Vec<u8>,
        updated_at: i64,
    ) -> Result<(), CryptoError> {
        self.with_conn(move |conn| {
            conn.execute(
                "INSERT INTO ratchet_sessions (peer_id, pickled_session, updated_at)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(peer_id) DO UPDATE SET
                    pickled_session = excluded.pickled_session,
                    updated_at = excluded.updated_at",
                params![peer_id, pickled_session, updated_at],
            )
            .map_err(|err| CryptoError::VaultStorageError(err.to_string()))?;
            Ok(())
        })
        .await
    }

    /// Loads a peer's persisted Double Ratchet session pickle, if present.
    pub async fn load_ratchet_session(
        &self,
        peer_id: String,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, CryptoError> {
        self.with_conn(move |conn| {
            let result = conn
                .query_row(
                    "SELECT pickled_session FROM ratchet_sessions WHERE peer_id = ?1",
                    params![peer_id],
                    |row| row.get::<_, Vec<u8>>(0),
                )
                .optional()
                .map_err(|err| CryptoError::VaultStorageError(err.to_string()))?;
            Ok(result.map(Zeroizing::new))
        })
        .await
    }

    /// Inserts or updates a decrypted message record inside the encrypted vault.
    pub async fn store_message(&self, message: StoredMessage) -> Result<(), CryptoError> {
        self.with_conn(move |conn| {
            conn.execute(
                "INSERT INTO messages (
                    msg_id, peer_id, direction, content_type,
                    plaintext_body, media_path, timestamp, status
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT(msg_id) DO UPDATE SET
                    status = excluded.status,
                    media_path = COALESCE(excluded.media_path, messages.media_path)",
                params![
                    message.msg_id,
                    message.peer_id,
                    message.direction as i64,
                    message.content_type as i64,
                    message.plaintext_body.as_slice(),
                    message.media_path,
                    message.timestamp,
                    message.status as i64,
                ],
            )
            .map_err(|err| CryptoError::VaultStorageError(err.to_string()))?;
            Ok(())
        })
        .await
    }

    /// Retrieves a single persisted message by `msg_id`.
    pub async fn get_message(&self, msg_id: String) -> Result<Option<StoredMessage>, CryptoError> {
        self.with_conn(move |conn| {
            let row = conn
                .query_row(
                    "SELECT msg_id, peer_id, direction, content_type,
                            plaintext_body, media_path, timestamp, status
                     FROM messages WHERE msg_id = ?1",
                    params![msg_id],
                    |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, i64>(2)?,
                            row.get::<_, i64>(3)?,
                            row.get::<_, Vec<u8>>(4)?,
                            row.get::<_, Option<String>>(5)?,
                            row.get::<_, i64>(6)?,
                            row.get::<_, i64>(7)?,
                        ))
                    },
                )
                .optional()
                .map_err(|err| CryptoError::VaultStorageError(err.to_string()))?;

            match row {
                Some((
                    msg_id,
                    peer_id,
                    direction,
                    content_type,
                    plaintext_body,
                    media_path,
                    timestamp,
                    status,
                )) => Ok(Some(StoredMessage {
                    msg_id,
                    peer_id,
                    direction: MessageDirection::try_from(direction)?,
                    content_type: MessageContentType::try_from(content_type)?,
                    plaintext_body: Zeroizing::new(plaintext_body),
                    media_path,
                    timestamp,
                    status: MessageStatus::try_from(status)?,
                })),
                None => Ok(None),
            }
        })
        .await
    }

    /// Lists messages exchanged with `peer_id` ordered chronologically (`timestamp ASC`).
    pub async fn get_messages_for_peer(
        &self,
        peer_id: String,
        limit: usize,
    ) -> Result<Vec<StoredMessage>, CryptoError> {
        let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
        self.with_conn(move |conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT msg_id, peer_id, direction, content_type,
                            plaintext_body, media_path, timestamp, status
                     FROM messages
                     WHERE peer_id = ?1
                     ORDER BY timestamp ASC
                     LIMIT ?2",
                )
                .map_err(|err| CryptoError::VaultStorageError(err.to_string()))?;

            let rows = stmt
                .query_map(params![peer_id, limit_i64], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, i64>(3)?,
                        row.get::<_, Vec<u8>>(4)?,
                        row.get::<_, Option<String>>(5)?,
                        row.get::<_, i64>(6)?,
                        row.get::<_, i64>(7)?,
                    ))
                })
                .map_err(|err| CryptoError::VaultStorageError(err.to_string()))?;

            let mut messages = Vec::new();
            for row in rows {
                let (
                    msg_id,
                    peer_id,
                    direction,
                    content_type,
                    plaintext_body,
                    media_path,
                    timestamp,
                    status,
                ) = row.map_err(|err| CryptoError::VaultStorageError(err.to_string()))?;

                messages.push(StoredMessage {
                    msg_id,
                    peer_id,
                    direction: MessageDirection::try_from(direction)?,
                    content_type: MessageContentType::try_from(content_type)?,
                    plaintext_body: Zeroizing::new(plaintext_body),
                    media_path,
                    timestamp,
                    status: MessageStatus::try_from(status)?,
                });
            }
            Ok(messages)
        })
        .await
    }

    /// Enqueues a serialized `WireEnvelope` frame into `pending_outbox` for offline retry.
    ///
    /// Returns the assigned monotonic `queue_id`.
    pub async fn enqueue_outbox(
        &self,
        msg_id: String,
        peer_id: String,
        serialized_envelope: Vec<u8>,
        created_at: i64,
    ) -> Result<i64, CryptoError> {
        self.with_conn(move |conn| {
            conn.execute(
                "INSERT INTO pending_outbox (msg_id, peer_id, serialized_envelope, created_at)
                 VALUES (?1, ?2, ?3, ?4)",
                params![msg_id, peer_id, serialized_envelope, created_at],
            )
            .map_err(|err| CryptoError::VaultStorageError(err.to_string()))?;
            Ok(conn.last_insert_rowid())
        })
        .await
    }

    /// Atomically persists an outgoing message, updates the peer's pickled ratchet
    /// session, and enqueues the encrypted wire packet into `pending_outbox` inside
    /// a single SQLite transaction.
    pub async fn atomic_store_and_enqueue_outgoing(
        &self,
        message: StoredMessage,
        serialized_envelope: Vec<u8>,
        updated_pickled_session: Option<Vec<u8>>,
    ) -> Result<i64, CryptoError> {
        self.with_conn(move |conn| {
            let tx = conn
                .transaction()
                .map_err(|err| CryptoError::VaultStorageError(err.to_string()))?;

            tx.execute(
                "INSERT INTO messages (
                    msg_id, peer_id, direction, content_type,
                    plaintext_body, media_path, timestamp, status
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    message.msg_id,
                    message.peer_id,
                    message.direction as i64,
                    message.content_type as i64,
                    message.plaintext_body.as_slice(),
                    message.media_path,
                    message.timestamp,
                    message.status as i64,
                ],
            )
            .map_err(|err| CryptoError::VaultStorageError(err.to_string()))?;

            if let Some(pickled_session) = updated_pickled_session {
                tx.execute(
                    "INSERT INTO ratchet_sessions (peer_id, pickled_session, updated_at)
                     VALUES (?1, ?2, ?3)
                     ON CONFLICT(peer_id) DO UPDATE SET
                        pickled_session = excluded.pickled_session,
                        updated_at = excluded.updated_at",
                    params![message.peer_id, pickled_session, message.timestamp],
                )
                .map_err(|err| CryptoError::VaultStorageError(err.to_string()))?;
            }

            tx.execute(
                "INSERT INTO pending_outbox (msg_id, peer_id, serialized_envelope, created_at)
                 VALUES (?1, ?2, ?3, ?4)",
                params![
                    message.msg_id,
                    message.peer_id,
                    serialized_envelope,
                    message.timestamp
                ],
            )
            .map_err(|err| CryptoError::VaultStorageError(err.to_string()))?;

            let queue_id = tx.last_insert_rowid();
            tx.commit()
                .map_err(|err| CryptoError::VaultStorageError(err.to_string()))?;
            Ok(queue_id)
        })
        .await
    }

    /// Reads pending outbox packets in strict FIFO (`queue_id ASC`) order,
    /// optionally filtered to a specific `peer_id`.
    pub async fn list_pending_outbox(
        &self,
        peer_id: Option<String>,
        limit: usize,
    ) -> Result<Vec<OutboxPacket>, CryptoError> {
        let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
        self.with_conn(move |conn| {
            let mut packets = Vec::new();
            match peer_id {
                Some(target_peer) => {
                    let mut stmt = conn
                        .prepare(
                            "SELECT queue_id, msg_id, peer_id, serialized_envelope, created_at, retry_count
                             FROM pending_outbox
                             WHERE peer_id = ?1
                             ORDER BY queue_id ASC
                             LIMIT ?2",
                        )
                        .map_err(|err| CryptoError::VaultStorageError(err.to_string()))?;

                    let rows = stmt
                        .query_map(params![target_peer, limit_i64], |row| {
                            Ok(OutboxPacket {
                                queue_id: row.get(0)?,
                                msg_id: row.get(1)?,
                                peer_id: row.get(2)?,
                                serialized_envelope: row.get(3)?,
                                created_at: row.get(4)?,
                                retry_count: row.get(5)?,
                            })
                        })
                        .map_err(|err| CryptoError::VaultStorageError(err.to_string()))?;

                    for row in rows {
                        packets.push(
                            row.map_err(|err| CryptoError::VaultStorageError(err.to_string()))?,
                        );
                    }
                }
                None => {
                    let mut stmt = conn
                        .prepare(
                            "SELECT queue_id, msg_id, peer_id, serialized_envelope, created_at, retry_count
                             FROM pending_outbox
                             ORDER BY queue_id ASC
                             LIMIT ?1",
                        )
                        .map_err(|err| CryptoError::VaultStorageError(err.to_string()))?;

                    let rows = stmt
                        .query_map(params![limit_i64], |row| {
                            Ok(OutboxPacket {
                                queue_id: row.get(0)?,
                                msg_id: row.get(1)?,
                                peer_id: row.get(2)?,
                                serialized_envelope: row.get(3)?,
                                created_at: row.get(4)?,
                                retry_count: row.get(5)?,
                            })
                        })
                        .map_err(|err| CryptoError::VaultStorageError(err.to_string()))?;

                    for row in rows {
                        packets.push(
                            row.map_err(|err| CryptoError::VaultStorageError(err.to_string()))?,
                        );
                    }
                }
            }
            Ok(packets)
        })
        .await
    }

    /// Increments `retry_count` for a queued packet after a transient delivery failure.
    pub async fn increment_outbox_retry(&self, msg_id: String) -> Result<bool, CryptoError> {
        self.with_conn(move |conn| {
            let affected = conn
                .execute(
                    "UPDATE pending_outbox SET retry_count = retry_count + 1 WHERE msg_id = ?1",
                    params![msg_id],
                )
                .map_err(|err| CryptoError::VaultStorageError(err.to_string()))?;
            Ok(affected > 0)
        })
        .await
    }

    /// Atomically removes an acknowledged packet from `pending_outbox` and updates
    /// the corresponding `messages.status` (e.g., [`MessageStatus::Delivered`]).
    ///
    /// Returns `Ok(Some(packet))` if a pending packet was drained, or `Ok(None)` if
    /// the packet had already been drained (idempotent ACK handling).
    pub async fn drain_acked_packet(
        &self,
        msg_id: String,
        new_status: MessageStatus,
    ) -> Result<Option<OutboxPacket>, CryptoError> {
        self.with_conn(move |conn| {
            let tx = conn
                .transaction()
                .map_err(|err| CryptoError::VaultStorageError(err.to_string()))?;

            let packet = tx
                .query_row(
                    "SELECT queue_id, msg_id, peer_id, serialized_envelope, created_at, retry_count
                     FROM pending_outbox
                     WHERE msg_id = ?1",
                    params![msg_id],
                    |row| {
                        Ok(OutboxPacket {
                            queue_id: row.get(0)?,
                            msg_id: row.get(1)?,
                            peer_id: row.get(2)?,
                            serialized_envelope: row.get(3)?,
                            created_at: row.get(4)?,
                            retry_count: row.get(5)?,
                        })
                    },
                )
                .optional()
                .map_err(|err| CryptoError::VaultStorageError(err.to_string()))?;

            if packet.is_none() {
                tx.commit()
                    .map_err(|err| CryptoError::VaultStorageError(err.to_string()))?;
                return Ok(None);
            }

            tx.execute(
                "DELETE FROM pending_outbox WHERE msg_id = ?1",
                params![msg_id],
            )
            .map_err(|err| CryptoError::VaultStorageError(err.to_string()))?;

            tx.execute(
                "UPDATE messages SET status = ?1 WHERE msg_id = ?2",
                params![new_status as i64, msg_id],
            )
            .map_err(|err| CryptoError::VaultStorageError(err.to_string()))?;

            tx.commit()
                .map_err(|err| CryptoError::VaultStorageError(err.to_string()))?;

            Ok(packet)
        })
        .await
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use rand::RngCore;
    use rand::rngs::OsRng;
    use shared_proto::{ControlMessage, WireEnvelope, encode_frame};

    use super::*;

    static NEXT_TEST_ID: AtomicU64 = AtomicU64::new(1);

    /// RAII temporary database path that cleans up the main file plus WAL/SHM sidecars.
    struct TempDbPath {
        path: PathBuf,
    }

    impl TempDbPath {
        fn new(prefix: &str) -> Self {
            let id = NEXT_TEST_ID.fetch_add(1, Ordering::Relaxed);
            let pid = std::process::id();
            let mut rand_suffix = [0u8; 4];
            OsRng.fill_bytes(&mut rand_suffix);
            let filename = format!(
                "anytimechat_{prefix}_{pid}_{id}_{:02x}{:02x}{:02x}{:02x}.db",
                rand_suffix[0], rand_suffix[1], rand_suffix[2], rand_suffix[3]
            );
            Self {
                path: std::env::temp_dir().join(filename),
            }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDbPath {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
            let mut wal = self.path.as_os_str().to_os_string();
            wal.push("-wal");
            let _ = std::fs::remove_file(wal);
            let mut shm = self.path.as_os_str().to_os_string();
            shm.push("-shm");
            let _ = std::fs::remove_file(shm);
        }
    }

    #[test]
    fn derive_vault_key_argon2id_is_deterministic_and_salt_sensitive() {
        let pass = Zeroizing::new("ultra-secret-passphrase".to_owned());
        let salt_a = [0xA1; 16];
        let salt_b = [0xB2; 16];

        let key1 = derive_vault_key(&pass, &salt_a).expect("kdf succeeds");
        let key2 = derive_vault_key(&pass, &salt_a).expect("kdf succeeds");
        let key3 = derive_vault_key(&pass, &salt_b).expect("kdf succeeds");

        assert_eq!(*key1, *key2);
        assert_ne!(*key1, *key3);
    }

    #[tokio::test]
    async fn wrong_passphrase_fails_to_open_encrypted_vault() {
        let db = TempDbPath::new("wrong_pass");
        let salt = [0x55; 16];
        let correct_pass = Zeroizing::new("correct-vault-passphrase".to_owned());
        let wrong_pass = Zeroizing::new("incorrect-vault-passphrase".to_owned());

        let correct_key = derive_vault_key(&correct_pass, &salt).unwrap();
        let wrong_key = derive_vault_key(&wrong_pass, &salt).unwrap();

        // Create and populate the vault using the correct passphrase.
        {
            let vault = EncryptedVault::open(db.path(), correct_key.clone())
                .await
                .expect("vault creation succeeds");
            vault
                .save_account_state(b"pickled-olm-account-bytes".to_vec(), 1_765_000_000)
                .await
                .expect("save account state");
            vault
                .upsert_contact(ContactRecord {
                    peer_id: "peer-bob".to_owned(),
                    ed25519_key: [0x11; 32],
                    curve25519_key: [0x22; 32],
                    alias: Some("Bob".to_owned()),
                    verified: true,
                })
                .await
                .expect("upsert contact");
        }

        // Opening the encrypted file with a wrong passphrase must fail cleanly.
        let err = EncryptedVault::open(db.path(), wrong_key)
            .await
            .expect_err("wrong passphrase must be rejected");
        assert!(matches!(err, CryptoError::VaultAuthFailed));

        // Re-opening with the original passphrase recovers all persisted data.
        let reopened = EncryptedVault::open(db.path(), correct_key)
            .await
            .expect("reopen with correct key succeeds");

        let loaded_account = reopened
            .load_account_state()
            .await
            .unwrap()
            .expect("account state exists");
        assert_eq!(loaded_account.as_slice(), b"pickled-olm-account-bytes");

        let contact = reopened
            .get_contact("peer-bob".to_owned())
            .await
            .unwrap()
            .expect("contact exists");
        assert_eq!(contact.alias.as_deref(), Some("Bob"));
        assert!(contact.verified);
    }

    #[tokio::test]
    async fn outbox_enqueue_retry_and_atomic_drain_lifecycle() {
        let db = TempDbPath::new("outbox");
        let key = Zeroizing::new([0x33; 32]);
        let vault = EncryptedVault::open(db.path(), key)
            .await
            .expect("open vault");

        let frame_1 = encode_frame(&WireEnvelope::new(
            [0x01; 16],
            1_765_000_001_000,
            ControlMessage::Ping { nonce: 101 },
        ))
        .unwrap();
        let frame_2 = encode_frame(&WireEnvelope::new(
            [0x02; 16],
            1_765_000_002_000,
            ControlMessage::Ping { nonce: 202 },
        ))
        .unwrap();

        let msg_1 = StoredMessage {
            msg_id: "msg-001".to_owned(),
            peer_id: "peer-alice".to_owned(),
            direction: MessageDirection::Outgoing,
            content_type: MessageContentType::Text,
            plaintext_body: Zeroizing::new(b"Offline hello #1".to_vec()),
            media_path: None,
            timestamp: 1_765_000_001_000,
            status: MessageStatus::Pending,
        };
        let msg_2 = StoredMessage {
            msg_id: "msg-002".to_owned(),
            peer_id: "peer-alice".to_owned(),
            direction: MessageDirection::Outgoing,
            content_type: MessageContentType::Text,
            plaintext_body: Zeroizing::new(b"Offline hello #2".to_vec()),
            media_path: None,
            timestamp: 1_765_000_002_000,
            status: MessageStatus::Pending,
        };

        // Atomically store messages, ratchet pickle, and enqueue offline packets.
        let q1 = vault
            .atomic_store_and_enqueue_outgoing(
                msg_1.clone(),
                frame_1.clone(),
                Some(b"session-pickle-v1".to_vec()),
            )
            .await
            .expect("atomic enqueue #1");
        let q2 = vault
            .atomic_store_and_enqueue_outgoing(
                msg_2.clone(),
                frame_2.clone(),
                Some(b"session-pickle-v2".to_vec()),
            )
            .await
            .expect("atomic enqueue #2");
        assert!(q2 > q1);

        // Duplicate msg_id enqueue must fail atomically due to UNIQUE constraint.
        let dup_err = vault
            .enqueue_outbox(
                "msg-001".to_owned(),
                "peer-alice".to_owned(),
                frame_1.clone(),
                1_765_000_003_000,
            )
            .await
            .unwrap_err();
        assert!(matches!(dup_err, CryptoError::VaultStorageError(_)));

        // Verify latest ratchet session pickle persisted cleanly.
        let session_pickle = vault
            .load_ratchet_session("peer-alice".to_owned())
            .await
            .unwrap()
            .expect("ratchet session persisted");
        assert_eq!(session_pickle.as_slice(), b"session-pickle-v2");

        // Simulate transient send retry on packet #1.
        assert!(vault.increment_outbox_retry("msg-001".to_owned()).await.unwrap());

        let pending = vault
            .list_pending_outbox(Some("peer-alice".to_owned()), 10)
            .await
            .unwrap();
        assert_eq!(pending.len(), 2);
        assert_eq!(pending[0].msg_id, "msg-001");
        assert_eq!(pending[0].retry_count, 1);
        assert_eq!(pending[0].serialized_envelope, frame_1);
        assert_eq!(pending[1].msg_id, "msg-002");
        assert_eq!(pending[1].retry_count, 0);

        // Atomically drain packet #1 on DeliveryAck and verify message status transitioned.
        let drained = vault
            .drain_acked_packet("msg-001".to_owned(), MessageStatus::Delivered)
            .await
            .unwrap()
            .expect("packet #1 drained");
        assert_eq!(drained.msg_id, "msg-001");
        assert_eq!(drained.serialized_envelope, frame_1);

        let updated_msg_1 = vault
            .get_message("msg-001".to_owned())
            .await
            .unwrap()
            .expect("msg-001 exists");
        assert_eq!(updated_msg_1.status, MessageStatus::Delivered);
        assert_eq!(updated_msg_1.plaintext_body.as_slice(), b"Offline hello #1");

        // Re-draining an already-acknowledged packet is safely idempotent.
        assert!(
            vault
                .drain_acked_packet("msg-001".to_owned(), MessageStatus::Delivered)
                .await
                .unwrap()
                .is_none()
        );

        // Only packet #2 remains in the outbox.
        let remaining = vault.list_pending_outbox(None, 10).await.unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].msg_id, "msg-002");
    }
}
