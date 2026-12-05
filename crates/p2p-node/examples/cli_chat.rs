#![forbid(unsafe_code)]

//! Two-terminal interactive CLI harness for testing AnytimeChat Phase 4.
//!
//! # Usage
//!
//! Terminal 1:
//! ```bash
//! cargo run -p p2p-node --example cli_chat -- alice
//! ```
//!
//! Terminal 2:
//! ```bash
//! cargo run -p p2p-node --example cli_chat -- bob
//! ```
//!
//! Then in both terminals:
//! 1. Copy each peer's printed `EndpointId` and run `/add <peer_endpoint_id>`.
//! 2. Verify that both terminals display the exact same 60-digit Safety Number.
//! 3. Send encrypted messages with `/msg <peer_endpoint_id> <text>` (or select an
//!    active contact with `/use <peer_endpoint_id>` and type messages directly).
//! 4. Test offline queue recovery: quit Bob (`/quit`), send 2+ messages from Alice
//!    (they will show `[queued offline]`), then restart Bob with the same profile
//!    name (`bob`). Alice's background `sync_worker` will automatically flush the
//!    queued packets and deliver them to Bob!

use std::path::PathBuf;
use std::str::FromStr;
use std::time::Duration;

use anyhow::{Context, Result};
use crypto_core::{EncryptedVault, IdentityManager, PickleKey, derive_vault_key};
use iroh::{EndpointId, SecretKey};
use p2p_node::{
    AnytimeNode, IncomingEvent, OutboxSyncConfig, SendOutcome, spawn_outbox_sync_worker,
};
use tokio::io::{AsyncBufReadExt, BufReader};
use zeroize::Zeroizing;

fn profile_db_path(profile: &str) -> PathBuf {
    std::env::temp_dir().join(format!("anytimechat_cli_{profile}.db"))
}

fn derive_profile_salt(profile: &str) -> [u8; 16] {
    let hash = blake3::derive_key("anytimechat cli-salt v1", profile.as_bytes());
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&hash[..16]);
    salt
}

fn derive_persistent_iroh_secret(vault_key: &Zeroizing<[u8; 32]>) -> SecretKey {
    let derived = Zeroizing::new(blake3::derive_key(
        "anytimechat iroh-endpoint-key v1",
        &**vault_key,
    ));
    SecretKey::from_bytes(&derived)
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let profile = args.get(1).map(String::as_str).unwrap_or("alice");
    let passphrase = Zeroizing::new(
        args.get(2)
            .cloned()
            .unwrap_or_else(|| format!("demo-passphrase-{profile}")),
    );

    let db_path = profile_db_path(profile);
    let salt = derive_profile_salt(profile);
    println!("[{profile}] Deriving Argon2id vault key & opening SQLCipher vault at {db_path:?}...");

    let vault_key = derive_vault_key(&passphrase, &salt)
        .context("failed to derive Argon2id SQLCipher vault key")?;
    let pickle_key = PickleKey::new(blake3::derive_key(
        "anytimechat pickle-key v1",
        &*vault_key,
    ));
    let iroh_secret = derive_persistent_iroh_secret(&vault_key);

    let vault = EncryptedVault::open(&db_path, vault_key)
        .await
        .context("failed to open encrypted SQLCipher vault")?;

    // Restore persisted Olm identity if present, otherwise initialize a new one.
    let identity = match vault.load_account_state().await? {
        Some(pickled) => {
            let pickled_str =
                String::from_utf8(pickled.to_vec()).context("corrupted UTF-8 account pickle")?;
            IdentityManager::unpickle(&pickled_str, &pickle_key)
                .context("failed to unpickle persisted identity")?
        }
        None => {
            let fresh = IdentityManager::new();
            let pickled = fresh.pickle(&pickle_key);
            vault.save_account_state(pickled.into_bytes(), 0).await?;
            fresh
        }
    };

    let node = AnytimeNode::bind_with_secret_key(iroh_secret, vault.clone(), identity, pickle_key)
        .await
        .context("failed to bind AnytimeNode")?;

    let sync_handle = spawn_outbox_sync_worker(
        node.clone(),
        OutboxSyncConfig {
            poll_interval: Duration::from_secs(2),
            initial_backoff: Duration::from_secs(2),
            max_backoff: Duration::from_secs(16),
            batch_size: 32,
        },
    );

    println!("================================================================");
    println!(" AnytimeChat P2P CLI ({profile})");
    println!(" EndpointId: {}", node.endpoint_id());
    println!(" Commands:");
    println!("   /add <endpoint_id>         Exchange PreKeyBundle & add contact");
    println!("   /use <endpoint_id>         Select active peer for direct chat");
    println!("   /msg <endpoint_id> <text>  Send E2EE message to peer");
    println!("   /outbox                    Show queued offline packets");
    println!("   /sync                      Trigger outbox sync immediately");
    println!("   /quit                      Shutdown cleanly (test offline mode)");
    println!("================================================================");

    // Spawn incoming event printer.
    let mut events = node.subscribe();
    let profile_owned = profile.to_owned();
    let event_task = tokio::spawn(async move {
        while let Ok(event) = events.recv().await {
            match event {
                IncomingEvent::TextMessage {
                    msg_id,
                    peer_id,
                    plaintext,
                    ..
                } => {
                    let text = String::from_utf8_lossy(&plaintext);
                    println!("\n[{profile_owned} << {peer_id}] ({msg_id}): {text}");
                }
                IncomingEvent::ContactPreKeyBundle {
                    peer_id,
                    safety_number,
                } => {
                    println!(
                        "\n[{profile_owned}] Verified PreKeyBundle from {peer_id}\n  Safety Number: {safety_number}"
                    );
                }
                IncomingEvent::DeliveryConfirmed {
                    msg_id,
                    peer_id,
                    status,
                } => {
                    println!("\n[{profile_owned}] DeliveryAck from {peer_id} for {msg_id}: {status:?}");
                }
                IncomingEvent::FileOfferReceived { peer_id, metadata } => {
                    println!(
                        "\n[{profile_owned}] FileOffer from {peer_id}: {} ({} bytes)",
                        metadata.file_name, metadata.total_size_bytes
                    );
                }
            }
        }
    });

    let stdin = BufReader::new(tokio::io::stdin());
    let mut lines = stdin.lines();
    let mut active_peer: Option<EndpointId> = None;

    while let Some(line) = lines.next_line().await? {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        if trimmed == "/quit" {
            break;
        }

        if trimmed == "/outbox" {
            let pending = vault.list_pending_outbox(None, 50).await?;
            if pending.is_empty() {
                println!("[outbox] empty");
            } else {
                for pkt in pending {
                    println!(
                        "[outbox] queue_id={} msg_id={} peer={} retries={} bytes={}",
                        pkt.queue_id,
                        pkt.msg_id,
                        pkt.peer_id,
                        pkt.retry_count,
                        pkt.serialized_envelope.len()
                    );
                }
            }
            continue;
        }

        if trimmed == "/sync" {
            sync_handle.trigger_now();
            println!("[sync] triggered immediate outbox flush");
            continue;
        }

        if let Some(rest) = trimmed.strip_prefix("/add ") {
            let peer_id = match EndpointId::from_str(rest.trim()) {
                Ok(id) => id,
                Err(err) => {
                    println!("[error] invalid EndpointId: {err}");
                    continue;
                }
            };
            match node.publish_prekey_bundle_to_peer(peer_id).await {
                Ok(()) => {
                    active_peer = Some(peer_id);
                    println!("[ok] sent signed PreKeyBundle to {peer_id} (active peer set)");
                }
                Err(err) => println!("[error] failed to publish PreKeyBundle: {err}"),
            }
            continue;
        }

        if let Some(rest) = trimmed.strip_prefix("/use ") {
            match EndpointId::from_str(rest.trim()) {
                Ok(id) => {
                    active_peer = Some(id);
                    println!("[ok] active peer set to {id}");
                }
                Err(err) => println!("[error] invalid EndpointId: {err}"),
            }
            continue;
        }

        if let Some(rest) = trimmed.strip_prefix("/msg ") {
            let mut parts = rest.splitn(2, ' ');
            let Some(peer_str) = parts.next() else {
                println!("[usage] /msg <endpoint_id> <message>");
                continue;
            };
            let Some(body) = parts.next() else {
                println!("[usage] /msg <endpoint_id> <message>");
                continue;
            };
            let peer_id = match EndpointId::from_str(peer_str.trim()) {
                Ok(id) => id,
                Err(err) => {
                    println!("[error] invalid EndpointId: {err}");
                    continue;
                }
            };
            match node.send_text_message(peer_id, body.as_bytes()).await {
                Ok(SendOutcome::Delivered { msg_id }) => {
                    println!("[delivered] {msg_id}");
                }
                Ok(SendOutcome::QueuedOffline { msg_id }) => {
                    println!("[queued offline] {msg_id} (will auto-flush when peer reconnects)");
                }
                Err(err) => println!("[error] send failed: {err}"),
            }
            continue;
        }

        if let Some(peer_id) = active_peer {
            match node.send_text_message(peer_id, trimmed.as_bytes()).await {
                Ok(SendOutcome::Delivered { msg_id }) => {
                    println!("[delivered] {msg_id}");
                }
                Ok(SendOutcome::QueuedOffline { msg_id }) => {
                    println!("[queued offline] {msg_id} (will auto-flush when peer reconnects)");
                }
                Err(err) => println!("[error] send failed: {err}"),
            }
        } else {
            println!("[info] No active peer selected. Run /add <endpoint_id> or /msg <endpoint_id> <text>.");
        }
    }

    println!("[{profile}] Shutting down sync worker and Iroh endpoint...");
    sync_handle.shutdown().await;
    event_task.abort();
    node.shutdown().await?;
    Ok(())
}
