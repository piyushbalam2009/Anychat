//! Background Tokio synchronization worker that flushes `pending_outbox` with
//! per-peer exponential backoff as offline contacts reconnect.

use std::collections::{HashMap, HashSet};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use crypto_core::MessageStatus;
use iroh::EndpointId;
use shared_proto::{AckStatus, decode_frame};
use tokio::sync::{Notify, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::node::AnytimeNode;

/// Configuration tuning for the background outbox synchronization worker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutboxSyncConfig {
    /// Interval between periodic outbox scans.
    pub poll_interval: Duration,
    /// Initial retry backoff applied to a peer after a failed delivery attempt.
    pub initial_backoff: Duration,
    /// Upper cap on per-peer exponential retry backoff.
    pub max_backoff: Duration,
    /// Maximum number of queued packets inspected per poll cycle.
    pub batch_size: usize,
}

impl Default for OutboxSyncConfig {
    fn default() -> Self {
        Self {
            poll_interval: Duration::from_secs(3),
            initial_backoff: Duration::from_secs(2),
            max_backoff: Duration::from_secs(60),
            batch_size: 64,
        }
    }
}

/// Handle controlling a running background outbox synchronization worker.
#[derive(Debug)]
pub struct OutboxSyncHandle {
    shutdown_tx: watch::Sender<bool>,
    trigger: Arc<Notify>,
    join_handle: JoinHandle<()>,
}

impl OutboxSyncHandle {
    /// Wakes the worker immediately to attempt flushing pending packets without
    /// waiting for the next poll tick.
    pub fn trigger_now(&self) {
        self.trigger.notify_one();
    }

    /// Signals the background worker to exit and awaits clean task termination.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        self.trigger.notify_one();
        let _ = self.join_handle.await;
    }
}

#[derive(Debug, Clone, Copy)]
struct PeerBackoff {
    next_attempt_at: Instant,
    current_delay: Duration,
}

/// Spawns a background Tokio task that drains `pending_outbox` packets in FIFO order
/// per peer using exponential backoff when peers are unreachable.
#[must_use]
pub fn spawn_outbox_sync_worker(
    node: AnytimeNode,
    config: OutboxSyncConfig,
) -> OutboxSyncHandle {
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let trigger = Arc::new(Notify::new());
    let trigger_bg = Arc::clone(&trigger);

    let join_handle = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(config.poll_interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        let mut peer_backoffs: HashMap<String, PeerBackoff> = HashMap::new();

        loop {
            tokio::select! {
                _ = ticker.tick() => {}
                _ = trigger_bg.notified() => {}
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
            }

            if *shutdown_rx.borrow() {
                break;
            }

            flush_pending_outbox_once(&node, &config, &mut peer_backoffs).await;
        }
    });

    OutboxSyncHandle {
        shutdown_tx,
        trigger,
        join_handle,
    }
}

/// Performs a single pass over `pending_outbox`, preserving strict per-peer FIFO
/// ordering and respecting exponential backoff timers for unreachable peers.
async fn flush_pending_outbox_once(
    node: &AnytimeNode,
    config: &OutboxSyncConfig,
    peer_backoffs: &mut HashMap<String, PeerBackoff>,
) {
    let Ok(packets) = node
        .vault()
        .list_pending_outbox(None, config.batch_size)
        .await
    else {
        return;
    };

    if packets.is_empty() {
        peer_backoffs.clear();
        return;
    }

    let now = Instant::now();
    // Track peers that failed during this pass so we never send packet #2 before packet #1.
    let mut blocked_peers: HashSet<String> = HashSet::new();

    for packet in packets {
        if blocked_peers.contains(&packet.peer_id) {
            continue;
        }

        if let Some(backoff) = peer_backoffs.get(&packet.peer_id) {
            if now < backoff.next_attempt_at {
                blocked_peers.insert(packet.peer_id);
                continue;
            }
        }

        let Ok(target_peer) = EndpointId::from_str(&packet.peer_id) else {
            let _ = node
                .vault()
                .drain_acked_packet(packet.msg_id, MessageStatus::Failed)
                .await;
            continue;
        };

        let Ok(envelope) = decode_frame(&packet.serialized_envelope) else {
            let _ = node
                .vault()
                .drain_acked_packet(packet.msg_id, MessageStatus::Failed)
                .await;
            continue;
        };

        match node
            .transmit_raw_frame_and_await_ack(
                target_peer,
                &packet.serialized_envelope,
                envelope.message_id,
            )
            .await
        {
            Ok(AckStatus::Delivered) => {
                let _ = node
                    .vault()
                    .drain_acked_packet(packet.msg_id.clone(), MessageStatus::Delivered)
                    .await;
                node.notify_delivery_confirmed(packet.msg_id, target_peer, AckStatus::Delivered);
                peer_backoffs.remove(&packet.peer_id);
            }
            Ok(AckStatus::Read) => {
                let _ = node
                    .vault()
                    .drain_acked_packet(packet.msg_id.clone(), MessageStatus::Read)
                    .await;
                node.notify_delivery_confirmed(packet.msg_id, target_peer, AckStatus::Read);
                peer_backoffs.remove(&packet.peer_id);
            }
            Ok(AckStatus::Rejected { reason_code }) => {
                let _ = node
                    .vault()
                    .drain_acked_packet(packet.msg_id.clone(), MessageStatus::Failed)
                    .await;
                node.notify_delivery_confirmed(
                    packet.msg_id,
                    target_peer,
                    AckStatus::Rejected { reason_code },
                );
                peer_backoffs.remove(&packet.peer_id);
            }
            Err(_) => {
                let _ = node.vault().increment_outbox_retry(packet.msg_id).await;
                let next_delay = peer_backoffs
                    .get(&packet.peer_id)
                    .map(|entry| entry.current_delay.saturating_mul(2).min(config.max_backoff))
                    .unwrap_or(config.initial_backoff);

                peer_backoffs.insert(
                    packet.peer_id.clone(),
                    PeerBackoff {
                        next_attempt_at: Instant::now() + next_delay,
                        current_delay: next_delay,
                    },
                );
                blocked_peers.insert(packet.peer_id);
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn exponential_backoff_bounds_are_sane() {
        let cfg = OutboxSyncConfig::default();
        assert!(cfg.initial_backoff <= cfg.max_backoff);
        assert!(cfg.batch_size > 0);
        assert!(cfg.poll_interval > Duration::ZERO);
    }
}
