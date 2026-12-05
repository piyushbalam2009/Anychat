#![forbid(unsafe_code)]

//! Serverless global peer-to-peer transport and offline outbox synchronization
//! for AnytimeChat, built on Iroh QUIC endpoints and `shared-proto` binary framing.

/// Application-Layer Protocol Negotiation (ALPN) identifier for AnytimeChat's
/// end-to-end encrypted control-plane protocol.
pub const ANYTIMECHAT_ALPN: &[u8] = b"anytimechat/e2ee/1";

pub mod node;
pub mod sync_worker;

pub use node::{AnytimeNode, IncomingEvent, NodeError, SendOutcome};
pub use sync_worker::{OutboxSyncConfig, OutboxSyncHandle, spawn_outbox_sync_worker};
