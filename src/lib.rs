//! p2p-core: the security-critical core of a serverless messenger.
//!
//! Implemented:
//! - Identities (Ed25519 + X25519, zeroized on drop)
//! - Protocol v2 sealed envelopes with signed timing, silent flag, and self-destruct
//! - Message bodies: text with replies, edits, delete-for-everyone
//! - Persistent encrypted vault (SQLite) with retention: 30 days for chats, 365 for groups
//! - Scheduled sends, stored encrypted until due
//! - Admin-signed, versioned group retention policies
//! - UniFFI surface (feature `ffi`)
//!
//! - Direct transport: Noise_IK over TCP, contact-only listener, ACK after durable store
//! - Messenger pipeline: outbox with backoff, inbox, edits/deletes, scheduled sends
//!
//! Not yet implemented: Double Ratchet sessions, hybrid post-quantum handshake,
//! outbox persistence, shard carrying.

pub mod envelope;
pub mod error;
pub mod group;
pub mod identity;
pub mod invite;
pub mod media;
pub mod message;
pub mod messenger;
pub mod ratchet;
pub mod relay;
pub mod retention;
pub mod transport;
pub mod vault;

#[cfg(feature = "ffi")]
pub mod ffi;

pub use envelope::{open, seal, Opened, SendMeta, MAX_MESSAGE, VERSION};
pub use error::Error;
pub use group::{sign_group_policy, sign_roster, GroupPolicy, SignedGroupPolicy, SignedRoster, MAX_GROUP_MEMBERS};
pub use identity::{Identity, PublicIdentity};
pub use media::MediaKind;
pub use message::{Body, MessageId, MAX_BODY_BYTES, MAX_TEXT_BYTES};
pub use retention::{ConversationKind, RetentionPolicy};
pub use messenger::{serve, FlushReport, IngestOutcome, Messenger, ReleaseReport, SendOptions, Shared};
pub use relay::RelayServer;
pub use transport::{deliver, deliver_many, Handler, Listener, Received};
pub use vault::{ConversationId, PublicKey, Scheduled, Vault};

#[cfg(feature = "ffi")]
uniffi::setup_scaffolding!();
