//! UniFFI surface for Kotlin and Swift. Every exported function is reachable from
//! the UI layer, so each input is length-checked here before use.
//!
//! Key handling: the 32-byte vault master key and the 64-byte identity secret
//! should come from platform secure storage. Nothing here persists them.

use crate::envelope::{self, SendMeta};
use crate::identity::{Identity, PublicIdentity};
use crate::media::MediaKind;
use crate::message::{Body, MessageId};
use crate::messenger::{now_secs, serve, Messenger, SendOptions, Shared};
use crate::relay::RelayServer;
use crate::transport::Listener;
use crate::vault::Vault;
use crate::Error;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};

/// Coarse on purpose. All open failures map to `OpenFailed`, so the UI can't tell
/// a bad signature from bad ciphertext.
#[derive(Debug, thiserror::Error, uniffi::Error)]
#[uniffi(flat_error)]
pub enum FfiError {
    #[error("invalid key material")]
    InvalidKey,
    #[error("invalid input")]
    InvalidInput,
    #[error("message could not be sealed")]
    SealFailed,
    #[error("message could not be opened")]
    OpenFailed,
    #[error("not allowed")]
    NotAuthorized,
    #[error("storage failure")]
    StorageFailed,
    #[error("network delivery failed")]
    TransportFailed,
    #[error("no route to this contact: no direct address and no relay")]
    Unreachable,
    #[error("this invite has expired")]
    InviteExpired,
    #[error("no secure session with this contact yet; wait for their key bundle")]
    NoSession,
    #[error("message is too long")]
    MessageTooLarge,
    #[error("operation failed")]
    Failed,
}

impl From<Error> for FfiError {
    fn from(e: Error) -> Self {
        match e {
            Error::NotAuthorized | Error::UnknownConversation | Error::Unauthorized => FfiError::NotAuthorized,
            Error::Storage => FfiError::StorageFailed,
            Error::TooLarge => FfiError::MessageTooLarge,
            Error::NoSession => FfiError::NoSession,
            Error::InviteExpired => FfiError::InviteExpired,
            Error::Unreachable => FfiError::Unreachable,
            Error::Transport => FfiError::TransportFailed,
            Error::Malformed | Error::PolicyOutOfRange => FfiError::InvalidInput,
            _ => FfiError::Failed,
        }
    }
}

// ---- Standalone envelope API (kept for low-level use and tests) ----

#[derive(uniffi::Object)]
pub struct FfiIdentity {
    inner: Identity,
}

#[uniffi::export]
impl FfiIdentity {
    #[uniffi::constructor]
    pub fn generate() -> Arc<Self> {
        Arc::new(Self { inner: Identity::generate() })
    }

    /// Restore from the 64-byte secret blob produced by `secret_key`.
    #[uniffi::constructor]
    pub fn from_secret(secret: Vec<u8>) -> Result<Arc<Self>, FfiError> {
        Ok(Arc::new(Self { inner: parse_identity(&secret)? }))
    }

    /// Public identity (64 bytes) to share as a QR code.
    pub fn public_key(&self) -> Vec<u8> {
        self.inner.public().to_bytes().to_vec()
    }

    /// SECRET. Store only in platform secure storage. The returned copy is not
    /// zeroized on the Rust side, so the caller must wipe it after use.
    pub fn secret_key(&self) -> Vec<u8> {
        self.inner.secret_bytes().to_vec()
    }
}

#[derive(uniffi::Record)]
pub struct OpenedMessage {
    pub sender_public: Vec<u8>,
    pub message: Vec<u8>,
    pub sent_at: u64,
    /// 0 when the sender set no self-destruct deadline.
    pub expires_at: u64,
    pub silent: bool,
}

#[uniffi::export]
pub fn seal_message(
    sender: &FfiIdentity,
    recipient_public: Vec<u8>,
    message: Vec<u8>,
    sent_at: u64,
    self_destruct_secs: u64,
    silent: bool,
) -> Result<Vec<u8>, FfiError> {
    let recipient = pub_key(&recipient_public)?;
    let expires_at = if self_destruct_secs == 0 {
        0
    } else {
        sent_at.saturating_add(self_destruct_secs)
    };
    let meta = SendMeta { sent_at, expires_at, silent };
    envelope::seal(&sender.inner, &recipient, &message, meta).map_err(|_| FfiError::SealFailed)
}

#[uniffi::export]
pub fn open_message(recipient: &FfiIdentity, wire: Vec<u8>) -> Result<OpenedMessage, FfiError> {
    let opened = envelope::open(&recipient.inner, &wire).map_err(|_| FfiError::OpenFailed)?;
    Ok(OpenedMessage {
        sender_public: opened.sender.as_bytes().to_vec(),
        message: opened.message,
        sent_at: opened.meta.sent_at,
        expires_at: opened.meta.expires_at,
        silent: opened.meta.silent,
    })
}

// ---- Messenger API: storage, outbox, inbox, listener ----

/// Delivery options for a message. `self_destruct_secs` of 0 means no timer.
#[derive(uniffi::Record, Clone, Copy)]
pub struct FfiSendOptions {
    /// 0 for no timer. At most 31,536,000 (365 days).
    pub self_destruct_secs: u64,
    pub silent: bool,
    /// Disappear the next time the recipient's screen locks.
    pub expire_on_lock: bool,
}

#[derive(uniffi::Record)]
pub struct FfiFlushReport {
    pub delivered: u64,
    pub relayed: u64,
    pub retrying: u64,
    pub abandoned: u64,
}

/// A running messenger: encrypted vault, outbox, and optional listener.
#[derive(uniffi::Object)]
pub struct FfiMessenger {
    shared: Shared,
    listener: Mutex<Option<Listener>>,
}

#[uniffi::export]
impl FfiMessenger {
    /// Opens or creates the vault at `db_path`. `master_key` must be 32 bytes,
    /// `identity_secret` 64 bytes, and each contact a 64-byte public identity.
    #[uniffi::constructor]
    pub fn open(
        db_path: String,
        master_key: Vec<u8>,
        identity_secret: Vec<u8>,
        contacts: Vec<Vec<u8>>,
    ) -> Result<Arc<Self>, FfiError> {
        let master: [u8; 32] = master_key.try_into().map_err(|_| FfiError::InvalidKey)?;
        let me = parse_identity(&identity_secret)?;
        let contacts = contacts.iter().map(|c| pub_key(c)).collect::<Result<Vec<_>, _>>()?;
        let vault = Vault::open(Path::new(&db_path), master)?;
        let messenger = Messenger::new(me, vault, contacts)?;
        Ok(Arc::new(Self {
            shared: Arc::new(Mutex::new(messenger)),
            listener: Mutex::new(None),
        }))
    }

    pub fn my_public_key(&self) -> Result<Vec<u8>, FfiError> {
        Ok(self.lock()?.public().to_bytes().to_vec())
    }

    pub fn add_contact(&self, public: Vec<u8>) -> Result<(), FfiError> {
        let contact = pub_key(&public)?;
        self.lock()?.add_contact(contact).map_err(Into::into)
    }

    /// Queues a text message and returns its 16-byte id.
    pub fn send_text(
        &self,
        to: Vec<u8>,
        addr: String,
        text: String,
        reply_to: Option<Vec<u8>>,
        options: FfiSendOptions,
    ) -> Result<Vec<u8>, FfiError> {
        let to = pub_key(&to)?;
        let body = Body::Text { reply_to: opt_id(reply_to)?, text };
        let id = self.lock()?.send(&to, &addr, &body, opts(options), now_secs())?;
        Ok(id.to_vec())
    }

    /// Queues an edit of one of our own messages.
    pub fn send_edit(&self, to: Vec<u8>, addr: String, target: Vec<u8>, text: String) -> Result<(), FfiError> {
        let to = pub_key(&to)?;
        let body = Body::Edit { target: msg_id(&target)?, text };
        self.lock()?.send(&to, &addr, &body, SendOptions::default(), now_secs())?;
        Ok(())
    }

    /// Queues a delete-for-everyone of one of our own messages.
    pub fn send_delete(&self, to: Vec<u8>, addr: String, target: Vec<u8>) -> Result<(), FfiError> {
        let to = pub_key(&to)?;
        let body = Body::Delete { target: msg_id(&target)? };
        self.lock()?.send(&to, &addr, &body, SendOptions::default(), now_secs())?;
        Ok(())
    }

    /// Schedules a text for `send_at` (unix seconds). Returns its id.
    pub fn schedule_text(
        &self,
        to: Vec<u8>,
        addr: String,
        text: String,
        reply_to: Option<Vec<u8>>,
        options: FfiSendOptions,
        send_at: u64,
    ) -> Result<Vec<u8>, FfiError> {
        let to = pub_key(&to)?;
        let body = Body::Text { reply_to: opt_id(reply_to)?, text };
        let id = self.lock()?.schedule(&to, &addr, &body, opts(options), send_at)?;
        Ok(id.to_vec())
    }

    /// Sends every due scheduled message. Returns how many were sent.
    pub fn release_scheduled(&self) -> Result<u64, FfiError> {
        Ok(self.lock()?.release_scheduled(now_secs())?.sent as u64)
    }

    /// Attempts delivery of queued messages. Call this periodically and when the network returns.
    pub fn flush(&self) -> Result<FfiFlushReport, FfiError> {
        let r = self.lock()?.flush(now_secs())?;
        Ok(FfiFlushReport {
            delivered: r.delivered as u64,
            relayed: r.relayed as u64,
            retrying: r.retrying as u64,
            abandoned: r.abandoned as u64,
        })
    }

    /// Returns the text of a stored text message, or `None` if absent or expired.
    pub fn fetch_text(&self, id: Vec<u8>) -> Result<Option<String>, FfiError> {
        let id = msg_id(&id)?;
        Ok(match self.lock()?.fetch(id, now_secs())? {
            Some(Body::Text { text, .. }) => Some(text),
            _ => None,
        })
    }

    /// Messages still waiting for an ACK.
    pub fn pending_count(&self) -> Result<u64, FfiError> {
        Ok(self.lock()?.pending()? as u64)
    }

    /// Starts accepting envelopes from contacts. Returns the bound address, which is
    /// useful when `bind_addr` uses port 0. Starting again replaces the previous listener.
    pub fn start_listener(&self, bind_addr: String) -> Result<String, FfiError> {
        let listener = serve(&bind_addr, self.shared.clone())?;
        let addr = listener.local_addr().to_string();
        let mut slot = self.listener.lock().map_err(|_| FfiError::StorageFailed)?;
        *slot = Some(listener);
        Ok(addr)
    }

    pub fn stop_listener(&self) {
        if let Ok(mut slot) = self.listener.lock() {
            *slot = None;
        }
    }
}

#[uniffi::export]
impl FfiMessenger {
    /// Sets the relay used when direct delivery fails. `relay_public` is its 32-byte key.
    /// Call on every start, because this isn't persisted.
    pub fn set_relay(&self, relay_public: Vec<u8>, addr: String) -> Result<(), FfiError> {
        let key: [u8; 32] = relay_public.try_into().map_err(|_| FfiError::InvalidKey)?;
        self.lock()?.set_relay(key, &addr);
        Ok(())
    }

    /// Records where a contact can be reached directly. Group fan-out uses these addresses.
    pub fn set_address(&self, contact: Vec<u8>, addr: String) -> Result<(), FfiError> {
        let contact = pub_key(&contact)?;
        self.lock()?.set_address(&contact, &addr).map_err(Into::into)
    }

    /// Fetches, stores, and acknowledges envelopes waiting at the relay. Returns how many arrived.
    pub fn poll_relay(&self) -> Result<u64, FfiError> {
        Ok(self.lock()?.poll_relay(now_secs())? as u64)
    }

    /// Creates a group with this device as admin, and notifies each member. Each member must be a
    /// contact with an address set. Returns how many were notified.
    pub fn create_group(&self, group: Vec<u8>, members: Vec<Vec<u8>>) -> Result<u64, FfiError> {
        let group = group_id(&group)?;
        let members = pub_keys(&members)?;
        Ok(self.lock()?.create_group(group, &members, now_secs())? as u64)
    }

    /// Admin-only. Replaces the member list. Removed members are notified.
    pub fn update_group_members(&self, group: Vec<u8>, members: Vec<Vec<u8>>) -> Result<u64, FfiError> {
        let group = group_id(&group)?;
        let members = pub_keys(&members)?;
        Ok(self.lock()?.update_group_members(group, &members, now_secs())? as u64)
    }

    /// Sends a text to every member of a group.
    pub fn send_group_text(
        &self,
        group: Vec<u8>,
        text: String,
        options: FfiSendOptions,
    ) -> Result<FfiGroupSend, FfiError> {
        let group = group_id(&group)?;
        let body = Body::Text { reply_to: None, text };
        let (id, skipped) = self.lock()?.send_group(
            group,
            &body,
            opts(options),
            now_secs(),
        )?;
        Ok(FfiGroupSend { message_id: id.to_vec(), skipped: skipped as u64 })
    }
}

impl FfiMessenger {
    fn lock(&self) -> Result<MutexGuard<'_, Messenger>, FfiError> {
        self.shared.lock().map_err(|_| FfiError::StorageFailed)
    }
}

// ---- input validation helpers ----

fn parse_identity(secret: &[u8]) -> Result<Identity, FfiError> {
    let bytes: [u8; 64] = secret.try_into().map_err(|_| FfiError::InvalidKey)?;
    let signing: [u8; 32] = bytes[..32].try_into().map_err(|_| FfiError::InvalidKey)?;
    let agreement: [u8; 32] = bytes[32..].try_into().map_err(|_| FfiError::InvalidKey)?;
    Ok(Identity::from_secret_bytes(signing, agreement))
}

fn pub_key(bytes: &[u8]) -> Result<PublicIdentity, FfiError> {
    PublicIdentity::from_bytes(bytes).ok_or(FfiError::InvalidKey)
}

fn msg_id(bytes: &[u8]) -> Result<MessageId, FfiError> {
    bytes.try_into().map_err(|_| FfiError::InvalidInput)
}

fn opt_id(bytes: Option<Vec<u8>>) -> Result<Option<MessageId>, FfiError> {
    bytes.map(|b| msg_id(&b)).transpose()
}

fn opts(o: FfiSendOptions) -> SendOptions {
    SendOptions {
        silent: o.silent,
        expire_on_lock: o.expire_on_lock,
        self_destruct_secs: if o.self_destruct_secs == 0 { None } else { Some(o.self_destruct_secs) },
    }
}


/// Result of a group send. `skipped` counts members with no address or who aren't contacts.
#[derive(uniffi::Record)]
pub struct FfiGroupSend {
    pub message_id: Vec<u8>,
    pub skipped: u64,
}

/// A relay this device or a server hosts for offline delivery. Its key and queue persist in `db_path`.
#[derive(uniffi::Object)]
pub struct FfiRelay {
    server: RelayServer,
}

#[uniffi::export]
impl FfiRelay {
    #[uniffi::constructor]
    pub fn start(db_path: String, bind_addr: String) -> Result<Arc<Self>, FfiError> {
        let server = RelayServer::bind_persistent(&bind_addr, Path::new(&db_path))?;
        Ok(Arc::new(Self { server }))
    }

    /// The relay's 32-byte public key. Clients pin it.
    pub fn public_key(&self) -> Vec<u8> {
        self.server.public_key().to_vec()
    }

    pub fn local_addr(&self) -> String {
        self.server.local_addr().to_string()
    }
}

fn group_id(bytes: &[u8]) -> Result<[u8; 16], FfiError> {
    bytes.try_into().map_err(|_| FfiError::InvalidInput)
}

fn pub_keys(list: &[Vec<u8>]) -> Result<Vec<PublicIdentity>, FfiError> {
    list.iter().map(|k| pub_key(k)).collect()
}

/// Content the UI can send or receive: text, emoji, or media.
#[derive(uniffi::Enum, Clone, Debug)]
pub enum FfiBody {
    Text { text: String },
    Emoji { text: String },
    /// `kind`: 1 image, 2 video, 3 sticker. `mime` must match the bytes in `data`.
    Media { kind: u8, mime: String, data: Vec<u8> },
}

fn to_body(b: FfiBody) -> Result<Body, FfiError> {
    Ok(match b {
        FfiBody::Text { text } => Body::Text { reply_to: None, text },
        FfiBody::Emoji { text } => Body::Emoji(text),
        FfiBody::Media { kind, mime, data } => Body::Media {
            kind: MediaKind::from_u8(kind).ok_or(FfiError::InvalidInput)?,
            mime,
            data,
        },
    })
}

fn from_body(b: Body) -> Option<FfiBody> {
    match b {
        Body::Text { text, .. } => Some(FfiBody::Text { text }),
        Body::Emoji(text) => Some(FfiBody::Emoji { text }),
        Body::Media { kind, mime, data } => Some(FfiBody::Media { kind: kind as u8, mime, data }),
        _ => None,
    }
}

#[uniffi::export]
impl FfiMessenger {
    /// Sends any content to a contact. Returns the message id.
    pub fn send_direct_body(
        &self,
        to: Vec<u8>,
        addr: String,
        body: FfiBody,
        options: FfiSendOptions,
    ) -> Result<Vec<u8>, FfiError> {
        let to = pub_key(&to)?;
        let body = to_body(body)?;
        let id = self.lock()?.send(&to, &addr, &body, opts(options), now_secs())?;
        Ok(id.to_vec())
    }

    /// Sends any content to a group.
    pub fn send_group_body(
        &self,
        group: Vec<u8>,
        body: FfiBody,
        options: FfiSendOptions,
    ) -> Result<FfiGroupSend, FfiError> {
        let group = group_id(&group)?;
        let body = to_body(body)?;
        let (id, skipped) = self.lock()?.send_group(
            group,
            &body,
            opts(options),
            now_secs(),
        )?;
        Ok(FfiGroupSend { message_id: id.to_vec(), skipped: skipped as u64 })
    }

    /// Reads a stored text, emoji, or media message. `None` if absent or expired.
    pub fn fetch_body(&self, id: Vec<u8>) -> Result<Option<FfiBody>, FfiError> {
        let id = msg_id(&id)?;
        Ok(self.lock()?.fetch(id, now_secs())?.and_then(from_body))
    }
}

#[uniffi::export]
impl FfiMessenger {
    /// Publishes this device's key bundle to a contact. Both sides must publish before
    /// either can send a direct message, since the ratchet needs a session first.
    pub fn publish_bundle(&self, to: Vec<u8>, addr: String) -> Result<(), FfiError> {
        let to = pub_key(&to)?;
        self.lock()?.publish_bundle(&to, &addr, now_secs()).map_err(Into::into)
    }
}

#[uniffi::export]
impl FfiMessenger {
    /// Call when the screen locks. Removes messages marked "disappear on screen lock". Returns how many.
    pub fn on_screen_lock(&self) -> Result<u64, FfiError> {
        Ok(self.lock()?.on_screen_lock()? as u64)
    }

    /// Ids of recently received messages, newest first. Pass each to `fetchBody`.
    pub fn recent_message_ids(&self, limit: u32) -> Result<Vec<Vec<u8>>, FfiError> {
        Ok(self.lock()?.recent_inbox(now_secs(), limit as usize)?.into_iter().map(|id| id.to_vec()).collect())
    }
}

#[uniffi::export]
impl FfiMessenger {
    /// Creates an invite to show as a QR code (see `inviteQrSvg`). `address` is where this device can be
    /// reached. Pass a relay key and address to let contacts reach this device through a relay as well.
    pub fn create_invite(&self, address: Option<String>, relay_public: Option<Vec<u8>>, relay_addr: Option<String>) -> Result<String, FfiError> {
        let relay = match (relay_public, relay_addr) {
            (Some(key), Some(addr)) => Some((<[u8; 32]>::try_from(key).map_err(|_| FfiError::InvalidKey)?, addr)),
            (None, None) => None,
            _ => return Err(FfiError::InvalidInput),
        };
        let relay_ref = relay.as_ref().map(|(key, addr)| (*key, addr.as_str()));
        Ok(self.lock()?.create_invite(address.as_deref(), relay_ref, now_secs())?)
    }

    /// Accepts a scanned or pasted invite. The inviter becomes a contact, and this device sends them its details
    /// automatically. Returns the inviter's public key.
    pub fn accept_invite(&self, invite: String, my_address: Option<String>) -> Result<Vec<u8>, FfiError> {
        let identity = self.lock()?.accept_invite(&invite, my_address.as_deref(), now_secs())?;
        Ok(identity.to_bytes().to_vec())
    }
}

/// A QR code's modules, row by row (`dark[y * size + x]` is true for a dark module).
#[derive(uniffi::Record)]
pub struct QrModules {
    pub size: u32,
    pub dark: Vec<bool>,
}

/// The modules of a QR code for an invite (or any text). Draw each dark module yourself.
#[uniffi::export]
pub fn invite_qr_modules(text: String) -> Result<QrModules, FfiError> {
    let (size, dark) = crate::invite::qr_modules(&text)?;
    Ok(QrModules { size: u32::try_from(size).map_err(|_| FfiError::MessageTooLarge)?, dark })
}

/// Renders an invite (or any text) as an SVG QR code.
#[uniffi::export]
pub fn invite_qr_svg(text: String) -> Result<String, FfiError> {
    Ok(crate::invite::qr_svg(&text)?)
}

#[uniffi::export]
impl FfiMessenger {
    /// Public keys of every contact.
    pub fn contact_keys(&self) -> Result<Vec<Vec<u8>>, FfiError> {
        Ok(self.lock()?.contacts().iter().map(|c| c.to_bytes().to_vec()).collect())
    }

    /// Sends a text to a contact, using the address the core already knows for them (from an invite or by hand).
    pub fn send_text_to_contact(&self, to: Vec<u8>, text: String, options: FfiSendOptions) -> Result<Vec<u8>, FfiError> {
        let to = pub_key(&to)?;
        let mut messenger = self.lock()?;
        let addr = messenger.address_of(&to)?.unwrap_or_default();
        let body = Body::Text { reply_to: None, text };
        Ok(messenger.send(&to, &addr, &body, opts(options), now_secs())?.to_vec())
    }
}

#[uniffi::export]
impl FfiMessenger {
    /// Publishes this device's key bundle to a contact, using the address the core already knows for them.
    pub fn publish_bundle_to_contact(&self, to: Vec<u8>) -> Result<(), FfiError> {
        let to = pub_key(&to)?;
        let mut messenger = self.lock()?;
        let addr = messenger.address_of(&to)?.unwrap_or_default();
        Ok(messenger.publish_bundle(&to, &addr, now_secs())?)
    }
}

