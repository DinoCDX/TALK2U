//! Messaging pipeline: direct and group sending through an outbox, receiving into
//! the vault, edits and deletes, scheduled sends, self-destruct, multi-part
//! messages, admin-signed group rosters, and store-and-forward through a relay.
//!
//! Frame inside every envelope:
//! `scope (1) | group (16) | message id (16) | index (2) | count (2) | fragment`.
//! Scope 0 is direct, and scope 1 is group, with the group id filled in. A message
//! over one envelope is split into parts, which are stored under derived ids until
//! all have arrived.
//!
//! Group model: the admin signs a roster of members. Each member must be a contact.
//! A group message fans out as one encrypted envelope per member. Receivers accept
//! group messages only from roster members.
//!
//! Known limits:
//! - Clocks are assumed to be roughly synchronized.
//! - Partial multi-part messages are discarded after 7 days.
//! - Group membership is decided by the admin alone. There is no threshold signing.
//! - Abandoned messages stay in the sender's vault. Surfacing them as "failed" is a
//!   UI concern.

use crate::envelope::{self, SendMeta, MAX_DISAPPEAR_SECS, MAX_MESSAGE};
use crate::error::Error;
use crate::group::sign_roster;
use crate::identity::{Identity, PublicIdentity};
use crate::message::{Body, MessageId, MAX_BODY_BYTES};
use crate::ratchet::Ratchet;
use crate::invite::{Hello, Invite, INVITE_TTL_SECS};
use crate::relay;
use crate::transport::{self, Handler, Listener, Received};
use crate::vault::{ConversationId, OutboxItem, PublicKey, Vault};
use ed25519_dalek::VerifyingKey;
use rand_core::{OsRng, RngCore};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

/// Outgoing envelopes are abandoned after this long without an ACK.
pub const MAX_AGE_SECS: u64 = 7 * 86_400;
const BASE_BACKOFF_SECS: u64 = 30;
const MAX_BACKOFF_SECS: u64 = 6 * 3_600;
/// Frame header: scope (1) | group (16) | id (16) | index (2) | count (2).
const FRAME_HEADER: usize = 37;
/// Body bytes carried by one envelope.
pub const CHUNK_BYTES: usize = MAX_MESSAGE - FRAME_HEADER;
/// Most parts one message can split into.
pub const MAX_PARTS: usize = MAX_BODY_BYTES.div_ceil(CHUNK_BYTES);
/// One recipient's queued envelopes, keyed by address and recipient identity.
type DeliveryGroup = ((String, [u8; 64]), Vec<OutboxItem>);

/// Recipients delivered to at the same time.
const MAX_PARALLEL_DELIVERIES: usize = 16;
const SCOPE_DIRECT: u8 = 0;
const SCOPE_GROUP: u8 = 1;
/// Frame flag, covered by the envelope signature: disappear on screen lock.
const FLAG_ON_LOCK: u8 = 0b10;
const ASSEMBLY_TIMEOUT_SECS: u64 = MAX_AGE_SECS;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SendOptions {
    /// Recipient's app should not notify.
    pub silent: bool,
    /// Message expires this many seconds after sending. At most 365 days.
    pub self_destruct_secs: Option<u64>,
    /// Message disappears the next time the recipient's screen locks (see `on_screen_lock`).
    pub expire_on_lock: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum IngestOutcome {
    /// New message stored, or a part stored while waiting for the rest.
    Stored,
    /// Already stored. Safe to ACK.
    Duplicate,
    /// An edit, delete, or roster was applied.
    Applied,
    /// An edit or delete for a message we don't have, or one that expired.
    Ignored,
    /// Failed authentication, authorization, or framing. Dropped, but still ACKed
    /// so the sender stops retrying.
    Rejected,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct FlushReport {
    /// Envelopes delivered directly and ACKed.
    pub delivered: usize,
    /// Envelopes handed to the relay after direct delivery failed.
    pub relayed: usize,
    pub retrying: usize,
    pub abandoned: usize,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct ReleaseReport {
    pub sent: usize,
    pub dropped: usize,
}

pub struct Messenger {
    me: Identity,
    vault: Vault,
    contacts: Vec<PublicIdentity>,
    relay: Option<(PublicKey, String)>,
    ratchet: Ratchet,
}

/// Shared handle for a messenger that a listener also serves.
pub type Shared = Arc<Mutex<Messenger>>;

#[derive(Clone, Copy)]
enum Scope {
    Direct,
    Group(ConversationId),
}

/// Who sent an envelope and where it belongs.
#[derive(Clone, Copy)]
struct Origin {
    conv: ConversationId,
    sender: PublicKey,
    expires_at: u64,
    /// The authenticated direct contact, or `None` for group messages.
    peer: Option<PublicKey>,
    on_lock: bool,
}

struct Frame<'a> {
    group: Option<ConversationId>,
    on_lock: bool,
    id: MessageId,
    index: u16,
    count: u16,
    fragment: &'a [u8],
}

pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Stable 1:1 conversation id from both public keys. Both sides compute the same value.
pub fn chat_id(a: &PublicIdentity, b: &PublicIdentity) -> ConversationId {
    let (ka, kb) = (a.to_bytes(), b.to_bytes());
    let (x, y) = if ka <= kb { (ka, kb) } else { (kb, ka) };
    let mut h = blake3::Hasher::new_derive_key("p2p-core 2026 chat id");
    h.update(&x);
    h.update(&y);
    let out = h.finalize();
    let mut id = [0u8; 16];
    id.copy_from_slice(&out.as_bytes()[..16]);
    id
}

impl Messenger {
    /// Opens a messenger. Contacts saved in the vault are restored, along with any passed in here.
    pub fn new(me: Identity, mut vault: Vault, contacts: Vec<PublicIdentity>) -> Result<Self, Error> {
        let ratchet = Ratchet::open(&me, &mut vault)?;
        let saved = vault.kv_scan(CONTACT_KEY)?;
        let mut m = Self { me, vault, contacts: Vec::new(), relay: None, ratchet };
        for (_, bytes) in saved {
            let contact = PublicIdentity::from_bytes(&bytes).ok_or(Error::Storage)?;
            m.add_contact(contact)?;
        }
        for c in contacts {
            m.add_contact(c)?;
        }
        Ok(m)
    }

    pub fn public(&self) -> PublicIdentity {
        self.me.public()
    }

    pub fn contacts(&self) -> &[PublicIdentity] {
        &self.contacts
    }

    pub fn add_contact(&mut self, contact: PublicIdentity) -> Result<(), Error> {
        self.vault.register_chat(chat_id(&self.me.public(), &contact))?;
        let key = format!("{CONTACT_KEY}{}", hex(&contact.signing.to_bytes()));
        self.vault.kv_put(&key, &contact.to_bytes())?;
        if !self.contacts.contains(&contact) {
            self.contacts.push(contact);
        }
        Ok(())
    }

    /// Records where a contact can be reached directly. Group fan-out uses this.
    pub fn set_address(&mut self, contact: &PublicIdentity, addr: &str) -> Result<(), Error> {
        self.vault.set_address(contact.signing.to_bytes(), addr)
    }

    /// Configures the relay used when direct delivery fails. Not persisted. Set it on every start.
    pub fn set_relay(&mut self, relay_pub: [u8; 32], addr: &str) {
        self.relay = Some((relay_pub, addr.to_string()));
    }

    /// Sends a direct message and returns its id. Bodies over one envelope are split automatically.
    pub fn send(
        &mut self,
        to: &PublicIdentity,
        addr: &str,
        body: &Body,
        opts: SendOptions,
        now: u64,
    ) -> Result<MessageId, Error> {
        let id = new_id();
        self.send_direct(id, to, addr, body, opts, now)?;
        Ok(id)
    }

    fn send_direct(
        &mut self,
        id: MessageId,
        to: &PublicIdentity,
        addr: &str,
        body: &Body,
        opts: SendOptions,
        now: u64,
    ) -> Result<(), Error> {
        if !self.contacts.contains(to) {
            return Err(Error::NotAuthorized);
        }
        self.enqueue(id, Scope::Direct, &[(to.clone(), addr.to_string())], body, opts, now)
    }

    /// Sends to a group. Returns the message id and how many members were skipped
    /// because they had no address or weren't contacts.
    pub fn send_group(
        &mut self,
        group: ConversationId,
        body: &Body,
        opts: SendOptions,
        now: u64,
    ) -> Result<(MessageId, usize), Error> {
        let roster = self.load_roster(group)?;
        let me = self.me.public();
        if !roster.iter().any(|m| m.signing == me.signing) {
            return Err(Error::NotAuthorized);
        }
        let mut recipients = Vec::new();
        let mut skipped = 0;
        for m in roster.iter().filter(|m| m.signing != me.signing) {
            let addr = self.vault.address(m.signing.to_bytes())?;
            match addr {
                Some(addr) if self.contacts.contains(m) => recipients.push((m.clone(), addr)),
                _ => skipped += 1,
            }
        }
        let id = new_id();
        self.enqueue(id, Scope::Group(group), &recipients, body, opts, now)?;
        Ok((id, skipped))
    }

    /// Creates a group with this device as admin, and sends the first roster to each member.
    /// Returns how many members were notified.
    pub fn create_group(&mut self, group: ConversationId, members: &[PublicIdentity], now: u64) -> Result<usize, Error> {
        self.vault.register_group(group, self.me.public().signing.to_bytes())?;
        self.publish_roster(group, 1, members.to_vec(), &[], now)
    }

    /// Admin-only. Replaces the member list with a higher version. Removed members are
    /// notified, so they stop accepting group messages.
    pub fn update_group_members(
        &mut self,
        group: ConversationId,
        members: &[PublicIdentity],
        now: u64,
    ) -> Result<usize, Error> {
        if self.vault.group_admin(group)? != Some(self.me.public().signing.to_bytes()) {
            return Err(Error::NotAuthorized);
        }
        let old = self.load_roster(group)?;
        let me_key = self.me.public().signing;
        let removed: Vec<PublicIdentity> = old
            .into_iter()
            .filter(|o| o.signing != me_key && !members.iter().any(|m| m.signing == o.signing))
            .collect();
        let version = self.vault.roster_version(group)?.unwrap_or(0) + 1;
        self.publish_roster(group, version, members.to_vec(), &removed, now)
    }

    /// Signs and stores a roster, then sends it to every member and every removed member.
    fn publish_roster(
        &mut self,
        group: ConversationId,
        version: u64,
        members: Vec<PublicIdentity>,
        removed: &[PublicIdentity],
        now: u64,
    ) -> Result<usize, Error> {
        let me = self.me.public();
        let mut all = vec![me.clone()];
        for m in members {
            if !all.contains(&m) {
                all.push(m);
            }
        }

        // Check every destination before committing anything.
        let mut targets: Vec<PublicIdentity> = Vec::new();
        for m in all.iter().chain(removed.iter()) {
            if m.signing != me.signing && !targets.contains(m) {
                targets.push(m.clone());
            }
        }
        let mut routes = Vec::with_capacity(targets.len());
        for m in &targets {
            if !self.contacts.contains(m) {
                return Err(Error::NotAuthorized);
            }
            let addr = self.vault.address(m.signing.to_bytes())?.ok_or(Error::NotAuthorized)?;
            routes.push((m.clone(), addr));
        }

        let signed = sign_roster(&self.me, group, version, all.clone())?;
        let keys: Vec<[u8; 64]> = all.iter().map(|m| m.to_bytes()).collect();
        self.vault.set_roster(group, version, &keys)?;
        let bytes = signed.to_bytes();
        for route in &routes {
            self.enqueue(
                new_id(),
                Scope::Direct,
                std::slice::from_ref(route),
                &Body::Roster(bytes.clone()),
                SendOptions::default(),
                now,
            )?;
        }
        Ok(routes.len())
    }

    /// Publishes this device's key bundle to a contact, so they can start a secure session.
    /// Both sides need to publish before either can send a direct message.
    pub fn publish_bundle(&mut self, to: &PublicIdentity, addr: &str, now: u64) -> Result<(), Error> {
        if !self.contacts.contains(to) {
            return Err(Error::NotAuthorized);
        }
        let bundle = self.ratchet.bundle(&self.me, now)?;
        self.enqueue(new_id(), Scope::Direct, &[(to.clone(), addr.to_string())], &Body::Bundle(bundle), SendOptions::default(), now)
    }

    fn load_roster(&self, group: ConversationId) -> Result<Vec<PublicIdentity>, Error> {
        let keys = self.vault.roster(group)?;
        if keys.is_empty() {
            return Err(Error::UnknownConversation);
        }
        keys.iter()
            .map(|k| PublicIdentity::from_bytes(k).ok_or(Error::Malformed))
            .collect()
    }

    fn is_member(&self, group: ConversationId, key: &ed25519_dalek::VerifyingKey) -> Result<bool, Error> {
        Ok(self.vault.roster(group)?.iter().any(|m| m[..32] == key.as_bytes()[..]))
    }

    /// Validates and stores a roster from the group's admin.
    fn accept_roster(&mut self, bytes: &[u8], sender: PublicKey) -> Result<IngestOutcome, Error> {
        let Ok(signed) = crate::group::SignedRoster::from_bytes(bytes) else {
            return Ok(IngestOutcome::Rejected);
        };
        if signed.verify().is_err() {
            return Ok(IngestOutcome::Rejected);
        }
        if signed.admin.to_bytes() != sender {
            return Ok(IngestOutcome::Rejected);
        }
        if !signed.members.contains(&self.me.public()) {
            return Ok(IngestOutcome::Rejected);
        }
        if let Some(current) = self.vault.roster_version(signed.group)? {
            if signed.version <= current {
                return Ok(IngestOutcome::Rejected);
            }
        }
        match self.vault.register_group(signed.group, sender) {
            Ok(()) => {}
            Err(Error::NotAuthorized) => return Ok(IngestOutcome::Rejected),
            Err(e) => return Err(e),
        }
        let keys: Vec<[u8; 64]> = signed.members.iter().map(|m| m.to_bytes()).collect();
        self.vault.set_roster(signed.group, signed.version, &keys)?;
        Ok(IngestOutcome::Applied)
    }

    fn enqueue(
        &mut self,
        id: MessageId,
        scope: Scope,
        recipients: &[(PublicIdentity, String)],
        body: &Body,
        opts: SendOptions,
        now: u64,
    ) -> Result<(), Error> {
        body.validate()?;
        if matches!(scope, Scope::Direct)
            && recipients.iter().any(|(_, addr)| addr.is_empty())
            && self.relay.is_none()
        {
            return Err(Error::Unreachable);
        }
        if let Some(secs) = opts.self_destruct_secs {
            if secs == 0 || secs > MAX_DISAPPEAR_SECS {
                return Err(Error::PolicyOutOfRange);
            }
        }
        // Direct content is ratchet-encrypted before anything local changes, so a failure
        // here (for example, no session yet) leaves no partial state behind.
        let body_bytes = match (scope, recipients.first()) {
            (Scope::Direct, Some((to, _))) if needs_ratchet(body) => {
                let ciphertext = self.ratchet.encrypt(&to.signing.to_bytes(), &body.encode(), &mut self.vault)?;
                Body::Ratchet(ciphertext).encode()
            }
            _ => body.encode(),
        };
        if body_bytes.len() > MAX_BODY_BYTES {
            return Err(Error::TooLarge);
        }
        let my_key = self.me.public().signing.to_bytes();
        let expires_at = opts.self_destruct_secs.map_or(0, |s| now.saturating_add(s));
        let meta = SendMeta { sent_at: now, expires_at, silent: opts.silent };

        // Apply locally first, so an unauthorized edit or delete is refused before anything is queued.
        let local = match (scope, recipients.first()) {
            (Scope::Group(g), _) => Some(g),
            (Scope::Direct, Some((to, _))) => Some(chat_id(&self.me.public(), to)),
            (Scope::Direct, None) => None,
        };
        if let Some(conv) = local {
            self.apply_local(id, conv, my_key, body, expires_at, now)?;
            if opts.expire_on_lock && is_content(body) {
                self.vault.set_on_lock(id)?;
            }
        }

        let fragments: Vec<&[u8]> = body_bytes.chunks(CHUNK_BYTES).collect();
        let count = u16::try_from(fragments.len()).map_err(|_| Error::TooLarge)?;
        let mut queued = Vec::with_capacity(fragments.len() * recipients.len());
        for (to, addr) in recipients {
            let to_bytes = to.to_bytes();
            for (i, fragment) in fragments.iter().enumerate() {
                let index = u16::try_from(i).map_err(|_| Error::TooLarge)?;
                let wire = envelope::seal(&self.me, to, &frame(scope, opts.expire_on_lock, &id, index, count, fragment), meta)?;
                queued.push((outbox_key(&id, index, &to_bytes), to_bytes, addr.clone(), wire));
            }
        }
        for (oid, rcpt, addr, wire) in queued {
            self.vault.outbox_put(oid, rcpt, &addr, &wire, now)?;
        }
        Ok(())
    }

    fn apply_local(
        &mut self,
        id: MessageId,
        conv: ConversationId,
        my: PublicKey,
        body: &Body,
        expires_at: u64,
        now: u64,
    ) -> Result<(), Error> {
        match body {
            Body::Text { .. } | Body::Media { .. } | Body::Emoji(_) => {
                self.vault.put(conv, my, id, &body.encode(), now, expires_at)
            }
            Body::Edit { target, text } => {
                if !self.is_text_message(*target, now)? {
                    return Err(Error::NotAuthorized);
                }
                let stored = Body::Text { reply_to: None, text: text.clone() }.encode();
                self.vault.edit(*target, my, &stored, now).map(|_| ())
            }
            Body::Delete { target } => self.vault.delete(*target, my, now).map(|_| ()),
            Body::Roster(_) | Body::Bundle(_) | Body::Ratchet(_) | Body::Hello(_) => Ok(()),
        }
    }

    /// Delivers queued envelopes. Recipients are served in parallel, up to `MAX_PARALLEL_DELIVERIES` at a time,
    /// and each recipient gets one session. An envelope that fails directly goes to the relay, if one is
    /// configured. Otherwise it backs off exponentially with jitter (30 s up to 6 h), and is abandoned after 7 days.
    pub fn flush(&mut self, now: u64) -> Result<FlushReport, Error> {
        let mut report = FlushReport::default();
        let mut groups: BTreeMap<(String, [u8; 64]), Vec<OutboxItem>> = BTreeMap::new();
        for item in self.vault.outbox_due(now)? {
            groups.entry((item.addr.clone(), item.recipient)).or_default().push(item);
        }

        // Deliver in batches. Each batch runs its sessions in parallel, and the vault is only touched afterwards.
        let me = &self.me;
        let mut remaining = groups.into_iter();
        let mut results: Vec<(Vec<OutboxItem>, usize)> = Vec::new();
        loop {
            let batch: Vec<DeliveryGroup> =
                remaining.by_ref().take(MAX_PARALLEL_DELIVERIES).collect();
            if batch.is_empty() {
                break;
            }
            let delivered = thread::scope(|scope| {
                let handles: Vec<_> = batch
                    .into_iter()
                    .map(|((addr, recipient), items)| {
                        scope.spawn(move || {
                            let acked = match PublicIdentity::from_bytes(&recipient) {
                                Some(peer) if !addr.is_empty() => {
                                    let wires: Vec<&[u8]> = items.iter().map(|i| i.wire.as_slice()).collect();
                                    transport::deliver_many(me, &peer, &addr, &wires).unwrap_or(0)
                                }
                                _ => 0,
                            };
                            (items, acked)
                        })
                    })
                    .collect();
                handles
                    .into_iter()
                    .map(|h| h.join().expect("a delivery thread panicked"))
                    .collect::<Vec<_>>()
            });
            results.extend(delivered);
        }

        let relay = self.relay.clone();
        let mut relay_down = false;
        for (items, acked) in results {
            for (index, item) in items.into_iter().enumerate() {
                if index < acked {
                    self.vault.outbox_remove(item.id)?;
                    report.delivered += 1;
                    continue;
                }
                if let (Some((relay_pub, relay_addr)), false) = (&relay, relay_down) {
                    let mut signing = [0u8; 32];
                    signing.copy_from_slice(&item.recipient[..32]);
                    match relay::put(relay_pub, relay_addr, &signing, &item.wire) {
                        Ok(()) => {
                            self.vault.outbox_remove(item.id)?;
                            report.relayed += 1;
                            continue;
                        }
                        Err(_) => relay_down = true,
                    }
                }
                self.mark_failed(item, now, &mut report)?;
            }
        }
        Ok(report)
    }

    fn mark_failed(&mut self, item: OutboxItem, now: u64, report: &mut FlushReport) -> Result<(), Error> {
        if now.saturating_sub(item.created_at) >= MAX_AGE_SECS {
            self.vault.outbox_remove(item.id)?;
            report.abandoned += 1;
        } else {
            let attempts = item.attempts.saturating_add(1);
            let base = (BASE_BACKOFF_SECS << attempts.min(20)).min(MAX_BACKOFF_SECS);
            // Jitter spreads retries out, so a recovered relay isn't hit by everyone at once.
            let delay = base / 2 + OsRng.next_u64() % (base / 2 + 1);
            self.vault.outbox_reschedule(item.id, now.saturating_add(delay), attempts)?;
            report.retrying += 1;
        }
        Ok(())
    }

    /// Fetches envelopes waiting at the relay, ingests them, and ACKs the ones stored.
    /// Returns how many were acknowledged.
    pub fn poll_relay(&mut self, now: u64) -> Result<usize, Error> {
        let Some((relay_pub, relay_addr)) = self.relay.clone() else {
            return Ok(0);
        };
        let items = relay::fetch(&self.me, &relay_pub, &relay_addr)?;
        let mut acked = Vec::new();
        for (id, wire) in items {
            // Storage failures are left on the relay for the next poll.
            if self.ingest_wire(&wire, None, now).is_ok() {
                acked.push(id);
            }
        }
        relay::ack(&self.me, &relay_pub, &relay_addr, &acked)?;
        Ok(acked.len())
    }

    /// Handles one envelope received over a direct connection.
    pub fn ingest(&mut self, received: &Received, now: u64) -> Result<IngestOutcome, Error> {
        self.ingest_wire(&received.wire, Some(received.peer), now)
    }

    /// Handles one envelope. `transport_peer` is the authenticated connection key, or `None` for envelopes
    /// that arrived via the relay. Envelopes from contacts are handled as before. An envelope from a
    /// stranger is accepted only as a `Hello` with a valid, unused invite nonce, and anything else is
    /// `Rejected`. `Err` means a storage failure, and the caller must not ACK.
    pub fn ingest_wire(
        &mut self,
        wire: &[u8],
        transport_peer: Option<[u8; 32]>,
        now: u64,
    ) -> Result<IngestOutcome, Error> {
        let Ok(opened) = envelope::open(&self.me, wire) else {
            return Ok(IngestOutcome::Rejected);
        };
        let Ok(frame) = parse_frame(&opened.message) else {
            return Ok(IngestOutcome::Rejected);
        };
        if frame.count == 0 || usize::from(frame.count) > MAX_PARTS || frame.index >= frame.count {
            return Ok(IngestOutcome::Rejected);
        }

        let Some(contact) = self.contacts.iter().find(|c| c.signing == opened.sender).cloned() else {
            return self.handle_stranger(&opened.sender, &frame, transport_peer, now);
        };
        // The connection must belong to the device that signed the envelope.
        if let Some(peer) = transport_peer {
            if peer != *contact.agreement.as_bytes() {
                return Ok(IngestOutcome::Rejected);
            }
        }

        let conv = match frame.group {
            None => chat_id(&self.me.public(), &contact),
            Some(group) => {
                if !self.is_member(group, &opened.sender)? {
                    return Ok(IngestOutcome::Rejected);
                }
                group
            }
        };
        let origin = Origin {
            conv,
            sender: opened.sender.to_bytes(),
            expires_at: opened.meta.expires_at,
            peer: frame.group.is_none().then(|| contact.signing.to_bytes()),
            on_lock: frame.on_lock,
        };
        if frame.count == 1 {
            let Ok(body) = Body::decode(frame.fragment) else {
                return Ok(IngestOutcome::Rejected);
            };
            return self.apply_body(frame.id, body, origin, now);
        }
        self.receive_part(frame.id, frame.index, frame.count, frame.fragment, origin, now)
    }

    /// Only an invite acceptance (`Hello`) from a stranger is allowed, and it must be a single, direct envelope.
    fn handle_stranger(
        &mut self,
        sender: &VerifyingKey,
        frame: &Frame<'_>,
        transport_peer: Option<[u8; 32]>,
        now: u64,
    ) -> Result<IngestOutcome, Error> {
        if frame.group.is_some() || frame.count != 1 {
            return Ok(IngestOutcome::Rejected);
        }
        let Ok(Body::Hello(bytes)) = Body::decode(frame.fragment) else {
            return Ok(IngestOutcome::Rejected);
        };
        let Ok(hello) = Hello::decode(&bytes) else {
            return Ok(IngestOutcome::Rejected);
        };
        self.accept_hello(hello, sender, transport_peer, now)
    }

    /// Checks an invite acceptance, then makes the scanner a contact, both ways, with no typed keys.
    fn accept_hello(
        &mut self,
        hello: Hello,
        sender: &VerifyingKey,
        transport_peer: Option<[u8; 32]>,
        now: u64,
    ) -> Result<IngestOutcome, Error> {
        if hello.identity.signing != *sender {
            return Ok(IngestOutcome::Rejected);
        }
        if let Some(peer) = transport_peer {
            if peer != *hello.identity.agreement.as_bytes() {
                return Ok(IngestOutcome::Rejected);
            }
        }
        // The invite must be one we issued, unexpired, and unused.
        let key = invite_key(&hello.nonce);
        let Some(expiry) = self.vault.kv_get(&key)? else {
            return Ok(IngestOutcome::Rejected);
        };
        let expires_at = u64::from_be_bytes(expiry[..8].try_into().map_err(|_| Error::Storage)?);
        if now > expires_at {
            self.vault.kv_delete(&key)?;
            return Ok(IngestOutcome::Rejected);
        }
        match self.ratchet.accept_bundle(&hello.identity.signing, &hello.bundle, &mut self.vault) {
            Ok(_) => {}
            Err(Error::BadSignature | Error::Malformed | Error::UnsupportedVersion) => {
                return Ok(IngestOutcome::Rejected);
            }
            Err(e) => return Err(e),
        }

        // Consume the invite, so it can't be used a second time.
        self.vault.kv_delete(&key)?;
        self.add_contact(hello.identity.clone())?;
        if !hello.address.is_empty() {
            self.vault.set_address(hello.identity.signing.to_bytes(), &hello.address)?;
        }
        // Send our own bundle back, so the scanner can message us straight away.
        match self.publish_bundle(&hello.identity, &hello.address, now) {
            Ok(()) | Err(Error::Unreachable) => {}
            Err(e) => return Err(e),
        }
        Ok(IngestOutcome::Applied)
    }

    /// Creates an invite that a contact can scan or paste to add this device automatically.
    /// `address` is where this device can be reached directly. `relay` is an optional relay for when it can't be.
    pub fn create_invite(&mut self, address: Option<&str>, relay: Option<([u8; 32], &str)>, now: u64) -> Result<String, Error> {
        if address.is_none() && relay.is_none() {
            return Err(Error::Unreachable);
        }
        self.prune_invites(now)?;
        let mut nonce = [0u8; 16];
        OsRng.fill_bytes(&mut nonce);
        let expires_at = now.saturating_add(INVITE_TTL_SECS);
        self.vault.kv_put(&invite_key(&nonce), &expires_at.to_be_bytes())?;
        Invite {
            identity: self.me.public(),
            address: address.unwrap_or("").to_string(),
            nonce,
            expires_at,
            relay: relay.map(|(key, addr)| (key, addr.to_string())),
        }
        .encode()
    }

    /// Accepts an invite: adds the inviter as a contact and sends them a `Hello` with this device's details.
    /// `my_address` is where this device can be reached. Returns the inviter's identity.
    pub fn accept_invite(&mut self, text: &str, my_address: Option<&str>, now: u64) -> Result<PublicIdentity, Error> {
        let invite = Invite::decode(text)?;
        if now > invite.expires_at {
            return Err(Error::InviteExpired);
        }
        if invite.identity.signing == self.me.public().signing {
            return Err(Error::NotAuthorized);
        }
        if let Some((key, addr)) = &invite.relay {
            if self.relay.is_none() {
                self.set_relay(*key, addr);
            }
        }
        self.add_contact(invite.identity.clone())?;
        if !invite.address.is_empty() {
            self.vault.set_address(invite.identity.signing.to_bytes(), &invite.address)?;
        }
        let hello = Hello {
            identity: self.me.public(),
            address: my_address.unwrap_or("").to_string(),
            nonce: invite.nonce,
            bundle: self.ratchet.bundle(&self.me, now)?,
        };
        self.enqueue(
            new_id(),
            Scope::Direct,
            &[(invite.identity.clone(), invite.address.clone())],
            &Body::Hello(hello.encode()?),
            SendOptions::default(),
            now,
        )?;
        Ok(invite.identity)
    }

    fn prune_invites(&mut self, now: u64) -> Result<(), Error> {
        for (key, expiry) in self.vault.kv_scan(INVITE_KEY)? {
            let expires_at = u64::from_be_bytes(expiry[..8].try_into().map_err(|_| Error::Storage)?);
            if now > expires_at {
                self.vault.kv_delete(&key)?;
            }
        }
        Ok(())
    }

    fn receive_part(
        &mut self,
        id: MessageId,
        index: u16,
        count: u16,
        fragment: &[u8],
        origin: Origin,
        now: u64,
    ) -> Result<IngestOutcome, Error> {
        // Already assembled, so this is a late duplicate.
        if self.vault.exists(id, now)? {
            return Ok(IngestOutcome::Duplicate);
        }

        // Partial parts expire with the message, or after the assembly timeout.
        let timeout = now.saturating_add(ASSEMBLY_TIMEOUT_SECS);
        let deadline = if origin.expires_at == 0 { timeout } else { origin.expires_at.min(timeout) };
        let mut stored = Vec::with_capacity(4 + fragment.len());
        stored.extend_from_slice(&count.to_le_bytes());
        stored.extend_from_slice(&index.to_le_bytes());
        stored.extend_from_slice(fragment);
        match self.vault.put(origin.conv, origin.sender, part_id(&id, index), &stored, now, deadline) {
            Ok(()) | Err(Error::DuplicateMessage) => {}
            Err(e) => return Err(e),
        }

        for i in 0..count {
            if !self.vault.exists(part_id(&id, i), now)? {
                return Ok(IngestOutcome::Stored);
            }
        }

        let mut bytes = Vec::new();
        for i in 0..count {
            let part = self.vault.get(part_id(&id, i), now)?.ok_or(Error::Malformed)?;
            if part.len() < 4 || u16::from_le_bytes([part[0], part[1]]) != count {
                return Ok(IngestOutcome::Rejected);
            }
            bytes.extend_from_slice(&part[4..]);
        }
        for i in 0..count {
            self.vault.delete(part_id(&id, i), origin.sender, now)?;
        }
        match Body::decode(&bytes) {
            Ok(body) => self.apply_body(id, body, origin, now),
            Err(_) => Ok(IngestOutcome::Rejected),
        }
    }

    fn apply_body(&mut self, id: MessageId, body: Body, origin: Origin, now: u64) -> Result<IngestOutcome, Error> {
        match &body {
            Body::Text { .. } | Body::Media { .. } | Body::Emoji(_) => {
                match self.vault.put(origin.conv, origin.sender, id, &body.encode(), now, origin.expires_at) {
                    Ok(()) => {
                        if origin.on_lock {
                            self.vault.set_on_lock(id)?;
                        }
                        self.vault.note_inbox(id, now)?;
                        Ok(IngestOutcome::Stored)
                    }
                    Err(Error::DuplicateMessage) => Ok(IngestOutcome::Duplicate),
                    Err(e) => Err(e),
                }
            }
            Body::Edit { target, text } => {
                if !self.is_text_message(*target, now)? {
                    return Ok(IngestOutcome::Rejected);
                }
                let stored = Body::Text { reply_to: None, text: text.clone() }.encode();
                match self.vault.edit(*target, origin.sender, &stored, now) {
                    Ok(true) => Ok(IngestOutcome::Applied),
                    Ok(false) => Ok(IngestOutcome::Ignored),
                    Err(Error::NotAuthorized) => Ok(IngestOutcome::Rejected),
                    Err(e) => Err(e),
                }
            }
            Body::Delete { target } => match self.vault.delete(*target, origin.sender, now) {
                Ok(true) => Ok(IngestOutcome::Applied),
                Ok(false) => Ok(IngestOutcome::Ignored),
                Err(Error::NotAuthorized) => Ok(IngestOutcome::Rejected),
                Err(e) => Err(e),
            },
            Body::Ratchet(ciphertext) => {
                let Some(peer) = origin.peer else {
                    return Ok(IngestOutcome::Rejected);
                };
                let Some(plain) = self.ratchet.decrypt(&peer, ciphertext, &mut self.vault)? else {
                    return Ok(IngestOutcome::Rejected);
                };
                match Body::decode(&plain) {
                    Ok(inner) if needs_ratchet(&inner) => self.apply_body(id, inner, origin, now),
                    _ => Ok(IngestOutcome::Rejected),
                }
            }
            Body::Bundle(bytes) => {
                let Some(peer) = origin.peer else {
                    return Ok(IngestOutcome::Rejected);
                };
                let Ok(key) = VerifyingKey::from_bytes(&peer) else {
                    return Ok(IngestOutcome::Rejected);
                };
                match self.ratchet.accept_bundle(&key, bytes, &mut self.vault) {
                    Ok(true) => Ok(IngestOutcome::Applied),
                    Ok(false) => Ok(IngestOutcome::Ignored),
                    Err(Error::BadSignature | Error::Malformed | Error::UnsupportedVersion) => {
                        Ok(IngestOutcome::Rejected)
                    }
                    Err(e) => Err(e),
                }
            }
            Body::Hello(_) => Ok(if origin.peer.is_some() {
                // An existing contact sent a Hello. They're already in our contacts, so nothing to do.
                IngestOutcome::Ignored
            } else {
                IngestOutcome::Rejected
            }),
            Body::Roster(bytes) => self.accept_roster(bytes, origin.sender),
        }
    }

    /// Queues a direct send for a future time. The body is encrypted at rest until then.
    pub fn schedule(
        &mut self,
        to: &PublicIdentity,
        addr: &str,
        body: &Body,
        opts: SendOptions,
        send_at: u64,
    ) -> Result<MessageId, Error> {
        if !self.contacts.contains(to) {
            return Err(Error::NotAuthorized);
        }
        let id = new_id();
        let conv = chat_id(&self.me.public(), to);
        let payload = encode_schedule(to, addr, body, opts)?;
        self.vault.schedule(id, conv, send_at, &payload)?;
        Ok(id)
    }

    /// Sends every scheduled item that is due. Items that fail are dropped, not retried forever.
    pub fn release_scheduled(&mut self, now: u64) -> Result<ReleaseReport, Error> {
        let mut report = ReleaseReport::default();
        for item in self.vault.due(now)? {
            let sent = decode_schedule(&item.payload)
                .and_then(|(to, addr, body, opts)| self.send_direct(item.id, &to, &addr, &body, opts, now));
            match sent {
                Ok(()) => report.sent += 1,
                Err(_) => report.dropped += 1,
            }
            self.vault.complete(item.id)?;
        }
        Ok(report)
    }

    /// Reads a stored message. Returns `None` if absent or expired.
    pub fn fetch(&mut self, id: MessageId, now: u64) -> Result<Option<Body>, Error> {
        match self.vault.get(id, now)? {
            None => Ok(None),
            Some(bytes) => Body::decode(&bytes).map(Some),
        }
    }

    /// True if the message is a text message, or is absent (so a later edit is a no-op).
    /// Edits can only change text, never media or emoji.
    fn is_text_message(&mut self, id: MessageId, now: u64) -> Result<bool, Error> {
        match self.vault.get(id, now)? {
            None => Ok(true),
            Some(bytes) => Ok(matches!(Body::decode(&bytes), Ok(Body::Text { .. }))),
        }
    }

    /// Where a contact can be reached directly, if it's known (from an invite, or set by hand).
    pub fn address_of(&self, contact: &PublicIdentity) -> Result<Option<String>, Error> {
        self.vault.address(contact.signing.to_bytes())
    }

    /// Recently received messages that haven't expired, newest first.
    pub fn recent_inbox(&self, now: u64, limit: usize) -> Result<Vec<MessageId>, Error> {
        self.vault.recent_inbox(now, limit)
    }

    /// Call when the screen locks. Removes every message marked to disappear on screen lock,
    /// on this device. Returns how many were removed.
    pub fn on_screen_lock(&mut self) -> Result<usize, Error> {
        self.vault.delete_on_lock()
    }

    /// Envelopes still waiting for delivery.
    pub fn pending(&self) -> Result<usize, Error> {
        self.vault.outbox_len()
    }
}

/// Starts a listener whose handler stores each envelope in the shared messenger before ACKing.
pub fn serve(bind_addr: &str, shared: Shared) -> Result<Listener, Error> {
    let guard = shared.lock().map_err(|_| Error::Storage)?;
    let state = Arc::clone(&shared);
    let handler: Handler = Arc::new(move |received: &Received| match state.lock() {
        Ok(mut m) => m.ingest(received, now_secs()).is_ok(),
        Err(_) => false,
    });
    Listener::bind(bind_addr, &guard.me, handler)
}

fn new_id() -> MessageId {
    let mut id = [0u8; 16];
    OsRng.fill_bytes(&mut id);
    id
}

/// Derives the vault id for one part of a message.
fn part_id(id: &MessageId, index: u16) -> MessageId {
    let mut h = blake3::Hasher::new_derive_key("p2p-core 2026 part id");
    h.update(id);
    h.update(&index.to_le_bytes());
    let out = h.finalize();
    let mut pid = [0u8; 16];
    pid.copy_from_slice(&out.as_bytes()[..16]);
    pid
}

/// Derives the outbox id for one part sent to one recipient.
fn outbox_key(id: &MessageId, index: u16, recipient: &[u8; 64]) -> MessageId {
    let mut h = blake3::Hasher::new_derive_key("p2p-core 2026 outbox id");
    h.update(id);
    h.update(&index.to_le_bytes());
    h.update(recipient);
    let out = h.finalize();
    let mut key = [0u8; 16];
    key.copy_from_slice(&out.as_bytes()[..16]);
    key
}

fn frame(scope: Scope, on_lock: bool, id: &MessageId, index: u16, count: u16, fragment: &[u8]) -> Vec<u8> {
    let (tag, group) = match scope {
        Scope::Direct => (SCOPE_DIRECT, [0u8; 16]),
        Scope::Group(g) => (SCOPE_GROUP, g),
    };
    let tag = tag | if on_lock { FLAG_ON_LOCK } else { 0 };
    let mut out = Vec::with_capacity(FRAME_HEADER + fragment.len());
    out.push(tag);
    out.extend_from_slice(&group);
    out.extend_from_slice(id);
    out.extend_from_slice(&index.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(fragment);
    out
}

fn parse_frame(p: &[u8]) -> Result<Frame<'_>, Error> {
    if p.len() < FRAME_HEADER {
        return Err(Error::Malformed);
    }
    let group: ConversationId = p[1..17].try_into().map_err(|_| Error::Malformed)?;
    let id: MessageId = p[17..33].try_into().map_err(|_| Error::Malformed)?;
    let index = u16::from_le_bytes([p[33], p[34]]);
    let count = u16::from_le_bytes([p[35], p[36]]);
    if p[0] & !(SCOPE_GROUP | FLAG_ON_LOCK) != 0 {
        return Err(Error::Malformed);
    }
    let group = if p[0] & SCOPE_GROUP != 0 { Some(group) } else { None };
    let on_lock = p[0] & FLAG_ON_LOCK != 0;
    Ok(Frame { group, on_lock, id, index, count, fragment: &p[FRAME_HEADER..] })
}

/// Layout: recipient (64) | silent (1) | self_destruct u64 (8) | addr_len u16 (2) | addr | body.
fn encode_schedule(to: &PublicIdentity, addr: &str, body: &Body, opts: SendOptions) -> Result<Vec<u8>, Error> {
    let a = addr.as_bytes();
    let alen = u16::try_from(a.len()).map_err(|_| Error::Malformed)?;
    let mut out = Vec::new();
    out.extend_from_slice(&to.to_bytes());
    out.push(u8::from(opts.silent) | (u8::from(opts.expire_on_lock) << 1));
    out.extend_from_slice(&opts.self_destruct_secs.unwrap_or(0).to_le_bytes());
    out.extend_from_slice(&alen.to_le_bytes());
    out.extend_from_slice(a);
    out.extend_from_slice(&body.encode());
    Ok(out)
}

fn decode_schedule(p: &[u8]) -> Result<(PublicIdentity, String, Body, SendOptions), Error> {
    if p.len() < 64 + 1 + 8 + 2 {
        return Err(Error::Malformed);
    }
    let to = PublicIdentity::from_bytes(&p[..64]).ok_or(Error::Malformed)?;
    let silent = p[64] & 1 != 0;
    let expire_on_lock = p[64] & 2 != 0;
    let sd = u64::from_le_bytes(p[65..73].try_into().map_err(|_| Error::Malformed)?);
    let alen = u16::from_le_bytes(p[73..75].try_into().map_err(|_| Error::Malformed)?) as usize;
    let end = 75 + alen;
    if p.len() < end {
        return Err(Error::Malformed);
    }
    let addr = String::from_utf8(p[75..end].to_vec()).map_err(|_| Error::Malformed)?;
    let body = Body::decode(&p[end..])?;
    let opts = SendOptions {
        silent,
        self_destruct_secs: if sd == 0 { None } else { Some(sd) },
        expire_on_lock,
    };
    Ok((to, addr, body, opts))
}

/// Content that goes through the Double Ratchet in direct chats. Control messages
/// (rosters, bundles) and ratchet envelopes themselves do not.
fn needs_ratchet(body: &Body) -> bool {
    matches!(
        body,
        Body::Text { .. } | Body::Edit { .. } | Body::Delete { .. } | Body::Media { .. } | Body::Emoji(_)
    )
}

/// Content that is stored as a message, as opposed to control traffic.
fn is_content(body: &Body) -> bool {
    matches!(body, Body::Text { .. } | Body::Media { .. } | Body::Emoji(_))
}

/// Storage prefix for saved contacts. The value is the contact's 64-byte public identity.
const CONTACT_KEY: &str = "contact/";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Storage key for an invite nonce. The value is the expiry, as a big-endian u64.
const INVITE_KEY: &str = "invite/";

fn invite_key(nonce: &[u8; 16]) -> String {
    let hex: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
    format!("{INVITE_KEY}{hex}")
}
