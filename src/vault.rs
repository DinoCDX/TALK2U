//! Encrypted, persistent message store with enforced retention, self-destruct,
//! edits, deletes, scheduled sends, and admin-signed group policies.
//!
//! Storage is SQLite in WAL mode with secure delete on, so freed pages are
//! overwritten. Each message gets a random data key, wrapped under the device
//! master key. Expired records are removed on access even before `sweep` runs.
//!
//! Limits:
//! - Expiry is enforced on this device only. Peers that already have a copy must
//!   honor the signed `expires_at` in the envelope themselves.
//! - Backups taken before expiry still contain the records. Keep the master key
//!   non-exportable (Keystore/Secure Enclave) so copies are unreadable off-device.
//! - `now` comes from the caller. Use a trusted clock.
//! - The vault does not check group membership. The caller must verify that a
//!   sender belongs to the group before calling `put`.

use crate::error::Error;
use crate::group::SignedGroupPolicy;
use crate::message::MessageId;
use crate::retention::{ConversationKind, RetentionPolicy};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ed25519_dalek::VerifyingKey;
use rand_core::{OsRng, RngCore};
use rusqlite::{params, Connection, OptionalExtension};
use std::path::Path;
use zeroize::Zeroizing;

pub type ConversationId = [u8; 16];
pub type PublicKey = [u8; 32];
/// A decrypted key-value entry.
pub type KvEntry = (String, Zeroizing<Vec<u8>>);

const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS conversations (
    id BLOB PRIMARY KEY,
    is_group INTEGER NOT NULL,
    retention_secs INTEGER NOT NULL,
    admin BLOB
);
CREATE TABLE IF NOT EXISTS group_policy (
    id BLOB PRIMARY KEY,
    version INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS records (
    id BLOB PRIMARY KEY,
    conversation BLOB NOT NULL,
    sender BLOB NOT NULL,
    stored_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    wrapped_key BLOB NOT NULL,
    ciphertext BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS records_expiry ON records (expires_at);
CREATE TABLE IF NOT EXISTS scheduled (
    id BLOB PRIMARY KEY,
    conversation BLOB NOT NULL,
    send_at INTEGER NOT NULL,
    sealed BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS scheduled_due ON scheduled (send_at);
CREATE TABLE IF NOT EXISTS outbox (
    id BLOB PRIMARY KEY,
    recipient BLOB NOT NULL,
    addr TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    next_attempt INTEGER NOT NULL,
    attempts INTEGER NOT NULL,
    sealed BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS outbox_due ON outbox (next_attempt);
CREATE TABLE IF NOT EXISTS kv (
    key TEXT PRIMARY KEY,
    sealed BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS inbox (
    id BLOB PRIMARY KEY,
    stored_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS addresses (
    key BLOB PRIMARY KEY,
    addr TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS roster_members (
    group_id BLOB NOT NULL,
    member BLOB NOT NULL,
    PRIMARY KEY (group_id, member)
);
CREATE TABLE IF NOT EXISTS roster_version (
    group_id BLOB PRIMARY KEY,
    version INTEGER NOT NULL
);
";

impl From<rusqlite::Error> for Error {
    fn from(_: rusqlite::Error) -> Self {
        Error::Storage
    }
}

/// An outgoing envelope waiting for an ACK. The envelope is encrypted at rest.
pub struct OutboxItem {
    pub id: MessageId,
    pub recipient: [u8; 64],
    pub addr: String,
    pub created_at: u64,
    pub attempts: u32,
    pub wire: Vec<u8>,
}

/// A scheduled message whose time has come. It has been decrypted but not yet sent.
pub struct Scheduled {
    pub id: MessageId,
    pub conversation: ConversationId,
    pub payload: Zeroizing<Vec<u8>>,
}

impl Vault {
    pub fn outbox_put(
        &mut self,
        id: MessageId,
        recipient: [u8; 64],
        addr: &str,
        wire: &[u8],
        now: u64,
    ) -> Result<(), Error> {
        let sealed = seal_box(&self.master, &id, wire)?;
        self.db.execute(
            "INSERT INTO outbox (id, recipient, addr, created_at, next_attempt, attempts, sealed)
             VALUES (?1, ?2, ?3, ?4, ?4, 0, ?5)",
            params![id.as_slice(), recipient.as_slice(), addr, ts(now), sealed],
        )?;
        Ok(())
    }

    pub fn outbox_due(&self, now: u64) -> Result<Vec<OutboxItem>, Error> {
        let mut stmt = self.db.prepare(
            "SELECT id, recipient, addr, created_at, attempts, sealed FROM outbox
             WHERE next_attempt <= ?1 ORDER BY next_attempt, rowid",
        )?;
        let rows = stmt.query_map(params![ts(now)], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, Vec<u8>>(5)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id_b, recipient, addr, created, attempts, sealed) = row?;
            let id = to16(&id_b)?;
            let wire = open_box(&self.master, &id, &sealed)?;
            out.push(OutboxItem {
                id,
                recipient: to64(&recipient)?,
                addr,
                created_at: created as u64,
                attempts: attempts as u32,
                wire: wire.to_vec(),
            });
        }
        Ok(out)
    }

    pub fn outbox_reschedule(&mut self, id: MessageId, next_attempt: u64, attempts: u32) -> Result<(), Error> {
        self.db.execute(
            "UPDATE outbox SET next_attempt = ?2, attempts = ?3 WHERE id = ?1",
            params![id.as_slice(), ts(next_attempt), i64::from(attempts)],
        )?;
        Ok(())
    }

    pub fn outbox_remove(&mut self, id: MessageId) -> Result<bool, Error> {
        let n = self.db.execute("DELETE FROM outbox WHERE id = ?1", params![id.as_slice()])?;
        Ok(n > 0)
    }

    pub fn outbox_len(&self) -> Result<usize, Error> {
        let n: i64 = self.db.query_row("SELECT COUNT(*) FROM outbox", [], |r| r.get(0))?;
        Ok(n as usize)
    }
}

fn to64(v: &[u8]) -> Result<[u8; 64], Error> {
    v.try_into().map_err(|_| Error::Malformed)
}

struct Conversation {
    is_group: bool,
    policy: RetentionPolicy,
    admin: Option<PublicKey>,
}

pub struct Vault {
    db: Connection,
    master: Zeroizing<[u8; 32]>,
}

impl Vault {
    pub fn open_in_memory(master: [u8; 32]) -> Result<Self, Error> {
        Self::init(Connection::open_in_memory()?, master)
    }

    pub fn open(path: &Path, master: [u8; 32]) -> Result<Self, Error> {
        let db = Connection::open(path)?;
        db.pragma_update(None, "journal_mode", "WAL")?;
        Self::init(db, master)
    }

    fn init(db: Connection, master: [u8; 32]) -> Result<Self, Error> {
        db.pragma_update(None, "secure_delete", "ON")?;
        db.execute_batch(SCHEMA)?;
        // Older databases predate the screen-lock flag. Adding it is idempotent.
        if let Err(e) = db.execute("ALTER TABLE records ADD COLUMN on_lock INTEGER NOT NULL DEFAULT 0", []) {
            if !e.to_string().contains("duplicate column") {
                return Err(e.into());
            }
        }
        Ok(Self { db, master: Zeroizing::new(master) })
    }

    /// Registers a chat with the default chat retention. Re-registering is a no-op.
    pub fn register_chat(&mut self, id: ConversationId) -> Result<(), Error> {
        let secs = ts(RetentionPolicy::default_for(ConversationKind::Chat).retention().as_secs());
        self.db.execute(
            "INSERT OR IGNORE INTO conversations (id, is_group, retention_secs, admin) VALUES (?1, 0, ?2, NULL)",
            params![id.as_slice(), secs],
        )?;
        Ok(())
    }

    /// Registers a group pinned to its admin key. Fails if the group exists under a different admin.
    pub fn register_group(&mut self, id: ConversationId, admin: PublicKey) -> Result<(), Error> {
        VerifyingKey::from_bytes(&admin).map_err(|_| Error::Malformed)?;
        let secs = ts(RetentionPolicy::default_for(ConversationKind::Group).retention().as_secs());
        self.db.execute(
            "INSERT OR IGNORE INTO conversations (id, is_group, retention_secs, admin) VALUES (?1, 1, ?2, ?3)",
            params![id.as_slice(), secs, admin.as_slice()],
        )?;
        if self.load_conversation(&id)?.admin != Some(admin) {
            return Err(Error::NotAuthorized);
        }
        Ok(())
    }

    pub fn policy(&self, id: ConversationId) -> Result<RetentionPolicy, Error> {
        Ok(self.load_conversation(&id)?.policy)
    }

    /// Sets a chat's policy. Shortening applies to existing messages. Lengthening applies to new ones only.
    /// Groups must use `apply_group_policy`.
    pub fn set_policy(&mut self, id: ConversationId, policy: RetentionPolicy) -> Result<(), Error> {
        if self.load_conversation(&id)?.is_group {
            return Err(Error::NotAuthorized);
        }
        self.apply_policy(&id, policy.retention().as_secs())
    }

    /// Accepts an admin-signed group policy after checking the pinned admin key and the version.
    pub fn apply_group_policy(&mut self, signed: &SignedGroupPolicy) -> Result<(), Error> {
        signed.verify()?;
        let conv = self.load_conversation(&signed.policy.group)?;
        if !conv.is_group || conv.admin != Some(signed.admin.to_bytes()) {
            return Err(Error::NotAuthorized);
        }
        let current: Option<i64> = self
            .db
            .query_row(
                "SELECT version FROM group_policy WHERE id = ?1",
                params![signed.policy.group.as_slice()],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(v) = current {
            if signed.policy.version <= v as u64 {
                return Err(Error::StalePolicy);
            }
        }

        let tx = self.db.transaction()?;
        tx.execute(
            "INSERT INTO group_policy (id, version) VALUES (?1, ?2)
             ON CONFLICT(id) DO UPDATE SET version = excluded.version",
            params![signed.policy.group.as_slice(), ts(signed.policy.version)],
        )?;
        apply_policy_tx(&tx, &signed.policy.group, signed.policy.retention_secs)?;
        tx.commit()?;
        Ok(())
    }

    fn apply_policy(&mut self, id: &ConversationId, secs: u64) -> Result<(), Error> {
        let tx = self.db.transaction()?;
        apply_policy_tx(&tx, id, secs)?;
        tx.commit()?;
        Ok(())
    }

    /// Stores a message. `sender_expires` is the sender's self-destruct deadline (0 for none).
    /// The effective expiry is the earliest of the conversation policy and the sender's deadline.
    pub fn put(
        &mut self,
        conversation: ConversationId,
        sender: PublicKey,
        message: MessageId,
        plaintext: &[u8],
        now: u64,
        sender_expires: u64,
    ) -> Result<(), Error> {
        let conv = self.load_conversation(&conversation)?;
        let exists: bool = self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM records WHERE id = ?1)",
            params![message.as_slice()],
            |r| r.get(0),
        )?;
        if exists {
            return Err(Error::DuplicateMessage);
        }

        let mut expires = conv.policy.expires_at(now);
        if sender_expires != 0 {
            expires = expires.min(sender_expires);
        }

        let mut data_key = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut data_key[..]);
        let ciphertext = seal_box(&data_key, &data_aad(&message, &conversation, now), plaintext)?;
        let wrapped = seal_box(&self.master, &message, &data_key[..])?;

        self.db.execute(
            "INSERT INTO records (id, conversation, sender, stored_at, expires_at, wrapped_key, ciphertext)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                message.as_slice(),
                conversation.as_slice(),
                sender.as_slice(),
                ts(now),
                ts(expires),
                wrapped,
                ciphertext
            ],
        )?;
        Ok(())
    }

    /// Returns `None` if the message is absent or expired. Expired records are deleted on access.
    pub fn get(&mut self, message: MessageId, now: u64) -> Result<Option<Zeroizing<Vec<u8>>>, Error> {
        let row = self
            .db
            .query_row(
                "SELECT conversation, stored_at, expires_at, wrapped_key, ciphertext FROM records WHERE id = ?1",
                params![message.as_slice()],
                |r| {
                    Ok((
                        r.get::<_, Vec<u8>>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, Vec<u8>>(3)?,
                        r.get::<_, Vec<u8>>(4)?,
                    ))
                },
            )
            .optional()?;
        let Some((conv, stored_at, expires_at, wrapped, ciphertext)) = row else {
            return Ok(None);
        };
        if now >= expires_at as u64 {
            self.delete_row(&message)?;
            return Ok(None);
        }

        let conversation = to16(&conv)?;
        let key_bytes = open_box(&self.master, &message, &wrapped)?;
        let key: [u8; 32] = key_bytes[..].try_into().map_err(|_| Error::Malformed)?;
        let data_key = Zeroizing::new(key);
        let aad = data_aad(&message, &conversation, stored_at as u64);
        open_box(&data_key, &aad, &ciphertext).map(Some)
    }

    /// Replaces the content of a message. Only its original sender may edit it.
    /// The expiry is kept. Returns `false` if the message is absent or expired.
    pub fn edit(
        &mut self,
        message: MessageId,
        editor: PublicKey,
        plaintext: &[u8],
        now: u64,
    ) -> Result<bool, Error> {
        let Some((conv, sender, stored_at, expires_at)) = self.header(&message)? else {
            return Ok(false);
        };
        if now >= expires_at {
            self.delete_row(&message)?;
            return Ok(false);
        }
        if sender != editor {
            return Err(Error::NotAuthorized);
        }

        let mut data_key = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut data_key[..]);
        let ciphertext = seal_box(&data_key, &data_aad(&message, &conv, stored_at), plaintext)?;
        let wrapped = seal_box(&self.master, &message, &data_key[..])?;
        self.db.execute(
            "UPDATE records SET wrapped_key = ?2, ciphertext = ?3 WHERE id = ?1",
            params![message.as_slice(), wrapped, ciphertext],
        )?;
        Ok(true)
    }

    /// Deletes a message for everyone. Allowed for the original sender and the group admin.
    /// Returns `false` if the message is absent.
    pub fn delete(&mut self, message: MessageId, requester: PublicKey, now: u64) -> Result<bool, Error> {
        let Some((conv, sender, _, expires_at)) = self.header(&message)? else {
            return Ok(false);
        };
        if now >= expires_at {
            self.delete_row(&message)?;
            return Ok(false);
        }
        let is_admin = self.load_conversation(&conv)?.admin == Some(requester);
        if sender != requester && !is_admin {
            return Err(Error::NotAuthorized);
        }
        self.delete_row(&message)?;
        Ok(true)
    }

    /// Schedules a payload for later sending. The payload is encrypted at rest.
    pub fn schedule(
        &mut self,
        id: MessageId,
        conversation: ConversationId,
        send_at: u64,
        payload: &[u8],
    ) -> Result<(), Error> {
        self.load_conversation(&conversation)?;
        let exists: bool = self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM scheduled WHERE id = ?1)",
            params![id.as_slice()],
            |r| r.get(0),
        )?;
        if exists {
            return Err(Error::DuplicateMessage);
        }
        let sealed = seal_box(&self.master, &id, payload)?;
        self.db.execute(
            "INSERT INTO scheduled (id, conversation, send_at, sealed) VALUES (?1, ?2, ?3, ?4)",
            params![id.as_slice(), conversation.as_slice(), ts(send_at), sealed],
        )?;
        Ok(())
    }

    /// Returns scheduled items whose time has come, oldest first. They stay scheduled
    /// until `complete` is called, so a crash before sending doesn't lose them.
    pub fn due(&self, now: u64) -> Result<Vec<Scheduled>, Error> {
        let mut stmt = self.db.prepare(
            "SELECT id, conversation, sealed FROM scheduled WHERE send_at <= ?1 ORDER BY send_at, id",
        )?;
        let rows = stmt.query_map(params![ts(now)], |r| {
            Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?, r.get::<_, Vec<u8>>(2)?))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id_b, conv_b, sealed) = row?;
            let id = to16(&id_b)?;
            let payload = open_box(&self.master, &id, &sealed)?;
            out.push(Scheduled { id, conversation: to16(&conv_b)?, payload });
        }
        Ok(out)
    }

    /// Removes a scheduled item after it has been sent. Returns `false` if it was not scheduled.
    pub fn complete(&mut self, id: MessageId) -> Result<bool, Error> {
        let n = self.db.execute("DELETE FROM scheduled WHERE id = ?1", params![id.as_slice()])?;
        Ok(n > 0)
    }

    /// Deletes every expired record. Returns how many were removed.
    pub fn sweep(&mut self, now: u64) -> Result<usize, Error> {
        Ok(self.db.execute("DELETE FROM records WHERE expires_at <= ?1", params![ts(now)])?)
    }

    /// True if a live (unexpired) record exists under this id.
    pub fn exists(&self, id: MessageId, now: u64) -> Result<bool, Error> {
        let found: bool = self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM records WHERE id = ?1 AND expires_at > ?2)",
            params![id.as_slice(), ts(now)],
            |r| r.get(0),
        )?;
        Ok(found)
    }

    /// Records where a contact can be reached. Used for group fan-out.
    pub fn set_address(&mut self, key: PublicKey, addr: &str) -> Result<(), Error> {
        self.db.execute(
            "INSERT INTO addresses (key, addr) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET addr = excluded.addr",
            params![key.as_slice(), addr],
        )?;
        Ok(())
    }

    pub fn address(&self, key: PublicKey) -> Result<Option<String>, Error> {
        let addr: Option<String> = self
            .db
            .query_row("SELECT addr FROM addresses WHERE key = ?1", params![key.as_slice()], |r| r.get(0))
            .optional()?;
        Ok(addr)
    }

    /// Replaces a group's member list and version together.
    pub fn set_roster(&mut self, group: ConversationId, version: u64, members: &[[u8; 64]]) -> Result<(), Error> {
        let tx = self.db.transaction()?;
        tx.execute("DELETE FROM roster_members WHERE group_id = ?1", params![group.as_slice()])?;
        for m in members {
            tx.execute(
                "INSERT INTO roster_members (group_id, member) VALUES (?1, ?2)",
                params![group.as_slice(), m.as_slice()],
            )?;
        }
        tx.execute(
            "INSERT INTO roster_version (group_id, version) VALUES (?1, ?2)
             ON CONFLICT(group_id) DO UPDATE SET version = excluded.version",
            params![group.as_slice(), ts(version)],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn roster(&self, group: ConversationId) -> Result<Vec<[u8; 64]>, Error> {
        let mut stmt = self.db.prepare("SELECT member FROM roster_members WHERE group_id = ?1")?;
        let rows = stmt.query_map(params![group.as_slice()], |r| r.get::<_, Vec<u8>>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(to64(&row?)?);
        }
        Ok(out)
    }

    pub fn roster_version(&self, group: ConversationId) -> Result<Option<u64>, Error> {
        let v: Option<i64> = self
            .db
            .query_row("SELECT version FROM roster_version WHERE group_id = ?1", params![group.as_slice()], |r| r.get(0))
            .optional()?;
        Ok(v.map(|x| x as u64))
    }

    pub fn group_admin(&self, group: ConversationId) -> Result<Option<PublicKey>, Error> {
        Ok(self.load_conversation(&group)?.admin)
    }

    /// Stores an encrypted value under a key. Used for ratchet state.
    pub fn kv_put(&mut self, key: &str, value: &[u8]) -> Result<(), Error> {
        let sealed = seal_box(&self.master, key.as_bytes(), value)?;
        self.db.execute(
            "INSERT INTO kv (key, sealed) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET sealed = excluded.sealed",
            params![key, sealed],
        )?;
        Ok(())
    }

    pub fn kv_get(&self, key: &str) -> Result<Option<Zeroizing<Vec<u8>>>, Error> {
        let sealed: Option<Vec<u8>> = self
            .db
            .query_row("SELECT sealed FROM kv WHERE key = ?1", params![key], |r| r.get(0))
            .optional()?;
        match sealed {
            None => Ok(None),
            Some(sealed) => open_box(&self.master, key.as_bytes(), &sealed).map(Some),
        }
    }

    pub fn kv_delete(&mut self, key: &str) -> Result<(), Error> {
        self.db.execute("DELETE FROM kv WHERE key = ?1", params![key])?;
        Ok(())
    }

    /// Every key starting with `prefix`, with its decrypted value.
    pub fn kv_scan(&self, prefix: &str) -> Result<Vec<KvEntry>, Error> {
        let mut stmt = self.db.prepare("SELECT key, sealed FROM kv ORDER BY key")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?)))?;
        let mut out = Vec::new();
        for row in rows {
            let (key, sealed) = row?;
            if key.starts_with(prefix) {
                let value = open_box(&self.master, key.as_bytes(), &sealed)?;
                out.push((key, value));
            }
        }
        Ok(out)
    }

    /// Records a received message in the inbox index, so the UI can list recent messages.
    pub fn note_inbox(&mut self, id: MessageId, now: u64) -> Result<(), Error> {
        self.db.execute(
            "INSERT OR REPLACE INTO inbox (id, stored_at) VALUES (?1, ?2)",
            params![id.as_slice(), ts(now)],
        )?;
        Ok(())
    }

    /// Most recent received messages that haven't expired, newest first.
    pub fn recent_inbox(&self, now: u64, limit: usize) -> Result<Vec<MessageId>, Error> {
        let mut stmt = self.db.prepare(
            "SELECT i.id FROM inbox i JOIN records r ON r.id = i.id
             WHERE r.expires_at > ?1 ORDER BY i.stored_at DESC, i.rowid DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![ts(now), limit as i64], |r| r.get::<_, Vec<u8>>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(to16(&row?)?);
        }
        Ok(out)
    }

    /// Marks a stored message to disappear the next time the screen locks.
    pub fn set_on_lock(&mut self, id: MessageId) -> Result<(), Error> {
        self.db.execute("UPDATE records SET on_lock = 1 WHERE id = ?1", params![id.as_slice()])?;
        Ok(())
    }

    /// Deletes every message marked to disappear on screen lock. Returns how many were removed.
    pub fn delete_on_lock(&mut self) -> Result<usize, Error> {
        Ok(self.db.execute("DELETE FROM records WHERE on_lock = 1", [])?)
    }

    pub fn count(&self) -> Result<usize, Error> {
        let n: i64 = self.db.query_row("SELECT COUNT(*) FROM records", [], |r| r.get(0))?;
        Ok(n as usize)
    }

    fn load_conversation(&self, id: &ConversationId) -> Result<Conversation, Error> {
        let row: Option<(i64, i64, Option<Vec<u8>>)> = self
            .db
            .query_row(
                "SELECT is_group, retention_secs, admin FROM conversations WHERE id = ?1",
                params![id.as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let (is_group, secs, admin) = row.ok_or(Error::UnknownConversation)?;
        Ok(Conversation {
            is_group: is_group != 0,
            policy: RetentionPolicy::from_stored(secs as u64),
            admin: admin.map(|v| to32(&v)).transpose()?,
        })
    }

    /// (conversation, sender, stored_at, expires_at) for a live row, if present.
    fn header(&self, message: &MessageId) -> Result<Option<(ConversationId, PublicKey, u64, u64)>, Error> {
        let row = self
            .db
            .query_row(
                "SELECT conversation, sender, stored_at, expires_at FROM records WHERE id = ?1",
                params![message.as_slice()],
                |r| {
                    Ok((
                        r.get::<_, Vec<u8>>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, i64>(3)?,
                    ))
                },
            )
            .optional()?;
        match row {
            None => Ok(None),
            Some((conv, sender, stored_at, expires_at)) => Ok(Some((
                to16(&conv)?,
                to32(&sender)?,
                stored_at as u64,
                expires_at as u64,
            ))),
        }
    }

    fn delete_row(&self, message: &MessageId) -> Result<(), Error> {
        self.db.execute("DELETE FROM records WHERE id = ?1", params![message.as_slice()])?;
        Ok(())
    }
}

/// Applies a retention value to a conversation and clamps existing records. Clamping never extends.
fn apply_policy_tx(tx: &rusqlite::Transaction<'_>, id: &ConversationId, secs: u64) -> Result<(), Error> {
    tx.execute(
        "UPDATE conversations SET retention_secs = ?2 WHERE id = ?1",
        params![id.as_slice(), ts(secs)],
    )?;
    tx.execute(
        "UPDATE records SET expires_at = MIN(expires_at, stored_at + ?2) WHERE conversation = ?1",
        params![id.as_slice(), ts(secs)],
    )?;
    Ok(())
}

/// Clamps u64 to the SQLite integer range. Timestamps never get near this in practice.
fn ts(x: u64) -> i64 {
    x.min(i64::MAX as u64) as i64
}

fn to16(v: &[u8]) -> Result<[u8; 16], Error> {
    v.try_into().map_err(|_| Error::Malformed)
}

fn to32(v: &[u8]) -> Result<[u8; 32], Error> {
    v.try_into().map_err(|_| Error::Malformed)
}

fn data_aad(message: &MessageId, conversation: &ConversationId, stored_at: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(16 + 16 + 8);
    aad.extend_from_slice(message);
    aad.extend_from_slice(conversation);
    aad.extend_from_slice(&stored_at.to_le_bytes());
    aad
}

fn seal_box(key: &[u8; 32], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, Error> {
    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    let cipher = XChaCha20Poly1305::new_from_slice(key).map_err(|_| Error::Decrypt)?;
    let ct = cipher
        .encrypt(XNonce::from_slice(&nonce), Payload { msg: plaintext, aad })
        .map_err(|_| Error::Decrypt)?;
    let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

fn open_box(key: &[u8; 32], aad: &[u8], boxed: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    if boxed.len() < NONCE_LEN + TAG_LEN {
        return Err(Error::Malformed);
    }
    let cipher = XChaCha20Poly1305::new_from_slice(key).map_err(|_| Error::Decrypt)?;
    let pt = cipher
        .decrypt(
            XNonce::from_slice(&boxed[..NONCE_LEN]),
            Payload { msg: &boxed[NONCE_LEN..], aad },
        )
        .map_err(|_| Error::Decrypt)?;
    Ok(Zeroizing::new(pt))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::group::sign_group_policy;
    use crate::identity::Identity;
    use crate::retention::RetentionPolicy;
    use std::time::Duration;

    const DAY: u64 = 86_400;
    const T0: u64 = 1_800_000_000;
    const CHAT: ConversationId = [1; 16];
    const GROUP: ConversationId = [2; 16];
    const ALICE: PublicKey = [3; 32];
    const BOB: PublicKey = [4; 32];

    /// Returns a vault with one chat and one group, plus the group's admin identity.
    fn setup() -> (Vault, Identity) {
        let admin = Identity::generate();
        let mut v = Vault::open_in_memory([7; 32]).unwrap();
        v.register_chat(CHAT).unwrap();
        v.register_group(GROUP, admin.public().signing.to_bytes()).unwrap();
        (v, admin)
    }

    fn mid(n: u8) -> MessageId {
        [n; 16]
    }

    fn raw(v: &Vault, id: MessageId) -> (Vec<u8>, Vec<u8>) {
        v.db
            .query_row(
                "SELECT wrapped_key, ciphertext FROM records WHERE id = ?1",
                params![id.as_slice()],
                |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?)),
            )
            .unwrap()
    }

    #[test]
    fn chat_message_expires_after_thirty_days() {
        let (mut v, _) = setup();
        v.put(CHAT, ALICE, mid(1), b"hello chat", T0, 0).unwrap();
        assert!(v.get(mid(1), T0 + 30 * DAY - 1).unwrap().is_some());
        assert!(v.get(mid(1), T0 + 30 * DAY).unwrap().is_none());
    }

    #[test]
    fn group_message_outlives_chat_default() {
        let (mut v, _) = setup();
        v.put(GROUP, ALICE, mid(2), b"hello group", T0, 0).unwrap();
        assert!(v.get(mid(2), T0 + 31 * DAY).unwrap().is_some());
        assert!(v.get(mid(2), T0 + 365 * DAY).unwrap().is_none());
    }

    #[test]
    fn sender_self_destruct_clamps_expiry() {
        let (mut v, _) = setup();
        v.put(CHAT, ALICE, mid(3), b"burn after 60s", T0, T0 + 60).unwrap();
        assert!(v.get(mid(3), T0 + 59).unwrap().is_some());
        assert!(v.get(mid(3), T0 + 60).unwrap().is_none());
    }

    #[test]
    fn unknown_conversation_and_duplicate_rejected() {
        let (mut v, _) = setup();
        assert_eq!(v.put([9; 16], ALICE, mid(4), b"x", T0, 0), Err(Error::UnknownConversation));
        v.put(CHAT, ALICE, mid(4), b"one", T0, 0).unwrap();
        assert_eq!(v.put(CHAT, ALICE, mid(4), b"two", T0, 0), Err(Error::DuplicateMessage));
    }

    #[test]
    fn stored_bytes_do_not_contain_plaintext() {
        let (mut v, _) = setup();
        let secret = b"plaintext-marker-xyz";
        v.put(CHAT, ALICE, mid(5), secret, T0, 0).unwrap();
        let (_, ciphertext) = raw(&v, mid(5));
        assert!(!ciphertext.windows(secret.len()).any(|w| w == secret));
    }

    #[test]
    fn wrong_master_cannot_unwrap_stored_key() {
        let (mut v, _) = setup();
        v.put(CHAT, ALICE, mid(6), b"sealed", T0, 0).unwrap();
        let (wrapped, _) = raw(&v, mid(6));
        assert!(open_box(&[8; 32], &mid(6), &wrapped).is_err());
    }

    #[test]
    fn sweep_removes_only_expired() {
        let (mut v, _) = setup();
        v.put(CHAT, ALICE, mid(7), b"chat", T0, 0).unwrap();
        v.put(GROUP, ALICE, mid(8), b"group", T0, 0).unwrap();
        assert_eq!(v.sweep(T0 + 31 * DAY).unwrap(), 1);
        assert_eq!(v.count().unwrap(), 1);
        assert!(v.get(mid(8), T0 + 31 * DAY).unwrap().is_some());
    }

    #[test]
    fn shortening_chat_policy_applies_to_existing_messages() {
        let (mut v, _) = setup();
        v.put(CHAT, ALICE, mid(9), b"old", T0, 0).unwrap();
        v.set_policy(CHAT, RetentionPolicy::custom(Duration::from_secs(DAY)).unwrap()).unwrap();
        assert!(v.get(mid(9), T0 + 2 * DAY).unwrap().is_none());
    }

    #[test]
    fn lengthening_chat_policy_does_not_extend_existing_messages() {
        let (mut v, _) = setup();
        v.put(CHAT, ALICE, mid(10), b"old", T0, 0).unwrap();
        v.set_policy(CHAT, RetentionPolicy::custom(Duration::from_secs(365 * DAY)).unwrap()).unwrap();
        assert!(v.get(mid(10), T0 + 31 * DAY).unwrap().is_none());
    }

    #[test]
    fn group_cannot_use_set_policy() {
        let (mut v, _) = setup();
        let p = RetentionPolicy::custom(Duration::from_secs(DAY)).unwrap();
        assert_eq!(v.set_policy(GROUP, p), Err(Error::NotAuthorized));
    }

    #[test]
    fn edit_by_sender_keeps_expiry() {
        let (mut v, _) = setup();
        v.put(CHAT, ALICE, mid(11), b"typo", T0, 0).unwrap();
        assert!(v.edit(mid(11), ALICE, b"fixed", T0 + DAY).unwrap());
        assert_eq!(v.get(mid(11), T0 + DAY).unwrap().unwrap().as_slice(), b"fixed");
        assert!(v.get(mid(11), T0 + 30 * DAY).unwrap().is_none());
    }

    #[test]
    fn edit_by_other_user_rejected() {
        let (mut v, _) = setup();
        v.put(CHAT, ALICE, mid(12), b"mine", T0, 0).unwrap();
        assert_eq!(v.edit(mid(12), BOB, b"hijack", T0), Err(Error::NotAuthorized));
        assert_eq!(v.get(mid(12), T0).unwrap().unwrap().as_slice(), b"mine");
    }

    #[test]
    fn delete_by_sender_or_group_admin_only() {
        let (mut v, admin) = setup();
        let admin_key = admin.public().signing.to_bytes();
        v.put(GROUP, ALICE, mid(13), b"gone soon", T0, 0).unwrap();
        assert_eq!(v.delete(mid(13), BOB, T0), Err(Error::NotAuthorized));
        assert!(v.delete(mid(13), admin_key, T0).unwrap());
        assert!(v.get(mid(13), T0).unwrap().is_none());

        v.put(CHAT, ALICE, mid(14), b"mine", T0, 0).unwrap();
        assert!(v.delete(mid(14), ALICE, T0).unwrap());
        assert!(!v.delete(mid(14), ALICE, T0).unwrap());
    }

    #[test]
    fn scheduled_items_become_due_and_survive_until_completed() {
        let (mut v, _) = setup();
        v.schedule(mid(20), CHAT, T0 + 100, b"later").unwrap();
        assert!(v.due(T0).unwrap().is_empty());

        let due = v.due(T0 + 100).unwrap();
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].id, mid(20));
        assert_eq!(due[0].conversation, CHAT);
        assert_eq!(due[0].payload.as_slice(), b"later");

        // Not completed yet, so still due after a simulated crash and reopen.
        assert_eq!(v.due(T0 + 100).unwrap().len(), 1);
        assert!(v.complete(mid(20)).unwrap());
        assert!(v.due(T0 + 100).unwrap().is_empty());
    }

    #[test]
    fn scheduled_payload_is_encrypted_at_rest() {
        let (mut v, _) = setup();
        v.schedule(mid(21), CHAT, T0, b"plaintext-schedule-marker").unwrap();
        let sealed: Vec<u8> = v
            .db
            .query_row("SELECT sealed FROM scheduled WHERE id = ?1", params![mid(21).as_slice()], |r| r.get(0))
            .unwrap();
        assert!(!sealed.windows(9).any(|w| w == b"plaintext"));
    }

    #[test]
    fn group_policy_applies_and_clamps_existing_messages() {
        let (mut v, admin) = setup();
        v.put(GROUP, ALICE, mid(30), b"group msg", T0, 0).unwrap();
        let signed = sign_group_policy(&admin, GROUP, 1, Duration::from_secs(90 * DAY)).unwrap();
        v.apply_group_policy(&signed).unwrap();
        assert!(v.get(mid(30), T0 + 89 * DAY).unwrap().is_some());
        assert!(v.get(mid(30), T0 + 91 * DAY).unwrap().is_none());
    }

    #[test]
    fn group_policy_replay_and_rollback_rejected() {
        let (mut v, admin) = setup();
        let v1 = sign_group_policy(&admin, GROUP, 2, Duration::from_secs(90 * DAY)).unwrap();
        v.apply_group_policy(&v1).unwrap();
        assert_eq!(v.apply_group_policy(&v1), Err(Error::StalePolicy));
        let older = sign_group_policy(&admin, GROUP, 1, Duration::from_secs(400 * DAY)).unwrap();
        assert_eq!(v.apply_group_policy(&older), Err(Error::StalePolicy));
    }

    #[test]
    fn group_policy_from_wrong_admin_rejected() {
        let (mut v, _) = setup();
        let impostor = Identity::generate();
        let signed = sign_group_policy(&impostor, GROUP, 1, Duration::from_secs(DAY)).unwrap();
        assert_eq!(v.apply_group_policy(&signed), Err(Error::NotAuthorized));
    }

    #[test]
    fn group_cannot_be_reregistered_under_different_admin() {
        let (mut v, _) = setup();
        let other = Identity::generate().public().signing.to_bytes();
        assert_eq!(v.register_group(GROUP, other), Err(Error::NotAuthorized));
    }

    #[test]
    fn persists_across_reopen_and_still_expires() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("p2p-vault-{}-{nanos}.db", std::process::id()));
        {
            let mut v = Vault::open(&path, [7; 32]).unwrap();
            v.register_chat(CHAT).unwrap();
            v.put(CHAT, ALICE, mid(40), b"durable", T0, 0).unwrap();
        }
        {
            let mut v = Vault::open(&path, [7; 32]).unwrap();
            let got = v.get(mid(40), T0 + DAY).unwrap().unwrap();
            assert_eq!(got.as_slice(), &b"durable"[..]);
            assert!(v.get(mid(40), T0 + 31 * DAY).unwrap().is_none());
        }
        for suffix in ["", "-wal", "-shm"] {
            let p = format!("{}{suffix}", path.display());
            let _ = std::fs::remove_file(p);
        }
    }
}
