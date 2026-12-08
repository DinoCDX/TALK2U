//! Double Ratchet sessions for direct chats, built on Signal's libsignal.
//!
//! - Setup is PQXDH: each device publishes a bundle with a signed prekey and a Kyber1024
//!   prekey. The whole bundle is signed by the device's Ed25519 identity, so the libsignal
//!   keys are bound to the contact identity from the QR exchange.
//! - Every message advances the ratchet: forward secrecy and break-in recovery per message.
//! - Prekey rotation: the signed and Kyber prekeys are replaced weekly. The previous
//!   generation is kept, so a first message built on the old bundle still decrypts. Older
//!   generations are deleted.
//! - Bundles carry a creation time. A contact's bundle is accepted only if it is newer than
//!   the last one accepted, so a replayed old bundle is ignored.
//! - A session is tied to the contact's identity key. Prekey rotation does not reset it. A
//!   new identity key (for example, after reinstalling the app) starts a fresh session.
//! - Session state, prekeys, and peer records are stored encrypted in the vault.
//!
//! Not done: group sender keys, and the user-facing warning when a contact's identity key changes.

use crate::error::Error;
use crate::identity::Identity;
use crate::messenger::now_secs;
use crate::vault::Vault;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use futures::executor::block_on;
use libsignal_protocol::{
    message_decrypt, message_encrypt, process_prekey_bundle, CiphertextMessage, DeviceId, GenericSignedPreKey,
    IdentityKey, IdentityKeyPair, IdentityKeyStore, InMemIdentityKeyStore, InMemKyberPreKeyStore, InMemPreKeyStore,
    InMemSessionStore, InMemSignedPreKeyStore, KyberPreKeyId, KyberPreKeyRecord, KyberPreKeyStore, PreKeyBundle,
    PreKeySignalMessage, ProtocolAddress, PublicKey, SessionRecord, SessionStore, SignalMessage, SignedPreKeyId,
    SignedPreKeyRecord, SignedPreKeyStore, Timestamp,
};
use rand::rngs::OsRng;
use rand::TryRngCore;
use std::time::{Duration, SystemTime};

const BUNDLE_VERSION: u8 = 2;
const TYPE_PREKEY: u8 = 1;
const TYPE_SIGNAL: u8 = 2;
const DEVICE: u8 = 1;
/// Prekeys are replaced this often. The previous generation stays until the next rotation.
const ROTATE_AFTER_SECS: u64 = 7 * 86_400;
const KEY_IDENTITY: &str = "ratchet/identity";
const KEY_CURRENT: &str = "ratchet/current";
const KEY_SIGNED: &str = "ratchet/signed/";
const KEY_KYBER: &str = "ratchet/kyber/";
const KEY_SESSION: &str = "ratchet/session/";
const KEY_PEER: &str = "ratchet/peer/";

pub struct Ratchet {
    local_key: [u8; 32],
    identity: IdentityKeyPair,
    registration_id: u32,
    identity_store: InMemIdentityKeyStore,
    session_store: InMemSessionStore,
    prekey_store: InMemPreKeyStore,
    signed_store: InMemSignedPreKeyStore,
    kyber_store: InMemKyberPreKeyStore,
    current: u32,
    current_created: u64,
    signed_record: SignedPreKeyRecord,
    kyber_record: KyberPreKeyRecord,
}

fn now_time() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(now_secs())
}

fn name_of(key: &[u8; 32]) -> String {
    key.iter().map(|b| format!("{b:02x}")).collect()
}

fn address_for(signing_key: &[u8; 32]) -> ProtocolAddress {
    ProtocolAddress::new(name_of(signing_key), DeviceId::new(DEVICE).expect("device id 1 is valid"))
}

fn millis_now() -> Timestamp {
    let ms = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    Timestamp::from_epoch_millis(ms as u64)
}

fn signed_key(id: u32) -> String {
    format!("{KEY_SIGNED}{id:010}")
}

fn kyber_key(id: u32) -> String {
    format!("{KEY_KYBER}{id:010}")
}

fn generation_of(key: &str, prefix: &str) -> Result<u32, Error> {
    key[prefix.len()..].parse::<u32>().map_err(|_| Error::Storage)
}

/// Creates a new signed prekey and Kyber prekey, both signed by the identity key.
fn generate_generation(identity: &IdentityKeyPair, id: u32) -> Result<(SignedPreKeyRecord, KyberPreKeyRecord), Error> {
    let pair = libsignal_protocol::KeyPair::generate(&mut OsRng.unwrap_err());
    let signature = identity
        .private_key()
        .calculate_signature(&pair.public_key.serialize(), &mut OsRng.unwrap_err())
        .map_err(|_| Error::Storage)?
        .into_vec();
    let signed = SignedPreKeyRecord::new(SignedPreKeyId::from(id), millis_now(), &pair, &signature);
    let kyber = KyberPreKeyRecord::generate(
        libsignal_protocol::kem::KeyType::Kyber1024,
        KyberPreKeyId::from(id),
        identity.private_key(),
    )
    .map_err(|_| Error::Storage)?;
    Ok((signed, kyber))
}

/// Writes a generation to the vault. The current pointer is written last, so a crash
/// mid-rotation leaves the previous generation in place.
fn persist_generation(
    vault: &mut Vault,
    id: u32,
    signed: &SignedPreKeyRecord,
    kyber: &KyberPreKeyRecord,
    now: u64,
) -> Result<(), Error> {
    vault.kv_put(&signed_key(id), &signed.serialize().map_err(|_| Error::Storage)?)?;
    vault.kv_put(&kyber_key(id), &kyber.serialize().map_err(|_| Error::Storage)?)?;
    let mut pointer = id.to_be_bytes().to_vec();
    pointer.extend_from_slice(&now.to_be_bytes());
    vault.kv_put(KEY_CURRENT, &pointer)
}

fn load_sessions(store: &mut InMemSessionStore, vault: &Vault) -> Result<(), Error> {
    for (key, bytes) in vault.kv_scan(KEY_SESSION)? {
        let addr = ProtocolAddress::new(key[KEY_SESSION.len()..].to_string(), DeviceId::new(DEVICE).map_err(|_| Error::Storage)?);
        let record = SessionRecord::deserialize(&bytes).map_err(|_| Error::Storage)?;
        block_on(store.store_session(&addr, &record)).map_err(|_| Error::Storage)?;
    }
    Ok(())
}

/// Reloads the trusted identity key of every contact, so a changed key is noticed after a restart.
fn load_peers(store: &mut InMemIdentityKeyStore, vault: &Vault) -> Result<(), Error> {
    for (key, bytes) in vault.kv_scan(KEY_PEER)? {
        let addr = ProtocolAddress::new(key[KEY_PEER.len()..].to_string(), DeviceId::new(DEVICE).map_err(|_| Error::Storage)?);
        let identity = IdentityKey::decode(&bytes[8..]).map_err(|_| Error::Storage)?;
        block_on(store.save_identity(&addr, &identity)).map_err(|_| Error::Storage)?;
    }
    Ok(())
}

impl Ratchet {
    /// Loads this device's ratchet state from the vault, or creates it on first use.
    pub fn open(me: &Identity, vault: &mut Vault) -> Result<Self, Error> {
        let (identity, registration_id) = match vault.kv_get(KEY_IDENTITY)? {
            Some(bytes) => {
                let reg = u32::from_be_bytes(bytes[..4].try_into().map_err(|_| Error::Storage)?);
                let pair = IdentityKeyPair::try_from(&bytes[4..]).map_err(|_| Error::Storage)?;
                (pair, reg)
            }
            None => {
                let pair = IdentityKeyPair::generate(&mut OsRng.unwrap_err());
                let reg = 1 + (rand::random::<u32>() % 16_380);
                let mut bytes = reg.to_be_bytes().to_vec();
                bytes.extend_from_slice(&pair.serialize());
                vault.kv_put(KEY_IDENTITY, &bytes)?;
                (pair, reg)
            }
        };

        let mut identity_store = InMemIdentityKeyStore::new(identity, registration_id);
        let mut signed_store = InMemSignedPreKeyStore::new();
        let mut kyber_store = InMemKyberPreKeyStore::new();
        let mut session_store = InMemSessionStore::new();

        // Every generation still in the vault stays loaded, so older bundles still decrypt.
        for (key, bytes) in vault.kv_scan(KEY_SIGNED)? {
            let id = generation_of(&key, KEY_SIGNED)?;
            let rec = SignedPreKeyRecord::deserialize(&bytes).map_err(|_| Error::Storage)?;
            block_on(signed_store.save_signed_pre_key(SignedPreKeyId::from(id), &rec)).map_err(|_| Error::Storage)?;
        }
        for (key, bytes) in vault.kv_scan(KEY_KYBER)? {
            let id = generation_of(&key, KEY_KYBER)?;
            let rec = KyberPreKeyRecord::deserialize(&bytes).map_err(|_| Error::Storage)?;
            block_on(kyber_store.save_kyber_pre_key(KyberPreKeyId::from(id), &rec)).map_err(|_| Error::Storage)?;
        }
        load_sessions(&mut session_store, vault)?;
        load_peers(&mut identity_store, vault)?;

        let (current, current_created, signed_record, kyber_record) = match vault.kv_get(KEY_CURRENT)? {
            Some(pointer) => {
                let id = u32::from_be_bytes(pointer[..4].try_into().map_err(|_| Error::Storage)?);
                let created = u64::from_be_bytes(pointer[4..12].try_into().map_err(|_| Error::Storage)?);
                let signed_bytes = vault.kv_get(&signed_key(id))?.ok_or(Error::Storage)?;
                let kyber_bytes = vault.kv_get(&kyber_key(id))?.ok_or(Error::Storage)?;
                (
                    id,
                    created,
                    SignedPreKeyRecord::deserialize(&signed_bytes).map_err(|_| Error::Storage)?,
                    KyberPreKeyRecord::deserialize(&kyber_bytes).map_err(|_| Error::Storage)?,
                )
            }
            None => {
                let now = now_secs();
                let (signed, kyber) = generate_generation(&identity, 1)?;
                persist_generation(vault, 1, &signed, &kyber, now)?;
                block_on(signed_store.save_signed_pre_key(SignedPreKeyId::from(1), &signed)).map_err(|_| Error::Storage)?;
                block_on(kyber_store.save_kyber_pre_key(KyberPreKeyId::from(1), &kyber)).map_err(|_| Error::Storage)?;
                (1, now, signed, kyber)
            }
        };

        Ok(Self {
            local_key: me.public().signing.to_bytes(),
            identity,
            registration_id,
            identity_store,
            session_store,
            prekey_store: InMemPreKeyStore::new(),
            signed_store,
            kyber_store,
            current,
            current_created,
            signed_record,
            kyber_record,
        })
    }

    /// Replaces the signed and Kyber prekeys once they're a week old. The previous generation is kept
    /// for in-flight messages, and older ones are deleted. Returns `true` if a rotation happened.
    pub fn rotate(&mut self, vault: &mut Vault, now: u64) -> Result<bool, Error> {
        if now < self.current_created.saturating_add(ROTATE_AFTER_SECS) {
            return Ok(false);
        }
        let id = self.current.checked_add(1).ok_or(Error::Storage)?;
        let (signed, kyber) = generate_generation(&self.identity, id)?;
        persist_generation(vault, id, &signed, &kyber, now)?;
        block_on(self.signed_store.save_signed_pre_key(SignedPreKeyId::from(id), &signed)).map_err(|_| Error::Storage)?;
        block_on(self.kyber_store.save_kyber_pre_key(KyberPreKeyId::from(id), &kyber)).map_err(|_| Error::Storage)?;
        if let Some(old) = id.checked_sub(2).filter(|o| *o > 0) {
            vault.kv_delete(&signed_key(old))?;
            vault.kv_delete(&kyber_key(old))?;
        }
        self.current = id;
        self.current_created = now;
        self.signed_record = signed;
        self.kyber_record = kyber;
        Ok(true)
    }

    fn save_session(&self, addr: &ProtocolAddress, vault: &mut Vault) -> Result<(), Error> {
        if let Some(record) = block_on(self.session_store.load_session(addr)).map_err(|_| Error::Storage)? {
            let key = format!("{KEY_SESSION}{}", addr.name());
            vault.kv_put(&key, &record.serialize().map_err(|_| Error::Storage)?)?;
        }
        Ok(())
    }

    /// True once a session with this contact exists.
    pub fn has_session(&self, contact_signing: &[u8; 32]) -> bool {
        block_on(self.session_store.load_session(&address_for(contact_signing)))
            .ok()
            .flatten()
            .is_some()
    }

    /// This device's bundle, signed by its Ed25519 identity and stamped with `now`.
    pub fn bundle(&self, me: &Identity, now: u64) -> Result<Vec<u8>, Error> {
        let mut out = vec![BUNDLE_VERSION];
        out.extend_from_slice(&me.public().signing.to_bytes());
        out.extend_from_slice(&now.to_be_bytes());
        out.extend_from_slice(&self.registration_id.to_be_bytes());
        put_bytes(&mut out, &self.identity.identity_key().serialize());
        out.extend_from_slice(&self.current.to_be_bytes());
        put_bytes(&mut out, &self.signed_record.public_key().map_err(|_| Error::Storage)?.serialize());
        put_bytes(&mut out, &self.signed_record.signature().map_err(|_| Error::Storage)?);
        out.extend_from_slice(&self.current.to_be_bytes());
        put_bytes(&mut out, &self.kyber_record.public_key().map_err(|_| Error::Storage)?.serialize());
        put_bytes(&mut out, &self.kyber_record.signature().map_err(|_| Error::Storage)?);
        let signature = me.sign(&out);
        out.extend_from_slice(&signature.to_bytes());
        Ok(out)
    }

    /// Verifies a contact's bundle and, if needed, starts a session. Returns `true` if a session was
    /// started or replaced, and `false` if the bundle was stale or changed nothing.
    pub fn accept_bundle(&mut self, contact: &VerifyingKey, bytes: &[u8], vault: &mut Vault) -> Result<bool, Error> {
        if bytes.len() < 64 + 1 {
            return Err(Error::Malformed);
        }
        let (body, sig) = bytes.split_at(bytes.len() - 64);
        let sig: [u8; 64] = sig.try_into().map_err(|_| Error::Malformed)?;
        contact
            .verify(body, &Signature::from_bytes(&sig))
            .map_err(|_| Error::BadSignature)?;

        let mut r = Reader { b: body, pos: 0 };
        if r.u8()? != BUNDLE_VERSION {
            return Err(Error::UnsupportedVersion);
        }
        if r.take(32)? != contact.as_bytes() {
            return Err(Error::BadSignature);
        }
        let created = r.u64()?;
        let registration_id = r.u32()?;
        let identity_raw = r.bytes()?;
        let identity = IdentityKey::decode(identity_raw).map_err(|_| Error::Malformed)?;
        let signed_id = r.u32()?;
        let signed_pub = PublicKey::deserialize(r.bytes()?).map_err(|_| Error::Malformed)?;
        let signed_sig = r.bytes()?.to_vec();
        let kyber_id = r.u32()?;
        let kyber_pub = libsignal_protocol::kem::PublicKey::deserialize(r.bytes()?).map_err(|_| Error::Malformed)?;
        let kyber_sig = r.bytes()?.to_vec();
        if !r.done() {
            return Err(Error::Malformed);
        }

        let name = name_of(contact.as_bytes());
        let (last_created, known_identity) = match vault.kv_get(&format!("{KEY_PEER}{name}"))? {
            Some(record) => (
                u64::from_be_bytes(record[..8].try_into().map_err(|_| Error::Storage)?),
                Some(record[8..].to_vec()),
            ),
            None => (0, None),
        };
        if created <= last_created {
            return Ok(false);
        }

        let addr = address_for(contact.as_bytes());
        let have_session = block_on(self.session_store.load_session(&addr))
            .map_err(|_| Error::Storage)?
            .is_some();
        let identity_changed = known_identity.as_deref() != Some(identity_raw);
        if have_session && !identity_changed {
            self.save_peer(vault, &name, created, identity_raw)?;
            return Ok(false);
        }

        // Either there's no session yet, or the contact's identity key changed (for example, after a
        // reinstall). The Ed25519 signature has just authenticated the new key, so trust it.
        block_on(self.identity_store.save_identity(&addr, &identity)).map_err(|_| Error::Storage)?;
        let bundle = PreKeyBundle::new(
            registration_id,
            DeviceId::new(DEVICE).map_err(|_| Error::Malformed)?,
            None,
            SignedPreKeyId::from(signed_id),
            signed_pub,
            signed_sig,
            KyberPreKeyId::from(kyber_id),
            kyber_pub,
            kyber_sig,
            identity,
        )
        .map_err(|_| Error::Malformed)?;
        let local = address_for(&self.local_key);
        block_on(process_prekey_bundle(
            &addr,
            &local,
            &mut self.session_store,
            &mut self.identity_store,
            &bundle,
            now_time(),
            &mut OsRng.unwrap_err(),
        ))
        .map_err(|_| Error::Malformed)?;
        self.save_session(&addr, vault)?;
        self.save_peer(vault, &name, created, identity_raw)?;
        Ok(true)
    }

    fn save_peer(&self, vault: &mut Vault, name: &str, created: u64, identity: &[u8]) -> Result<(), Error> {
        let mut record = created.to_be_bytes().to_vec();
        record.extend_from_slice(identity);
        vault.kv_put(&format!("{KEY_PEER}{name}"), &record)
    }

    /// Encrypts for a contact who has a session. Returns the type byte followed by the libsignal message.
    pub fn encrypt(&mut self, contact_signing: &[u8; 32], plaintext: &[u8], vault: &mut Vault) -> Result<Vec<u8>, Error> {
        let addr = address_for(contact_signing);
        let local = address_for(&self.local_key);
        let message = block_on(message_encrypt(
            plaintext,
            &addr,
            &local,
            &mut self.session_store,
            &mut self.identity_store,
            now_time(),
            &mut OsRng.unwrap_err(),
        ))
        .map_err(|_| Error::NoSession)?;
        self.save_session(&addr, vault)?;
        let (kind, bytes) = match message {
            CiphertextMessage::PreKeySignalMessage(m) => (TYPE_PREKEY, m.serialized().to_vec()),
            CiphertextMessage::SignalMessage(m) => (TYPE_SIGNAL, m.serialized().to_vec()),
            _ => return Err(Error::Malformed),
        };
        let mut out = vec![kind];
        out.extend_from_slice(&bytes);
        Ok(out)
    }

    /// Decrypts from a contact. `Ok(None)` means the ciphertext didn't authenticate, so the caller should
    /// reject the message rather than treat it as a storage failure.
    pub fn decrypt(&mut self, contact_signing: &[u8; 32], wire: &[u8], vault: &mut Vault) -> Result<Option<Vec<u8>>, Error> {
        let Some((&kind, rest)) = wire.split_first() else {
            return Ok(None);
        };
        let message = match kind {
            TYPE_PREKEY => match PreKeySignalMessage::try_from(rest) {
                Ok(m) => CiphertextMessage::PreKeySignalMessage(m),
                Err(_) => return Ok(None),
            },
            TYPE_SIGNAL => match SignalMessage::try_from(rest) {
                Ok(m) => CiphertextMessage::SignalMessage(m),
                Err(_) => return Ok(None),
            },
            _ => return Ok(None),
        };
        let addr = address_for(contact_signing);
        let local = address_for(&self.local_key);
        let plaintext = block_on(message_decrypt(
            &message,
            &addr,
            &local,
            &mut self.session_store,
            &mut self.identity_store,
            &mut self.prekey_store,
            &self.signed_store,
            &mut self.kyber_store,
            &mut OsRng.unwrap_err(),
        ));
        match plaintext {
            Ok(p) => {
                self.save_session(&addr, vault)?;
                Ok(Some(p))
            }
            Err(_) => Ok(None),
        }
    }
}

fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    out.extend_from_slice(bytes);
}

struct Reader<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let end = self.pos.checked_add(n).ok_or(Error::Malformed)?;
        let s = self.b.get(self.pos..end).ok_or(Error::Malformed)?;
        self.pos = end;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().map_err(|_| Error::Malformed)?))
    }
    fn u64(&mut self) -> Result<u64, Error> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().map_err(|_| Error::Malformed)?))
    }
    fn bytes(&mut self) -> Result<&'a [u8], Error> {
        let len = u16::from_be_bytes(self.take(2)?.try_into().map_err(|_| Error::Malformed)?);
        self.take(usize::from(len))
    }
    fn done(&self) -> bool {
        self.pos == self.b.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn party() -> (Identity, Vault, Ratchet) {
        let id = Identity::generate();
        let mut vault = Vault::open_in_memory([4; 32]).unwrap();
        let ratchet = Ratchet::open(&id, &mut vault).unwrap();
        (id, vault, ratchet)
    }

    fn keys(id: &Identity) -> [u8; 32] {
        id.public().signing.to_bytes()
    }

    /// Both sides publish bundles and accept each other's, so each can send.
    fn paired() -> ((Identity, Vault, Ratchet), (Identity, Vault, Ratchet)) {
        let (a_id, mut a_vault, mut a) = party();
        let (b_id, mut b_vault, mut b) = party();
        let t = now_secs();
        let a_bundle = a.bundle(&a_id, t).unwrap();
        let b_bundle = b.bundle(&b_id, t).unwrap();
        assert!(a.accept_bundle(&b_id.public().signing, &b_bundle, &mut a_vault).unwrap());
        assert!(b.accept_bundle(&a_id.public().signing, &a_bundle, &mut b_vault).unwrap());
        ((a_id, a_vault, a), (b_id, b_vault, b))
    }

    #[test]
    fn two_way_conversation_round_trips() {
        let ((a_id, mut av, mut a), (b_id, mut bv, mut b)) = paired();
        let (ak, bk) = (keys(&a_id), keys(&b_id));

        let c1 = a.encrypt(&bk, b"hi bob", &mut av).unwrap();
        assert_eq!(b.decrypt(&ak, &c1, &mut bv).unwrap(), Some(b"hi bob".to_vec()));

        let c2 = b.encrypt(&ak, b"hi alice", &mut bv).unwrap();
        assert_eq!(a.decrypt(&bk, &c2, &mut av).unwrap(), Some(b"hi alice".to_vec()));
    }

    #[test]
    fn every_message_uses_fresh_keys() {
        let ((a_id, mut av, mut a), (b_id, mut bv, mut b)) = paired();
        let (ak, bk) = (keys(&a_id), keys(&b_id));
        let first = a.encrypt(&bk, b"same words", &mut av).unwrap();
        let second = a.encrypt(&bk, b"same words", &mut av).unwrap();
        assert_ne!(first, second, "the ratchet must advance, so repeats look different");
        assert_eq!(b.decrypt(&ak, &first, &mut bv).unwrap(), Some(b"same words".to_vec()));
        assert_eq!(b.decrypt(&ak, &second, &mut bv).unwrap(), Some(b"same words".to_vec()));
    }

    #[test]
    fn out_of_order_delivery_still_decrypts() {
        let ((a_id, mut av, mut a), (b_id, mut bv, mut b)) = paired();
        let (ak, bk) = (keys(&a_id), keys(&b_id));
        let c1 = a.encrypt(&bk, b"one", &mut av).unwrap();
        let c2 = a.encrypt(&bk, b"two", &mut av).unwrap();
        assert_eq!(b.decrypt(&ak, &c2, &mut bv).unwrap(), Some(b"two".to_vec()));
        assert_eq!(b.decrypt(&ak, &c1, &mut bv).unwrap(), Some(b"one".to_vec()));
    }

    #[test]
    fn tampered_ciphertext_is_rejected_not_fatal() {
        let ((a_id, mut av, mut a), (b_id, mut bv, mut b)) = paired();
        let (ak, bk) = (keys(&a_id), keys(&b_id));
        let mut c = a.encrypt(&bk, b"integrity", &mut av).unwrap();
        let last = c.len() - 1;
        c[last] ^= 1;
        assert_eq!(b.decrypt(&ak, &c, &mut bv).unwrap(), None);
    }

    #[test]
    fn encrypting_without_a_session_fails() {
        let (_, mut vault, mut ratchet) = party();
        let stranger = Identity::generate();
        assert_eq!(ratchet.encrypt(&keys(&stranger), b"hello", &mut vault), Err(Error::NoSession));
    }

    #[test]
    fn forged_or_altered_bundles_are_rejected() {
        let (_a_id, mut av, mut a) = party();
        let (b_id, _, b) = party();
        let mallory = Identity::generate();
        let bundle = b.bundle(&b_id, now_secs()).unwrap();

        assert_eq!(
            a.accept_bundle(&mallory.public().signing, &bundle, &mut av),
            Err(Error::BadSignature)
        );
        let mut altered = bundle.clone();
        altered[10] ^= 1;
        assert_eq!(
            a.accept_bundle(&b_id.public().signing, &altered, &mut av),
            Err(Error::BadSignature)
        );
    }

    #[test]
    fn replayed_or_older_bundles_are_ignored() {
        let (a_id, mut av, mut a) = party();
        let (b_id, _, b) = party();
        let old = b.bundle(&b_id, 1_000).unwrap();
        let new = b.bundle(&b_id, 2_000).unwrap();
        assert!(a.accept_bundle(&b_id.public().signing, &new, &mut av).unwrap());
        assert!(!a.accept_bundle(&b_id.public().signing, &old, &mut av).unwrap(), "old bundle replayed");
        assert!(!a.accept_bundle(&b_id.public().signing, &new, &mut av).unwrap(), "same bundle replayed");
        let _ = a_id;
    }

    #[test]
    fn same_identity_bundle_does_not_reset_a_live_session() {
        let ((a_id, mut av, mut a), (b_id, mut bv, mut b)) = paired();
        let (ak, bk) = (keys(&a_id), keys(&b_id));
        let c1 = a.encrypt(&bk, b"before", &mut av).unwrap();
        assert_eq!(b.decrypt(&ak, &c1, &mut bv).unwrap(), Some(b"before".to_vec()));

        // Bob republishes the same identity with a newer bundle, which must not wipe the session.
        let refreshed = b.bundle(&b_id, now_secs() + 100).unwrap();
        assert!(!a.accept_bundle(&b_id.public().signing, &refreshed, &mut av).unwrap());
        let c2 = a.encrypt(&bk, b"after", &mut av).unwrap();
        assert_eq!(b.decrypt(&ak, &c2, &mut bv).unwrap(), Some(b"after".to_vec()));
    }

    #[test]
    fn reinstalled_contact_gets_a_fresh_session() {
        let ((a_id, mut av, mut a), (b_id, _old_vault, _old_b)) = paired();
        let (ak, bk) = (keys(&a_id), keys(&b_id));

        // Bob reinstalls: same Ed25519 identity, brand-new ratchet state.
        let mut bv = Vault::open_in_memory([8; 32]).unwrap();
        let mut b = Ratchet::open(&b_id, &mut bv).unwrap();
        let fresh = b.bundle(&b_id, now_secs() + 100).unwrap();
        assert!(a.accept_bundle(&b_id.public().signing, &fresh, &mut av).unwrap());

        let c = a.encrypt(&bk, b"welcome back", &mut av).unwrap();
        assert_eq!(b.decrypt(&ak, &c, &mut bv).unwrap(), Some(b"welcome back".to_vec()));
    }

    #[test]
    fn first_message_survives_a_prekey_rotation() {
        let ((a_id, mut av, mut a), (b_id, mut bv, mut b)) = paired();
        let (ak, bk) = (keys(&a_id), keys(&b_id));
        // Alice's first message after pairing is a PreKey message built on Bob's old bundle.
        let in_flight = a.encrypt(&bk, b"sent before rotation", &mut av).unwrap();

        let later = now_secs() + ROTATE_AFTER_SECS + 1;
        assert!(b.rotate(&mut bv, later).unwrap());
        assert_eq!(b.decrypt(&ak, &in_flight, &mut bv).unwrap(), Some(b"sent before rotation".to_vec()));
    }

    #[test]
    fn rotation_keeps_current_and_previous_generations_only() {
        let ((_, _, _), (b_id, mut bv, mut b)) = paired();
        let now = now_secs();
        assert!(!b.rotate(&mut bv, now + 1).unwrap(), "too soon to rotate");
        assert!(b.rotate(&mut bv, now + ROTATE_AFTER_SECS + 1).unwrap());
        assert!(b.rotate(&mut bv, now + 2 * ROTATE_AFTER_SECS + 2).unwrap());
        assert!(b.rotate(&mut bv, now + 3 * ROTATE_AFTER_SECS + 3).unwrap());
        // Generation 1 is the original; three rotations make generation 4 current.
        assert!(bv.kv_get(&signed_key(1)).unwrap().is_none(), "generation 1 is deleted");
        assert!(bv.kv_get(&signed_key(2)).unwrap().is_none(), "generation 2 is deleted");
        assert!(bv.kv_get(&signed_key(3)).unwrap().is_some(), "previous generation is kept");
        assert!(bv.kv_get(&signed_key(4)).unwrap().is_some(), "current generation is kept");
        let _ = b_id;
    }

    #[test]
    fn sessions_survive_a_restart() {
        let ((a_id, mut av, mut a), (b_id, mut bv, mut b)) = paired();
        let (ak, bk) = (keys(&a_id), keys(&b_id));
        let c1 = a.encrypt(&bk, b"before restart", &mut av).unwrap();
        assert_eq!(b.decrypt(&ak, &c1, &mut bv).unwrap(), Some(b"before restart".to_vec()));
        drop(a);
        drop(b);

        let mut a = Ratchet::open(&a_id, &mut av).unwrap();
        let mut b = Ratchet::open(&b_id, &mut bv).unwrap();
        assert!(a.has_session(&bk));
        let c2 = a.encrypt(&bk, b"after restart", &mut av).unwrap();
        assert_eq!(b.decrypt(&ak, &c2, &mut bv).unwrap(), Some(b"after restart".to_vec()));
    }
}
