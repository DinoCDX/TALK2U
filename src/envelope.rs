//! Wire format (version 2):
//!
//! ```text
//! | version (1) | ephemeral X25519 pub (32) | nonce (24) | ciphertext + tag (16) |
//! ```
//!
//! The header is authenticated as AEAD associated data. Inside the ciphertext:
//!
//! ```text
//! | sender Ed25519 pub (32) | signature (64) | sent_at u64 LE (8) |
//! | expires_at u64 LE (8) | flags (1) | length u32 LE (4) | message | zero padding |
//! ```
//!
//! - `expires_at` of 0 means the sender imposes no expiry. Otherwise it is a
//!   self-destruct deadline, and receivers must honor it.
//! - The signature covers sender, ephemeral key, recipient, timing, flags, and
//!   message, so none of them can be changed without invalidating it.
//! - Version 1 is rejected outright. There is no downgrade path.

use crate::error::Error;
use crate::identity::{Identity, PublicIdentity};
/// Longest a self-destructing message may live: 365 days.
pub const MAX_DISAPPEAR_SECS: u64 = 365 * 86_400;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use rand_core::{OsRng, RngCore};
use x25519_dalek::{EphemeralSecret, PublicKey as AgreementPublic};
use zeroize::Zeroizing;

pub const VERSION: u8 = 2;
pub const MAX_MESSAGE: usize = 60 * 1024;

const BUCKET: usize = 256;
const KEY_CONTEXT: &str = "p2p-core 2026 v2 envelope key";
const SIG_CONTEXT: &[u8] = b"p2p-core 2026 v2 envelope signature";
const EPH_LEN: usize = 32;
const NONCE_LEN: usize = 24;
const HEADER_LEN: usize = 1 + EPH_LEN + NONCE_LEN;
const SENDER_LEN: usize = 32;
const SIG_LEN: usize = 64;
const INNER_HEADER: usize = SENDER_LEN + SIG_LEN + 8 + 8 + 1 + 4;
const FLAG_SILENT: u8 = 0b0000_0001;
const KNOWN_FLAGS: u8 = FLAG_SILENT;

/// Timing and delivery options, all of which are signed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SendMeta {
    pub sent_at: u64,
    /// Unix seconds, or 0 for no sender-imposed expiry.
    pub expires_at: u64,
    /// Silent delivery: the recipient's app should not notify.
    pub silent: bool,
}

impl SendMeta {
    pub fn at(sent_at: u64) -> Self {
        Self { sent_at, expires_at: 0, silent: false }
    }

    /// A message that self-destructs `secs` after sending.
    pub fn self_destruct(sent_at: u64, secs: u64) -> Self {
        Self { sent_at, expires_at: sent_at.saturating_add(secs), silent: false }
    }
}

/// A successfully opened message. `sender` is verified by signature.
#[derive(Debug)]
pub struct Opened {
    pub sender: VerifyingKey,
    pub message: Vec<u8>,
    pub meta: SendMeta,
}

fn validate_meta(meta: &SendMeta) -> Result<(), Error> {
    if meta.expires_at == 0 {
        return Ok(());
    }
    let life = meta.expires_at.checked_sub(meta.sent_at).ok_or(Error::Malformed)?;
    if life == 0 || life > MAX_DISAPPEAR_SECS {
        return Err(Error::Malformed);
    }
    Ok(())
}

pub fn seal(
    sender: &Identity,
    recipient: &PublicIdentity,
    message: &[u8],
    meta: SendMeta,
) -> Result<Vec<u8>, Error> {
    if message.len() > MAX_MESSAGE {
        return Err(Error::TooLarge);
    }
    validate_meta(&meta)?;

    let sender_pub = sender.public().signing;
    let eph_secret = EphemeralSecret::random_from_rng(OsRng);
    let eph_pub = AgreementPublic::from(&eph_secret);
    let shared = eph_secret.diffie_hellman(&recipient.agreement);
    if !shared.was_contributory() {
        return Err(Error::NonContributory);
    }

    let key = derive_key(shared.as_bytes(), eph_pub.as_bytes(), recipient.agreement.as_bytes());
    let flags = if meta.silent { FLAG_SILENT } else { 0 };
    let transcript = transcript(
        &sender_pub,
        eph_pub.as_bytes(),
        recipient.agreement.as_bytes(),
        &meta,
        flags,
        message,
    );
    let signature = sender.sign(&transcript);

    let mut inner = Vec::with_capacity(INNER_HEADER + message.len());
    inner.extend_from_slice(sender_pub.as_bytes());
    inner.extend_from_slice(&signature.to_bytes());
    inner.extend_from_slice(&meta.sent_at.to_le_bytes());
    inner.extend_from_slice(&meta.expires_at.to_le_bytes());
    inner.push(flags);
    inner.extend_from_slice(&(message.len() as u32).to_le_bytes());
    inner.extend_from_slice(message);
    inner.resize(padded_len(inner.len()), 0);

    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);

    let mut header = Vec::with_capacity(HEADER_LEN);
    header.push(VERSION);
    header.extend_from_slice(eph_pub.as_bytes());
    header.extend_from_slice(&nonce);

    let cipher = XChaCha20Poly1305::new_from_slice(&key[..]).map_err(|_| Error::Decrypt)?;
    let ciphertext = cipher
        .encrypt(XNonce::from_slice(&nonce), Payload { msg: &inner, aad: &header })
        .map_err(|_| Error::Decrypt)?;

    header.extend_from_slice(&ciphertext);
    Ok(header)
}

pub fn open(recipient: &Identity, wire: &[u8]) -> Result<Opened, Error> {
    if wire.len() < HEADER_LEN + 16 {
        return Err(Error::Malformed);
    }
    if wire[0] != VERSION {
        return Err(Error::UnsupportedVersion);
    }

    let eph_bytes: [u8; 32] = wire[1..1 + EPH_LEN].try_into().map_err(|_| Error::Malformed)?;
    let nonce = &wire[1 + EPH_LEN..HEADER_LEN];
    let eph_pub = AgreementPublic::from(eph_bytes);
    let recipient_pub = recipient.public().agreement;

    let shared = recipient.agreement_secret().diffie_hellman(&eph_pub);
    if !shared.was_contributory() {
        return Err(Error::NonContributory);
    }
    let key = derive_key(shared.as_bytes(), &eph_bytes, recipient_pub.as_bytes());

    let cipher = XChaCha20Poly1305::new_from_slice(&key[..]).map_err(|_| Error::Decrypt)?;
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                XNonce::from_slice(nonce),
                Payload { msg: &wire[HEADER_LEN..], aad: &wire[..HEADER_LEN] },
            )
            .map_err(|_| Error::Decrypt)?,
    );

    let p: &[u8] = &plaintext;
    if p.len() < INNER_HEADER {
        return Err(Error::Malformed);
    }
    let sender_bytes: [u8; 32] = p[..SENDER_LEN].try_into().map_err(|_| Error::Malformed)?;
    let sig_bytes: [u8; 64] = p[SENDER_LEN..SENDER_LEN + SIG_LEN]
        .try_into()
        .map_err(|_| Error::Malformed)?;
    let sent_at = read_u64(p, 96)?;
    let expires_at = read_u64(p, 104)?;
    let flags = p[112];
    if flags & !KNOWN_FLAGS != 0 {
        return Err(Error::Malformed);
    }
    let len = u32::from_le_bytes(p[113..117].try_into().map_err(|_| Error::Malformed)?) as usize;
    if len > MAX_MESSAGE || INNER_HEADER + len > p.len() {
        return Err(Error::Malformed);
    }
    let message = &p[INNER_HEADER..INNER_HEADER + len];

    let meta = SendMeta { sent_at, expires_at, silent: flags & FLAG_SILENT != 0 };
    validate_meta(&meta)?;

    let sender = VerifyingKey::from_bytes(&sender_bytes).map_err(|_| Error::Malformed)?;
    let signature = Signature::from_bytes(&sig_bytes);
    let transcript = transcript(&sender, eph_pub.as_bytes(), recipient_pub.as_bytes(), &meta, flags, message);
    sender
        .verify(&transcript, &signature)
        .map_err(|_| Error::BadSignature)?;

    Ok(Opened { sender, message: message.to_vec(), meta })
}

fn read_u64(p: &[u8], at: usize) -> Result<u64, Error> {
    let bytes: [u8; 8] = p
        .get(at..at + 8)
        .ok_or(Error::Malformed)?
        .try_into()
        .map_err(|_| Error::Malformed)?;
    Ok(u64::from_le_bytes(bytes))
}

fn derive_key(shared: &[u8; 32], eph: &[u8; 32], recipient: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut material = Vec::with_capacity(96);
    material.extend_from_slice(shared);
    material.extend_from_slice(eph);
    material.extend_from_slice(recipient);
    Zeroizing::new(blake3::derive_key(KEY_CONTEXT, &material))
}

fn transcript(
    sender: &VerifyingKey,
    eph: &[u8; 32],
    recipient: &[u8; 32],
    meta: &SendMeta,
    flags: u8,
    message: &[u8],
) -> Vec<u8> {
    let mut t = Vec::with_capacity(SIG_CONTEXT.len() + 1 + 96 + 17 + 8 + message.len());
    t.extend_from_slice(SIG_CONTEXT);
    t.push(VERSION);
    t.extend_from_slice(sender.as_bytes());
    t.extend_from_slice(eph);
    t.extend_from_slice(recipient);
    t.extend_from_slice(&meta.sent_at.to_le_bytes());
    t.extend_from_slice(&meta.expires_at.to_le_bytes());
    t.push(flags);
    t.extend_from_slice(&(message.len() as u64).to_le_bytes());
    t.extend_from_slice(message);
    t
}

fn padded_len(n: usize) -> usize {
    n.div_ceil(BUCKET).max(1) * BUCKET
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: u64 = 1_800_000_000;

    fn pair() -> (Identity, Identity) {
        (Identity::generate(), Identity::generate())
    }

    fn meta() -> SendMeta {
        SendMeta::at(T0)
    }

    #[test]
    fn roundtrip() {
        let (alice, bob) = pair();
        let wire = seal(&alice, &bob.public(), b"hello bob", meta()).unwrap();
        let opened = open(&bob, &wire).unwrap();
        assert_eq!(opened.message, b"hello bob");
        assert_eq!(opened.sender, alice.public().signing);
        assert_eq!(opened.meta, meta());
    }

    #[test]
    fn silent_and_self_destruct_roundtrip() {
        let (alice, bob) = pair();
        let m = SendMeta { sent_at: T0, expires_at: T0 + 60, silent: true };
        let wire = seal(&alice, &bob.public(), b"x", m).unwrap();
        assert_eq!(open(&bob, &wire).unwrap().meta, m);
    }

    #[test]
    fn invalid_meta_rejected_on_seal() {
        let (alice, bob) = pair();
        let equal = SendMeta { sent_at: T0, expires_at: T0, silent: false };
        let backwards = SendMeta { sent_at: T0, expires_at: T0 - 1, silent: false };
        let too_long = SendMeta { sent_at: T0, expires_at: T0 + MAX_DISAPPEAR_SECS + 1, silent: false };
        for m in [equal, backwards, too_long] {
            assert_eq!(seal(&alice, &bob.public(), b"x", m), Err(Error::Malformed));
        }
    }

    #[test]
    fn disappearing_messages_are_capped_at_365_days() {
        let (alice, bob) = pair();
        let at_cap = SendMeta { sent_at: T0, expires_at: T0 + MAX_DISAPPEAR_SECS, silent: false };
        assert!(seal(&alice, &bob.public(), b"x", at_cap).is_ok());
        let over = SendMeta { sent_at: T0, expires_at: T0 + MAX_DISAPPEAR_SECS + 1, silent: false };
        assert_eq!(seal(&alice, &bob.public(), b"x", over), Err(Error::Malformed));
    }

    #[test]
    fn empty_message_roundtrips() {
        let (alice, bob) = pair();
        let wire = seal(&alice, &bob.public(), b"", meta()).unwrap();
        assert_eq!(open(&bob, &wire).unwrap().message, b"");
    }

    #[test]
    fn wrong_recipient_cannot_open() {
        let (alice, bob) = pair();
        let mallory = Identity::generate();
        let wire = seal(&alice, &bob.public(), b"secret", meta()).unwrap();
        assert_eq!(open(&mallory, &wire).unwrap_err(), Error::Decrypt);
    }

    #[test]
    fn any_tampered_byte_is_rejected() {
        let (alice, bob) = pair();
        let wire = seal(&alice, &bob.public(), b"integrity matters", meta()).unwrap();
        for i in 0..wire.len() {
            let mut bad = wire.clone();
            bad[i] ^= 0x01;
            assert!(open(&bob, &bad).is_err(), "byte {i} tamper accepted");
        }
    }

    #[test]
    fn version_1_is_rejected_as_downgrade() {
        let (alice, bob) = pair();
        let mut wire = seal(&alice, &bob.public(), b"x", meta()).unwrap();
        wire[0] = 1;
        assert_eq!(open(&bob, &wire).unwrap_err(), Error::UnsupportedVersion);
    }

    #[test]
    fn unknown_version_rejected() {
        let (alice, bob) = pair();
        let mut wire = seal(&alice, &bob.public(), b"x", meta()).unwrap();
        wire[0] = 99;
        assert_eq!(open(&bob, &wire).unwrap_err(), Error::UnsupportedVersion);
    }

    #[test]
    fn truncated_input_rejected() {
        let (_, bob) = pair();
        assert_eq!(open(&bob, &[VERSION; 10]).unwrap_err(), Error::Malformed);
    }

    #[test]
    fn short_messages_share_a_length_bucket() {
        let (alice, bob) = pair();
        let a = seal(&alice, &bob.public(), b"hi", meta()).unwrap();
        let b = seal(&alice, &bob.public(), b"a somewhat longer message", meta()).unwrap();
        assert_eq!(a.len(), b.len());
    }

    #[test]
    fn oversize_message_rejected() {
        let (alice, bob) = pair();
        let big = vec![0u8; MAX_MESSAGE + 1];
        assert_eq!(seal(&alice, &bob.public(), &big, meta()).unwrap_err(), Error::TooLarge);
    }

    #[test]
    fn same_message_seals_differently_each_time() {
        let (alice, bob) = pair();
        let a = seal(&alice, &bob.public(), b"repeat", meta()).unwrap();
        let b = seal(&alice, &bob.public(), b"repeat", meta()).unwrap();
        assert_ne!(a, b);
    }
}
