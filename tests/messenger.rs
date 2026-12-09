//! End-to-end messenger tests over loopback: outbox, inbox, edits, deletes,
//! retries, scheduled sends, self-destruct, and multi-part messages.

use p2p_core::messenger::{now_secs, CHUNK_BYTES, MAX_AGE_SECS, MAX_PARTS};
use p2p_core::{
    seal, serve, Body, Error, Identity, IngestOutcome, Listener, Messenger, PublicIdentity, Received,
    SendMeta, SendOptions, Shared, Vault, MAX_TEXT_BYTES,
};
use std::sync::{Arc, Mutex};

fn peer(me: Identity, contacts: Vec<PublicIdentity>) -> Shared {
    let vault = Vault::open_in_memory([9; 32]).unwrap();
    Arc::new(Mutex::new(Messenger::new(me, vault, contacts).unwrap()))
}

fn text(s: &str) -> Body {
    Body::Text { reply_to: None, text: s.into() }
}

struct Pair {
    alice: Shared,
    bob: Shared,
    alice_pub: PublicIdentity,
    bob_pub: PublicIdentity,
    addr: String,
    _listener: Listener,
    _alice_listener: Listener,
}

/// Two contacts with live listeners. They have exchanged key bundles, so they can message.
fn pair() -> Pair {
    let a = Identity::generate();
    let b = Identity::generate();
    let (ap, bp) = (a.public(), b.public());
    let alice = peer(a, vec![bp.clone()]);
    let bob = peer(b, vec![ap.clone()]);
    let listener = serve("127.0.0.1:0", bob.clone()).unwrap();
    let addr = listener.local_addr().to_string();
    let alice_listener = serve("127.0.0.1:0", alice.clone()).unwrap();
    let alice_addr = alice_listener.local_addr().to_string();

    let t = now_secs();
    alice.lock().unwrap().publish_bundle(&bp, &addr, t).unwrap();
    bob.lock().unwrap().publish_bundle(&ap, &alice_addr, t).unwrap();
    alice.lock().unwrap().flush(t).unwrap();
    bob.lock().unwrap().flush(t).unwrap();
    Pair { alice, bob, alice_pub: ap, bob_pub: bp, addr, _listener: listener, _alice_listener: alice_listener }
}

#[test]
fn text_is_queued_delivered_acked_and_stored_on_recipient() {
    let p = pair();
    let t = now_secs();
    let id = p.alice.lock().unwrap().send(&p.bob_pub, &p.addr, &text("hi bob"), SendOptions::default(), t).unwrap();
    assert_eq!(p.alice.lock().unwrap().pending().unwrap(), 1);

    let report = p.alice.lock().unwrap().flush(t).unwrap();
    assert_eq!(report.delivered, 1);
    assert_eq!(p.alice.lock().unwrap().pending().unwrap(), 0);

    // The ACK only follows a durable store, so Bob has the message once flush returns.
    assert_eq!(p.bob.lock().unwrap().fetch(id, t).unwrap(), Some(text("hi bob")));
}

#[test]
fn edit_from_original_sender_updates_recipient_copy() {
    let p = pair();
    let t = now_secs();
    let id = p.alice.lock().unwrap().send(&p.bob_pub, &p.addr, &text("typo"), SendOptions::default(), t).unwrap();
    p.alice.lock().unwrap().flush(t).unwrap();

    let edit = Body::Edit { target: id, text: "fixed".into() };
    p.alice.lock().unwrap().send(&p.bob_pub, &p.addr, &edit, SendOptions::default(), t).unwrap();
    p.alice.lock().unwrap().flush(t).unwrap();

    assert_eq!(p.bob.lock().unwrap().fetch(id, t).unwrap(), Some(text("fixed")));
}

#[test]
fn delete_for_everyone_removes_recipient_copy() {
    let p = pair();
    let t = now_secs();
    let id = p.alice.lock().unwrap().send(&p.bob_pub, &p.addr, &text("oops"), SendOptions::default(), t).unwrap();
    p.alice.lock().unwrap().flush(t).unwrap();

    let del = Body::Delete { target: id };
    p.alice.lock().unwrap().send(&p.bob_pub, &p.addr, &del, SendOptions::default(), t).unwrap();
    p.alice.lock().unwrap().flush(t).unwrap();

    assert_eq!(p.bob.lock().unwrap().fetch(id, t).unwrap(), None);
    assert_eq!(p.alice.lock().unwrap().fetch(id, t).unwrap(), None);
}

#[test]
fn recipient_cannot_edit_senders_message() {
    let p = pair();
    let t = now_secs();
    let id = p.alice.lock().unwrap().send(&p.bob_pub, &p.addr, &text("alice's"), SendOptions::default(), t).unwrap();
    p.alice.lock().unwrap().flush(t).unwrap();

    // Bob's attempt to edit Alice's message is refused locally.
    let forged = Body::Edit { target: id, text: "forged".into() };
    let result = p.bob.lock().unwrap().send(&p.alice_pub, &p.addr, &forged, SendOptions::default(), t);
    assert_eq!(result, Err(Error::NotAuthorized));
    assert_eq!(p.bob.lock().unwrap().fetch(id, t).unwrap(), Some(text("alice's")));
}

#[test]
fn non_contact_cannot_be_messaged() {
    let p = pair();
    let stranger = Identity::generate().public();
    let t = now_secs();
    let result = p.alice.lock().unwrap().send(&stranger, &p.addr, &text("hi"), SendOptions::default(), t);
    assert_eq!(result, Err(Error::NotAuthorized));
}

#[test]
fn stranger_without_a_session_cannot_send() {
    let p = pair();
    let mallory = peer(Identity::generate(), vec![p.bob_pub.clone()]);
    let t = now_secs();
    // No bundle exchange, so the ratchet has no session and nothing can be queued.
    let result = mallory.lock().unwrap().send(&p.bob_pub, &p.addr, &text("spam"), SendOptions::default(), t);
    assert_eq!(result, Err(Error::NoSession));
    assert_eq!(mallory.lock().unwrap().pending().unwrap(), 0);
}

#[test]
fn failed_delivery_backs_off_and_is_abandoned_after_max_age() {
    let p = pair();
    let t = now_secs();
    // Nothing listens on port 1, so every attempt fails.
    p.alice.lock().unwrap().send(&p.bob_pub, "127.0.0.1:1", &text("lost"), SendOptions::default(), t).unwrap();

    let first = p.alice.lock().unwrap().flush(t).unwrap();
    assert_eq!(first.retrying, 1);
    // Not due again right away, because of backoff.
    assert_eq!(p.alice.lock().unwrap().flush(t).unwrap(), Default::default());

    let late = p.alice.lock().unwrap().flush(t + MAX_AGE_SECS).unwrap();
    assert_eq!(late.abandoned, 1);
    assert_eq!(p.alice.lock().unwrap().pending().unwrap(), 0);
}

#[test]
fn scheduled_send_waits_until_due_then_delivers() {
    let p = pair();
    let t = now_secs();
    let id = p
        .alice
        .lock()
        .unwrap()
        .schedule(&p.bob_pub, &p.addr, &text("later"), SendOptions::default(), t + 100)
        .unwrap();

    assert_eq!(p.alice.lock().unwrap().release_scheduled(t).unwrap().sent, 0);
    assert_eq!(p.alice.lock().unwrap().release_scheduled(t + 100).unwrap().sent, 1);
    p.alice.lock().unwrap().flush(t + 100).unwrap();
    assert_eq!(p.bob.lock().unwrap().fetch(id, t + 100).unwrap(), Some(text("later")));
}

#[test]
fn self_destruct_expires_on_recipient() {
    let p = pair();
    let t = now_secs();
    let opts = SendOptions { silent: true, self_destruct_secs: Some(60), ..Default::default() };
    let id = p.alice.lock().unwrap().send(&p.bob_pub, &p.addr, &text("burns"), opts, t).unwrap();
    p.alice.lock().unwrap().flush(t).unwrap();

    assert!(p.bob.lock().unwrap().fetch(id, t + 5).unwrap().is_some());
    assert!(p.bob.lock().unwrap().fetch(id, t + 61).unwrap().is_none());
}

#[test]
fn large_message_is_split_delivered_and_reassembled() {
    let p = pair();
    let t = now_secs();
    let big = format!("{}end", "x".repeat(300_000));
    let id = p.alice.lock().unwrap().send(&p.bob_pub, &p.addr, &text(&big), SendOptions::default(), t).unwrap();
    let queued = p.alice.lock().unwrap().pending().unwrap();
    assert!(queued > 1, "300 KB should split into several envelopes, got {queued}");

    let report = p.alice.lock().unwrap().flush(t).unwrap();
    assert_eq!(report.delivered, queued);
    assert_eq!(p.alice.lock().unwrap().pending().unwrap(), 0);
    assert_eq!(p.bob.lock().unwrap().fetch(id, t).unwrap(), Some(text(&big)));
}

#[test]
fn edit_and_delete_apply_to_large_messages() {
    let p = pair();
    let t = now_secs();
    let big = "y".repeat(150_000);
    let id = p.alice.lock().unwrap().send(&p.bob_pub, &p.addr, &text(&big), SendOptions::default(), t).unwrap();
    p.alice.lock().unwrap().flush(t).unwrap();

    let edit = Body::Edit { target: id, text: "short now".into() };
    p.alice.lock().unwrap().send(&p.bob_pub, &p.addr, &edit, SendOptions::default(), t).unwrap();
    p.alice.lock().unwrap().flush(t).unwrap();
    assert_eq!(p.bob.lock().unwrap().fetch(id, t).unwrap(), Some(text("short now")));

    let del = Body::Delete { target: id };
    p.alice.lock().unwrap().send(&p.bob_pub, &p.addr, &del, SendOptions::default(), t).unwrap();
    p.alice.lock().unwrap().flush(t).unwrap();
    assert_eq!(p.bob.lock().unwrap().fetch(id, t).unwrap(), None);
}

#[test]
fn text_limit_is_exact_and_oversize_is_not_queued() {
    let p = pair();
    let t = now_secs();
    let at_limit = "a".repeat(MAX_TEXT_BYTES);
    let over = "a".repeat(MAX_TEXT_BYTES + 1);
    // The ratchet adds a small fixed overhead, so the part count can be one more than the bare text needs.
    let min_parts = (MAX_TEXT_BYTES + 2).div_ceil(CHUNK_BYTES);

    assert!(p.alice.lock().unwrap().send(&p.bob_pub, &p.addr, &text(&at_limit), SendOptions::default(), t).is_ok());
    let queued = p.alice.lock().unwrap().pending().unwrap();
    assert!((min_parts..=min_parts + 1).contains(&queued), "queued {queued}, expected about {min_parts}");

    let rejected = p.alice.lock().unwrap().send(&p.bob_pub, &p.addr, &text(&over), SendOptions::default(), t);
    assert_eq!(rejected, Err(Error::TooLarge));
    assert_eq!(p.alice.lock().unwrap().pending().unwrap(), queued);
}

#[test]
fn reply_references_share_the_text_limit() {
    let p = pair();
    let t = now_secs();
    let body = |s: &str| Body::Text { reply_to: Some([7u8; 16]), text: s.into() };
    assert!(p.alice.lock().unwrap().send(&p.bob_pub, &p.addr, &body(&"a".repeat(MAX_TEXT_BYTES)), SendOptions::default(), t).is_ok());
    assert_eq!(
        p.alice.lock().unwrap().send(&p.bob_pub, &p.addr, &body(&"a".repeat(MAX_TEXT_BYTES + 1)), SendOptions::default(), t),
        Err(Error::TooLarge)
    );
}

#[test]
fn malformed_part_headers_are_rejected_before_storage() {
    let a = Identity::generate();
    let b = Identity::generate();
    let (ap, bp) = (a.public(), b.public());
    let bob = peer(b, vec![ap.clone()]);
    let t = now_secs();
    let sender_agreement = *ap.agreement.as_bytes();

    // Zero parts, and a count above the maximum.
    for count in [0u16, u16::MAX] {
        let mut payload = vec![7u8; 16];
        payload.extend_from_slice(&0u16.to_le_bytes());
        payload.extend_from_slice(&count.to_le_bytes());
        payload.extend_from_slice(b"junk");
        let wire = seal(&a, &bp, &payload, SendMeta::at(t)).unwrap();
        let outcome = bob.lock().unwrap().ingest(&Received { peer: sender_agreement, wire }, t).unwrap();
        assert_eq!(outcome, IngestOutcome::Rejected);
    }
    assert!(MAX_PARTS < usize::from(u16::MAX));
}

#[test]
fn disappear_on_lock_removes_flagged_messages_when_the_screen_locks() {
    let p = pair();
    let t = now_secs();
    let stays = p.alice.lock().unwrap().send(&p.bob_pub, &p.addr, &text("stays"), SendOptions::default(), t).unwrap();
    let vanishes = p
        .alice
        .lock()
        .unwrap()
        .send(&p.bob_pub, &p.addr, &text("gone at lock"), SendOptions { expire_on_lock: true, ..Default::default() }, t)
        .unwrap();
    p.alice.lock().unwrap().flush(t).unwrap();
    assert_eq!(p.bob.lock().unwrap().fetch(vanishes, t).unwrap(), Some(text("gone at lock")));

    assert_eq!(p.bob.lock().unwrap().on_screen_lock().unwrap(), 1);
    assert_eq!(p.bob.lock().unwrap().fetch(vanishes, t).unwrap(), None);
    assert_eq!(p.bob.lock().unwrap().fetch(stays, t).unwrap(), Some(text("stays")));
}

#[test]
fn disappearing_messages_are_capped_at_365_days() {
    let p = pair();
    let t = now_secs();
    let at_cap = SendOptions { self_destruct_secs: Some(365 * 86_400), ..Default::default() };
    let over = SendOptions { self_destruct_secs: Some(365 * 86_400 + 1), ..Default::default() };
    assert!(p.alice.lock().unwrap().send(&p.bob_pub, &p.addr, &text("a year"), at_cap, t).is_ok());
    assert_eq!(
        p.alice.lock().unwrap().send(&p.bob_pub, &p.addr, &text("too long"), over, t),
        Err(Error::PolicyOutOfRange)
    );
}

#[test]
fn recent_inbox_lists_received_messages_until_they_disappear() {
    let p = pair();
    let t = now_secs();
    let kept = p.alice.lock().unwrap().send(&p.bob_pub, &p.addr, &text("kept"), SendOptions::default(), t).unwrap();
    let flashed = p
        .alice
        .lock()
        .unwrap()
        .send(&p.bob_pub, &p.addr, &text("flash"), SendOptions { expire_on_lock: true, ..Default::default() }, t)
        .unwrap();
    p.alice.lock().unwrap().flush(t).unwrap();

    let inbox = p.bob.lock().unwrap().recent_inbox(t, 10).unwrap();
    assert_eq!(inbox, vec![flashed, kept]);
    p.bob.lock().unwrap().on_screen_lock().unwrap();
    assert_eq!(p.bob.lock().unwrap().recent_inbox(t, 10).unwrap(), vec![kept]);
}

/// Rebuilds an identity from its secret, so the test can open the same device twice.
fn same_identity(id: &Identity) -> Identity {
    let secret = id.secret_bytes();
    let signing: [u8; 32] = secret[..32].try_into().unwrap();
    let agreement: [u8; 32] = secret[32..].try_into().unwrap();
    Identity::from_secret_bytes(signing, agreement)
}

#[test]
fn contacts_survive_a_restart() {
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    let path = std::env::temp_dir().join(format!("p2p-contacts-{}-{nanos}.db", std::process::id()));
    let me = Identity::generate();
    let bob = Identity::generate().public();
    {
        let vault = Vault::open(&path, [6; 32]).unwrap();
        let m = Messenger::new(same_identity(&me), vault, vec![bob.clone()]).unwrap();
        assert_eq!(m.contacts(), std::slice::from_ref(&bob));
    }
    // Reopen with no contact list. The vault should restore it.
    let vault = Vault::open(&path, [6; 32]).unwrap();
    let reopened = Messenger::new(same_identity(&me), vault, vec![]).unwrap();
    assert_eq!(reopened.contacts(), &[bob]);
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
    }
}
