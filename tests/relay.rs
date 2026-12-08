//! Store-and-forward through a relay, over loopback.

use p2p_core::messenger::now_secs;
use p2p_core::{relay, Body, Identity, Messenger, PublicIdentity, RelayServer, SendOptions, Vault};

fn messenger(me: Identity, contacts: Vec<PublicIdentity>) -> Messenger {
    Messenger::new(me, Vault::open_in_memory([5; 32]).unwrap(), contacts).unwrap()
}

fn text(s: &str) -> Body {
    Body::Text { reply_to: None, text: s.into() }
}

/// Both sides publish key bundles through the relay and collect each other's, so they can message.
fn exchange_bundles(alice: &mut Messenger, bob: &mut Messenger, alice_pub: &PublicIdentity, bob_pub: &PublicIdentity, t: u64) {
    alice.publish_bundle(bob_pub, "127.0.0.1:1", t).unwrap();
    bob.publish_bundle(alice_pub, "127.0.0.1:1", t).unwrap();
    alice.flush(t).unwrap();
    bob.flush(t).unwrap();
    alice.poll_relay(t).unwrap();
    bob.poll_relay(t).unwrap();
}

#[test]
fn offline_recipient_gets_message_via_relay() {
    let server = RelayServer::bind("127.0.0.1:0").unwrap();
    let relay_addr = server.local_addr().to_string();
    let relay_pub = server.public_key();

    let (a, b) = (Identity::generate(), Identity::generate());
    let (ap, bp) = (a.public(), b.public());
    let mut alice = messenger(a, vec![bp.clone()]);
    let mut bob = messenger(b, vec![ap.clone()]);
    alice.set_relay(relay_pub, &relay_addr);
    bob.set_relay(relay_pub, &relay_addr);
    let t = now_secs();
    exchange_bundles(&mut alice, &mut bob, &ap, &bp, t);

    // Bob is offline. Nothing listens on port 1, so direct delivery fails.
    let id = alice.send(&bp, "127.0.0.1:1", &text("left for you"), SendOptions::default(), t).unwrap();
    let report = alice.flush(t).unwrap();
    assert_eq!(report.relayed, 1);
    assert_eq!(report.delivered, 0);
    assert_eq!(alice.pending().unwrap(), 0);

    assert_eq!(bob.poll_relay(t).unwrap(), 1);
    assert_eq!(bob.fetch(id, t).unwrap(), Some(text("left for you")));
    // The relay has dropped the envelope after the ACK, so a second poll finds nothing.
    assert_eq!(bob.poll_relay(t).unwrap(), 0);
}

#[test]
fn large_message_survives_the_relay_part_by_part() {
    let server = RelayServer::bind("127.0.0.1:0").unwrap();
    let relay_addr = server.local_addr().to_string();
    let relay_pub = server.public_key();

    let (a, b) = (Identity::generate(), Identity::generate());
    let (ap, bp) = (a.public(), b.public());
    let mut alice = messenger(a, vec![bp.clone()]);
    let mut bob = messenger(b, vec![ap.clone()]);
    alice.set_relay(relay_pub, &relay_addr);
    bob.set_relay(relay_pub, &relay_addr);
    let t = now_secs();
    exchange_bundles(&mut alice, &mut bob, &ap, &bp, t);

    let big = format!("{}end", "z".repeat(200_000));
    let id = alice.send(&bp, "127.0.0.1:1", &text(&big), SendOptions::default(), t).unwrap();
    let parts = alice.pending().unwrap();
    assert!(parts > 1);

    assert_eq!(alice.flush(t).unwrap().relayed, parts);
    assert_eq!(bob.poll_relay(t).unwrap(), parts);
    assert_eq!(bob.fetch(id, t).unwrap(), Some(text(&big)));
}

#[test]
fn stranger_cannot_read_another_inbox() {
    let server = RelayServer::bind("127.0.0.1:0").unwrap();
    let relay_addr = server.local_addr().to_string();
    let relay_pub = server.public_key();

    let (a, b) = (Identity::generate(), Identity::generate());
    let (ap, bp) = (a.public(), b.public());
    let mut alice = messenger(a, vec![bp.clone()]);
    let mut bob = messenger(b, vec![ap.clone()]);
    alice.set_relay(relay_pub, &relay_addr);
    bob.set_relay(relay_pub, &relay_addr);
    let t = now_secs();
    exchange_bundles(&mut alice, &mut bob, &ap, &bp, t);
    alice.send(&bp, "127.0.0.1:1", &text("for bob only"), SendOptions::default(), t).unwrap();
    alice.flush(t).unwrap();

    // A third party fetching with its own key sees only its own (empty) inbox.
    let mallory = Identity::generate();
    assert!(relay::fetch(&mallory, &relay_pub, &relay_addr).unwrap().is_empty());

    // Bob's inbox is untouched and still delivers.
    assert_eq!(bob.poll_relay(t).unwrap(), 1);
}

#[test]
fn relay_put_is_refused_by_unpinned_key() {
    // A client that pins the wrong relay key cannot complete the handshake.
    let server = RelayServer::bind("127.0.0.1:0").unwrap();
    let wrong_key = [7u8; 32];
    let b = Identity::generate();
    let result = relay::put(&wrong_key, &server.local_addr().to_string(), &b.public().signing.to_bytes(), b"x");
    assert!(result.is_err());
}

#[test]
fn persistent_relay_keeps_its_key_and_queue_across_restart() {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!("p2p-relay-{}-{nanos}.db", std::process::id()));
    let recipient = Identity::generate();
    let envelope = b"opaque ciphertext for the recipient".to_vec();

    let key = {
        let server = RelayServer::bind_persistent("127.0.0.1:0", &path).unwrap();
        let key = server.public_key();
        relay::put(&key, &server.local_addr().to_string(), &recipient.public().signing.to_bytes(), &envelope).unwrap();
        key
    };

    let restarted = RelayServer::bind_persistent("127.0.0.1:0", &path).unwrap();
    assert_eq!(restarted.public_key(), key, "clients pinning the key must keep working");
    let items = relay::fetch(&recipient, &key, &restarted.local_addr().to_string()).unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].1, envelope);

    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
    }
}
