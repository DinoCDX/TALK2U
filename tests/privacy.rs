//! Privacy: an invite can route entirely through the relay, so it reveals no direct address.
//! Contacts without a known address still message each other through the relay.

use p2p_core::invite::Invite;
use p2p_core::messenger::now_secs;
use p2p_core::{Body, Error, Identity, Messenger, PublicIdentity, RelayServer, SendOptions, Vault};

fn messenger(me: Identity, contacts: Vec<PublicIdentity>) -> Messenger {
    Messenger::new(me, Vault::open_in_memory([9; 32]).unwrap(), contacts).unwrap()
}

fn text(s: &str) -> Body {
    Body::Text { reply_to: None, text: s.into() }
}

#[test]
fn a_relay_only_invite_reveals_no_direct_address() {
    let relay = RelayServer::bind("127.0.0.1:0").unwrap();
    let relay_addr = relay.local_addr().to_string();
    let mut bob = messenger(Identity::generate(), vec![]);
    let invite = bob.create_invite(None, Some((relay.public_key(), &relay_addr)), now_secs()).unwrap();

    let parsed = Invite::decode(&invite).unwrap();
    assert!(parsed.address.is_empty(), "no direct address in the invite");
    assert!(parsed.relay.is_some(), "the relay is in the invite");
}

#[test]
fn an_invite_needs_somewhere_to_reach_you() {
    let mut bob = messenger(Identity::generate(), vec![]);
    assert_eq!(bob.create_invite(None, None, now_secs()), Err(Error::Unreachable));
}

#[test]
fn contacts_without_addresses_message_through_the_relay() {
    let relay = RelayServer::bind("127.0.0.1:0").unwrap();
    let (relay_key, relay_addr) = (relay.public_key(), relay.local_addr().to_string());
    let (bob_id, alice_id) = (Identity::generate(), Identity::generate());
    let (bob_pub, alice_pub) = (bob_id.public(), alice_id.public());

    let mut bob = messenger(bob_id, vec![]);
    bob.set_relay(relay_key, &relay_addr);
    let mut alice = messenger(alice_id, vec![]);
    alice.set_relay(relay_key, &relay_addr);
    let t = now_secs();
    let invite = bob.create_invite(None, Some((relay_key, &relay_addr)), t).unwrap();

    // Alice accepts. The greeting has no address, so it goes via the relay.
    alice.accept_invite(&invite, None, t).unwrap();
    assert_eq!(alice.flush(t).unwrap().relayed, 1);
    assert_eq!(bob.poll_relay(t).unwrap(), 1);
    assert!(bob.contacts().contains(&alice_pub));
    assert!(bob.address_of(&alice_pub).unwrap().is_none(), "Bob never learns Alice's address");

    // Bob's bundle comes back the same way.
    bob.flush(t).unwrap();
    alice.poll_relay(t).unwrap();

    let to_bob = alice.address_of(&bob_pub).unwrap().unwrap_or_default();
    let id = alice.send(&bob_pub, &to_bob, &text("via relay only"), SendOptions::default(), t).unwrap();
    assert_eq!(alice.flush(t).unwrap().relayed, 1);
    assert_eq!(bob.poll_relay(t).unwrap(), 1);
    assert_eq!(bob.fetch(id, t).unwrap(), Some(text("via relay only")));
}

#[test]
fn sharing_an_address_is_opt_in() {
    let relay = RelayServer::bind("127.0.0.1:0").unwrap();
    let (relay_key, relay_addr) = (relay.public_key(), relay.local_addr().to_string());
    let (bob_id, alice_id) = (Identity::generate(), Identity::generate());
    let alice_pub = alice_id.public();

    let mut bob = messenger(bob_id, vec![]);
    bob.set_relay(relay_key, &relay_addr);
    let mut alice = messenger(alice_id, vec![]);
    alice.set_relay(relay_key, &relay_addr);
    let t = now_secs();
    let invite = bob.create_invite(None, Some((relay_key, &relay_addr)), t).unwrap();

    alice.accept_invite(&invite, Some("192.0.2.9:7777"), t).unwrap();
    alice.flush(t).unwrap();
    bob.poll_relay(t).unwrap();
    assert_eq!(bob.address_of(&alice_pub).unwrap().as_deref(), Some("192.0.2.9:7777"));
}

#[test]
fn a_contact_with_no_route_is_reported_not_queued() {
    let bob_id = Identity::generate();
    let bob_pub = bob_id.public();
    let mut alice = messenger(Identity::generate(), vec![bob_pub.clone()]);
    let result = alice.send(&bob_pub, "", &text("nowhere"), SendOptions::default(), now_secs());
    assert_eq!(result, Err(Error::Unreachable));
    assert_eq!(alice.pending().unwrap(), 0);
}
