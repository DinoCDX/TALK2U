//! Automatic contact setup: scanning an invite adds both sides, with no typed keys or addresses.

use p2p_core::invite::{qr_modules, qr_svg, Invite, INVITE_TTL_SECS};
use p2p_core::messenger::now_secs;
use p2p_core::{serve, Body, Error, Identity, Messenger, SendOptions, Shared, Vault};
use std::sync::{Arc, Mutex};

fn node(me: Identity) -> Shared {
    Arc::new(Mutex::new(Messenger::new(me, Vault::open_in_memory([7; 32]).unwrap(), vec![]).unwrap()))
}

fn text(s: &str) -> Body {
    Body::Text { reply_to: None, text: s.into() }
}

#[test]
fn scanning_an_invite_adds_both_sides_automatically() {
    let (b_id, a_id) = (Identity::generate(), Identity::generate());
    let (b_pub, a_pub) = (b_id.public(), a_id.public());
    let bob = node(b_id);
    let alice = node(a_id);
    let bob_listener = serve("127.0.0.1:0", bob.clone()).unwrap();
    let alice_listener = serve("127.0.0.1:0", alice.clone()).unwrap();
    let bob_addr = bob_listener.local_addr().to_string();
    let alice_addr = alice_listener.local_addr().to_string();
    let t = now_secs();

    let invite = bob.lock().unwrap().create_invite(Some(&bob_addr), None, t).unwrap();
    // Alice scans Bob's QR code.
    let who = alice.lock().unwrap().accept_invite(&invite, Some(&alice_addr), t).unwrap();
    assert_eq!(who, b_pub);
    // Alice's Hello reaches Bob, which adds her and sends his bundle back.
    alice.lock().unwrap().flush(now_secs()).unwrap();
    bob.lock().unwrap().flush(now_secs()).unwrap();

    assert!(bob.lock().unwrap().contacts().contains(&a_pub), "Bob added Alice automatically");
    assert!(alice.lock().unwrap().contacts().contains(&b_pub));

    let id = alice.lock().unwrap().send(&b_pub, &bob_addr, &text("hi from alice"), SendOptions::default(), t).unwrap();
    alice.lock().unwrap().flush(now_secs()).unwrap();
    assert_eq!(bob.lock().unwrap().fetch(id, t).unwrap(), Some(text("hi from alice")));

    let reply = bob.lock().unwrap().send(&a_pub, &alice_addr, &text("hi alice"), SendOptions::default(), t).unwrap();
    bob.lock().unwrap().flush(now_secs()).unwrap();
    assert_eq!(alice.lock().unwrap().fetch(reply, t).unwrap(), Some(text("hi alice")));
}

#[test]
fn an_invite_works_only_once() {
    let b_id = Identity::generate();
    let bob = node(b_id);
    let bob_listener = serve("127.0.0.1:0", bob.clone()).unwrap();
    let bob_addr = bob_listener.local_addr().to_string();
    let t = now_secs();
    let invite = bob.lock().unwrap().create_invite(Some(&bob_addr), None, t).unwrap();

    let alice = node(Identity::generate());
    let alice_listener = serve("127.0.0.1:0", alice.clone()).unwrap();
    alice.lock().unwrap().accept_invite(&invite, Some(&alice_listener.local_addr().to_string()), t).unwrap();
    alice.lock().unwrap().flush(now_secs()).unwrap();
    assert_eq!(bob.lock().unwrap().contacts().len(), 1);

    // A second scan of the same invite, by someone else, must not add them.
    let mallory = node(Identity::generate());
    let mallory_addr = serve("127.0.0.1:0", mallory.clone()).unwrap().local_addr().to_string();
    mallory.lock().unwrap().accept_invite(&invite, Some(&mallory_addr), t).unwrap();
    mallory.lock().unwrap().flush(now_secs()).unwrap();
    assert_eq!(bob.lock().unwrap().contacts().len(), 1, "a used invite adds nobody");
}

#[test]
fn expired_invites_are_refused_on_scan() {
    let bob = node(Identity::generate());
    let t = now_secs();
    let invite = bob.lock().unwrap().create_invite(Some("127.0.0.1:1"), None, t).unwrap();
    let alice = node(Identity::generate());
    let result = alice.lock().unwrap().accept_invite(&invite, Some("127.0.0.1:2"), t + INVITE_TTL_SECS + 1);
    assert_eq!(result, Err(Error::InviteExpired));
}

#[test]
fn invites_round_trip_through_text_and_qr() {
    let bob = node(Identity::generate());
    let t = now_secs();
    let invite = bob.lock().unwrap().create_invite(Some("198.51.100.7:7777"), None, t).unwrap();

    let parsed = Invite::decode(&invite).unwrap();
    assert_eq!(parsed.address, "198.51.100.7:7777");
    // People paste invites with stray spaces and in lowercase.
    assert_eq!(Invite::decode(&format!("  {}  ", invite.to_lowercase())).unwrap(), parsed);

    // A single changed character fails the checksum.
    let mut chars: Vec<char> = invite.chars().collect();
    chars[20] = if chars[20] == 'A' { 'B' } else { 'A' };
    let corrupted: String = chars.into_iter().collect();
    assert!(Invite::decode(&corrupted).is_err());

    let (size, dark) = qr_modules(&invite).unwrap();
    assert_eq!(dark.len(), size * size);
    assert!(dark.iter().any(|&d| d) && dark.iter().any(|&d| !d));

    let svg = qr_svg(&invite).unwrap();
    assert!(svg.starts_with("<svg") && svg.ends_with("</svg>"));
}
