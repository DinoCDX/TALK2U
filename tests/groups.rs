//! Group chats: admin-signed rosters, fan-out, membership checks, and admin actions.

use p2p_core::messenger::now_secs;
use p2p_core::{
    serve, Body, Error, FlushReport, Identity, Listener, Messenger, PublicIdentity, SendOptions, Shared,
    Vault,
};
use std::sync::{Arc, Mutex};

const GROUP: [u8; 16] = [0x61; 16];

/// A set of mutually-contacting messengers, each with a live listener.
struct Net {
    members: Vec<Shared>,
    pubs: Vec<PublicIdentity>,
    _listeners: Vec<Listener>,
}

fn net(n: usize) -> Net {
    let ids: Vec<Identity> = (0..n).map(|_| Identity::generate()).collect();
    let pubs: Vec<PublicIdentity> = ids.iter().map(|i| i.public()).collect();

    let mut members: Vec<Shared> = Vec::new();
    for (i, me) in ids.into_iter().enumerate() {
        let contacts: Vec<PublicIdentity> = pubs
            .iter()
            .enumerate()
            .filter(|(j, _)| *j != i)
            .map(|(_, p)| p.clone())
            .collect();
        let vault = Vault::open_in_memory([i as u8 + 1; 32]).unwrap();
        members.push(Arc::new(Mutex::new(Messenger::new(me, vault, contacts).unwrap())));
    }

    let mut listeners = Vec::new();
    let mut addrs = Vec::new();
    for m in &members {
        let l = serve("127.0.0.1:0", m.clone()).unwrap();
        addrs.push(l.local_addr().to_string());
        listeners.push(l);
    }
    for (i, m) in members.iter().enumerate() {
        for j in 0..n {
            if i != j {
                m.lock().unwrap().set_address(&pubs[j], &addrs[j]).unwrap();
            }
        }
    }
    Net { members, pubs, _listeners: listeners }
}

fn flush(m: &Shared) -> FlushReport {
    m.lock().unwrap().flush(now_secs()).unwrap()
}

fn fetch(m: &Shared, id: [u8; 16]) -> Option<Body> {
    m.lock().unwrap().fetch(id, now_secs()).unwrap()
}

fn text(s: &str) -> Body {
    Body::Text { reply_to: None, text: s.into() }
}

#[test]
fn messages_fan_out_to_every_member() {
    let n = net(3);
    let (alice, bob, carol) = (&n.members[0], &n.members[1], &n.members[2]);
    let t = now_secs();

    let notified = alice.lock().unwrap().create_group(GROUP, &[n.pubs[1].clone(), n.pubs[2].clone()], t).unwrap();
    assert_eq!(notified, 2);
    assert_eq!(flush(alice).delivered, 2, "roster reaches both members");

    let (id, skipped) = alice.lock().unwrap().send_group(GROUP, &text("hello group"), SendOptions::default(), t).unwrap();
    assert_eq!(skipped, 0);
    assert_eq!(flush(alice).delivered, 2);
    assert_eq!(fetch(bob, id), Some(text("hello group")));
    assert_eq!(fetch(carol, id), Some(text("hello group")));

    // A reply from Bob reaches Alice and Carol.
    let (reply, _) = bob.lock().unwrap().send_group(GROUP, &text("hi from bob"), SendOptions::default(), t).unwrap();
    assert_eq!(flush(bob).delivered, 2);
    assert_eq!(fetch(alice, reply), Some(text("hi from bob")));
    assert_eq!(fetch(carol, reply), Some(text("hi from bob")));
}

#[test]
fn only_the_author_may_edit_and_the_admin_may_delete() {
    let n = net(3);
    let (alice, bob, carol) = (&n.members[0], &n.members[1], &n.members[2]);
    let t = now_secs();
    alice.lock().unwrap().create_group(GROUP, &[n.pubs[1].clone(), n.pubs[2].clone()], t).unwrap();
    flush(alice);

    let (bob_msg, _) = bob.lock().unwrap().send_group(GROUP, &text("bob's"), SendOptions::default(), t).unwrap();
    flush(bob);
    assert_eq!(fetch(alice, bob_msg), Some(text("bob's")));

    // Alice did not write Bob's message, so she cannot edit it.
    let edit = Body::Edit { target: bob_msg, text: "rewritten".into() };
    assert_eq!(
        alice.lock().unwrap().send_group(GROUP, &edit, SendOptions::default(), t),
        Err(Error::NotAuthorized)
    );

    // The admin can delete it for everyone.
    let del = Body::Delete { target: bob_msg };
    alice.lock().unwrap().send_group(GROUP, &del, SendOptions::default(), t).unwrap();
    flush(alice);
    assert_eq!(fetch(alice, bob_msg), None);
    assert_eq!(fetch(carol, bob_msg), None);
}

#[test]
fn non_member_cannot_send_to_group() {
    let n = net(2);
    let t = now_secs();
    // Member 0 creates a group with member 1. Member 1 is not the admin, so it has no roster to send from.
    n.members[0].lock().unwrap().create_group(GROUP, &[n.pubs[1].clone()], t).unwrap();
    flush(&n.members[0]);
    let outsider = Identity::generate();
    let mut stranger = Messenger::new(outsider, Vault::open_in_memory([9; 32]).unwrap(), vec![]).unwrap();
    assert!(stranger.send_group(GROUP, &text("let me in"), SendOptions::default(), t).is_err());
}

#[test]
fn non_admin_cannot_change_membership() {
    let n = net(3);
    let t = now_secs();
    n.members[0].lock().unwrap().create_group(GROUP, &[n.pubs[1].clone(), n.pubs[2].clone()], t).unwrap();
    flush(&n.members[0]);
    let result = n.members[1].lock().unwrap().update_group_members(GROUP, &[n.pubs[2].clone()], t);
    assert_eq!(result, Err(Error::NotAuthorized));
}

#[test]
fn removed_member_stops_receiving_group_messages() {
    let n = net(3);
    let (alice, bob, carol) = (&n.members[0], &n.members[1], &n.members[2]);
    let t = now_secs();
    alice.lock().unwrap().create_group(GROUP, &[n.pubs[1].clone(), n.pubs[2].clone()], t).unwrap();
    flush(alice);

    // Remove Carol. The new roster goes to Bob, and to Carol as the removed member.
    alice.lock().unwrap().update_group_members(GROUP, &[n.pubs[1].clone()], t).unwrap();
    let r = flush(alice);
    assert_eq!(r.delivered, 2);

    let (id, skipped) = alice.lock().unwrap().send_group(GROUP, &text("without carol"), SendOptions::default(), t).unwrap();
    assert_eq!(skipped, 0);
    flush(alice);
    assert_eq!(fetch(bob, id), Some(text("without carol")));
    assert_eq!(fetch(carol, id), None);
}
