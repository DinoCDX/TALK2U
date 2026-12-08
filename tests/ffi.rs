//! Drives the UniFFI messenger surface the way the Kotlin layer will.
#![cfg(feature = "ffi")]

use p2p_core::ffi::{FfiBody, FfiError, FfiMessenger, FfiRelay, FfiSendOptions};
use p2p_core::Identity;
use std::path::{Path, PathBuf};
use std::sync::Arc;

const NO_TIMER: FfiSendOptions = FfiSendOptions { self_destruct_secs: 0, silent: false, expire_on_lock: false };

fn temp_db(name: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("p2p-ffi-{name}-{}-{nanos}.db", std::process::id()))
}

fn cleanup(path: &Path) {
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
    }
}

/// Two FFI messengers with live listeners and key bundles exchanged directly.
struct FfiPair {
    alice: Arc<FfiMessenger>,
    bob: Arc<FfiMessenger>,
    bob_pub: Vec<u8>,
    bob_addr: String,
    dbs: [PathBuf; 2],
}

impl FfiPair {
    fn new(tag: &str) -> Self {
        let (a, b) = (Identity::generate(), Identity::generate());
        let (a_pub, b_pub) = (a.public().to_bytes().to_vec(), b.public().to_bytes().to_vec());
        let dbs = [temp_db(&format!("{tag}a")), temp_db(&format!("{tag}b"))];
        let alice = FfiMessenger::open(
            dbs[0].display().to_string(),
            vec![1; 32],
            a.secret_bytes().to_vec(),
            vec![b_pub.clone()],
        )
        .unwrap();
        let bob = FfiMessenger::open(
            dbs[1].display().to_string(),
            vec![2; 32],
            b.secret_bytes().to_vec(),
            vec![a_pub.clone()],
        )
        .unwrap();
        let alice_addr = alice.start_listener("127.0.0.1:0".into()).unwrap();
        let bob_addr = bob.start_listener("127.0.0.1:0".into()).unwrap();
        alice.publish_bundle(b_pub.clone(), bob_addr.clone()).unwrap();
        bob.publish_bundle(a_pub, alice_addr).unwrap();
        alice.flush().unwrap();
        bob.flush().unwrap();
        FfiPair { alice, bob, bob_pub: b_pub, bob_addr, dbs }
    }
}

impl Drop for FfiPair {
    fn drop(&mut self) {
        self.alice.stop_listener();
        self.bob.stop_listener();
        for db in &self.dbs {
            cleanup(db);
        }
    }
}

#[test]
fn send_flush_fetch_through_ffi() {
    let p = FfiPair::new("sff");
    let id = p
        .alice
        .send_text(p.bob_pub.clone(), p.bob_addr.clone(), "hi bob".into(), None, NO_TIMER)
        .unwrap();
    assert_eq!(p.alice.pending_count().unwrap(), 1);
    assert_eq!(p.alice.flush().unwrap().delivered, 1);
    assert_eq!(p.bob.fetch_text(id.clone()).unwrap(), Some("hi bob".into()));

    p.alice.send_edit(p.bob_pub.clone(), p.bob_addr.clone(), id.clone(), "hi there".into()).unwrap();
    p.alice.flush().unwrap();
    assert_eq!(p.bob.fetch_text(id.clone()).unwrap(), Some("hi there".into()));

    p.alice.send_delete(p.bob_pub.clone(), p.bob_addr.clone(), id.clone()).unwrap();
    p.alice.flush().unwrap();
    assert_eq!(p.bob.fetch_text(id).unwrap(), None);
}

#[test]
fn bad_inputs_are_rejected_with_clear_errors() {
    let a = Identity::generate();
    let db = temp_db("bad");
    let result = FfiMessenger::open(db.display().to_string(), vec![0; 31], a.secret_bytes().to_vec(), vec![]);
    assert!(matches!(result, Err(FfiError::InvalidKey)));

    let ok = FfiMessenger::open(db.display().to_string(), vec![0; 32], a.secret_bytes().to_vec(), vec![]).unwrap();
    let stranger = Identity::generate().public().to_bytes().to_vec();
    let err = ok.send_text(stranger, "127.0.0.1:1".into(), "x".into(), None, NO_TIMER);
    assert!(matches!(err, Err(FfiError::NotAuthorized)));
    assert!(matches!(ok.fetch_text(vec![1, 2, 3]), Err(FfiError::InvalidInput)));
    cleanup(&db);
}

#[test]
fn messaging_before_bundles_says_no_session() {
    let (a, b) = (Identity::generate(), Identity::generate());
    let db = temp_db("nosess");
    let alice = FfiMessenger::open(db.display().to_string(), vec![5; 32], a.secret_bytes().to_vec(), vec![b.public().to_bytes().to_vec()]).unwrap();
    let err = alice.send_text(b.public().to_bytes().to_vec(), "127.0.0.1:1".into(), "too soon".into(), None, NO_TIMER);
    assert!(matches!(err, Err(FfiError::NoSession)));
    cleanup(&db);
}

#[test]
fn scheduled_send_releases_when_due() {
    let p = FfiPair::new("sched");
    let due = 1_000; // long past, so it releases immediately
    let id = p
        .alice
        .schedule_text(p.bob_pub.clone(), p.bob_addr.clone(), "scheduled".into(), None, NO_TIMER, due)
        .unwrap();
    assert_eq!(p.alice.release_scheduled().unwrap(), 1);
    p.alice.flush().unwrap();
    assert_eq!(p.bob.fetch_text(id).unwrap(), Some("scheduled".into()));
}

#[test]
fn relay_through_ffi_store_and_forward() {
    let relay_db = temp_db("relay");
    let relay = FfiRelay::start(relay_db.display().to_string(), "127.0.0.1:0".into()).unwrap();
    let (a, b) = (Identity::generate(), Identity::generate());
    let (a_pub, b_pub) = (a.public().to_bytes().to_vec(), b.public().to_bytes().to_vec());
    let (db_a, db_b) = (temp_db("ra"), temp_db("rb"));
    let alice = FfiMessenger::open(db_a.display().to_string(), vec![1; 32], a.secret_bytes().to_vec(), vec![b_pub.clone()]).unwrap();
    let bob = FfiMessenger::open(db_b.display().to_string(), vec![2; 32], b.secret_bytes().to_vec(), vec![a_pub.clone()]).unwrap();
    alice.set_relay(relay.public_key(), relay.local_addr()).unwrap();
    bob.set_relay(relay.public_key(), relay.local_addr()).unwrap();

    // Bundles go through the relay first, so the ratchet is ready for the actual message.
    alice.publish_bundle(b_pub.clone(), "127.0.0.1:1".into()).unwrap();
    bob.publish_bundle(a_pub, "127.0.0.1:1".into()).unwrap();
    alice.flush().unwrap();
    bob.flush().unwrap();
    alice.poll_relay().unwrap();
    bob.poll_relay().unwrap();

    let id = alice
        .send_text(b_pub, "127.0.0.1:1".into(), "via relay".into(), None, NO_TIMER)
        .unwrap();
    assert_eq!(alice.flush().unwrap().relayed, 1);
    assert_eq!(bob.poll_relay().unwrap(), 1);
    assert_eq!(bob.fetch_text(id).unwrap(), Some("via relay".into()));

    for db in [&relay_db, &db_a, &db_b] {
        cleanup(db);
    }
}

#[test]
fn media_and_emoji_through_ffi() {
    let p = FfiPair::new("media");
    let png = [&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A][..], &[0u8; 16][..]].concat();
    let image = p
        .alice
        .send_direct_body(p.bob_pub.clone(), p.bob_addr.clone(), FfiBody::Media { kind: 1, mime: "image/png".into(), data: png.clone() }, NO_TIMER)
        .unwrap();
    let emoji = p
        .alice
        .send_direct_body(p.bob_pub.clone(), p.bob_addr.clone(), FfiBody::Emoji { text: "🎉".into() }, NO_TIMER)
        .unwrap();
    assert_eq!(p.alice.flush().unwrap().delivered, 2);

    match p.bob.fetch_body(image).unwrap() {
        Some(FfiBody::Media { kind, mime, data }) => {
            assert_eq!((kind, mime.as_str()), (1, "image/png"));
            assert_eq!(data, png);
        }
        other => panic!("expected media, got {other:?}"),
    }
    assert!(matches!(p.bob.fetch_body(emoji).unwrap(), Some(FfiBody::Emoji { .. })));
}

#[test]
fn group_chat_through_ffi() {
    let ids: Vec<Identity> = (0..3).map(|_| Identity::generate()).collect();
    let pubs: Vec<Vec<u8>> = ids.iter().map(|i| i.public().to_bytes().to_vec()).collect();
    let dbs: Vec<PathBuf> = (0..3).map(|i| temp_db(&format!("grp{i}"))).collect();
    let members: Vec<Arc<FfiMessenger>> = (0..3)
        .map(|i| {
            let contacts: Vec<Vec<u8>> = (0..3).filter(|j| *j != i).map(|j| pubs[j].clone()).collect();
            FfiMessenger::open(dbs[i].display().to_string(), vec![i as u8 + 10; 32], ids[i].secret_bytes().to_vec(), contacts).unwrap()
        })
        .collect();
    let addrs: Vec<String> = members.iter().map(|m| m.start_listener("127.0.0.1:0".into()).unwrap()).collect();
    for (i, member) in members.iter().enumerate() {
        for (j, (pub_j, addr_j)) in pubs.iter().zip(&addrs).enumerate() {
            if i != j {
                member.set_address(pub_j.clone(), addr_j.clone()).unwrap();
            }
        }
    }

    let group = vec![0x77u8; 16];
    assert_eq!(members[0].create_group(group.clone(), vec![pubs[1].clone(), pubs[2].clone()]).unwrap(), 2);
    assert_eq!(members[0].flush().unwrap().delivered, 2);

    let sent = members[0].send_group_text(group, "hi all".into(), NO_TIMER).unwrap();
    assert_eq!(sent.skipped, 0);
    members[0].flush().unwrap();
    assert_eq!(members[2].fetch_text(sent.message_id).unwrap(), Some("hi all".into()));

    for m in &members {
        m.stop_listener();
    }
    for db in &dbs {
        cleanup(db);
    }
}
