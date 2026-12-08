//! Images, videos, stickers, and emoji through the messenger.

use p2p_core::messenger::now_secs;
use p2p_core::{serve, Body, Error, Identity, Listener, MediaKind, Messenger, PublicIdentity, SendOptions, Shared, Vault};
use std::sync::{Arc, Mutex};

const PNG: &[u8] = &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 13, b'I', b'H', b'D', b'R'];
const MP4: &[u8] = &[0, 0, 0, 0x18, b'f', b't', b'y', b'p', b'i', b's', b'o', b'm', 0, 0];

fn peer(me: Identity, contacts: Vec<PublicIdentity>) -> Shared {
    Arc::new(Mutex::new(Messenger::new(me, Vault::open_in_memory([3; 32]).unwrap(), contacts).unwrap()))
}

/// Two messengers with live listeners, whose key bundles have been exchanged.
struct Linked {
    alice: Shared,
    bob: Shared,
    bob_addr: String,
    _listeners: (Listener, Listener),
}

fn linked() -> Linked {
    let (a, b) = (Identity::generate(), Identity::generate());
    let (ap, bp) = (a.public(), b.public());
    let alice = peer(a, vec![bp.clone()]);
    let bob = peer(b, vec![ap.clone()]);
    let la = serve("127.0.0.1:0", alice.clone()).unwrap();
    let lb = serve("127.0.0.1:0", bob.clone()).unwrap();
    let (aa, ba) = (la.local_addr().to_string(), lb.local_addr().to_string());
    let t = now_secs();
    alice.lock().unwrap().publish_bundle(&bp, &ba, t).unwrap();
    bob.lock().unwrap().publish_bundle(&ap, &aa, t).unwrap();
    alice.lock().unwrap().flush(t).unwrap();
    bob.lock().unwrap().flush(t).unwrap();
    Linked { alice, bob, bob_addr: ba, _listeners: (la, lb) }
}

#[test]
fn image_sticker_video_and_emoji_reach_the_recipient_intact() {
    let l = linked();
    let bp = l.bob.lock().unwrap().public();
    let t = now_secs();
    let bodies = [
        Body::Media { kind: MediaKind::Image, mime: "image/png".into(), data: PNG.to_vec() },
        Body::Media { kind: MediaKind::Sticker, mime: "image/png".into(), data: PNG.to_vec() },
        Body::Media { kind: MediaKind::Video, mime: "video/mp4".into(), data: MP4.to_vec() },
        Body::Emoji("🎉".into()),
    ];
    let mut ids = Vec::new();
    for body in &bodies {
        ids.push(l.alice.lock().unwrap().send(&bp, &l.bob_addr, body, SendOptions::default(), t).unwrap());
    }
    l.alice.lock().unwrap().flush(t).unwrap();
    for (id, body) in ids.iter().zip(&bodies) {
        assert_eq!(l.bob.lock().unwrap().fetch(*id, t).unwrap(), Some(body.clone()));
    }
}

#[test]
fn forged_media_is_refused_before_sending() {
    let (a, b) = (Identity::generate(), Identity::generate());
    let bp = b.public();
    let alice = peer(a, vec![bp.clone()]);
    let forged = Body::Media { kind: MediaKind::Image, mime: "image/png".into(), data: MP4.to_vec() };
    let result = alice.lock().unwrap().send(&bp, "127.0.0.1:1", &forged, SendOptions::default(), now_secs());
    assert_eq!(result, Err(Error::Malformed));
    assert_eq!(alice.lock().unwrap().pending().unwrap(), 0);
}

#[test]
fn oversize_sticker_is_refused() {
    let (a, b) = (Identity::generate(), Identity::generate());
    let bp = b.public();
    let alice = peer(a, vec![bp.clone()]);
    let mut data = PNG.to_vec();
    data.resize(p2p_core::media::MAX_STICKER_BYTES + 1, 0);
    let body = Body::Media { kind: MediaKind::Sticker, mime: "image/png".into(), data };
    assert_eq!(
        alice.lock().unwrap().send(&bp, "127.0.0.1:1", &body, SendOptions::default(), now_secs()),
        Err(Error::TooLarge)
    );
}

#[test]
fn edits_cannot_replace_media_with_text() {
    let l = linked();
    let bp = l.bob.lock().unwrap().public();
    let t = now_secs();
    let image = Body::Media { kind: MediaKind::Image, mime: "image/png".into(), data: PNG.to_vec() };
    let id = l.alice.lock().unwrap().send(&bp, &l.bob_addr, &image, SendOptions::default(), t).unwrap();
    let edit = Body::Edit { target: id, text: "not an image now".into() };
    assert_eq!(
        l.alice.lock().unwrap().send(&bp, &l.bob_addr, &edit, SendOptions::default(), t),
        Err(Error::NotAuthorized)
    );
}
