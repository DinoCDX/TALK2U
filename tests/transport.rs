//! Transport tests over real loopback sockets.

use p2p_core::envelope::MAX_MESSAGE;
use p2p_core::transport::{deliver, deliver_many, Handler, Listener, Received, MAX_CONNECTIONS_PER_IP};
use std::io::Read;
use std::net::{TcpListener, TcpStream};
use p2p_core::{open, seal, Identity, SendMeta};
use std::sync::mpsc::{self, Receiver};
use std::sync::Arc;
use std::time::Duration;

const T0: u64 = 1_800_000_000;
const WAIT: Duration = Duration::from_secs(5);

/// A listener that forwards every envelope to a channel and ACKs.
fn listener_with_inbox(me: &Identity) -> (Listener, Receiver<Received>) {
    let (tx, rx) = mpsc::channel();
    let handler: Handler = Arc::new(move |r: &Received| tx.send(r.clone()).is_ok());
    (Listener::bind("127.0.0.1:0", me, handler).unwrap(), rx)
}

#[test]
fn delivers_and_listener_authenticates_the_connecting_key() {
    let alice = Identity::generate();
    let bob = Identity::generate();
    let (listener, inbox) = listener_with_inbox(&bob);
    let addr = listener.local_addr().to_string();

    let wire = seal(&alice, &bob.public(), b"hello over the wire", SendMeta::at(T0)).unwrap();
    deliver(&alice, &bob.public(), &addr, &wire).unwrap();

    let got = inbox.recv_timeout(WAIT).unwrap();
    assert_eq!(got.peer, *alice.public().agreement.as_bytes());
    assert_eq!(open(&bob, &got.wire).unwrap().message, b"hello over the wire");
}

#[test]
fn any_authenticated_key_reaches_the_handler() {
    // The transport doesn't decide who may send. A stranger's envelope reaches the handler, and the
    // messenger rejects it there unless it's an invite acceptance.
    let bob = Identity::generate();
    let mallory = Identity::generate();
    let (listener, inbox) = listener_with_inbox(&bob);
    let addr = listener.local_addr().to_string();

    let wire = seal(&mallory, &bob.public(), b"spam", SendMeta::at(T0)).unwrap();
    deliver(&mallory, &bob.public(), &addr, &wire).unwrap();
    let got = inbox.recv_timeout(WAIT).unwrap();
    assert_eq!(got.peer, *mallory.public().agreement.as_bytes());
}

#[test]
fn delivery_to_wrong_key_fails_handshake() {
    let alice = Identity::generate();
    let bob = Identity::generate();
    let impostor = Identity::generate();
    let (listener, inbox) = listener_with_inbox(&bob);
    let addr = listener.local_addr().to_string();

    let wire = seal(&alice, &impostor.public(), b"for impostor", SendMeta::at(T0)).unwrap();
    assert!(deliver(&alice, &impostor.public(), &addr, &wire).is_err());
    assert!(inbox.recv_timeout(Duration::from_millis(300)).is_err());
}

#[test]
fn handler_refusal_withholds_ack() {
    // A failed durable store must not ACK, so the sender retries.
    let alice = Identity::generate();
    let bob = Identity::generate();
    let refuse: Handler = Arc::new(|_: &Received| false);
    let listener = Listener::bind("127.0.0.1:0", &bob, refuse).unwrap();
    let addr = listener.local_addr().to_string();

    let wire = seal(&alice, &bob.public(), b"unsaved", SendMeta::at(T0)).unwrap();
    assert!(deliver(&alice, &bob.public(), &addr, &wire).is_err());
}

#[test]
fn maximum_size_message_fits_one_frame() {
    let alice = Identity::generate();
    let bob = Identity::generate();
    let (listener, inbox) = listener_with_inbox(&bob);
    let addr = listener.local_addr().to_string();

    let big = vec![b'x'; MAX_MESSAGE];
    let wire = seal(&alice, &bob.public(), &big, SendMeta::at(T0)).unwrap();
    deliver(&alice, &bob.public(), &addr, &wire).unwrap();

    let got = inbox.recv_timeout(WAIT).unwrap();
    assert_eq!(open(&bob, &got.wire).unwrap().message.len(), MAX_MESSAGE);
}

#[test]
fn batch_delivers_every_envelope_over_one_session() {
    let alice = Identity::generate();
    let bob = Identity::generate();
    let (listener, inbox) = listener_with_inbox(&bob);
    let addr = listener.local_addr().to_string();

    let wires: Vec<Vec<u8>> = (0..3u8)
        .map(|i| seal(&alice, &bob.public(), &[i; 8], SendMeta::at(T0)).unwrap())
        .collect();
    let refs: Vec<&[u8]> = wires.iter().map(|w| w.as_slice()).collect();
    assert_eq!(deliver_many(&alice, &bob.public(), &addr, &refs).unwrap(), 3);
    for _ in 0..3 {
        assert!(inbox.recv_timeout(WAIT).is_ok());
    }
}

#[test]
fn redelivery_of_same_envelope_is_accepted_twice() {
    // The transport doesn't deduplicate. The vault does, by message id.
    let alice = Identity::generate();
    let bob = Identity::generate();
    let (listener, inbox) = listener_with_inbox(&bob);
    let addr = listener.local_addr().to_string();

    let wire = seal(&alice, &bob.public(), b"once", SendMeta::at(T0)).unwrap();
    deliver(&alice, &bob.public(), &addr, &wire).unwrap();
    deliver(&alice, &bob.public(), &addr, &wire).unwrap();
    assert!(inbox.recv_timeout(WAIT).is_ok());
    assert!(inbox.recv_timeout(WAIT).is_ok());
}

#[test]
fn unreachable_address_returns_error() {
    let alice = Identity::generate();
    let bob = Identity::generate();
    let wire = seal(&alice, &bob.public(), b"x", SendMeta::at(T0)).unwrap();
    // Port 1 on loopback is almost certainly closed.
    assert!(deliver(&alice, &bob.public(), "127.0.0.1:1", &wire).is_err());
}

#[test]
fn a_dropped_listener_frees_its_port_promptly() {
    let bob = Identity::generate();
    let handler: Handler = Arc::new(|_: &Received| true);
    let listener = Listener::bind("127.0.0.1:0", &bob, handler).unwrap();
    let addr = listener.local_addr();
    let started = std::time::Instant::now();
    drop(listener);
    assert!(started.elapsed() < Duration::from_secs(2), "dropping should wake the accept loop");
    assert!(TcpListener::bind(addr).is_ok(), "the port should be free again");
}

#[test]
fn per_ip_cap_closes_connections_beyond_it() {
    let bob = Identity::generate();
    let handler: Handler = Arc::new(|_: &Received| true);
    let listener = Listener::bind("127.0.0.1:0", &bob, handler).unwrap();
    let addr = listener.local_addr();

    // Idle connections hold their slots. They send no handshake, so they stay open until the IO timeout.
    let idle: Vec<TcpStream> = (0..MAX_CONNECTIONS_PER_IP).map(|_| TcpStream::connect(addr).unwrap()).collect();
    std::thread::sleep(Duration::from_millis(200));

    let mut extra = TcpStream::connect(addr).unwrap();
    extra.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let mut byte = [0u8; 1];
    let n = extra.read(&mut byte).unwrap();
    assert_eq!(n, 0, "the connection beyond the per-IP cap should be closed by the listener");
    drop(idle);
}
