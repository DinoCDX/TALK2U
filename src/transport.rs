//! Direct device-to-device transport.
//!
//! - Noise_IK over TCP, with X25519 static keys from the contact QR exchange.
//!   The sender pins the recipient's key. The listener accepts only contacts.
//! - One session carries many envelopes. Each envelope is ACKed individually,
//!   and the receiver ACKs only once its handler returns `true`. The handler
//!   should persist the message before returning, so an ACK means the message is
//!   durably stored.
//! - A sender that loses the session retries the envelopes that weren't ACKed.
//!   Receivers deduplicate by message id, so retries are safe.
//! - Noise frames are capped at 65535 bytes. Envelopes are sized to fit.

use crate::envelope::MAX_MESSAGE;
use crate::error::Error;
use crate::identity::{Identity, PublicIdentity};
use snow::params::NoiseParams;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;
use zeroize::Zeroizing;

pub const PROTOCOL: &str = "Noise_IK_25519_ChaChaPoly_BLAKE2s";
pub(crate) const IO_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CONNECTIONS: usize = 64;
pub(crate) const NOISE_BUF: usize = 65535;
pub(crate) const NOISE_TAG: usize = 16;
const ACK: u8 = 0x06;

/// One envelope from an authenticated contact.
#[derive(Clone, Debug)]
pub struct Received {
    /// The contact's X25519 key, as authenticated by the handshake.
    pub peer: [u8; 32],
    /// The raw envelope. Pass it to `envelope::open`.
    pub wire: Vec<u8>,
}

/// Returns `true` only once the envelope is durably stored. That triggers its ACK.
pub type Handler = Arc<dyn Fn(&Received) -> bool + Send + Sync>;

pub struct Listener {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    accept: Option<JoinHandle<()>>,
}

impl Listener {
    /// Binds a listener. Only `contacts` may deliver. Use port 0 to pick a free port.
    pub fn bind(
        bind_addr: &str,
        me: &Identity,
        contacts: &[PublicIdentity],
        handler: Handler,
    ) -> Result<Self, Error> {
        let listener = TcpListener::bind(bind_addr).map_err(io_err)?;
        listener.set_nonblocking(true).map_err(io_err)?;
        let addr = listener.local_addr().map_err(io_err)?;

        let secret = Arc::new(me.agreement_secret_bytes());
        let allowed: Arc<Vec<[u8; 32]>> =
            Arc::new(contacts.iter().map(|c| *c.agreement.as_bytes()).collect());
        let stop = Arc::new(AtomicBool::new(false));
        let stop_loop = stop.clone();
        let accept = thread::spawn(move || accept_loop(listener, secret, allowed, handler, stop_loop));

        Ok(Self { addr, stop, accept: Some(accept) })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.accept.take() {
            let _ = handle.join();
        }
    }
}

fn accept_loop(
    listener: TcpListener,
    secret: Arc<Zeroizing<[u8; 32]>>,
    allowed: Arc<Vec<[u8; 32]>>,
    handler: Handler,
    stop: Arc<AtomicBool>,
) {
    let active = Arc::new(AtomicUsize::new(0));
    while !stop.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, _)) => {
                if active.load(Ordering::SeqCst) >= MAX_CONNECTIONS {
                    continue; // dropping the stream closes it
                }
                active.fetch_add(1, Ordering::SeqCst);
                let (secret, allowed, handler, active) =
                    (secret.clone(), allowed.clone(), handler.clone(), active.clone());
                thread::spawn(move || {
                    let _ = handle_inbound(stream, &secret, &allowed, &handler);
                    active.fetch_sub(1, Ordering::SeqCst);
                });
            }
            Err(_) => thread::sleep(Duration::from_millis(20)),
        }
    }
}

fn handle_inbound(
    mut stream: TcpStream,
    secret: &[u8; 32],
    allowed: &[[u8; 32]],
    handler: &Handler,
) -> Result<(), Error> {
    stream.set_nonblocking(false).map_err(io_err)?;
    stream.set_read_timeout(Some(IO_TIMEOUT)).map_err(io_err)?;
    stream.set_write_timeout(Some(IO_TIMEOUT)).map_err(io_err)?;

    let mut buf = vec![0u8; NOISE_BUF];
    let mut hs = snow::Builder::new(params()?)
        .local_private_key(secret)
        .build_responder()
        .map_err(noise_err)?;

    let first = read_frame(&mut stream)?;
    hs.read_message(&first, &mut buf).map_err(noise_err)?;
    let peer: [u8; 32] = hs
        .get_remote_static()
        .ok_or(Error::Unauthorized)?
        .try_into()
        .map_err(|_| Error::Unauthorized)?;
    if !allowed.contains(&peer) {
        return Err(Error::Unauthorized);
    }

    let n = hs.write_message(&[], &mut buf).map_err(noise_err)?;
    write_frame(&mut stream, &buf[..n])?;
    let mut session = hs.into_transport_mode().map_err(noise_err)?;

    // Serve envelopes until the sender closes the session.
    loop {
        let Ok(frame) = read_frame(&mut stream) else {
            return Ok(());
        };
        let n = session.read_message(&frame, &mut buf).map_err(noise_err)?;
        let received = Received { peer, wire: buf[..n].to_vec() };

        // Persist first. Only a durable store earns the ACK.
        if !handler(&received) {
            return Err(Error::Transport);
        }

        let n = session.write_message(&[ACK], &mut buf).map_err(noise_err)?;
        write_frame(&mut stream, &buf[..n])?;
    }
}

/// Delivers one envelope. `Ok` means the recipient durably stored it and ACKed.
pub fn deliver(me: &Identity, to: &PublicIdentity, addr: &str, wire: &[u8]) -> Result<(), Error> {
    match deliver_many(me, to, addr, &[wire])? {
        1 => Ok(()),
        _ => Err(Error::Transport),
    }
}

/// Delivers several envelopes over one session, in order. Returns how many were
/// ACKed. A partial result (fewer than `wires.len()`) means the rest should be retried.
/// Only a session that fails before any ACK returns `Err`.
pub fn deliver_many(me: &Identity, to: &PublicIdentity, addr: &str, wires: &[&[u8]]) -> Result<usize, Error> {
    if wires.is_empty() {
        return Ok(0);
    }
    let (mut stream, mut session) = open_initiator(me, to, addr)?;
    let mut buf = vec![0u8; NOISE_BUF];

    let mut acked = 0;
    for wire in wires {
        match send_one(&mut stream, &mut session, &mut buf, wire) {
            Ok(()) => acked += 1,
            Err(e) => {
                if acked == 0 {
                    return Err(e);
                }
                break;
            }
        }
    }
    Ok(acked)
}

fn open_initiator(
    me: &Identity,
    to: &PublicIdentity,
    addr: &str,
) -> Result<(TcpStream, snow::TransportState), Error> {
    let addr: SocketAddr = addr.parse().map_err(|_| Error::Transport)?;
    let secret = me.agreement_secret_bytes();
    let remote = *to.agreement.as_bytes();

    let mut stream = TcpStream::connect_timeout(&addr, IO_TIMEOUT).map_err(io_err)?;
    stream.set_read_timeout(Some(IO_TIMEOUT)).map_err(io_err)?;
    stream.set_write_timeout(Some(IO_TIMEOUT)).map_err(io_err)?;

    let mut buf = vec![0u8; NOISE_BUF];
    let mut hs = snow::Builder::new(params()?)
        .local_private_key(&secret[..])
        .remote_public_key(&remote)
        .build_initiator()
        .map_err(noise_err)?;

    let n = hs.write_message(&[], &mut buf).map_err(noise_err)?;
    write_frame(&mut stream, &buf[..n])?;
    let reply = read_frame(&mut stream)?;
    hs.read_message(&reply, &mut buf).map_err(noise_err)?;
    let session = hs.into_transport_mode().map_err(noise_err)?;
    Ok((stream, session))
}

fn send_one(
    stream: &mut TcpStream,
    session: &mut snow::TransportState,
    buf: &mut [u8],
    wire: &[u8],
) -> Result<(), Error> {
    if wire.len() > NOISE_BUF - NOISE_TAG || wire.len() > MAX_MESSAGE + 1024 {
        return Err(Error::TooLarge);
    }
    let n = session.write_message(wire, buf).map_err(noise_err)?;
    write_frame(stream, &buf[..n])?;
    let ack = read_frame(stream)?;
    let n = session.read_message(&ack, buf).map_err(noise_err)?;
    if n == 1 && buf[0] == ACK {
        Ok(())
    } else {
        Err(Error::Transport)
    }
}

pub(crate) fn params() -> Result<NoiseParams, Error> {
    params_for(PROTOCOL)
}

pub(crate) fn params_for(protocol: &str) -> Result<NoiseParams, Error> {
    protocol.parse().map_err(|_| Error::Transport)
}

pub(crate) fn write_frame(stream: &mut TcpStream, data: &[u8]) -> Result<(), Error> {
    let len = u16::try_from(data.len()).map_err(|_| Error::TooLarge)?;
    stream.write_all(&len.to_be_bytes()).map_err(io_err)?;
    stream.write_all(data).map_err(io_err)
}

pub(crate) fn read_frame(stream: &mut TcpStream) -> Result<Vec<u8>, Error> {
    let mut len = [0u8; 2];
    stream.read_exact(&mut len).map_err(io_err)?;
    let mut data = vec![0u8; u16::from_be_bytes(len) as usize];
    stream.read_exact(&mut data).map_err(io_err)?;
    Ok(data)
}

pub(crate) fn io_err(_: std::io::Error) -> Error {
    Error::Transport
}

pub(crate) fn noise_err(_: snow::Error) -> Error {
    Error::Transport
}
