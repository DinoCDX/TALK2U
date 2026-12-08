//! Direct device-to-device transport.
//!
//! - Noise_IK over TCP, with X25519 static keys. The sender pins the recipient's key.
//! - Any key that completes the handshake may connect. Authorization is the message layer's job:
//!   contacts are accepted, and strangers are accepted only with a valid invite. This lets a
//!   contact added a moment ago reach the listener without a restart.
//! - One session carries many envelopes. Each is ACKed individually, and only after the handler
//!   returns `true`. The handler should persist the message first, so an ACK means it's durably stored.
//! - A sender that loses the session retries the envelopes that weren't ACKed. Receivers
//!   deduplicate by message id, so retries are safe.
//! - Noise frames are capped at 65535 bytes. Envelopes are sized to fit.

use crate::envelope::MAX_MESSAGE;
use crate::error::Error;
use crate::identity::{Identity, PublicIdentity};
use snow::params::NoiseParams;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;
use zeroize::Zeroizing;

pub const PROTOCOL: &str = "Noise_IK_25519_ChaChaPoly_BLAKE2s";
pub(crate) const IO_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CONNECTIONS: usize = 64;
pub(crate) const NOISE_BUF: usize = 65535;
pub(crate) const NOISE_TAG: usize = 16;
const ACK: u8 = 0x06;

/// One envelope from an authenticated connection.
#[derive(Clone, Debug)]
pub struct Received {
    /// The connecting device's X25519 key, as authenticated by the handshake.
    pub peer: [u8; 32],
    /// The raw envelope. Pass it to `envelope::open`.
    pub wire: Vec<u8>,
}

/// Returns `true` only once the envelope is durably handled. That triggers its ACK.
pub type Handler = Arc<dyn Fn(&Received) -> bool + Send + Sync>;

/// Most simultaneous connections one IP address may hold open. Stops one host from taking every slot.
pub const MAX_CONNECTIONS_PER_IP: usize = 8;

pub struct Listener {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    accept: Option<JoinHandle<()>>,
}

impl Listener {
    /// Binds a listener. Use port 0 to pick a free port. Any key may connect, and the handler decides
    /// what to accept.
    pub fn bind(bind_addr: &str, me: &Identity, handler: Handler) -> Result<Self, Error> {
        let listener = TcpListener::bind(bind_addr).map_err(io_err)?;
        let addr = listener.local_addr().map_err(io_err)?;

        let secret = Arc::new(me.agreement_secret_bytes());
        let stop = Arc::new(AtomicBool::new(false));
        let stop_loop = stop.clone();
        let accept = thread::spawn(move || accept_loop(listener, secret, handler, stop_loop));

        Ok(Self { addr, stop, accept: Some(accept) })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // accept() blocks, so one connection wakes it. The loop then sees the stop flag and exits.
        let _ = TcpStream::connect_timeout(&wake_address(self.addr), Duration::from_millis(200));
        if let Some(handle) = self.accept.take() {
            let _ = handle.join();
        }
    }
}

/// The address to connect to in order to wake a listener bound to `addr`. A wildcard bind is woken via loopback.
fn wake_address(addr: SocketAddr) -> SocketAddr {
    let ip = if addr.ip().is_unspecified() {
        if addr.is_ipv6() {
            std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
        } else {
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
        }
    } else {
        addr.ip()
    };
    SocketAddr::new(ip, addr.port())
}

fn accept_loop(listener: TcpListener, secret: Arc<Zeroizing<[u8; 32]>>, handler: Handler, stop: Arc<AtomicBool>) {
    let active = Arc::new(AtomicUsize::new(0));
    let per_ip: Arc<Mutex<HashMap<IpAddr, usize>>> = Arc::new(Mutex::new(HashMap::new()));
    loop {
        let accepted = listener.accept();
        if stop.load(Ordering::SeqCst) {
            break;
        }
        let Ok((stream, peer)) = accepted else {
            thread::sleep(Duration::from_millis(20));
            continue;
        };
        let ip = peer.ip();
        if active.load(Ordering::SeqCst) >= MAX_CONNECTIONS || !admit(&per_ip, ip) {
            continue; // dropping the stream closes it
        }
        active.fetch_add(1, Ordering::SeqCst);
        let (secret, handler, active, per_ip) = (secret.clone(), handler.clone(), active.clone(), per_ip.clone());
        thread::spawn(move || {
            let _ = handle_inbound(stream, &secret, &handler);
            release(&per_ip, ip);
            active.fetch_sub(1, Ordering::SeqCst);
        });
    }
}

/// Reserves a connection slot for `ip`, if it has one left.
fn admit(per_ip: &Mutex<HashMap<IpAddr, usize>>, ip: IpAddr) -> bool {
    let mut map = per_ip.lock().unwrap_or_else(|e| e.into_inner());
    let count = map.entry(ip).or_insert(0);
    if *count >= MAX_CONNECTIONS_PER_IP {
        return false;
    }
    *count += 1;
    true
}

fn release(per_ip: &Mutex<HashMap<IpAddr, usize>>, ip: IpAddr) {
    let mut map = per_ip.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(count) = map.get_mut(&ip) {
        *count -= 1;
        if *count == 0 {
            map.remove(&ip);
        }
    }
}

fn handle_inbound(mut stream: TcpStream, secret: &[u8; 32], handler: &Handler) -> Result<(), Error> {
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

        // Handle first. Only a durable result earns the ACK.
        if !handler(&received) {
            return Err(Error::Transport);
        }

        let n = session.write_message(&[ACK], &mut buf).map_err(noise_err)?;
        write_frame(&mut stream, &buf[..n])?;
    }
}

/// Delivers one envelope. `Ok` means the recipient durably handled it and ACKed.
pub fn deliver(me: &Identity, to: &PublicIdentity, addr: &str, wire: &[u8]) -> Result<(), Error> {
    match deliver_many(me, to, addr, &[wire])? {
        1 => Ok(()),
        _ => Err(Error::Transport),
    }
}

/// Delivers several envelopes over one session, in order. Returns how many were ACKed. A partial
/// result means the rest should be retried. Only a session that fails before any ACK returns `Err`.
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

fn open_initiator(me: &Identity, to: &PublicIdentity, addr: &str) -> Result<(TcpStream, snow::TransportState), Error> {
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

fn send_one(stream: &mut TcpStream, session: &mut snow::TransportState, buf: &mut [u8], wire: &[u8]) -> Result<(), Error> {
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
