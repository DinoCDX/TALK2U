//! Store-and-forward relay for when direct delivery fails.
//!
//! The relay holds ciphertext envelopes until the recipient fetches and ACKs them.
//! It is untrusted: envelopes are already end-to-end encrypted and signed.
//!
//! - Clients connect with Noise_NK and pin the relay's key. Senders stay anonymous
//!   to the relay, because they only ever PUT.
//! - FETCH and ACK require an Ed25519 signature from the recipient's key over a
//!   per-session nonce. Nobody can read another inbox, and requests can't be replayed.
//! - Storage is SQLite. `bind_persistent` keeps queued envelopes and the relay's
//!   key across restarts, so clients keep working. The key is stored in plaintext in
//!   that file, so protect the file. `bind` is in-memory and forgets everything on drop.
//! - The relay learns recipient keys, envelope sizes, and timing. It does not learn senders.

use crate::envelope::MAX_MESSAGE;
use crate::error::Error;
use crate::identity::Identity;
use crate::messenger::now_secs;
use crate::transport::{io_err, noise_err, params_for, read_frame, write_frame, IO_TIMEOUT, NOISE_BUF, NOISE_TAG};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use rand_core::{OsRng, RngCore};
use rusqlite::{params, Connection, OptionalExtension};
use snow::params::NoiseParams;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use x25519_dalek::{PublicKey as XPublic, StaticSecret};
use zeroize::Zeroizing;

pub const RELAY_PROTOCOL: &str = "Noise_NK_25519_ChaChaPoly_BLAKE2s";
const OP_PUT: u8 = 1;
const OP_FETCH: u8 = 2;
const OP_ACK: u8 = 3;
const OP_ITEMS: u8 = 4;
const OP_OK: u8 = 0x06;
const OP_ERR: u8 = 0x15;
const FETCH_CONTEXT: &[u8] = b"p2p-relay 2026 fetch";
const ACK_CONTEXT: &[u8] = b"p2p-relay 2026 ack";
const TTL_SECS: u64 = 7 * 86_400;
const MAX_PER_RECIPIENT: usize = 1_000;
const MAX_TOTAL: usize = 100_000;

/// Storage quotas. The relay refuses PUTs beyond them, so one sender can't fill the disk.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct RelayLimits {
    pub max_items_per_recipient: usize,
    pub max_items_total: usize,
    /// Total ciphertext bytes held for one recipient.
    pub max_bytes_per_recipient: usize,
    /// PUTs a single source address may make in a burst.
    pub puts_burst: u32,
    /// Sustained PUTs per second, per source address.
    pub puts_per_second: f64,
}

impl Default for RelayLimits {
    fn default() -> Self {
        Self {
            max_items_per_recipient: MAX_PER_RECIPIENT,
            max_items_total: MAX_TOTAL,
            max_bytes_per_recipient: 64 * 1024 * 1024,
            puts_burst: 100,
            puts_per_second: 20.0,
        }
    }
}
const MAX_FETCH: usize = 200;
const MAX_CONNECTIONS: usize = 64;

/// A relay item: its id and the envelope bytes.
pub type RelayItem = ([u8; 32], Vec<u8>);

const RELAY_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS relay_meta (
    key TEXT PRIMARY KEY,
    value BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS relay_items (
    recipient BLOB NOT NULL,
    id BLOB NOT NULL,
    wire BLOB NOT NULL,
    stored_at INTEGER NOT NULL,
    PRIMARY KEY (recipient, id)
);
CREATE INDEX IF NOT EXISTS relay_items_age ON relay_items (stored_at);
";

struct Store {
    db: Connection,
    limits: RelayLimits,
}

impl Store {
    fn open(path: Option<&Path>, limits: RelayLimits) -> Result<Self, Error> {
        let db = match path {
            Some(p) => {
                let db = Connection::open(p)?;
                db.pragma_update(None, "journal_mode", "WAL")?;
                db
            }
            None => Connection::open_in_memory()?,
        };
        db.pragma_update(None, "secure_delete", "ON")?;
        db.execute_batch(RELAY_SCHEMA)?;
        Ok(Self { db, limits })
    }

    /// Loads the relay's key, or creates it on first run.
    fn secret(&self) -> Result<Zeroizing<[u8; 32]>, Error> {
        let existing: Option<Vec<u8>> = self
            .db
            .query_row("SELECT value FROM relay_meta WHERE key = 'secret'", [], |r| r.get(0))
            .optional()?;
        if let Some(bytes) = existing {
            let key: [u8; 32] = bytes.try_into().map_err(|_| Error::Storage)?;
            return Ok(Zeroizing::new(key));
        }
        let key = Zeroizing::new(StaticSecret::random_from_rng(OsRng).to_bytes());
        self.db.execute(
            "INSERT INTO relay_meta (key, value) VALUES ('secret', ?1)",
            params![key.as_slice()],
        )?;
        Ok(key)
    }

    fn purge(&self, now: u64) -> Result<(), Error> {
        if now > TTL_SECS {
            self.db.execute(
                "DELETE FROM relay_items WHERE stored_at <= ?1",
                params![(now - TTL_SECS) as i64],
            )?;
        }
        Ok(())
    }

    /// Returns `false` if the recipient's inbox is full.
    fn put(&mut self, recipient: [u8; 32], wire: &[u8], now: u64) -> Result<bool, Error> {
        self.purge(now)?;
        let id: [u8; 32] = *blake3::hash(wire).as_bytes();
        let present: bool = self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM relay_items WHERE recipient = ?1 AND id = ?2)",
            params![recipient.as_slice(), id.as_slice()],
            |r| r.get(0),
        )?;
        if present {
            return Ok(true);
        }
        let count: i64 = self.db.query_row(
            "SELECT COUNT(*) FROM relay_items WHERE recipient = ?1",
            params![recipient.as_slice()],
            |r| r.get(0),
        )?;
        let total: i64 = self.db.query_row("SELECT COUNT(*) FROM relay_items", [], |r| r.get(0))?;
        if total as usize >= self.limits.max_items_total || count as usize >= self.limits.max_items_per_recipient {
            return Ok(false);
        }
        let bytes: i64 = self.db.query_row(
            "SELECT COALESCE(SUM(length(wire)), 0) FROM relay_items WHERE recipient = ?1",
            params![recipient.as_slice()],
            |r| r.get(0),
        )?;
        if bytes as usize + wire.len() > self.limits.max_bytes_per_recipient {
            return Ok(false);
        }
        self.db.execute(
            "INSERT INTO relay_items (recipient, id, wire, stored_at) VALUES (?1, ?2, ?3, ?4)",
            params![recipient.as_slice(), id.as_slice(), wire, now as i64],
        )?;
        Ok(true)
    }

    fn list(&self, recipient: &[u8; 32], now: u64) -> Result<Vec<RelayItem>, Error> {
        self.purge(now)?;
        let mut stmt = self.db.prepare(
            "SELECT id, wire FROM relay_items WHERE recipient = ?1 ORDER BY stored_at, id LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![recipient.as_slice(), MAX_FETCH as i64], |r| {
            Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, wire) = row?;
            let id: [u8; 32] = id.try_into().map_err(|_| Error::Storage)?;
            out.push((id, wire));
        }
        Ok(out)
    }

    fn remove(&self, recipient: &[u8; 32], id: &[u8; 32]) -> Result<(), Error> {
        self.db.execute(
            "DELETE FROM relay_items WHERE recipient = ?1 AND id = ?2",
            params![recipient.as_slice(), id.as_slice()],
        )?;
        Ok(())
    }
}

/// A running relay with its own key pair. Clients must be given `public_key`.
/// A token bucket per source address, so one host can't flood the gateway with PUTs.
struct PutLimiter {
    burst: f64,
    per_second: f64,
    buckets: HashMap<IpAddr, (f64, Instant)>,
}

impl PutLimiter {
    fn new(limits: &RelayLimits) -> Self {
        Self { burst: f64::from(limits.puts_burst), per_second: limits.puts_per_second, buckets: HashMap::new() }
    }

    fn allow(&mut self, ip: IpAddr, now: Instant) -> bool {
        // Bound memory. A flood from many addresses can't grow this map without limit.
        if self.buckets.len() > 10_000 {
            self.buckets.clear();
        }
        let entry = self.buckets.entry(ip).or_insert((self.burst, now));
        let elapsed = now.duration_since(entry.1).as_secs_f64();
        entry.0 = (entry.0 + elapsed * self.per_second).min(self.burst);
        entry.1 = now;
        if entry.0 >= 1.0 {
            entry.0 -= 1.0;
            true
        } else {
            false
        }
    }
}

pub struct RelayServer {
    addr: SocketAddr,
    public: [u8; 32],
    stop: Arc<AtomicBool>,
    accept: Option<JoinHandle<()>>,
}

impl RelayServer {
    /// An in-memory relay. Everything is forgotten when it stops.
    pub fn bind(bind_addr: &str) -> Result<Self, Error> {
        Self::start(bind_addr, None, RelayLimits::default())
    }

    /// A relay whose queue and key persist in `path`.
    pub fn bind_persistent(bind_addr: &str, path: &Path) -> Result<Self, Error> {
        Self::start(bind_addr, Some(path), RelayLimits::default())
    }

    /// A persistent relay with custom storage quotas.
    pub fn bind_persistent_with_limits(bind_addr: &str, path: &Path, limits: RelayLimits) -> Result<Self, Error> {
        Self::start(bind_addr, Some(path), limits)
    }

    fn start(bind_addr: &str, path: Option<&Path>, limits: RelayLimits) -> Result<Self, Error> {
        let store = Store::open(path, limits)?;
        let limiter = Arc::new(Mutex::new(PutLimiter::new(&limits)));
        let secret = store.secret()?;
        let public = *XPublic::from(&StaticSecret::from(*secret)).as_bytes();

        let listener = TcpListener::bind(bind_addr).map_err(io_err)?;
        listener.set_nonblocking(true).map_err(io_err)?;
        let addr = listener.local_addr().map_err(io_err)?;

        let store = Arc::new(Mutex::new(store));
        let stop = Arc::new(AtomicBool::new(false));
        let stop_loop = stop.clone();
        let accept = thread::spawn(move || accept_loop(listener, secret, store, limiter, stop_loop));

        Ok(Self { addr, public, stop, accept: Some(accept) })
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.public
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }
}

impl Drop for RelayServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.accept.take() {
            let _ = handle.join();
        }
    }
}

fn accept_loop(
    listener: TcpListener,
    secret: Zeroizing<[u8; 32]>,
    store: Arc<Mutex<Store>>,
    limiter: Arc<Mutex<PutLimiter>>,
    stop: Arc<AtomicBool>,
) {
    let secret = Arc::new(secret);
    let active = Arc::new(AtomicUsize::new(0));
    while !stop.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, _)) => {
                if active.load(Ordering::SeqCst) >= MAX_CONNECTIONS {
                    continue;
                }
                active.fetch_add(1, Ordering::SeqCst);
                let (secret, store, limiter, active) = (secret.clone(), store.clone(), limiter.clone(), active.clone());
                thread::spawn(move || {
                    let _ = serve_connection(stream, &secret, &store, &limiter);
                    active.fetch_sub(1, Ordering::SeqCst);
                });
            }
            Err(_) => thread::sleep(Duration::from_millis(20)),
        }
    }
}

fn serve_connection(mut stream: TcpStream, secret: &[u8; 32], store: &Mutex<Store>, limiter: &Mutex<PutLimiter>) -> Result<(), Error> {
    let source = stream.peer_addr().map(|a| a.ip()).unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    stream.set_nonblocking(false).map_err(io_err)?;
    stream.set_read_timeout(Some(IO_TIMEOUT)).map_err(io_err)?;
    stream.set_write_timeout(Some(IO_TIMEOUT)).map_err(io_err)?;

    let mut buf = vec![0u8; NOISE_BUF];
    let mut hs = snow::Builder::new(relay_params()?)
        .local_private_key(secret)
        .build_responder()
        .map_err(noise_err)?;
    let first = read_frame(&mut stream)?;
    hs.read_message(&first, &mut buf).map_err(noise_err)?;
    let n = hs.write_message(&[], &mut buf).map_err(noise_err)?;
    write_frame(&mut stream, &buf[..n])?;
    let mut session = hs.into_transport_mode().map_err(noise_err)?;

    // Per-session challenge. Every signed request must cover it.
    let mut nonce = [0u8; 32];
    OsRng.fill_bytes(&mut nonce);
    send_plain(&mut stream, &mut session, &mut buf, &nonce)?;

    loop {
        let Ok(frame) = read_frame(&mut stream) else {
            return Ok(());
        };
        let n = session.read_message(&frame, &mut buf).map_err(noise_err)?;
        let request = buf[..n].to_vec();
        let rate_limited = request.first() == Some(&OP_PUT)
            && !limiter.lock().unwrap_or_else(|e| e.into_inner()).allow(source, Instant::now());
        if rate_limited {
            send_plain(&mut stream, &mut session, &mut buf, &[OP_ERR])?;
            return Ok(());
        }
        match respond(&request, &nonce, store, now_secs()) {
            Some(replies) => {
                for reply in replies {
                    send_plain(&mut stream, &mut session, &mut buf, &reply)?;
                }
            }
            None => {
                send_plain(&mut stream, &mut session, &mut buf, &[OP_ERR])?;
                return Ok(());
            }
        }
    }
}

/// Builds the replies for one request. `None` means a malformed or unauthorized request.
fn respond(request: &[u8], nonce: &[u8; 32], store: &Mutex<Store>, now: u64) -> Option<Vec<Vec<u8>>> {
    let (&op, rest) = request.split_first()?;
    match op {
        OP_PUT => {
            if rest.len() <= 32 {
                return None;
            }
            let recipient: [u8; 32] = rest[..32].try_into().ok()?;
            let stored = store.lock().ok()?.put(recipient, &rest[32..], now).ok()?;
            Some(vec![vec![if stored { OP_OK } else { OP_ERR }]])
        }
        OP_FETCH => {
            if rest.len() != 32 + 64 {
                return None;
            }
            let recipient: [u8; 32] = rest[..32].try_into().ok()?;
            if !verify(&recipient, FETCH_CONTEXT, nonce, &[], &rest[32..96]) {
                return None;
            }
            let items = store.lock().ok()?.list(&recipient, now).ok()?;
            let mut header = vec![OP_ITEMS];
            header.extend_from_slice(&(items.len() as u32).to_le_bytes());
            let mut out = vec![header];
            for (id, wire) in items {
                let mut frame = id.to_vec();
                frame.extend_from_slice(&wire);
                out.push(frame);
            }
            Some(out)
        }
        OP_ACK => {
            if rest.len() != 32 + 64 + 32 {
                return None;
            }
            let recipient: [u8; 32] = rest[..32].try_into().ok()?;
            let id: [u8; 32] = rest[96..128].try_into().ok()?;
            if !verify(&recipient, ACK_CONTEXT, nonce, &id, &rest[32..96]) {
                return None;
            }
            store.lock().ok()?.remove(&recipient, &id).ok()?;
            Some(vec![vec![OP_OK]])
        }
        _ => None,
    }
}

fn verify(recipient: &[u8; 32], context: &[u8], nonce: &[u8; 32], extra: &[u8], sig: &[u8]) -> bool {
    let Ok(key) = VerifyingKey::from_bytes(recipient) else {
        return false;
    };
    let Ok(sig_bytes) = <[u8; 64]>::try_from(sig) else {
        return false;
    };
    key.verify(&signed_message(context, nonce, extra), &Signature::from_bytes(&sig_bytes))
        .is_ok()
}

fn signed_message(context: &[u8], nonce: &[u8; 32], extra: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(context.len() + 32 + extra.len());
    msg.extend_from_slice(context);
    msg.extend_from_slice(nonce);
    msg.extend_from_slice(extra);
    msg
}

fn send_plain(
    stream: &mut TcpStream,
    session: &mut snow::TransportState,
    buf: &mut [u8],
    data: &[u8],
) -> Result<(), Error> {
    let n = session.write_message(data, buf).map_err(noise_err)?;
    write_frame(stream, &buf[..n])
}

fn relay_params() -> Result<NoiseParams, Error> {
    params_for(RELAY_PROTOCOL)
}

/// Connects, completes the handshake, and reads the session nonce.
fn connect(relay_pub: &[u8; 32], addr: &str) -> Result<(TcpStream, snow::TransportState, [u8; 32]), Error> {
    let addr: SocketAddr = addr.parse().map_err(|_| Error::Transport)?;
    let mut stream = TcpStream::connect_timeout(&addr, IO_TIMEOUT).map_err(io_err)?;
    stream.set_read_timeout(Some(IO_TIMEOUT)).map_err(io_err)?;
    stream.set_write_timeout(Some(IO_TIMEOUT)).map_err(io_err)?;

    let mut buf = vec![0u8; NOISE_BUF];
    let mut hs = snow::Builder::new(relay_params()?)
        .remote_public_key(relay_pub)
        .build_initiator()
        .map_err(noise_err)?;
    let n = hs.write_message(&[], &mut buf).map_err(noise_err)?;
    write_frame(&mut stream, &buf[..n])?;
    let reply = read_frame(&mut stream)?;
    hs.read_message(&reply, &mut buf).map_err(noise_err)?;
    let mut session = hs.into_transport_mode().map_err(noise_err)?;

    let challenge = read_frame(&mut stream)?;
    let n = session.read_message(&challenge, &mut buf).map_err(noise_err)?;
    let nonce: [u8; 32] = buf[..n].try_into().map_err(|_| Error::Transport)?;
    Ok((stream, session, nonce))
}

fn request(
    stream: &mut TcpStream,
    session: &mut snow::TransportState,
    buf: &mut [u8],
    plain: &[u8],
) -> Result<Vec<u8>, Error> {
    if plain.len() > NOISE_BUF - NOISE_TAG {
        return Err(Error::TooLarge);
    }
    let n = session.write_message(plain, buf).map_err(noise_err)?;
    write_frame(stream, &buf[..n])?;
    let frame = read_frame(stream)?;
    let n = session.read_message(&frame, buf).map_err(noise_err)?;
    Ok(buf[..n].to_vec())
}

/// Stores an envelope for `recipient` (their Ed25519 public key). `Ok` means the relay holds it.
pub fn put(relay_pub: &[u8; 32], addr: &str, recipient: &[u8; 32], wire: &[u8]) -> Result<(), Error> {
    if wire.len() > MAX_MESSAGE + 1024 {
        return Err(Error::TooLarge);
    }
    let (mut stream, mut session, _) = connect(relay_pub, addr)?;
    let mut buf = vec![0u8; NOISE_BUF];
    let mut req = Vec::with_capacity(1 + 32 + wire.len());
    req.push(OP_PUT);
    req.extend_from_slice(recipient);
    req.extend_from_slice(wire);
    match request(&mut stream, &mut session, &mut buf, &req)?.as_slice() {
        [OP_OK] => Ok(()),
        _ => Err(Error::Transport),
    }
}

/// Fetches envelopes waiting for `me`. Returns (relay id, envelope) pairs.
pub fn fetch(me: &Identity, relay_pub: &[u8; 32], addr: &str) -> Result<Vec<RelayItem>, Error> {
    let (mut stream, mut session, nonce) = connect(relay_pub, addr)?;
    let mut buf = vec![0u8; NOISE_BUF];
    let recipient = me.public().signing.to_bytes();
    let sig = me.sign(&signed_message(FETCH_CONTEXT, &nonce, &[])).to_bytes();
    let mut req = vec![OP_FETCH];
    req.extend_from_slice(&recipient);
    req.extend_from_slice(&sig);

    let header = request(&mut stream, &mut session, &mut buf, &req)?;
    if header.len() != 5 || header[0] != OP_ITEMS {
        return Err(Error::Transport);
    }
    let count = u32::from_le_bytes([header[1], header[2], header[3], header[4]]) as usize;
    if count > MAX_FETCH {
        return Err(Error::Transport);
    }
    let mut items = Vec::with_capacity(count);
    for _ in 0..count {
        let frame = read_frame(&mut stream)?;
        let n = session.read_message(&frame, &mut buf).map_err(noise_err)?;
        if n < 32 {
            return Err(Error::Transport);
        }
        let id: [u8; 32] = buf[..32].try_into().map_err(|_| Error::Transport)?;
        items.push((id, buf[32..n].to_vec()));
    }
    Ok(items)
}

/// Removes envelopes from `me`'s inbox once they are safely stored locally.
pub fn ack(me: &Identity, relay_pub: &[u8; 32], addr: &str, ids: &[[u8; 32]]) -> Result<(), Error> {
    if ids.is_empty() {
        return Ok(());
    }
    let (mut stream, mut session, nonce) = connect(relay_pub, addr)?;
    let mut buf = vec![0u8; NOISE_BUF];
    let recipient = me.public().signing.to_bytes();
    for id in ids {
        let sig = me.sign(&signed_message(ACK_CONTEXT, &nonce, id)).to_bytes();
        let mut req = vec![OP_ACK];
        req.extend_from_slice(&recipient);
        req.extend_from_slice(&sig);
        req.extend_from_slice(id);
        match request(&mut stream, &mut session, &mut buf, &req)?.as_slice() {
            [OP_OK] => {}
            _ => return Err(Error::Transport),
        }
    }
    Ok(())
}
