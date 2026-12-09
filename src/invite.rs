//! Contact invites and automatic contact setup.
//!
//! An invite is a short, checksummed string: `P2P1` followed by base32. It carries a device's
//! identity key, the address it can be reached at, a one-time nonce, an expiry, and an optional
//! relay. It can be shown as a QR code (see [`qr_svg`]) or pasted.
//!
//! Adding a contact: the scanning device sends a `Hello` to the inviter's address. The `Hello`
//! carries the scanner's identity, its address, its key bundle, and the invite nonce. The inviter
//! accepts it only if the nonce is one it issued, hasn't expired, and hasn't been used. Both sides
//! then become contacts with no typed keys or addresses.
//!
//! The invite itself isn't secret. Its safety comes from the nonce being single-use and
//! short-lived, and from the `Hello` being signed by the scanner's key.

use crate::error::Error;
use crate::identity::PublicIdentity;
use data_encoding::BASE32_NOPAD;
use qrcode::{Color, EcLevel, QrCode};

pub const INVITE_PREFIX: &str = "P2P1";
/// Invites expire after 24 hours.
pub const INVITE_TTL_SECS: u64 = 24 * 3_600;
const INVITE_VERSION: u8 = 1;
/// Largest `Hello` accepted. A key bundle is a few kilobytes.
pub const MAX_HELLO_BYTES: usize = 128 * 1024;

fn push_str(out: &mut Vec<u8>, s: &str) -> Result<(), Error> {
    let len = u8::try_from(s.len()).map_err(|_| Error::TooLarge)?;
    out.push(len);
    out.extend_from_slice(s.as_bytes());
    Ok(())
}

struct Reader<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let end = self.pos.checked_add(n).ok_or(Error::Malformed)?;
        let s = self.b.get(self.pos..end).ok_or(Error::Malformed)?;
        self.pos = end;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }
    fn str(&mut self) -> Result<String, Error> {
        let n = usize::from(self.u8()?);
        let bytes = self.take(n)?;
        String::from_utf8(bytes.to_vec()).map_err(|_| Error::Malformed)
    }
    fn done(&self) -> bool {
        self.pos == self.b.len()
    }
}

/// A contact invite. Encode it with [`Invite::encode`] and parse it with [`Invite::decode`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Invite {
    pub identity: PublicIdentity,
    pub address: String,
    pub nonce: [u8; 16],
    /// Unix seconds after which the invite is void.
    pub expires_at: u64,
    pub relay: Option<([u8; 32], String)>,
}

impl Invite {
    pub fn encode(&self) -> Result<String, Error> {
        let mut out = vec![INVITE_VERSION];
        out.extend_from_slice(&self.identity.to_bytes());
        push_str(&mut out, &self.address)?;
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.expires_at.to_be_bytes());
        match &self.relay {
            None => out.push(0),
            Some((key, addr)) => {
                out.push(1);
                out.extend_from_slice(key);
                push_str(&mut out, addr)?;
            }
        }
        let check = blake3::hash(&out);
        out.extend_from_slice(&check.as_bytes()[..4]);
        Ok(format!("{INVITE_PREFIX}{}", BASE32_NOPAD.encode(&out)))
    }

    /// Parses an invite. Spaces around it and lowercase letters are fine, since people paste
    /// invites by hand. A wrong checksum is rejected.
    pub fn decode(text: &str) -> Result<Self, Error> {
        let text = text.trim().to_ascii_uppercase();
        let body = text.strip_prefix(INVITE_PREFIX).ok_or(Error::Malformed)?;
        let bytes = BASE32_NOPAD.decode(body.as_bytes()).map_err(|_| Error::Malformed)?;
        if bytes.len() < 4 {
            return Err(Error::Malformed);
        }
        let (payload, check) = bytes.split_at(bytes.len() - 4);
        if &blake3::hash(payload).as_bytes()[..4] != check {
            return Err(Error::Malformed);
        }

        let mut r = Reader { b: payload, pos: 0 };
        if r.u8()? != INVITE_VERSION {
            return Err(Error::UnsupportedVersion);
        }
        let identity = PublicIdentity::from_bytes(r.take(64)?).ok_or(Error::Malformed)?;
        let address = r.str()?;
        let nonce: [u8; 16] = r.take(16)?.try_into().map_err(|_| Error::Malformed)?;
        let expires_at = u64::from_be_bytes(r.take(8)?.try_into().map_err(|_| Error::Malformed)?);
        let relay = match r.u8()? {
            0 => None,
            1 => {
                let key: [u8; 32] = r.take(32)?.try_into().map_err(|_| Error::Malformed)?;
                Some((key, r.str()?))
            }
            _ => return Err(Error::Malformed),
        };
        if !r.done() {
            return Err(Error::Malformed);
        }
        Ok(Self { identity, address, nonce, expires_at, relay })
    }
}

/// The message a scanning device sends to the inviter. It's signed by the scanner's key, via the envelope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hello {
    pub identity: PublicIdentity,
    /// Where the scanner can be reached directly.
    pub address: String,
    pub nonce: [u8; 16],
    /// The scanner's Double Ratchet key bundle, so the inviter can start a session right away.
    pub bundle: Vec<u8>,
}

impl Hello {
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut out = self.identity.to_bytes().to_vec();
        push_str(&mut out, &self.address)?;
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&u16::try_from(self.bundle.len()).map_err(|_| Error::TooLarge)?.to_be_bytes());
        out.extend_from_slice(&self.bundle);
        if out.len() > MAX_HELLO_BYTES {
            return Err(Error::TooLarge);
        }
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_HELLO_BYTES {
            return Err(Error::TooLarge);
        }
        let mut r = Reader { b: bytes, pos: 0 };
        let identity = PublicIdentity::from_bytes(r.take(64)?).ok_or(Error::Malformed)?;
        let address = r.str()?;
        let nonce: [u8; 16] = r.take(16)?.try_into().map_err(|_| Error::Malformed)?;
        let n = u16::from_be_bytes(r.take(2)?.try_into().map_err(|_| Error::Malformed)?);
        let bundle = r.take(usize::from(n))?.to_vec();
        if !r.done() {
            return Err(Error::Malformed);
        }
        Ok(Self { identity, address, nonce, bundle })
    }
}

/// The modules of a QR code, row by row (`true` is dark), without a quiet zone. Apps that draw their own
/// QR code (for example with Compose) use this instead of the SVG.
pub fn qr_modules(text: &str) -> Result<(usize, Vec<bool>), Error> {
    let code = QrCode::with_error_correction_level(text.as_bytes(), EcLevel::M).map_err(|_| Error::TooLarge)?;
    let dark = code.to_colors().into_iter().map(|c| c == Color::Dark).collect();
    Ok((code.width(), dark))
}

/// Renders text as an SVG QR code, with a four-module quiet zone. Medium error correction.
pub fn qr_svg(text: &str) -> Result<String, Error> {
    let code = QrCode::with_error_correction_level(text.as_bytes(), EcLevel::M).map_err(|_| Error::TooLarge)?;
    let width = code.width();
    let colors = code.to_colors();
    let quiet = 4;
    let size = width + 2 * quiet;
    let mut path = String::new();
    for y in 0..width {
        for x in 0..width {
            if colors[y * width + x] == Color::Dark {
                path.push_str(&format!("M{},{}h1v1h-1z", x + quiet, y + quiet));
            }
        }
    }
    Ok(format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {size} {size}" shape-rendering="crispEdges"><rect width="{size}" height="{size}" fill="#ffffff"/><path fill="#000000" d="{path}"/></svg>"##
    ))
}
