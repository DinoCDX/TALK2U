//! Message bodies: the plaintext carried inside an envelope.
//!
//! - `Text`: up to 1 MiB, optionally replying to another message.
//! - `Edit`: replaces the text of an earlier text message from the same sender.
//! - `Delete`: removes an earlier message for everyone (sender or group admin).
//! - `Roster`: a signed group membership list, sent by a group admin.
//! - `Media`: an image, video, or sticker, validated by `media`.
//! - `Emoji`: a single emoji or short emoji sequence.

use crate::error::Error;
use crate::media::{self, MediaKind};

pub type MessageId = [u8; 16];

/// Largest encoded body accepted for one message (16 MiB). Larger bodies are split
/// across envelopes by the messenger.
pub const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Largest text message, in UTF-8 bytes (1 MiB).
pub const MAX_TEXT_BYTES: usize = 1024 * 1024;

const TAG_TEXT: u8 = 1;
const TAG_EDIT: u8 = 2;
const TAG_DELETE: u8 = 3;
const TAG_ROSTER: u8 = 4;
const TAG_MEDIA: u8 = 5;
const TAG_EMOJI: u8 = 6;
const TAG_RATCHET: u8 = 7;
const TAG_BUNDLE: u8 = 8;
const TAG_HELLO: u8 = 9;
/// Largest key bundle accepted (a few kilobytes in practice).
pub const MAX_BUNDLE_BYTES: usize = 64 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Body {
    Text { reply_to: Option<MessageId>, text: String },
    Edit { target: MessageId, text: String },
    Delete { target: MessageId },
    /// A signed group roster, encoded by `SignedRoster::to_bytes`.
    Roster(Vec<u8>),
    /// An image, video, or sticker. `data` must match `mime` and `kind`.
    Media { kind: MediaKind, mime: String, data: Vec<u8> },
    /// One emoji or a short emoji sequence.
    Emoji(String),
    /// A Double Ratchet ciphertext for a direct chat. Carries the real content inside.
    Ratchet(Vec<u8>),
    /// A device's key bundle, used to start a Double Ratchet session.
    Bundle(Vec<u8>),
    /// An invite acceptance: sent by the scanner to the inviter. See `invite::Hello`.
    Hello(Vec<u8>),
}

impl Body {
    /// Checks limits and content. Senders call this before sending, and receivers
    /// call it on decode.
    pub fn validate(&self) -> Result<(), Error> {
        match self {
            Body::Text { text, .. } | Body::Edit { text, .. } => {
                if text.len() > MAX_TEXT_BYTES {
                    return Err(Error::TooLarge);
                }
            }
            Body::Emoji(e) => {
                if e.is_empty() || e.len() > media::MAX_EMOJI_BYTES {
                    return Err(Error::Malformed);
                }
            }
            Body::Media { kind, mime, data } => media::validate(*kind, mime, data)?,
            Body::Bundle(b) => {
                if b.len() > MAX_BUNDLE_BYTES {
                    return Err(Error::TooLarge);
                }
            }
            Body::Hello(h) => {
                if h.len() > crate::invite::MAX_HELLO_BYTES {
                    return Err(Error::TooLarge);
                }
            }
            Body::Ratchet(c) => {
                if c.is_empty() {
                    return Err(Error::Malformed);
                }
            }
            Body::Delete { .. } | Body::Roster(_) => {}
        }
        Ok(())
    }

    pub fn encode(&self) -> Vec<u8> {
        match self {
            Body::Text { reply_to, text } => {
                let mut out = vec![TAG_TEXT];
                match reply_to {
                    Some(id) => {
                        out.push(1);
                        out.extend_from_slice(id);
                    }
                    None => out.push(0),
                }
                out.extend_from_slice(text.as_bytes());
                out
            }
            Body::Edit { target, text } => {
                let mut out = vec![TAG_EDIT];
                out.extend_from_slice(target);
                out.extend_from_slice(text.as_bytes());
                out
            }
            Body::Delete { target } => {
                let mut out = vec![TAG_DELETE];
                out.extend_from_slice(target);
                out
            }
            Body::Roster(bytes) => {
                let mut out = vec![TAG_ROSTER];
                out.extend_from_slice(bytes);
                out
            }
            Body::Media { kind, mime, data } => {
                let mut out = vec![TAG_MEDIA, *kind as u8, mime.len() as u8];
                out.extend_from_slice(mime.as_bytes());
                out.extend_from_slice(data);
                out
            }
            Body::Hello(bytes) => {
                let mut out = vec![TAG_HELLO];
                out.extend_from_slice(bytes);
                out
            }
            Body::Ratchet(bytes) => {
                let mut out = vec![TAG_RATCHET];
                out.extend_from_slice(bytes);
                out
            }
            Body::Bundle(bytes) => {
                let mut out = vec![TAG_BUNDLE];
                out.extend_from_slice(bytes);
                out
            }
            Body::Emoji(text) => {
                let mut out = vec![TAG_EMOJI];
                out.extend_from_slice(text.as_bytes());
                out
            }
        }
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let body = Self::decode_unchecked(bytes)?;
        body.validate()?;
        Ok(body)
    }

    fn decode_unchecked(bytes: &[u8]) -> Result<Self, Error> {
        let (&tag, rest) = bytes.split_first().ok_or(Error::Malformed)?;
        match tag {
            TAG_TEXT => {
                let (&flag, rest) = rest.split_first().ok_or(Error::Malformed)?;
                let (reply_to, text) = match flag {
                    0 => (None, rest),
                    1 => {
                        if rest.len() < 16 {
                            return Err(Error::Malformed);
                        }
                        let (id, text) = rest.split_at(16);
                        let id: MessageId = id.try_into().map_err(|_| Error::Malformed)?;
                        (Some(id), text)
                    }
                    _ => return Err(Error::Malformed),
                };
                Ok(Body::Text { reply_to, text: utf8(text)? })
            }
            TAG_EDIT => {
                if rest.len() < 16 {
                    return Err(Error::Malformed);
                }
                let (id, text) = rest.split_at(16);
                let target: MessageId = id.try_into().map_err(|_| Error::Malformed)?;
                Ok(Body::Edit { target, text: utf8(text)? })
            }
            TAG_DELETE => {
                let target: MessageId = rest.try_into().map_err(|_| Error::Malformed)?;
                Ok(Body::Delete { target })
            }
            TAG_ROSTER => Ok(Body::Roster(rest.to_vec())),
            TAG_MEDIA => {
                let (&kind_byte, rest) = rest.split_first().ok_or(Error::Malformed)?;
                let (&mime_len, rest) = rest.split_first().ok_or(Error::Malformed)?;
                let mime_len = usize::from(mime_len);
                if rest.len() < mime_len {
                    return Err(Error::Malformed);
                }
                let kind = MediaKind::from_u8(kind_byte).ok_or(Error::Malformed)?;
                let mime = utf8(&rest[..mime_len])?;
                let data = rest[mime_len..].to_vec();
                Ok(Body::Media { kind, mime, data })
            }
            TAG_EMOJI => Ok(Body::Emoji(utf8(rest)?)),
            TAG_RATCHET => Ok(Body::Ratchet(rest.to_vec())),
            TAG_BUNDLE => Ok(Body::Bundle(rest.to_vec())),
            TAG_HELLO => Ok(Body::Hello(rest.to_vec())),
            _ => Err(Error::Malformed),
        }
    }
}

fn utf8(bytes: &[u8]) -> Result<String, Error> {
    String::from_utf8(bytes.to_vec()).map_err(|_| Error::Malformed)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PNG: &[u8] = &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 1, 2, 3];

    #[test]
    fn text_roundtrip_with_and_without_reply() {
        for body in [
            Body::Text { reply_to: None, text: "hi".into() },
            Body::Text { reply_to: Some([9; 16]), text: "re: hi".into() },
            Body::Text { reply_to: None, text: String::new() },
        ] {
            assert_eq!(Body::decode(&body.encode()).unwrap(), body);
        }
    }

    #[test]
    fn edit_delete_roster_roundtrip() {
        let edit = Body::Edit { target: [5; 16], text: "fixed typo".into() };
        let delete = Body::Delete { target: [6; 16] };
        let roster = Body::Roster(vec![1, 2, 3]);
        assert_eq!(Body::decode(&edit.encode()).unwrap(), edit);
        assert_eq!(Body::decode(&delete.encode()).unwrap(), delete);
        assert_eq!(Body::decode(&roster.encode()).unwrap(), roster);
    }

    #[test]
    fn media_and_emoji_roundtrip() {
        let image = Body::Media { kind: MediaKind::Image, mime: "image/png".into(), data: PNG.to_vec() };
        let emoji = Body::Emoji("🎉".into());
        assert_eq!(Body::decode(&image.encode()).unwrap(), image);
        assert_eq!(Body::decode(&emoji.encode()).unwrap(), emoji);
    }

    #[test]
    fn forged_media_is_rejected_on_decode() {
        // Declares a JPEG but carries PNG bytes.
        let forged = Body::Media { kind: MediaKind::Image, mime: "image/jpeg".into(), data: PNG.to_vec() };
        assert_eq!(Body::decode(&forged.encode()), Err(Error::Malformed));
    }

    #[test]
    fn oversize_text_is_rejected_on_decode() {
        let mut bytes = vec![TAG_TEXT, 0];
        bytes.extend(std::iter::repeat_n(b'a', MAX_TEXT_BYTES + 1));
        assert_eq!(Body::decode(&bytes), Err(Error::TooLarge));
    }

    #[test]
    fn empty_or_long_emoji_rejected() {
        assert_eq!(Body::Emoji(String::new()).validate(), Err(Error::Malformed));
        assert_eq!(Body::Emoji("x".repeat(33)).validate(), Err(Error::Malformed));
    }

    #[test]
    fn malformed_bodies_rejected() {
        assert_eq!(Body::decode(&[]), Err(Error::Malformed));
        assert_eq!(Body::decode(&[99]), Err(Error::Malformed));
        assert_eq!(Body::decode(&[TAG_EDIT, 1, 2]), Err(Error::Malformed));
        assert_eq!(Body::decode(&[TAG_DELETE, 1]), Err(Error::Malformed));
        assert_eq!(Body::decode(&[TAG_TEXT, 0, 0xff]), Err(Error::Malformed));
        assert_eq!(Body::decode(&[TAG_TEXT, 7]), Err(Error::Malformed));
    }
}
