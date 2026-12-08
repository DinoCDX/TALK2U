//! Media kinds and validation.
//!
//! Each payload's magic bytes must match its declared type. This stops a file from
//! claiming to be a picture while carrying something else. Validation is shallow: it
//! checks signatures and sizes, not full file structure. Decoding media in the UI is
//! a separate attack surface, so decoders should run sandboxed.

use crate::error::Error;

/// Limits, in bytes. Video leaves headroom under the 16 MiB body cap for ratchet framing.
pub const MAX_IMAGE_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_STICKER_BYTES: usize = 512 * 1024;
pub const MAX_VIDEO_BYTES: usize = 15 * 1024 * 1024;
pub const MAX_EMOJI_BYTES: usize = 32;
const MAX_MIME_BYTES: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MediaKind {
    Image = 1,
    Video = 2,
    Sticker = 3,
}

impl MediaKind {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(MediaKind::Image),
            2 => Some(MediaKind::Video),
            3 => Some(MediaKind::Sticker),
            _ => None,
        }
    }
}

/// Checks that `data` is a `mime` file of an allowed kind and size.
pub fn validate(kind: MediaKind, mime: &str, data: &[u8]) -> Result<(), Error> {
    if mime.len() > MAX_MIME_BYTES {
        return Err(Error::Malformed);
    }
    let (allowed, limit): (&[&str], usize) = match kind {
        MediaKind::Image => (&["image/png", "image/jpeg", "image/gif", "image/webp"], MAX_IMAGE_BYTES),
        MediaKind::Sticker => (&["image/png", "image/webp"], MAX_STICKER_BYTES),
        MediaKind::Video => (&["video/mp4", "video/webm"], MAX_VIDEO_BYTES),
    };
    if !allowed.contains(&mime) {
        return Err(Error::Malformed);
    }
    if data.is_empty() || data.len() > limit {
        return Err(Error::TooLarge);
    }
    if sniff(data) != Some(mime) {
        return Err(Error::Malformed);
    }
    Ok(())
}

/// Identifies a file from its leading bytes.
pub fn sniff(d: &[u8]) -> Option<&'static str> {
    if d.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        Some("image/png")
    } else if d.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some("image/jpeg")
    } else if d.starts_with(b"GIF87a") || d.starts_with(b"GIF89a") {
        Some("image/gif")
    } else if d.len() >= 12 && d[..4] == b"RIFF"[..] && d[8..12] == b"WEBP"[..] {
        Some("image/webp")
    } else if d.len() >= 12 && d[4..8] == b"ftyp"[..] {
        Some("video/mp4")
    } else if d.starts_with(&[0x1A, 0x45, 0xDF, 0xA3]) {
        Some("video/webm")
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PNG: &[u8] = &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 0];

    #[test]
    fn valid_files_pass() {
        assert!(validate(MediaKind::Image, "image/png", PNG).is_ok());
        assert!(validate(MediaKind::Sticker, "image/png", PNG).is_ok());
        let mp4 = [0, 0, 0, 0x18, b'f', b't', b'y', b'p', b'i', b's', b'o', b'm', 0, 0];
        assert!(validate(MediaKind::Video, "video/mp4", &mp4).is_ok());
    }

    #[test]
    fn declared_type_must_match_contents() {
        assert_eq!(validate(MediaKind::Image, "image/jpeg", PNG), Err(Error::Malformed));
        assert_eq!(validate(MediaKind::Image, "image/png", b"not a png at all"), Err(Error::Malformed));
    }

    #[test]
    fn kind_limits_mime_types() {
        assert_eq!(validate(MediaKind::Image, "video/mp4", PNG), Err(Error::Malformed));
        assert_eq!(validate(MediaKind::Sticker, "image/jpeg", PNG), Err(Error::Malformed));
    }

    #[test]
    fn sizes_are_enforced() {
        let mut big_sticker = PNG.to_vec();
        big_sticker.resize(MAX_STICKER_BYTES + 1, 0);
        assert_eq!(validate(MediaKind::Sticker, "image/png", &big_sticker), Err(Error::TooLarge));
        assert_eq!(validate(MediaKind::Image, "image/png", &[]), Err(Error::TooLarge));
    }
}
