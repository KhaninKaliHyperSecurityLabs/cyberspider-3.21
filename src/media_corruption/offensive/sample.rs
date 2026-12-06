// media/sample.rs
//! The artifact under test. Author: khaninkali
//!
//! A `Sample` is borrowed bytes plus what the platform *claims* they are.
//! The gap between `declared_mime` and `kind` is itself a finding, so both
//! are kept and neither is normalised away.

use std::borrow::Cow;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MediaKind {
    Jpeg,
    Png,
    Gif,
    Webp,
    Heic,
    Mp4,
    Webm,
    Svg,
    Unknown,
}

impl MediaKind {
    /// Deliberately permissive. A false positive costs one wasted request;
    /// a false negative costs a whole family.
    pub fn sniff(b: &[u8]) -> MediaKind {
        if b.starts_with(&[0xFF, 0xD8, 0xFF]) {
            return MediaKind::Jpeg;
        }
        if b.starts_with(&[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]) {
            return MediaKind::Png;
        }
        if b.starts_with(b"GIF87a") || b.starts_with(b"GIF89a") {
            return MediaKind::Gif;
        }
        if b.len() >= 12 && b.starts_with(b"RIFF") && &b[8..12] == b"WEBP" {
            return MediaKind::Webp;
        }
        if b.starts_with(&[0x1A, 0x45, 0xDF, 0xA3]) {
            return MediaKind::Webm;
        }
        if b.len() >= 12 && &b[4..8] == b"ftyp" {
            let brand = &b[8..12];
            return match brand {
                b"heic" | b"heix" | b"mif1" | b"hevc" => MediaKind::Heic,
                _ => MediaKind::Mp4,
            };
        }
        // SVG: skip BOM and leading whitespace, then look for the root tag
        // anywhere in the first half-kilobyte. XML decls and comments before
        // the root are normal and must not defeat the sniff.
        let head = &b[..b.len().min(512)];
        let trimmed = head.strip_prefix(&[0xEF, 0xBB, 0xBF][..]).unwrap_or(head);
        if trimmed.iter().any(|c| !c.is_ascii_whitespace()) {
            if let Ok(s) = std::str::from_utf8(trimmed) {
                if s.contains("<svg") {
                    return MediaKind::Svg;
                }
            }
        }
        MediaKind::Unknown
    }

    /// Minimal magic prefix, used to build registration probes. Only needs
    /// to satisfy `sniff`, not to decode.
    pub fn magic(self) -> &'static [u8] {
        match self {
            MediaKind::Jpeg => &[0xFF, 0xD8, 0xFF],
            MediaKind::Png => &[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A],
            MediaKind::Gif => b"GIF89a",
            MediaKind::Webp => b"RIFF\x00\x00\x00\x00WEBP",
            MediaKind::Heic => b"\x00\x00\x00\x20ftypheic",
            MediaKind::Mp4 => b"\x00\x00\x00\x20ftypisom",
            MediaKind::Webm => &[0x1A, 0x45, 0xDF, 0xA3],
            MediaKind::Svg => b"<svg xmlns=\"http://www.w3.org/2000/svg\"/>",
            MediaKind::Unknown => b"",
        }
    }

    /// The MIME label the transport should declare when the sample does not
    /// already carry one.
    pub fn mime(self) -> &'static str {
        match self {
            MediaKind::Jpeg => "image/jpeg",
            MediaKind::Png => "image/png",
            MediaKind::Gif => "image/gif",
            MediaKind::Webp => "image/webp",
            MediaKind::Heic => "image/heic",
            MediaKind::Mp4 => "video/mp4",
            MediaKind::Webm => "video/webm",
            MediaKind::Svg => "image/svg+xml",
            MediaKind::Unknown => "application/octet-stream",
        }
    }

    /// Safe upload extension for this kind.
    pub fn extension(self) -> &'static str {
        match self {
            MediaKind::Jpeg => "jpg",
            MediaKind::Png => "png",
            MediaKind::Gif => "gif",
            MediaKind::Webp => "webp",
            MediaKind::Heic => "heic",
            MediaKind::Mp4 => "mp4",
            MediaKind::Webm => "webm",
            MediaKind::Svg => "svg",
            MediaKind::Unknown => "bin",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Sample {
    pub bytes: Cow<'static, [u8]>,
    pub declared_mime: String,
    pub kind: MediaKind,
    pub origin: Option<String>,
}

impl Sample {
    pub fn from_bytes(bytes: Vec<u8>, declared_mime: &str, origin: Option<String>) -> Self {
        let kind = MediaKind::sniff(&bytes);
        Self {
            bytes: Cow::Owned(bytes),
            declared_mime: declared_mime.to_string(),
            kind,
            origin,
        }
    }

    /// Probe with magic bytes only. `kind` is forced to the requested value
    /// so the registry can ask "would you take a PNG" without a real PNG.
    pub fn sniff_only(kind: MediaKind) -> Self {
        Self {
            bytes: Cow::Borrowed(kind.magic()),
            declared_mime: String::new(),
            kind,
            origin: None,
        }
    }

    /// True when the platform's declared type disagrees with the bytes.
    pub fn mime_lies(&self) -> bool {
        let m = self.declared_mime.to_ascii_lowercase();
        match self.kind {
            MediaKind::Jpeg => !m.contains("jpeg") && !m.contains("jpg"),
            MediaKind::Png => !m.contains("png"),
            MediaKind::Gif => !m.contains("gif"),
            MediaKind::Webp => !m.contains("webp"),
            MediaKind::Heic => !m.contains("hei"),
            MediaKind::Mp4 => !m.contains("mp4"),
            MediaKind::Webm => !m.contains("webm"),
            MediaKind::Svg => !m.contains("svg"),
            MediaKind::Unknown => true,
        }
    }
}
