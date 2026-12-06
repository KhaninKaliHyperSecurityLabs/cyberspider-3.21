//! Polyglots. Author: khaninkali
//!
//! The whole trick is that the front door and the back door disagree about
//! what the file is. Front door sniffs magic bytes, sees a GIF, accepts it.
//! The CDN then serves it with whatever `Content-Type` the upload form
//! declared, and something downstream — a preview iframe, an S3 browser, a
//! `fetch()` in the chat view — reads the tail.
//!
//!
//! Nothing in this file is new. GIFAR is from 2008. It keeps working because
//! nobody re-tests it.

use anyhow::Result;
use rand::rngs::SmallRng;

use super::corrupt::{crc32, magic_intact, Corruptor, Expect, Family, Variant};
use super::sample::{MediaKind, Sample};

/// 1x1 transparent GIF89a, hand-assembled, byte-exact.
///
/// Do not "clean this up". The logical screen descriptor needs the global
/// colour table flag set and two entries or decoders bail before they reach
/// the trailer, and the trailer is the only part the ZIP reader cares about
/// being after.
const GIF_1PX: &[u8] = &[
    0x47, 0x49, 0x46, 0x38, 0x39, 0x61, // GIF89a
    0x01, 0x00, 0x01, 0x00, 0x80, 0x00, 0x00, // LSD, GCT, 2 colours
    0x00, 0x00, 0x00, 0xff, 0xff, 0xff, // GCT
    0x2c, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, // img desc
    0x02, 0x02, 0x44, 0x01, 0x00, // LZW min=2, 2 bytes, terminator
    0x3b, // trailer
];

#[derive(Debug)]
pub struct Gifar;

impl Corruptor for Gifar {
    fn name(&self) -> &'static str {
        "polyglot.gifar"
    }

    fn family(&self) -> Family {
        Family::Polyglot
    }

    fn kinds(&self) -> &'static [MediaKind] {
        &[MediaKind::Jpeg, MediaKind::Png]
    }

    fn applies(&self, s: &Sample) -> bool {
        matches!(s.kind, MediaKind::Jpeg | MediaKind::Png)
    }

    fn corrupt(&self, s: &Sample, _rng: &mut SmallRng) -> Result<Vec<Variant>> {
        // GIF header in front, original raster after the trailer, then a ZIP
        // with a single stored entry. Store, never deflate — a deflated entry
        // makes the ZIP unreadable to anything that only tolerates stored
        // (S3 presign previewers, most JS unzip libs).
        let mut out = Vec::with_capacity(GIF_1PX.len() + s.bytes.len() + 512);
        out.extend_from_slice(GIF_1PX);
        out.extend_from_slice(&s.bytes);

        let payload =
            b"<html><body><script>parent.postMessage(document.domain,'*')</script></body></html>";
        push_stored_zip(&mut out, "x.html", payload);

        if !magic_intact(MediaKind::Gif, &out) {
            anyhow::bail!("gifar header did not survive assembly");
        }

        Ok(vec![Variant {
            family: Family::Polyglot,
            corruptor: self.name(),
            bytes: out,
            expect: Expect::AcceptedCorrupt,
            note: "GIF+ZIP. Front door sees GIF, tail is a readable archive with HTML inside.",
        }])
    }
}

/// Local file header + data + central directory + EOCD, all stored.
fn push_stored_zip(buf: &mut Vec<u8>, name: &str, data: &[u8]) {
    let crc = crc32(data);
    let n = name.as_bytes();
    let off = buf.len() as u32;

    // local header
    buf.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
    buf.extend_from_slice(&20u16.to_le_bytes()); // version needed
    buf.extend_from_slice(&0u16.to_le_bytes()); // flags
    buf.extend_from_slice(&0u16.to_le_bytes()); // method: stored
    buf.extend_from_slice(&0u16.to_le_bytes()); // time
    buf.extend_from_slice(&0u16.to_le_bytes()); // date
    buf.extend_from_slice(&crc.to_le_bytes());
    buf.extend_from_slice(&(data.len() as u32).to_le_bytes());
    buf.extend_from_slice(&(data.len() as u32).to_le_bytes());
    buf.extend_from_slice(&(n.len() as u16).to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes()); // extra len
    buf.extend_from_slice(n);
    buf.extend_from_slice(data);

    let cd = buf.len() as u32;

    // central directory entry
    buf.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
    buf.extend_from_slice(&20u16.to_le_bytes()); // made by
    buf.extend_from_slice(&20u16.to_le_bytes()); // needed
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&crc.to_le_bytes());
    buf.extend_from_slice(&(data.len() as u32).to_le_bytes());
    buf.extend_from_slice(&(data.len() as u32).to_le_bytes());
    buf.extend_from_slice(&(n.len() as u16).to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes()); // ext attrs
    buf.extend_from_slice(&off.to_le_bytes());
    buf.extend_from_slice(n);

    let cd_size = buf.len() as u32 - cd;

    // EOCD
    buf.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&1u16.to_le_bytes()); // entries
    buf.extend_from_slice(&1u16.to_le_bytes());
    buf.extend_from_slice(&cd_size.to_le_bytes());
    buf.extend_from_slice(&cd.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
}
