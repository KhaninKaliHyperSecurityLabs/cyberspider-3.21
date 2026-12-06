// media/bomb.rs
//! Decompression and dimension bombs. Author: khaninkali
//!
//! Every one of these produces a file that is *valid* at the header and
//! absurd once decoded. The front door sniffs, passes it, and hands it to a
//! transcoder that tries to allocate the declared canvas.
//!
//! Two rules here:
//!  - Always recompute checksums. A PNG with a stale IHDR CRC is rejected by
//!    half the libraries before the size is ever read, and then you're
//!    testing the checksum code, not the allocator.
//!  - Never touch the pixel data. The IDAT mismatch is the point; if we
//!    rewrote it we'd have a real image and no bomb.

use anyhow::Result;
use rand::rngs::SmallRng;

use super::corrupt::{crc32, magic_intact, Corruptor, Expect, Family, Variant};
use super::sample::{MediaKind, Sample};

/// 0xFFFF² = 4.29e9 pixels. At 4 bytes/px that's ~17 GB of RGBA if the
/// decoder is naive, and most are.
const LIE: u32 = 0xFFFF;

#[derive(Debug)]
pub struct PngIhdr;

impl Corruptor for PngIhdr {
    fn name(&self) -> &'static str {
        "bomb.png_ihdr"
    }
    fn family(&self) -> Family {
        Family::Bomb
    }
    fn kinds(&self) -> &'static [MediaKind] {
        &[MediaKind::Png]
    }

    fn applies(&self, s: &Sample) -> bool {
        // IHDR must be the first chunk and must be 13 bytes, or we're not
        // looking at something worth patching.
        s.bytes.len() >= 33
            && &s.bytes[12..16] == b"IHDR"
            && u32::from_be_bytes([s.bytes[16], s.bytes[17], s.bytes[18], s.bytes[19]]) == 13
    }

    fn corrupt(&self, s: &Sample, _rng: &mut SmallRng) -> Result<Vec<Variant>> {
        if s.bytes.len() < 33 || &s.bytes[12..16] != b"IHDR" {
            anyhow::bail!("not a PNG with an IHDR chunk");
        }
        let mut out = s.bytes.to_vec();
        out[16..20].copy_from_slice(&LIE.to_be_bytes()); // width
        out[20..24].copy_from_slice(&LIE.to_be_bytes()); // height

        // IHDR data spans 16..29 (type + 13). CRC field is 29..33.
        let crc = crc32(&out[12..29]);
        out[29..33].copy_from_slice(&crc.to_be_bytes());

        if !magic_intact(MediaKind::Png, &out) {
            anyhow::bail!("png_ihdr lost the signature");
        }

        Ok(vec![Variant {
            family: Family::Bomb,
            corruptor: self.name(),
            bytes: out,
            expect: Expect::Stall,
            note: "IHDR 65535x65535 with a corrected CRC. IDAT left mismatched on purpose.",
        }])
    }
}

#[derive(Debug)]
pub struct GifLsd;

impl Corruptor for GifLsd {
    fn name(&self) -> &'static str {
        "bomb.gif_lsd"
    }
    fn family(&self) -> Family {
        Family::Bomb
    }
    fn kinds(&self) -> &'static [MediaKind] {
        &[MediaKind::Gif]
    }

    fn corrupt(&self, s: &Sample, _rng: &mut SmallRng) -> Result<Vec<Variant>> {
        if s.bytes.len() < 10 {
            anyhow::bail!("too short for an LSD");
        }
        let mut out = s.bytes.to_vec();
        out[6..8].copy_from_slice(&(LIE as u16).to_le_bytes());
        out[8..10].copy_from_slice(&(LIE as u16).to_le_bytes());
        // GIF has no checksum. Decoders trust the LSD and allocate; the frame
        // descriptors inside still say 1x1, so the canvas is huge and empty.
        Ok(vec![Variant {
            family: Family::Bomb,
            corruptor: self.name(),
            bytes: out,
            expect: Expect::Stall,
            note: "LSD 65535x65535, frame descriptors untouched. Canvas bomb, no checksum to fix.",
        }])
    }
}

#[derive(Debug)]
pub struct WebpVp8x;

impl Corruptor for WebpVp8x {
    fn name(&self) -> &'static str {
        "bomb.webp_vp8x"
    }
    fn family(&self) -> Family {
        Family::Bomb
    }
    fn kinds(&self) -> &'static [MediaKind] {
        &[MediaKind::Webp]
    }

    fn applies(&self, s: &Sample) -> bool {
        s.bytes.len() >= 30 && &s.bytes[12..16] == b"VP8X"
    }

    fn corrupt(&self, s: &Sample, _rng: &mut SmallRng) -> Result<Vec<Variant>> {
        let mut out = s.bytes.to_vec();
        // Canvas is stored as width-1 / height-1, 24-bit LE, at 24..27 and
        // 27..30. Chunk length is unchanged so the RIFF size at offset 4
        // stays correct — no fixup needed, which is exactly why this one is
        // cheap and lands.
        out[24..27].copy_from_slice(&[0xFF, 0xFF, 0xFF]);
        out[27..30].copy_from_slice(&[0xFF, 0xFF, 0xFF]);
        if !magic_intact(MediaKind::Webp, &out) {
            anyhow::bail!("vp8x lost the RIFF/WEBP framing");
        }
        Ok(vec![Variant {
            family: Family::Bomb,
            corruptor: self.name(),
            bytes: out,
            expect: Expect::Stall,
            note:
                "VP8X canvas 2^24-1 square. RIFF size untouched because chunk length is unchanged.",
        }])
    }
}

#[derive(Debug)]
pub struct SvgNest;

impl Corruptor for SvgNest {
    fn name(&self) -> &'static str {
        "bomb.svg_nest"
    }
    fn family(&self) -> Family {
        Family::Bomb
    }
    fn kinds(&self) -> &'static [MediaKind] {
        &[MediaKind::Svg]
    }

    fn corrupt(&self, _s: &Sample, rng: &mut SmallRng) -> Result<Vec<Variant>> {
        use rand::Rng;
        // Depth matters more than width: rsvg and librsvg recurse, and the
        // stack dies well before the heap does.
        let depth = rng.gen_range(4_000..12_000);
        let mut out = String::with_capacity(depth * 12 + 128);
        out.push_str("<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 1 1\">");
        for _ in 0..depth {
            out.push_str("<g>");
        }
        out.push_str("<rect width=\"1\" height=\"1\"/>");
        for _ in 0..depth {
            out.push_str("</g>");
        }
        out.push_str("</svg>");

        Ok(vec![Variant {
            family: Family::Bomb,
            corruptor: self.name(),
            bytes: out.into_bytes(),
            expect: Expect::Stall,
            note: "Deep <g> recursion. Targets stack, not heap.",
        }])
    }
}
