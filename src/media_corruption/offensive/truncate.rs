// media/truncate.rs
//! Header-valid, body-short. Author: khaninkali
//!
//! The cheapest family that still produces `AcceptedCorrupt`. Every marker
//! here is a real one, so the file sniffs clean and the front door waves it
//! through; the decoder is the thing that notices.
//!
//! Truncation is interesting precisely because it is *not* a hard failure.
//! libjpeg in tolerant mode renders grey to EOF and returns success. libpng
//! returns a partial raster with a warning that the caller usually drops.
//! Either way a thumbnail gets written and stored, and that thumbnail is the
//! finding.
//!
//! Where we cut matters more than how much we cut, so cuts are anchored to
//! structures rather than to a byte count.

use anyhow::Result;
use rand::rngs::SmallRng;
use rand::Rng;

use super::corrupt::{find, Corruptor, Expect, Family, Variant};
use super::sample::{MediaKind, Sample};

#[derive(Debug)]
pub struct JpegScanCut;

impl Corruptor for JpegScanCut {
    fn name(&self) -> &'static str {
        "truncate.jpeg_scan"
    }
    fn family(&self) -> Family {
        Family::Truncate
    }
    fn kinds(&self) -> &'static [MediaKind] {
        &[MediaKind::Jpeg]
    }

    fn corrupt(&self, s: &Sample, rng: &mut SmallRng) -> Result<Vec<Variant>> {
        // SOS is FF DA. Everything after the header pair is entropy-coded
        // scan data; cutting there is a legal file with a short scan.
        let Some(sos) = find(&s.bytes, &[0xFF, 0xDA]) else {
            anyhow::bail!("no SOS marker");
        };
        if s.bytes.len() < sos + 20 {
            anyhow::bail!("scan already shorter than the cut window");
        }
        let floor = sos + 12; // past the SOS length field and header
        let cut = rng.gen_range(floor..s.bytes.len());

        Ok(vec![Variant {
            family: Family::Truncate,
            corruptor: self.name(),
            bytes: s.bytes[..cut].to_vec(),
            expect: Expect::AcceptedCorrupt,
            note: "cut inside entropy-coded scan; tolerant decoders emit grey to EOF and succeed",
        }])
    }
}

#[derive(Debug)]
pub struct JpegHeaderCut;

impl Corruptor for JpegHeaderCut {
    fn name(&self) -> &'static str {
        "truncate.jpeg_header"
    }
    fn family(&self) -> Family {
        Family::Truncate
    }
    fn kinds(&self) -> &'static [MediaKind] {
        &[MediaKind::Jpeg]
    }

    fn corrupt(&self, s: &Sample, rng: &mut SmallRng) -> Result<Vec<Variant>> {
        // Harder cut: mid-SOS header, before any scan data exists. Decoders
        // that only validate SOI+APP0 reject this; decoders that lazily walk
        // markers return a zero-size image instead of an error, which is the
        // drift we're hunting.
        let Some(sos) = find(&s.bytes, &[0xFF, 0xDA]) else {
            anyhow::bail!("no SOS marker");
        };
        let end = (sos + 12).min(s.bytes.len());
        if end <= sos + 2 {
            anyhow::bail!("SOS header already ends at the cut point");
        }
        let cut = rng.gen_range(sos + 2..end);
        Ok(vec![Variant {
            family: Family::Truncate,
            corruptor: self.name(),
            bytes: s.bytes[..cut].to_vec(),
            expect: Expect::RejectServerError,
            note: "cut inside SOS header, no scan data at all",
        }])
    }
}

#[derive(Debug)]
pub struct PngIdatCut;

impl Corruptor for PngIdatCut {
    fn name(&self) -> &'static str {
        "truncate.png_idat"
    }
    fn family(&self) -> Family {
        Family::Truncate
    }
    fn kinds(&self) -> &'static [MediaKind] {
        &[MediaKind::Png]
    }

    fn corrupt(&self, s: &Sample, rng: &mut SmallRng) -> Result<Vec<Variant>> {
        let Some(idat) = find(&s.bytes, b"IDAT") else {
            anyhow::bail!("no IDAT");
        };
        // idat points at the type, so +4 is the first zlib byte and the
        // declared length sits at idat-4. Cutting past the zlib header but
        // before its terminator leaves a truncated inflate stream.
        let start = idat + 4;
        if s.bytes.len() < start + 8 {
            anyhow::bail!("IDAT too short to cut");
        }
        let cut = rng.gen_range(start + 2..s.bytes.len());
        Ok(vec![Variant {
            family: Family::Truncate,
            corruptor: self.name(),
            bytes: s.bytes[..cut].to_vec(),
            expect: Expect::AcceptedCorrupt,
            note: "truncated zlib stream inside IDAT; partial raster with warning, no hard error",
        }])
    }
}

#[derive(Debug)]
pub struct GifFrameCut;

impl Corruptor for GifFrameCut {
    fn name(&self) -> &'static str {
        "truncate.gif_frame"
    }
    fn family(&self) -> Family {
        Family::Truncate
    }
    fn kinds(&self) -> &'static [MediaKind] {
        &[MediaKind::Gif]
    }

    fn corrupt(&self, s: &Sample, rng: &mut SmallRng) -> Result<Vec<Variant>> {
        // Image separator is 0x2C. Cut inside the frame's LZW sub-blocks.
        let Some(sep) = s.bytes.iter().position(|&b| b == 0x2C) else {
            anyhow::bail!("no image separator");
        };
        let start = sep + 10; // past the descriptor
        if s.bytes.len() < start + 4 {
            anyhow::bail!("frame too short to cut");
        }
        let cut = rng.gen_range(start..s.bytes.len());
        Ok(vec![Variant {
            family: Family::Truncate,
            corruptor: self.name(),
            bytes: s.bytes[..cut].to_vec(),
            expect: Expect::AcceptedCorrupt,
            note:
                "cut mid LZW sub-block, no trailer; decoders that stop on EOF still emit the frame",
        }])
    }
}

#[derive(Debug)]
pub struct Mp4MdatCut;

impl Corruptor for Mp4MdatCut {
    fn name(&self) -> &'static str {
        "truncate.mp4_mdat"
    }
    fn family(&self) -> Family {
        Family::Truncate
    }
    fn kinds(&self) -> &'static [MediaKind] {
        &[MediaKind::Mp4]
    }

    fn corrupt(&self, s: &Sample, rng: &mut SmallRng) -> Result<Vec<Variant>> {
        let Some(mdat) = find(&s.bytes, b"mdat") else {
            anyhow::bail!("no mdat");
        };
        let start = mdat + 4;
        if s.bytes.len() < start + 1024 {
            anyhow::bail!("mdat too short");
        }
        // The moov box stays intact and its stco/stsz tables keep promising
        // samples that no longer exist. That mismatch is the whole point.
        let cut = rng.gen_range(start + 512..s.bytes.len());
        Ok(vec![Variant {
            family: Family::Truncate,
            corruptor: self.name(),
            bytes: s.bytes[..cut].to_vec(),
            expect: Expect::AcceptedCorrupt,
            note: "mdat truncated, moov intact and still indexing the missing samples",
        }])
    }
}
