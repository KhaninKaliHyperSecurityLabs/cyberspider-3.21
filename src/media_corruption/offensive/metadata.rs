// media/metadata.rs
//!  Author: khaninkali
//!
//! Nothing here changes a single pixel. Every payload lands in an APPn
//! segment or a text chunk that the platform's own metadata pass reads
//! *before* it decodes anything — which is why this family is worth its
//! cost even though it is not a bomb.
//!
//! Segments are assembled and spliced after SOI rather than patched into an
//! existing file, so originals that already carry EXIF don't produce
//! duplicate-segment ambiguity.

use anyhow::Result;
use rand::rngs::SmallRng;

use super::corrupt::{magic_intact, Corruptor, Expect, Family, Variant};
use super::sample::{MediaKind, Sample};

/// FF E1, length, payload. Max payload is 65533.
fn app1(payload: &[u8]) -> Result<Vec<u8>> {
    if payload.len() > 65533 {
        anyhow::bail!("APP1 payload {} exceeds segment limit", payload.len());
    }
    let mut v = Vec::with_capacity(payload.len() + 4);
    v.extend_from_slice(&[0xFF, 0xE1]);
    v.extend_from_slice(&((payload.len() + 2) as u16).to_be_bytes());
    v.extend_from_slice(payload);
    Ok(v)
}

/// SOI, segment, then the untouched remainder.
fn splice(s: &Sample, seg: &[u8]) -> Result<Vec<u8>> {
    if !s.bytes.starts_with(&[0xFF, 0xD8]) {
        anyhow::bail!("not a JPEG");
    }
    let mut out = Vec::with_capacity(s.bytes.len() + seg.len());
    out.extend_from_slice(&s.bytes[..2]);
    out.extend_from_slice(seg);
    out.extend_from_slice(&s.bytes[2..]);
    Ok(out)
}

#[derive(Debug)]
pub struct ExifCountLie;

impl Corruptor for ExifCountLie {
    fn name(&self) -> &'static str {
        "metadata.exif_count_lie"
    }
    fn family(&self) -> Family {
        Family::Metadata
    }
    fn kinds(&self) -> &'static [MediaKind] {
        &[MediaKind::Jpeg]
    }

    fn corrupt(&self, s: &Sample, _rng: &mut SmallRng) -> Result<Vec<Variant>> {
        // Big-endian TIFF, IFD0 at offset 8, entry count 0xFFFF, then four
        // genuine 12-byte entries and no more. Parsers that trust the count
        // walk 65535 * 12 bytes past the segment into the scan data.
        let mut tiff = Vec::new();
        tiff.extend_from_slice(b"MM\x00\x2A\x00\x00\x00\x08");
        tiff.extend_from_slice(&0xFFFFu16.to_be_bytes());
        for tag in [0x010Fu16, 0x0112, 0x011A, 0x0128] {
            tiff.extend_from_slice(&tag.to_be_bytes());
            tiff.extend_from_slice(&3u16.to_be_bytes()); // SHORT
            tiff.extend_from_slice(&1u32.to_be_bytes());
            tiff.extend_from_slice(&[0x00, 0x01, 0x00, 0x00]);
        }
        let mut payload = b"Exif\x00\x00".to_vec();
        payload.extend_from_slice(&tiff);
        let out = splice(s, &app1(&payload)?)?;
        if !magic_intact(MediaKind::Jpeg, &out) {
            anyhow::bail!("splice broke SOI");
        }
        Ok(vec![Variant {
            family: Family::Metadata,
            corruptor: self.name(),
            bytes: out,
            expect: Expect::Stall,
            note: "IFD0 count 65535 with four entries present; count-trusting walkers overrun the segment",
        }])
    }
}

#[derive(Debug)]
pub struct ExifOffsetOverrun;

impl Corruptor for ExifOffsetOverrun {
    fn name(&self) -> &'static str {
        "metadata.exif_offset_overrun"
    }
    fn family(&self) -> Family {
        Family::Metadata
    }
    fn kinds(&self) -> &'static [MediaKind] {
        &[MediaKind::Jpeg]
    }

    fn corrupt(&self, s: &Sample, _rng: &mut SmallRng) -> Result<Vec<Variant>> {
        // IFD0 offset points into the far future. Readers that bounds-check
        // return "no metadata" (harmless); readers that don't seek past EOF
        // and read whatever the allocator hands back.
        let mut tiff = Vec::new();
        tiff.extend_from_slice(b"II\x2A\x00");
        tiff.extend_from_slice(&0xFFFF_FF00u32.to_le_bytes());
        let mut payload = b"Exif\x00\x00".to_vec();
        payload.extend_from_slice(&tiff);
        let out = splice(s, &app1(&payload)?)?;
        Ok(vec![Variant {
            family: Family::Metadata,
            corruptor: self.name(),
            bytes: out,
            expect: Expect::AcceptedCorrupt,
            note: "IFD0 offset 0xFFFFFF00 past EOF, little-endian TIFF",
        }])
    }
}

#[derive(Debug)]
pub struct IccDeclaredSize;

impl Corruptor for IccDeclaredSize {
    fn name(&self) -> &'static str {
        "metadata.icc_size_lie"
    }
    fn family(&self) -> Family {
        Family::Metadata
    }
    fn kinds(&self) -> &'static [MediaKind] {
        &[MediaKind::Jpeg]
    }

    fn corrupt(&self, s: &Sample, _rng: &mut SmallRng) -> Result<Vec<Variant>> {
        // ICC header: size at 0..4, tag count at 128..132. Both set to
        // all-ones against a 132-byte body. Colour management libraries
        // allocate from `size` and then read `tag_count` entries at 12 bytes.
        let mut icc = vec![0u8; 132];
        icc[0..4].copy_from_slice(&0xFFFF_FFFFu32.to_be_bytes());
        icc[4..8].copy_from_slice(b"TEST");
        icc[8..12].copy_from_slice(&0x0210_0000u32.to_be_bytes());
        icc[36..40].copy_from_slice(b"acsp");
        icc[128..132].copy_from_slice(&0xFFFF_FFFFu32.to_be_bytes());

        let mut payload = b"ICC_PROFILE\x00\x01\x01".to_vec();
        payload.extend_from_slice(&icc);
        let mut seg = Vec::new();
        seg.extend_from_slice(&[0xFF, 0xE2]);
        seg.extend_from_slice(&((payload.len() + 2) as u16).to_be_bytes());
        seg.extend_from_slice(&payload);
        let out = splice(s, &seg)?;
        Ok(vec![Variant {
            family: Family::Metadata,
            corruptor: self.name(),
            bytes: out,
            expect: Expect::Stall,
            note: "ICC declared size and tag count both 0xFFFFFFFF against a 132-byte body",
        }])
    }
}

#[derive(Debug)]
pub struct XmpEntityNest;

impl Corruptor for XmpEntityNest {
    fn name(&self) -> &'static str {
        "metadata.xmp_entity_nest"
    }
    fn family(&self) -> Family {
        Family::Metadata
    }
    fn kinds(&self) -> &'static [MediaKind] {
        &[MediaKind::Jpeg]
    }

    fn corrupt(&self, s: &Sample, _rng: &mut SmallRng) -> Result<Vec<Variant>> {
        // Ten-level doubling = 2^10 expansion from a ~700 byte segment.
        // Only bites DTD-capable parsers; a regex-based XMP reader ignores it
        // entirely, so a null result here is informative about the parser.
        let mut xml =
            String::from("<?xml version=\"1.0\"?><!DOCTYPE x [<!ENTITY a0 \"AAAAAAAAAA\">");
        for i in 1..=10 {
            xml.push_str(&format!("<!ENTITY a{} \"&a{};&a{};\">", i, i - 1, i - 1));
        }
        xml.push_str("]><x:xmpmeta xmlns:x=\"adobe:ns:meta/\"><rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\"><rdf:Description xmlns:dc=\"http://purl.org/dc/elements/1.1/\"><dc:title>&a10;</dc:title></rdf:Description></rdf:RDF></x:xmpmeta>");

        let mut payload = b"http://ns.adobe.com/xap/1.0/\x00".to_vec();
        payload.extend_from_slice(xml.as_bytes());
        let out = splice(s, &app1(&payload)?)?;
        Ok(vec![Variant {
            family: Family::Metadata,
            corruptor: self.name(),
            bytes: out,
            expect: Expect::Stall,
            note: "ten-level XMP entity doubling, ~10 KB expanded from 700 bytes",
        }])
    }
}

#[derive(Debug)]
pub struct PngTextLengthLie;

impl Corruptor for PngTextLengthLie {
    fn name(&self) -> &'static str {
        "metadata.png_text_lie"
    }
    fn family(&self) -> Family {
        Family::Metadata
    }
    fn kinds(&self) -> &'static [MediaKind] {
        &[MediaKind::Png]
    }

    fn corrupt(&self, s: &Sample, _rng: &mut SmallRng) -> Result<Vec<Variant>> {
        // tEXt declares 65535 bytes, supplies 22. CRC is computed over what
        // is actually there, so it is wrong by the declared length — the
        // chunk reads as both over-long and mis-checksummed.
        let mut chunk = Vec::new();
        chunk.extend_from_slice(&0xFFFFu32.to_be_bytes());
        chunk.extend_from_slice(b"tEXt");
        let data = b"Comment\x00the quick brown fox";
        chunk.extend_from_slice(data);
        let crc = super::corrupt::crc32(&chunk[4..]);
        chunk.extend_from_slice(&crc.to_be_bytes());

        let mut out = s.bytes.to_vec();
        // insert after the 8-byte signature and the mandatory IHDR
        if out.len() < 33 {
            anyhow::bail!("PNG too short to insert after IHDR");
        }
        let at = 33;
        out.splice(at..at, chunk);
        if !magic_intact(MediaKind::Png, &out) {
            anyhow::bail!("signature lost");
        }
        Ok(vec![Variant {
            family: Family::Metadata,
            corruptor: self.name(),
            bytes: out,
            expect: Expect::RejectServerError,
            note: "tEXt length 65535 over 22 real bytes, CRC covers only the real bytes",
        }])
    }
}
