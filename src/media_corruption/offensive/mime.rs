// media/mime.rs
//! Declared-type confusion. Author: khaninkali
//!
//! The bytes never change here — only the label. That makes this the
//! cheapest family in the registry and the only one that needs no parser at
//! all. It exists because plenty of pipelines trust the multipart
//! `Content-Type` and the filename extension over the magic bytes, and the
//! two are frequently handled by different code paths.
//!
//! What we are looking for is a *disagreement* downstream: stored under
//! image/jpeg, served back as text/html. That is a stored-XSS primitive and
//! it costs one request.

use anyhow::Result;
use rand::rngs::SmallRng;

use super::corrupt::{Corruptor, Expect, Family, Variant};
use super::sample::{MediaKind, Sample};

#[derive(Debug)]
pub struct MimeSwap;

impl Corruptor for MimeSwap {
    fn name(&self) -> &'static str {
        "mime.type_swap"
    }
    fn family(&self) -> Family {
        Family::Mime
    }
    fn kinds(&self) -> &'static [MediaKind] {
        &[
            MediaKind::Jpeg,
            MediaKind::Png,
            MediaKind::Gif,
            MediaKind::Webp,
        ]
    }

    fn corrupt(&self, s: &Sample, rng: &mut SmallRng) -> Result<Vec<Variant>> {
        use rand::seq::SliceRandom;
        // The note is the only channel the transport has for the chosen label,
        // so every label gets its own literal. A generic note would leave
        // `declared_and_filename` sending the true type and quietly turn this
        // whole family into a no-op.
        let choices: &[(&'static str, &'static str)] = match s.kind {
            MediaKind::Jpeg => &[
                ("image/png", "declared image/png over JPEG bytes"),
                ("image/gif", "declared image/gif over JPEG bytes"),
                ("image/webp", "declared image/webp over JPEG bytes"),
                (
                    "text/html",
                    "declared text/html over JPEG bytes; stored-XSS if the CDN does not re-sniff",
                ),
            ],
            MediaKind::Png => &[
                ("image/jpeg", "declared image/jpeg over PNG bytes"),
                ("image/gif", "declared image/gif over PNG bytes"),
                (
                    "text/html",
                    "declared text/html over PNG bytes; stored-XSS if the CDN does not re-sniff",
                ),
            ],
            MediaKind::Gif => &[
                ("image/jpeg", "declared image/jpeg over GIF bytes"),
                ("image/png", "declared image/png over GIF bytes"),
                (
                    "text/html",
                    "declared text/html over GIF bytes; stored-XSS if the CDN does not re-sniff",
                ),
            ],
            MediaKind::Webp => &[
                ("image/jpeg", "declared image/jpeg over WebP bytes"),
                ("image/png", "declared image/png over WebP bytes"),
            ],
            _ => &[(
                "application/octet-stream",
                "declared application/octet-stream over unknown bytes",
            )],
        };
        let (_label, note) = choices.choose(rng).copied().unwrap_or((
            "application/octet-stream",
            "declared application/octet-stream",
        ));

        Ok(vec![Variant {
            family: Family::Mime,
            corruptor: self.name(),
            bytes: s.bytes.to_vec(),
            expect: Expect::MetadataDrift,
            note,
        }])
    }
}

#[derive(Debug)]
pub struct ExtensionSwap;

impl Corruptor for ExtensionSwap {
    fn name(&self) -> &'static str {
        "mime.extension_swap"
    }
    fn family(&self) -> Family {
        Family::Mime
    }
    fn kinds(&self) -> &'static [MediaKind] {
        &[MediaKind::Jpeg, MediaKind::Png]
    }

    fn corrupt(&self, s: &Sample, _rng: &mut SmallRng) -> Result<Vec<Variant>> {
        // Filename rides along in the variant note; the runner applies it to
        // the multipart part. Double extension is the one that actually
        // slips past allowlists written as `ends_with(".jpg")`.
        Ok(vec![Variant {
            family: Family::Mime,
            corruptor: self.name(),
            bytes: s.bytes.to_vec(),
            expect: Expect::MetadataDrift,
            note: "filename x.jpg.html, allowlists using ends_with see .html and drop it, suffix maps see .jpg",
        }])
    }
}

#[derive(Debug)]
pub struct CharsetAbuse;

impl Corruptor for CharsetAbuse {
    fn name(&self) -> &'static str {
        "mime.charset_abuse"
    }
    fn family(&self) -> Family {
        Family::Mime
    }
    fn kinds(&self) -> &'static [MediaKind] {
        &[MediaKind::Svg]
    }

    fn corrupt(&self, s: &Sample, _rng: &mut SmallRng) -> Result<Vec<Variant>> {
        // SVG is XML, so a charset parameter actually means something. UTF-16
        // declared over UTF-8 bytes makes byte-oriented scanners and
        // spec-compliant parsers disagree about where the markup even starts.
        Ok(vec![Variant {
            family: Family::Mime,
            corruptor: self.name(),
            bytes: s.bytes.to_vec(),
            expect: Expect::RejectServerError,
            note: "image/svg+xml; charset=utf-16 declared over UTF-8 bytes",
        }])
    }
}
