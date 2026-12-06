use crate::media_corruption::{CorruptionType, MediaCorruptionFinding, MediaSeverity};

use super::magic::is_media_file_type;
use super::util::{
    find_subslice, find_subslice_ignore_ascii_case, rfind_subslice, shannon_entropy,
};
use super::AnalysisContext;

pub fn check_polyglot(
    ctx: &AnalysisContext<'_>,
    bytes: &[u8],
    findings: &mut Vec<MediaCorruptionFinding>,
) {
    if !is_media_file_type(&ctx.file_type) {
        return;
    }
    let scan = &bytes[..bytes.len().min(2 * 1024 * 1024)];

    let binary: &[(&[u8], &str, MediaSeverity)] = &[
        (b"MZ", "PE executable", MediaSeverity::Critical),
        (b"\x7FELF", "ELF executable", MediaSeverity::Critical),
        (b"PK\x03\x04", "ZIP archive", MediaSeverity::High),
        (b"%PDF-", "PDF document", MediaSeverity::High),
        (b"\x89PNG\r\n\x1a\n", "PNG image", MediaSeverity::Medium),
    ];
    for (sig, label, severity) in binary {
        if let Some(pos) = find_subslice(scan, sig) {
            if pos == 0
                || (*sig == b"PK\x03\x04" && ctx.file_type == "zip")
                || (*sig == b"%PDF-" && ctx.file_type == "pdf")
                || (*sig == b"\x89PNG\r\n\x1a\n" && ctx.file_type == "png")
            {
                continue;
            }
            findings.push(MediaCorruptionFinding::new(
                ctx.url,
                &ctx.file_type,
                CorruptionType::Polyglot,
                *severity,
                format!("Polyglot media contains an embedded {}", label),
                format!("{} signature at offset {}", label, pos),
                Some(
                    "Validate magic bytes against the declared type and re-encode uploads"
                        .to_string(),
                ),
            ));
            return;
        }
    }

    let text: &[(&str, &str, MediaSeverity)] = &[
        ("<?php", "PHP code", MediaSeverity::Critical),
        ("#!/bin/", "shell script", MediaSeverity::Critical),
        ("#!/usr/bin/", "shell script", MediaSeverity::Critical),
        ("<script", "script tag", MediaSeverity::Critical),
        ("<html", "HTML document", MediaSeverity::High),
        ("<iframe", "iframe", MediaSeverity::High),
        ("<svg", "SVG document", MediaSeverity::Medium),
    ];
    for (sig, label, severity) in text {
        if *sig == "<svg" && ctx.file_type == "svg" {
            continue;
        }
        if let Some(pos) = find_subslice_ignore_ascii_case(scan, sig.as_bytes()) {
            if pos == 0 {
                continue;
            }
            findings.push(MediaCorruptionFinding::new(
                ctx.url,
                &ctx.file_type,
                CorruptionType::Polyglot,
                *severity,
                format!("Polyglot media contains embedded {}", label),
                format!("{} signature at offset {}", label, pos),
                Some(
                    "Re-encode uploaded media and reject files with multiple magic signatures"
                        .to_string(),
                ),
            ));
            return;
        }
    }
}

pub fn check_appended_data(
    ctx: &AnalysisContext<'_>,
    bytes: &[u8],
    findings: &mut Vec<MediaCorruptionFinding>,
) {
    let Some(end) = media_end_offset(bytes, &ctx.file_type) else {
        return;
    };
    if end >= bytes.len() {
        return;
    }
    let trailing = &bytes[end..];
    if trailing.len() < 64 {
        return;
    }
    let sample = &trailing[..trailing.len().min(2 * 1024 * 1024)];

    if let Some((pos, label)) = find_embedded_payload(sample) {
        findings.push(MediaCorruptionFinding::new(
            ctx.url,
            &ctx.file_type,
            CorruptionType::AppendedData,
            MediaSeverity::Critical,
            format!("Media has an appended {} payload", label),
            format!(
                "{} signature {} bytes after the media end marker",
                label, pos
            ),
            Some(
                "Strip bytes after the image/PDF end marker and scan the payload in a sandbox"
                    .to_string(),
            ),
        ));
        return;
    }

    let entropy = shannon_entropy(sample);
    if sample.len() >= 256 && entropy > 7.2 {
        findings.push(MediaCorruptionFinding::new(
            ctx.url,
            &ctx.file_type,
            CorruptionType::AppendedData,
            MediaSeverity::High,
            "High-entropy data appended after the media end marker",
            format!("{} trailing bytes, entropy {:.2}", trailing.len(), entropy),
            Some("Inspect for encrypted/compressed steganography or embedded archives".to_string()),
        ));
    } else if trailing.len() > 1024 {
        findings.push(MediaCorruptionFinding::new(
            ctx.url,
            &ctx.file_type,
            CorruptionType::AppendedData,
            MediaSeverity::Low,
            "Unexpected trailing bytes after the media end marker",
            format!("{} trailing bytes, entropy {:.2}", trailing.len(), entropy),
            Some("Normalize media with a re-encoder before publishing".to_string()),
        ));
    }
}

pub fn media_end_offset(bytes: &[u8], file_type: &str) -> Option<usize> {
    match file_type {
        "jpeg" | "jpg" => rfind_subslice(bytes, &[0xFF, 0xD9]).map(|p| p + 2),
        "png" => rfind_subslice(bytes, b"IEND").map(|p| (p + 8).min(bytes.len())),
        "gif" => rfind_subslice(bytes, &[0x3B]).map(|p| p + 1),
        "pdf" => rfind_subslice(bytes, b"%%EOF").map(|p| (p + 5).min(bytes.len())),
        "webp" => {
            if bytes.len() < 8 {
                return None;
            }
            let size = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize;
            Some((8 + size).min(bytes.len()))
        }
        "zip" => {
            let eocd = rfind_subslice(bytes, b"PK\x05\x06")?;
            let comment = if eocd + 22 <= bytes.len() {
                u16::from_le_bytes([bytes[eocd + 20], bytes[eocd + 21]]) as usize
            } else {
                0
            };
            Some((eocd + 22 + comment).min(bytes.len()))
        }
        _ => None,
    }
}

pub fn find_embedded_payload(sample: &[u8]) -> Option<(usize, &'static str)> {
    let signatures: &[(&[u8], &str)] = &[
        (b"MZ", "PE executable"),
        (b"\x7FELF", "ELF executable"),
        (b"PK\x03\x04", "ZIP archive"),
        (b"%PDF-", "PDF document"),
        (b"<?php", "PHP code"),
        (b"#!/bin/sh", "shell script"),
        (b"#!/bin/bash", "shell script"),
        (b"<script", "script tag"),
        (b"<html", "HTML document"),
    ];
    for (sig, label) in signatures {
        if let Some(pos) = find_subslice_ignore_ascii_case(sample, sig) {
            return Some((pos, *label));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx<'a>(url: &'a str, file_type: &str) -> AnalysisContext<'a> {
        AnalysisContext {
            url,
            content_type: None,
            content_disposition: None,
            declared_len: None,
            truncated: false,
            file_type: file_type.to_string(),
            extension: None,
            max_bytes: 8 * 1024 * 1024,
            max_pixels: 100_000_000,
        }
    }

    #[test]
    fn detects_gif_js_polyglot() {
        let mut gif = b"GIF89a".to_vec();
        gif.extend_from_slice(&[0u8; 32]);
        gif.extend_from_slice(b"<script>alert(1)</script>");
        let mut findings = Vec::new();
        check_polyglot(&ctx("https://x.test/a.gif", "gif"), &gif, &mut findings);
        assert!(findings
            .iter()
            .any(|f| f.corruption_type == CorruptionType::Polyglot));
    }

    #[test]
    fn detects_appended_zip_after_png() {
        let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
        png.extend_from_slice(&[0u8; 16]);
        png.extend_from_slice(b"IEND");
        png.extend_from_slice(&[0u8; 4]);
        png.extend_from_slice(b"PK\x03\x04");
        png.extend_from_slice(&[0u8; 128]);
        let mut findings = Vec::new();
        check_appended_data(&ctx("https://x.test/a.png", "png"), &png, &mut findings);
        assert!(findings
            .iter()
            .any(|f| f.corruption_type == CorruptionType::AppendedData));
        assert_eq!(findings[0].severity, MediaSeverity::Critical);
    }
}
