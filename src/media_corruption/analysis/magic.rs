use crate::media_corruption::{CorruptionType, MediaCorruptionFinding, MediaSeverity};

use super::util::{
    contains_ignore_ascii_case, read_u16_le, read_u32_be, read_u32_le,
    starts_with_ignore_ascii_case,
};
use super::AnalysisContext;

pub fn sniff_file_type(bytes: &[u8]) -> &'static str {
    if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        "jpeg"
    } else if bytes.starts_with(&[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]) {
        "png"
    } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        "gif"
    } else if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        "webp"
    } else if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WAVE" {
        "wav"
    } else if bytes.starts_with(b"BM") {
        "bmp"
    } else if bytes.starts_with(&[0x49, 0x49, 0x2A, 0x00])
        || bytes.starts_with(&[0x4D, 0x4D, 0x00, 0x2A])
    {
        "tiff"
    } else if bytes.starts_with(b"%PDF-") {
        "pdf"
    } else if bytes.starts_with(b"PK\x03\x04")
        || bytes.starts_with(b"PK\x05\x06")
        || bytes.starts_with(b"PK\x07\x08")
    {
        "zip"
    } else if bytes.len() >= 12 && &bytes[4..8] == b"ftyp" {
        "mp4"
    } else if bytes.starts_with(&[0x1A, 0x45, 0xDF, 0xA3]) {
        "webm"
    } else if bytes.starts_with(b"ID3")
        || (bytes.len() >= 2 && bytes[0] == 0xFF && (bytes[1] & 0xE0) == 0xE0)
    {
        "mp3"
    } else if bytes.starts_with(b"OggS") {
        "ogg"
    } else if bytes.starts_with(b"fLaC") {
        "flac"
    } else if bytes.starts_with(&[0x00, 0x00, 0x01, 0x00]) {
        "ico"
    } else if bytes.starts_with(b"\x7FELF") {
        "elf"
    } else if bytes.starts_with(b"MZ") {
        "pe"
    } else if bytes.starts_with(&[0xCA, 0xFE, 0xBA, 0xBE])
        || bytes.starts_with(&[0xCF, 0xFA, 0xED, 0xFE])
        || bytes.starts_with(&[0xCE, 0xFA, 0xED, 0xFE])
    {
        "mach-o"
    } else if bytes.starts_with(b"<?php") || bytes.starts_with(b"<?=") {
        "php"
    } else if starts_with_ignore_ascii_case(bytes, b"<svg")
        || (contains_ignore_ascii_case(bytes, b"<svg")
            && contains_ignore_ascii_case(bytes, b"</svg"))
    {
        "svg"
    } else if starts_with_ignore_ascii_case(bytes, b"<!doctype html")
        || starts_with_ignore_ascii_case(bytes, b"<html")
    {
        "html"
    } else if bytes.starts_with(b"#!") {
        "script"
    } else {
        "unknown"
    }
}

pub fn mime_for_file_type(file_type: &str) -> Option<&'static str> {
    match file_type {
        "jpeg" | "jpg" => Some("image/jpeg"),
        "png" => Some("image/png"),
        "gif" => Some("image/gif"),
        "webp" => Some("image/webp"),
        "bmp" => Some("image/bmp"),
        "tiff" | "tif" => Some("image/tiff"),
        "svg" => Some("image/svg+xml"),
        "ico" => Some("image/x-icon"),
        "mp4" => Some("video/mp4"),
        "webm" => Some("video/webm"),
        "mp3" => Some("audio/mpeg"),
        "wav" => Some("audio/wav"),
        "ogg" => Some("audio/ogg"),
        "flac" => Some("audio/flac"),
        "pdf" => Some("application/pdf"),
        "zip" => Some("application/zip"),
        "html" => Some("text/html"),
        "php" | "elf" | "pe" | "mach-o" | "script" => Some("application/octet-stream"),
        _ => None,
    }
}

pub fn mime_for_extension(ext: &str) -> Option<&'static str> {
    match ext {
        "jpg" | "jpeg" => Some("image/jpeg"),
        "png" => Some("image/png"),
        "gif" => Some("image/gif"),
        "webp" => Some("image/webp"),
        "bmp" => Some("image/bmp"),
        "tif" | "tiff" => Some("image/tiff"),
        "svg" | "svgz" => Some("image/svg+xml"),
        "ico" => Some("image/x-icon"),
        "mp4" | "m4v" | "mov" => Some("video/mp4"),
        "webm" | "mkv" => Some("video/webm"),
        "mp3" => Some("audio/mpeg"),
        "wav" => Some("audio/wav"),
        "ogg" | "oga" | "ogv" => Some("audio/ogg"),
        "flac" => Some("audio/flac"),
        "pdf" => Some("application/pdf"),
        "zip" | "jar" | "apk" | "docx" | "xlsx" | "pptx" => Some("application/zip"),
        "php" | "phtml" | "phar" => Some("application/x-php"),
        "html" | "htm" | "xhtml" => Some("text/html"),
        "js" | "mjs" => Some("application/javascript"),
        "xml" => Some("application/xml"),
        "json" => Some("application/json"),
        "css" => Some("text/css"),
        "txt" => Some("text/plain"),
        _ => None,
    }
}

pub fn normalize_mime(value: &str) -> String {
    value
        .split(';')
        .next()
        .unwrap_or(value)
        .trim()
        .to_ascii_lowercase()
}

pub fn is_generic_mime(value: &str) -> bool {
    matches!(
        value,
        "application/octet-stream"
            | "binary/octet-stream"
            | "application/download"
            | "application/force-download"
            | "application/x-download"
            | "application/unknown"
            | "text/plain"
            | "unknown"
            | ""
    )
}

pub fn mime_compatible(actual: &str, expected: &str) -> bool {
    let actual = normalize_mime(actual);
    let expected = normalize_mime(expected);
    if actual == expected || is_generic_mime(&actual) || is_generic_mime(&expected) {
        return true;
    }
    match expected.as_str() {
        "image/jpeg" => matches!(actual.as_str(), "image/jpeg" | "image/jpg" | "image/pjpeg"),
        "image/png" => actual == "image/png",
        "image/gif" => actual == "image/gif",
        "image/webp" => actual == "image/webp",
        "image/bmp" => matches!(actual.as_str(), "image/bmp" | "image/x-ms-bmp"),
        "image/tiff" => actual == "image/tiff",
        "image/svg+xml" => matches!(
            actual.as_str(),
            "image/svg+xml" | "text/xml" | "application/xml"
        ),
        "image/x-icon" => matches!(actual.as_str(), "image/x-icon" | "image/vnd.microsoft.icon"),
        "video/mp4" => matches!(actual.as_str(), "video/mp4" | "application/mp4"),
        "video/webm" => matches!(
            actual.as_str(),
            "video/webm" | "audio/webm" | "video/x-matroska"
        ),
        "audio/mpeg" => matches!(actual.as_str(), "audio/mpeg" | "audio/mp3" | "audio/mpeg3"),
        "audio/wav" => matches!(actual.as_str(), "audio/wav" | "audio/x-wav" | "audio/wave"),
        "audio/ogg" => matches!(
            actual.as_str(),
            "audio/ogg" | "application/ogg" | "video/ogg"
        ),
        "audio/flac" => matches!(actual.as_str(), "audio/flac" | "audio/x-flac"),
        "application/zip" => {
            actual.contains("zip")
                || actual.contains("officedocument")
                || actual.contains("opendocument")
                || actual.contains("epub")
        }
        "application/pdf" => actual == "application/pdf",
        "application/x-php" => {
            matches!(
                actual.as_str(),
                "application/x-php" | "text/x-php" | "application/octet-stream"
            )
        }
        "application/javascript" => {
            matches!(
                actual.as_str(),
                "application/javascript" | "text/javascript"
            )
        }
        _ => false,
    }
}

pub fn extension_from_url(url: &str) -> Option<String> {
    let path = url::Url::parse(url)
        .map(|u| u.path().to_string())
        .unwrap_or_else(|_| url.to_string());
    let last = path.rsplit('/').next().unwrap_or(&path);
    let last = last.split(['?', '#']).next().unwrap_or(last);
    let (_, ext) = last.rsplit_once('.')?;
    let ext = ext.to_ascii_lowercase();
    if ext.is_empty() || ext.len() > 12 || !ext.chars().all(|c| c.is_ascii_alphanumeric()) {
        return None;
    }
    Some(ext)
}

pub fn extract_filename(disposition: &str) -> Option<String> {
    let lower = disposition.to_ascii_lowercase();
    if let Some(pos) = lower.find("filename*=") {
        let value = &disposition[pos + 10..];
        let value = value.split(';').next().unwrap_or(value).trim();
        let value = value.rsplit("''").next().unwrap_or(value);
        return Some(value.trim_matches('"').to_string());
    }
    if let Some(pos) = lower.find("filename=") {
        let value = &disposition[pos + 9..];
        let value = value.split(';').next().unwrap_or(value).trim();
        return Some(value.trim_matches('"').to_string());
    }
    None
}

pub fn is_media_file_type(file_type: &str) -> bool {
    matches!(
        file_type,
        "jpeg"
            | "jpg"
            | "png"
            | "gif"
            | "webp"
            | "bmp"
            | "tiff"
            | "tif"
            | "svg"
            | "ico"
            | "mp4"
            | "webm"
            | "mp3"
            | "wav"
            | "ogg"
            | "flac"
            | "pdf"
            | "zip"
    )
}

pub fn is_executable_extension(ext: &str) -> bool {
    matches!(
        ext,
        "php"
            | "phtml"
            | "phar"
            | "jsp"
            | "jspx"
            | "asp"
            | "aspx"
            | "exe"
            | "dll"
            | "scr"
            | "bat"
            | "cmd"
            | "ps1"
            | "vbs"
            | "js"
            | "html"
            | "htm"
            | "svg"
            | "xhtml"
            | "shtml"
            | "cgi"
            | "pl"
            | "py"
            | "rb"
            | "sh"
            | "hta"
            | "apk"
            | "jar"
            | "class"
            | "so"
            | "dylib"
            | "msi"
            | "lnk"
            | "wsf"
    )
}

pub fn check_mime(
    ctx: &AnalysisContext<'_>,
    bytes: &[u8],
    findings: &mut Vec<MediaCorruptionFinding>,
) {
    let actual = ctx.content_type.map(normalize_mime).unwrap_or_default();
    if !actual.is_empty() && !is_generic_mime(&actual) {
        if let Some(expected) = mime_for_file_type(&ctx.file_type) {
            if !mime_compatible(&actual, expected) {
                findings.push(MediaCorruptionFinding::new(
                    ctx.url,
                    &ctx.file_type,
                    CorruptionType::MimeMismatch,
                    MediaSeverity::High,
                    format!(
                        "MIME drift: declared {} but content is {}",
                        actual, expected
                    ),
                    format!(
                        "content-type={} sniffed={} magic={:02X?}",
                        actual,
                        expected,
                        &bytes[..bytes.len().min(8)]
                    ),
                    Some(
                        "Serve the correct Content-Type and validate uploads server-side"
                            .to_string(),
                    ),
                ));
            }
        }
    }

    let Some(ext) = ctx.extension.as_deref() else {
        return;
    };
    if let Some(ext_mime) = mime_for_extension(ext) {
        if ctx.file_type != "unknown" {
            if let Some(sniffed_mime) = mime_for_file_type(&ctx.file_type) {
                if !mime_compatible(ext_mime, sniffed_mime)
                    && !mime_compatible(sniffed_mime, ext_mime)
                {
                    findings.push(MediaCorruptionFinding::new(
                        ctx.url,
                        &ctx.file_type,
                        CorruptionType::BrokenMagicBytes,
                        MediaSeverity::High,
                        format!(
                            ".{} expects {} but bytes are {}",
                            ext, ext_mime, sniffed_mime
                        ),
                        format!("extension={} sniffed={}", ext, sniffed_mime),
                        Some(
                            "Re-encode uploaded files and validate magic bytes, not extensions"
                                .to_string(),
                        ),
                    ));
                }
            }
        }
    }

    if is_executable_extension(ext) && is_media_file_type(&ctx.file_type) {
        findings.push(MediaCorruptionFinding::new(
            ctx.url,
            &ctx.file_type,
            CorruptionType::SuspiciousFilename,
            MediaSeverity::High,
            format!("Executable/active extension .{} serves media content", ext),
            format!("extension={} sniffed={}", ext, ctx.file_type),
            Some(
                "Reject executable extensions on media origins and normalize upload names"
                    .to_string(),
            ),
        ));
    }
}

pub fn check_content_disposition(
    ctx: &AnalysisContext<'_>,
    findings: &mut Vec<MediaCorruptionFinding>,
) {
    let Some(disposition) = ctx.content_disposition else {
        return;
    };
    let filename = extract_filename(disposition).unwrap_or_default();
    let lower_name = filename.to_ascii_lowercase();

    if lower_name.contains("../")
        || lower_name.contains("..\\")
        || lower_name.starts_with('/')
        || lower_name.contains(':')
    {
        findings.push(MediaCorruptionFinding::new(
            ctx.url,
            &ctx.file_type,
            CorruptionType::SuspiciousFilename,
            MediaSeverity::High,
            "Content-Disposition filename contains a path or drive reference",
            format!("filename={}", filename),
            Some("Sanitize filenames and reject path separators".to_string()),
        ));
    }

    let is_image = ctx
        .content_type
        .map_or(false, |c| c.to_ascii_lowercase().starts_with("image/"));
    if is_image {
        if let Some(ext) = filename
            .rsplit_once('.')
            .map(|(_, e)| e.to_ascii_lowercase())
        {
            if is_executable_extension(&ext) {
                findings.push(MediaCorruptionFinding::new(
                    ctx.url,
                    &ctx.file_type,
                    CorruptionType::ExecutableEmbedded,
                    MediaSeverity::High,
                    "Image response advertises an executable/active filename",
                    format!(
                        "filename={} content-type={}",
                        filename,
                        ctx.content_type.unwrap_or("")
                    ),
                    Some(
                        "Force a safe download name and never render uploaded SVG/HTML inline"
                            .to_string(),
                    ),
                ));
            }
        }
    }
}

pub fn check_embedded_executable_type(
    ctx: &AnalysisContext<'_>,
    findings: &mut Vec<MediaCorruptionFinding>,
) {
    if matches!(
        ctx.file_type.as_str(),
        "pe" | "elf" | "mach-o" | "script" | "php"
    ) {
        findings.push(MediaCorruptionFinding::new(
            ctx.url,
            &ctx.file_type,
            CorruptionType::ExecutableEmbedded,
            MediaSeverity::Critical,
            "Media endpoint serves an executable or script",
            format!("sniffed_type={}", ctx.file_type),
            Some("Remove the object from the media origin and audit upload validation".to_string()),
        ));
    }
}

pub fn check_image_bomb(
    ctx: &AnalysisContext<'_>,
    bytes: &[u8],
    findings: &mut Vec<MediaCorruptionFinding>,
) {
    if !matches!(
        ctx.file_type.as_str(),
        "png" | "gif" | "jpeg" | "jpg" | "bmp" | "webp"
    ) {
        return;
    }
    let Some((width, height)) = image_dimensions(bytes, &ctx.file_type) else {
        if bytes.len() > 32 {
            findings.push(MediaCorruptionFinding::new(
                ctx.url,
                &ctx.file_type,
                CorruptionType::MissingRequiredChunks,
                MediaSeverity::Medium,
                "Image dimensions could not be parsed",
                format!("{} bytes, magic present but header incomplete", bytes.len()),
                Some("Re-encode the image and verify the upload pipeline".to_string()),
            ));
        }
        return;
    };

    if width == 0 || height == 0 {
        findings.push(MediaCorruptionFinding::new(
            ctx.url,
            &ctx.file_type,
            CorruptionType::CorruptImageData,
            MediaSeverity::High,
            "Image has zero width or height",
            format!("{}x{}", width, height),
            Some("Reject zero-dimension images".to_string()),
        ));
        return;
    }

    let pixels = width as u64 * height as u64;
    if width > 30_000 || height > 30_000 || pixels > ctx.max_pixels {
        let severity = if pixels > 500_000_000 || width > 65_000 || height > 65_000 {
            MediaSeverity::Critical
        } else {
            MediaSeverity::High
        };
        findings.push(MediaCorruptionFinding::new(
            ctx.url,
            &ctx.file_type,
            CorruptionType::DecompressionBomb,
            severity,
            "Potential image decompression bomb",
            format!("{}x{} = {} pixels", width, height, pixels),
            Some(
                "Enforce pixel/dimension limits before decode and re-encode server-side"
                    .to_string(),
            ),
        ));
    }
}

pub fn image_dimensions(bytes: &[u8], file_type: &str) -> Option<(u32, u32)> {
    match file_type {
        "png" => png_dimensions(bytes),
        "gif" => gif_dimensions(bytes),
        "jpeg" | "jpg" => jpeg_dimensions(bytes),
        "bmp" => bmp_dimensions(bytes),
        "webp" => webp_dimensions(bytes),
        _ => None,
    }
}

fn png_dimensions(bytes: &[u8]) -> Option<(u32, u32)> {
    if bytes.len() < 24 || &bytes[12..16] != b"IHDR" {
        return None;
    }
    Some((read_u32_be(bytes, 16)?, read_u32_be(bytes, 20)?))
}

fn gif_dimensions(bytes: &[u8]) -> Option<(u32, u32)> {
    if bytes.len() < 10 {
        return None;
    }
    Some((read_u16_le(bytes, 6)? as u32, read_u16_le(bytes, 8)? as u32))
}

fn jpeg_dimensions(bytes: &[u8]) -> Option<(u32, u32)> {
    if bytes.len() < 4 {
        return None;
    }
    let mut i = 2usize;
    while i + 4 <= bytes.len() {
        if bytes[i] != 0xFF {
            i += 1;
            continue;
        }
        while i < bytes.len() && bytes[i] == 0xFF {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let marker = bytes[i];
        i += 1;
        if marker == 0xD8 || marker == 0xD9 || (0xD0..=0xD7).contains(&marker) {
            continue;
        }
        if i + 2 > bytes.len() {
            break;
        }
        let len = u16::from_be_bytes([bytes[i], bytes[i + 1]]) as usize;
        if len < 2 || i + len > bytes.len() {
            break;
        }
        if matches!(marker, 0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF) {
            if len >= 7 && i + 7 <= bytes.len() {
                let height = u16::from_be_bytes([bytes[i + 3], bytes[i + 4]]) as u32;
                let width = u16::from_be_bytes([bytes[i + 5], bytes[i + 6]]) as u32;
                return Some((width, height));
            }
        }
        i += len;
    }
    None
}

fn bmp_dimensions(bytes: &[u8]) -> Option<(u32, u32)> {
    if bytes.len() < 26 {
        return None;
    }
    let width = read_u32_le(bytes, 18)? as i32;
    let height = read_u32_le(bytes, 22)? as i32;
    Some((width.unsigned_abs(), height.unsigned_abs()))
}

fn webp_dimensions(bytes: &[u8]) -> Option<(u32, u32)> {
    if bytes.len() < 30 || &bytes[0..4] != b"RIFF" || &bytes[8..12] != b"WEBP" {
        return None;
    }
    match &bytes[12..16] {
        b"VP8X" => {
            let w = 1 + (bytes[24] as u32 | (bytes[25] as u32) << 8 | (bytes[26] as u32) << 16);
            let h = 1 + (bytes[27] as u32 | (bytes[28] as u32) << 8 | (bytes[29] as u32) << 16);
            Some((w, h))
        }
        b"VP8 " => {
            let w = (read_u16_le(bytes, 26)? as u32) & 0x3FFF;
            let h = (read_u16_le(bytes, 28)? as u32) & 0x3FFF;
            Some((w, h))
        }
        b"VP8L" => {
            let bits = read_u32_le(bytes, 21)?;
            Some(((bits & 0x3FFF) + 1, ((bits >> 14) & 0x3FFF) + 1))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx<'a>(
        url: &'a str,
        content_type: Option<&'a str>,
        file_type: &str,
        ext: Option<&str>,
    ) -> AnalysisContext<'a> {
        AnalysisContext {
            url,
            content_type,
            content_disposition: None,
            declared_len: None,
            truncated: false,
            file_type: file_type.to_string(),
            extension: ext.map(|e| e.to_string()),
            max_bytes: 8 * 1024 * 1024,
            max_pixels: 100_000_000,
        }
    }

    #[test]
    fn sniffs_common_magic() {
        assert_eq!(sniff_file_type(&[0xFF, 0xD8, 0xFF, 0xE0]), "jpeg");
        assert_eq!(sniff_file_type(b"\x89PNG\r\n\x1a\n"), "png");
        assert_eq!(sniff_file_type(b"GIF89a"), "gif");
        assert_eq!(sniff_file_type(b"%PDF-1.7"), "pdf");
        assert_eq!(sniff_file_type(b"PK\x03\x04"), "zip");
        assert_eq!(sniff_file_type(b"MZ\x90\x00"), "pe");
        assert_eq!(
            sniff_file_type(b"<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>"),
            "svg"
        );
    }

    #[test]
    fn parses_png_and_gif_dimensions() {
        let mut png = vec![0u8; 24];
        png[0..8].copy_from_slice(b"\x89PNG\r\n\x1a\n");
        png[12..16].copy_from_slice(b"IHDR");
        png[16..20].copy_from_slice(&1920u32.to_be_bytes());
        png[20..24].copy_from_slice(&1080u32.to_be_bytes());
        assert_eq!(image_dimensions(&png, "png"), Some((1920, 1080)));

        let mut gif = vec![0u8; 10];
        gif[0..6].copy_from_slice(b"GIF89a");
        gif[6..8].copy_from_slice(&640u16.to_le_bytes());
        gif[8..10].copy_from_slice(&480u16.to_le_bytes());
        assert_eq!(image_dimensions(&gif, "gif"), Some((640, 480)));
    }

    #[test]
    fn parses_jpeg_dimensions() {
        let data = [
            0xFF, 0xD8, 0xFF, 0xC0, 0x00, 0x11, 0x08, 0x00, 0x10, 0x00, 0x20, 0x03, 0x01, 0x11,
            0x00, 0x02, 0x11, 0x01, 0x03, 0x11, 0x01,
        ];
        assert_eq!(image_dimensions(&data, "jpeg"), Some((32, 16)));
    }

    #[test]
    fn detects_mime_drift_and_magic_mismatch() {
        let mut findings = Vec::new();
        let jpeg = [0xFF, 0xD8, 0xFF, 0xE0, 0, 0, 0, 0];
        let c = ctx(
            "https://example.com/a.png",
            Some("image/png"),
            "jpeg",
            Some("png"),
        );
        check_mime(&c, &jpeg, &mut findings);
        assert!(findings
            .iter()
            .any(|f| f.corruption_type == CorruptionType::MimeMismatch));
        assert!(findings
            .iter()
            .any(|f| f.corruption_type == CorruptionType::BrokenMagicBytes));
    }

    #[test]
    fn extracts_extension_and_filename() {
        assert_eq!(
            extension_from_url("https://x.test/a/b/logo.PNG?x=1"),
            Some("png".to_string())
        );
        assert_eq!(extension_from_url("https://x.test/no-extension"), None);
        assert_eq!(
            extract_filename("attachment; filename=\"../evil.php\""),
            Some("../evil.php".to_string())
        );
        assert_eq!(
            extract_filename("attachment; filename*=UTF-8''caf%C3%A9.png"),
            Some("caf%C3%A9.png".to_string())
        );
    }
}
