//! Passive media analysis pipeline.
//!
//! Each analyzer is independent, deterministic, and unit-testable. The network
//! layer lives in `detector.rs`; this module only reasons over bytes.

pub mod active;
pub mod archive;
pub mod magic;
pub mod metadata;
pub mod polyglot;
pub mod shell;
pub mod ssrf;
pub mod util;

use crate::media_corruption::{CorruptionType, MediaCorruptionFinding, MediaSeverity};

/// Everything the analyzers need to know about one downloaded object.
#[derive(Debug)]
pub struct AnalysisContext<'a> {
    pub url: &'a str,
    pub content_type: Option<&'a str>,
    pub content_disposition: Option<&'a str>,
    pub declared_len: Option<u64>,
    pub truncated: bool,
    pub file_type: String,
    pub extension: Option<String>,
    pub max_bytes: usize,
    pub max_pixels: u64,
}

pub fn analyze_all(ctx: &AnalysisContext<'_>, bytes: &[u8]) -> Vec<MediaCorruptionFinding> {
    let mut findings = Vec::new();

    if bytes.is_empty() {
        findings.push(MediaCorruptionFinding::new(
            ctx.url,
            &ctx.file_type,
            CorruptionType::ZeroLength,
            MediaSeverity::High,
            "Media response body is empty",
            "0 bytes received",
            Some("Check object storage, CDN cache, and origin response".to_string()),
        ));
        return findings;
    }

    if ctx.url.starts_with("http://") {
        findings.push(MediaCorruptionFinding::new(
            ctx.url,
            &ctx.file_type,
            CorruptionType::InsecureTransport,
            MediaSeverity::Info,
            "Media is served over cleartext HTTP",
            "scheme=http",
            Some("Serve media over HTTPS and enable HSTS".to_string()),
        ));
    }

    if ctx.truncated {
        findings.push(MediaCorruptionFinding::new(
            ctx.url,
            &ctx.file_type,
            CorruptionType::OversizedMedia,
            MediaSeverity::Medium,
            "Media exceeded the passive analysis cap",
            format!("analysis_cap={} bytes", ctx.max_bytes),
            Some("Use a ranged fetch or offline copy for full analysis".to_string()),
        ));
    } else if let Some(len) = ctx.declared_len {
        if len > bytes.len() as u64 + 16 {
            findings.push(MediaCorruptionFinding::new(
                ctx.url,
                &ctx.file_type,
                CorruptionType::TruncatedContent,
                MediaSeverity::High,
                "Content-Length exceeds the received body",
                format!("declared={} received={}", len, bytes.len()),
                Some("Inspect proxy/CDN truncation and origin stability".to_string()),
            ));
        }
    }

    magic::check_mime(ctx, bytes, &mut findings);
    magic::check_content_disposition(ctx, &mut findings);
    magic::check_embedded_executable_type(ctx, &mut findings);
    magic::check_image_bomb(ctx, bytes, &mut findings);

    active::check_svg(ctx, bytes, &mut findings);
    active::check_pdf(ctx, bytes, &mut findings);
    active::check_html(ctx, &mut findings);

    polyglot::check_polyglot(ctx, bytes, &mut findings);
    polyglot::check_appended_data(ctx, bytes, &mut findings);

    if ctx.file_type == "zip"
        || ctx.content_type.map_or(false, |c| {
            let c = c.to_ascii_lowercase();
            c.contains("zip") || c.contains("officedocument") || c.contains("opendocument")
        })
    {
        archive::check_zip(ctx, bytes, &mut findings);
    }

    metadata::check_metadata(ctx, bytes, &mut findings);

    if !matches!(
        ctx.file_type.as_str(),
        "svg" | "html" | "pdf" | "pe" | "elf" | "mach-o" | "script" | "php"
    ) {
        shell::check_suspicious_strings(ctx, bytes, &mut findings);
    }

    ssrf::check_ssrf_surface(ctx, &mut findings);
    util::dedupe_and_sort(&mut findings);
    findings
}
