use base64::{engine::general_purpose::STANDARD, Engine as _};

use crate::media_corruption::{CorruptionType, MediaCorruptionFinding, MediaSeverity};

use super::util::{contains_ignore_ascii_case, find_subslice, find_subslice_ignore_ascii_case};
use super::AnalysisContext;

pub fn check_svg(
    ctx: &AnalysisContext<'_>,
    bytes: &[u8],
    findings: &mut Vec<MediaCorruptionFinding>,
) {
    let looks_svg = ctx.file_type == "svg"
        || ctx
            .content_type
            .map_or(false, |c| c.to_ascii_lowercase().contains("svg"));
    if !looks_svg {
        return;
    }

    let text = String::from_utf8_lossy(bytes);
    let lower = text.to_ascii_lowercase();
    let mut critical = Vec::new();
    let mut high = Vec::new();

    for marker in [
        "<script",
        "javascript:",
        "<!entity",
        "system \"",
        "public \"",
        "<?php",
        "<%",
        "onbegin=",
    ] {
        if lower.contains(marker) {
            critical.push(marker);
        }
    }
    for marker in [
        "onload=",
        "onerror=",
        "onclick=",
        "onmouseover=",
        "onfocus=",
        "onmouseenter=",
    ] {
        if lower.contains(marker) {
            high.push(marker);
        }
    }
    for marker in ["<foreignobject", "<iframe", "<embed", "<object", "<use"] {
        if lower.contains(marker) {
            high.push(marker);
        }
    }
    if lower.contains("href=\"data:") || lower.contains("xlink:href=\"data:") {
        high.push("data: URI");
    }

    if !critical.is_empty() || !high.is_empty() {
        let severity = if critical.is_empty() {
            MediaSeverity::High
        } else {
            MediaSeverity::Critical
        };
        let mut evidence = critical;
        evidence.extend(high);
        findings.push(MediaCorruptionFinding::new(
            ctx.url,
            &ctx.file_type,
            CorruptionType::ActiveContent,
            severity,
            "SVG contains active content",
            format!("markers={}", evidence.join(", ")),
            Some("Serve SVG as attachment or sanitize with a strict allow-list".to_string()),
        ));
    }

    if check_svg_data_uris(&text) {
        findings.push(MediaCorruptionFinding::new(
            ctx.url,
            &ctx.file_type,
            CorruptionType::ActiveContent,
            MediaSeverity::Critical,
            "SVG data URI decodes to active or executable content",
            "base64 payload contains script/HTML/PE/ZIP signature",
            Some(
                "Block data: URIs in uploaded SVG and sanitize with DOMPurify-like rules"
                    .to_string(),
            ),
        ));
    }

    let mut external = Vec::new();
    for marker in [
        "href=\"http://",
        "href=\"https://",
        "xlink:href=\"http://",
        "xlink:href=\"https://",
        "src=\"http://",
        "src=\"https://",
    ] {
        if lower.contains(marker) {
            external.push(marker);
        }
    }
    if !external.is_empty() {
        findings.push(MediaCorruptionFinding::new(
            ctx.url,
            &ctx.file_type,
            CorruptionType::SuspiciousMetadata,
            MediaSeverity::Low,
            "SVG references external resources",
            format!("references={}", external.join(", ")),
            Some("Restrict external references to prevent tracking and SSRF".to_string()),
        ));
    }
}

pub fn check_pdf(
    ctx: &AnalysisContext<'_>,
    bytes: &[u8],
    findings: &mut Vec<MediaCorruptionFinding>,
) {
    let looks_pdf = ctx.file_type == "pdf"
        || ctx
            .content_type
            .map_or(false, |c| c.to_ascii_lowercase().contains("pdf"));
    if !looks_pdf {
        return;
    }

    let mut active = Vec::new();
    for (token, severity) in [
        ("/JavaScript", MediaSeverity::Critical),
        ("/JS", MediaSeverity::High),
        ("/Launch", MediaSeverity::Critical),
        ("/EmbeddedFile", MediaSeverity::High),
        ("/RichMedia", MediaSeverity::High),
        ("/XFA", MediaSeverity::High),
        ("/OpenAction", MediaSeverity::High),
        ("/AA", MediaSeverity::High),
        ("/URI", MediaSeverity::Medium),
        ("/GoToR", MediaSeverity::Medium),
        ("/SubmitForm", MediaSeverity::Medium),
        ("/ImportData", MediaSeverity::Medium),
    ] {
        if contains_ignore_ascii_case(bytes, token.as_bytes()) {
            active.push((token, severity));
        }
    }

    if !active.is_empty() {
        let severity = active
            .iter()
            .map(|(_, s)| *s)
            .max()
            .unwrap_or(MediaSeverity::Medium);
        let tokens: Vec<&str> = active.iter().map(|(t, _)| *t).collect();
        findings.push(MediaCorruptionFinding::new(
            ctx.url,
            &ctx.file_type,
            CorruptionType::ActiveContent,
            severity,
            "PDF contains active or embedded content",
            format!("tokens={}", tokens.join(", ")),
            Some(
                "Disable JavaScript/launch actions in viewers and sanitize PDFs before storage"
                    .to_string(),
            ),
        ));
    }

    if contains_ignore_ascii_case(bytes, b"/JBIG2Decode") {
        findings.push(MediaCorruptionFinding::new(
            ctx.url,
            &ctx.file_type,
            CorruptionType::ParserExploit,
            MediaSeverity::Medium,
            "PDF uses a historically exploited JBIG2 decoder path",
            "/JBIG2Decode present",
            Some("Keep PDF parsers patched and scan with a hardened sanitizer".to_string()),
        ));
    }

    if find_subslice(bytes, b"/EmbeddedFile").is_some()
        && find_subslice_ignore_ascii_case(bytes, b"MZ").is_some()
    {
        findings.push(MediaCorruptionFinding::new(
            ctx.url,
            &ctx.file_type,
            CorruptionType::ExecutableEmbedded,
            MediaSeverity::Critical,
            "PDF embeds a PE image",
            "/EmbeddedFile plus MZ signature",
            Some("Extract embedded objects in a sandbox and block executables".to_string()),
        ));
    }
}

pub fn check_html(ctx: &AnalysisContext<'_>, findings: &mut Vec<MediaCorruptionFinding>) {
    if ctx.file_type != "html" {
        return;
    }
    findings.push(MediaCorruptionFinding::new(
        ctx.url,
        &ctx.file_type,
        CorruptionType::ActiveContent,
        MediaSeverity::High,
        "Media endpoint serves HTML",
        "sniffed_type=html",
        Some("Serve untrusted HTML as text/plain or force download".to_string()),
    ));
}

fn check_svg_data_uris(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut offset = 0usize;
    while let Some(rel) = find_subslice_ignore_ascii_case(&bytes[offset..], b";base64,") {
        let start = offset + rel + 8;
        if start >= bytes.len() {
            break;
        }
        let end = bytes[start..]
            .iter()
            .position(|b| {
                matches!(
                    *b,
                    b'"' | b'\'' | b')' | b'<' | b'>' | b' ' | b'\n' | b'\r' | b'\t'
                )
            })
            .map(|p| start + p)
            .unwrap_or_else(|| (start + 8192).min(bytes.len()));
        if end > start {
            if let Ok(decoded) = STANDARD.decode(&bytes[start..end]) {
                if find_subslice_ignore_ascii_case(&decoded, b"<script").is_some()
                    || find_subslice_ignore_ascii_case(&decoded, b"javascript:").is_some()
                    || find_subslice_ignore_ascii_case(&decoded, b"<html").is_some()
                    || decoded.starts_with(b"MZ")
                    || decoded.starts_with(b"PK\x03\x04")
                {
                    return true;
                }
            }
        }
        offset = end.max(start + 1);
        if offset >= bytes.len() {
            break;
        }
    }
    false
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
    fn detects_svg_script_and_handlers() {
        let svg = br#"<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"><script>alert(document.domain)</script></svg>"#;
        let mut findings = Vec::new();
        check_svg(&ctx("https://x.test/a.svg", "svg"), svg, &mut findings);
        assert!(findings
            .iter()
            .any(|f| f.corruption_type == CorruptionType::ActiveContent));
        assert_eq!(findings[0].severity, MediaSeverity::Critical);
    }

    #[test]
    fn detects_svg_base64_data_uri() {
        let payload = STANDARD.encode(b"<script>alert(1)</script>");
        let svg = format!(
            r#"<svg xmlns="http://www.w3.org/2000/svg"><image href="data:image/svg+xml;base64,{}"/></svg>"#,
            payload
        );
        let mut findings = Vec::new();
        check_svg(
            &ctx("https://x.test/a.svg", "svg"),
            svg.as_bytes(),
            &mut findings,
        );
        assert!(findings.iter().any(|f| f.description.contains("data URI")));
    }

    #[test]
    fn detects_pdf_javascript_and_launch() {
        let pdf = b"%PDF-1.7\n1 0 obj << /OpenAction 2 0 R >> endobj\n2 0 obj << /S /JavaScript /JS (app.alert('x')) >> endobj\n/Launch /EmbeddedFile";
        let mut findings = Vec::new();
        check_pdf(&ctx("https://x.test/a.pdf", "pdf"), pdf, &mut findings);
        assert!(findings
            .iter()
            .any(|f| f.corruption_type == CorruptionType::ActiveContent));
        assert!(findings
            .iter()
            .any(|f| f.corruption_type == CorruptionType::ExecutableEmbedded));
    }
}
