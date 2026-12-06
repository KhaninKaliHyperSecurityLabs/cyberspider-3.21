use once_cell::sync::Lazy;
use regex::Regex;

use crate::media_corruption::{CorruptionType, MediaCorruptionFinding, MediaSeverity};

use super::util::{contains_ignore_ascii_case, find_subslice, redact_email, redact_secret};
use super::AnalysisContext;

static EMAIL_REGEX: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}").unwrap());

static SECRET_PATTERNS: Lazy<Vec<(Regex, &'static str, MediaSeverity)>> = Lazy::new(|| {
    vec![
        (Regex::new(r"(?i)\bAKIA[0-9A-Z]{16}\b").unwrap(), "AWS access key", MediaSeverity::Critical),
        (Regex::new(r"(?i)\bASIA[0-9A-Z]{16}\b").unwrap(), "AWS temporary key", MediaSeverity::Critical),
        (Regex::new(r"(?i)\bghp_[A-Za-z0-9]{36}\b").unwrap(), "GitHub token", MediaSeverity::High),
        (Regex::new(r"(?i)\bgithub_pat_[A-Za-z0-9_]{22,}\b").unwrap(), "GitHub fine-grained token", MediaSeverity::High),
        (Regex::new(r"(?i)\bxox[baprs]-[A-Za-z0-9-]{10,}\b").unwrap(), "Slack token", MediaSeverity::High),
        (Regex::new(r"(?i)\bAIza[0-9A-Za-z_-]{35}\b").unwrap(), "Google API key", MediaSeverity::High),
        (Regex::new(r"(?i)\bsk_live_[0-9A-Za-z]{24,}\b").unwrap(), "Stripe live secret", MediaSeverity::Critical),
        (Regex::new(r"(?i)-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----").unwrap(), "private key", MediaSeverity::Critical),
        (Regex::new(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b").unwrap(), "JWT", MediaSeverity::High),
        (Regex::new(r"(?i)\bsk-[A-Za-z0-9]{20,}\b").unwrap(), "OpenAI-style secret", MediaSeverity::High),
        (Regex::new(r"(?i)\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b").unwrap(), "SendGrid key", MediaSeverity::High),
        (Regex::new(r"(?i)\bnpm_[A-Za-z0-9]{36}\b").unwrap(), "npm token", MediaSeverity::High),
        (Regex::new(r"(?i)\bAccountKey=[A-Za-z0-9+/=]{40,}").unwrap(), "Azure storage key", MediaSeverity::Critical),
        (Regex::new(r"(?i)\bGOCSPX-[A-Za-z0-9_-]{20,}\b").unwrap(), "Google OAuth client secret", MediaSeverity::High),
        (Regex::new(r#"(?i)\b(?:password|passwd|pwd)\s*[:=]\s*["']?[^\s"'<>]{4,}"#).unwrap(), "embedded credential", MediaSeverity::Medium),
        (Regex::new(r#"(?i)\b(?:api[_-]?key|secret[_-]?key|access[_-]?token)\s*[:=]\s*["']?[A-Za-z0-9_-]{12,}"#).unwrap(), "embedded API secret", MediaSeverity::Medium),
    ]
});

pub fn check_metadata(
    ctx: &AnalysisContext<'_>,
    bytes: &[u8],
    findings: &mut Vec<MediaCorruptionFinding>,
) {
    let has_exif = find_subslice(bytes, b"Exif\x00\x00").is_some();
    let has_xmp = contains_ignore_ascii_case(bytes, b"<x:xmpmeta");
    let has_iptc = find_subslice(bytes, b"Photoshop 3.0").is_some();

    if has_exif || has_xmp || has_iptc {
        let mut markers = Vec::new();
        if has_exif {
            markers.push("EXIF");
        }
        if has_xmp {
            markers.push("XMP");
        }
        if has_iptc {
            markers.push("IPTC");
        }
        let text = String::from_utf8_lossy(bytes);
        let gps = ["GPSLatitude", "GPSLongitude", "GPSPosition", "GPSAltitude"]
            .iter()
            .any(|marker| text.contains(marker));
        findings.push(MediaCorruptionFinding::new(
            ctx.url,
            &ctx.file_type,
            CorruptionType::SuspiciousMetadata,
            if gps {
                MediaSeverity::High
            } else {
                MediaSeverity::Info
            },
            if gps {
                "GPS coordinates embedded in media metadata"
            } else {
                "Embedded media metadata present"
            },
            format!("markers={} gps={}", markers.join(","), gps),
            Some("Strip EXIF/XMP/IPTC metadata before publishing user media".to_string()),
        ));
    }

    let text = String::from_utf8_lossy(bytes);

    if let Some(email) = EMAIL_REGEX.find(&text) {
        findings.push(MediaCorruptionFinding::new(
            ctx.url,
            &ctx.file_type,
            CorruptionType::SuspiciousMetadata,
            MediaSeverity::Low,
            "Email address exposed in media metadata",
            format!("email={}", redact_email(email.as_str())),
            Some("Strip metadata and review document authorship leakage".to_string()),
        ));
    }

    let mut hits = 0;
    for (regex, label, severity) in SECRET_PATTERNS.iter() {
        if hits >= 4 {
            break;
        }
        if let Some(found) = regex.find(&text) {
            findings.push(MediaCorruptionFinding::new(
                ctx.url,
                &ctx.file_type,
                CorruptionType::SecretExposure,
                *severity,
                format!("{} exposed inside media content", label),
                format!("match={}", redact_secret(found.as_str())),
                Some(
                    "Purge secrets from media/document metadata and rotate the credential"
                        .to_string(),
                ),
            ));
            hits += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx<'a>(url: &'a str) -> AnalysisContext<'a> {
        AnalysisContext {
            url,
            content_type: Some("image/jpeg"),
            content_disposition: None,
            declared_len: None,
            truncated: false,
            file_type: "jpeg".to_string(),
            extension: Some("jpg".to_string()),
            max_bytes: 8 * 1024 * 1024,
            max_pixels: 100_000_000,
        }
    }

    #[test]
    fn detects_exif_gps() {
        let mut data = b"\xFF\xD8\xFF\xE1".to_vec();
        data.extend_from_slice(b"Exif\x00\x00");
        data.extend_from_slice(b"GPSLatitude=51.5 GPSLongitude=-0.12");
        let mut findings = Vec::new();
        check_metadata(&ctx("https://x.test/a.jpg"), &data, &mut findings);
        assert!(findings.iter().any(|f| f.description.contains("GPS")));
    }

    #[test]
    fn detects_aws_key_without_leaking_it() {
        let data = b"image metadata AKIAIOSFODNN7EXAMPLE trailing";
        let mut findings = Vec::new();
        check_metadata(&ctx("https://x.test/a.jpg"), data, &mut findings);
        let finding = findings
            .iter()
            .find(|f| f.corruption_type == CorruptionType::SecretExposure)
            .expect("secret finding");
        assert!(!finding.evidence.contains("FODNN7EXAMPLE"));
        assert!(finding.evidence.starts_with("match=AKIAIO"));
    }

    #[test]
    fn detects_private_key() {
        let data = b"-----BEGIN RSA PRIVATE KEY-----\nMIIE...";
        let mut findings = Vec::new();
        check_metadata(&ctx("https://x.test/a.jpg"), data, &mut findings);
        assert!(findings
            .iter()
            .any(|f| f.severity == MediaSeverity::Critical));
    }
}
