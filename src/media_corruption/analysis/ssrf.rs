use crate::media_corruption::{CorruptionType, MediaCorruptionFinding, MediaSeverity};

use super::magic::extension_from_url;
use super::util::{is_ssrf_value, truncate};
use super::AnalysisContext;

pub fn check_ssrf_surface(ctx: &AnalysisContext<'_>, findings: &mut Vec<MediaCorruptionFinding>) {
    let Ok(parsed) = url::Url::parse(ctx.url) else {
        return;
    };

    let keys = [
        "url",
        "uri",
        "src",
        "source",
        "dest",
        "destination",
        "redirect",
        "target",
        "fetch",
        "proxy",
        "image",
        "img",
        "file",
        "path",
        "load",
        "download",
        "next",
        "return",
        "callback",
        "webhook",
        "feed",
        "avatar",
        "thumbnail",
        "thumb",
        "host",
        "domain",
        "site",
        "link",
        "open",
        "remote",
    ];

    for (key, value) in parsed.query_pairs() {
        let key_lower = key.to_ascii_lowercase();
        if keys.contains(&key_lower.as_str()) && is_ssrf_value(value.as_ref()) {
            findings.push(MediaCorruptionFinding::new(
                ctx.url,
                extension_from_url(ctx.url).unwrap_or_else(|| "unknown".to_string()),
                CorruptionType::SsrfSurface,
                MediaSeverity::Medium,
                "Media/proxy parameter accepts a remote or relative resource",
                format!("parameter={} value={}", key, truncate(value.as_ref(), 120)),
                Some(
                    "Allow-list proxy destinations and block link-local/private ranges".to_string(),
                ),
            ));
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx<'a>(url: &'a str) -> AnalysisContext<'a> {
        AnalysisContext {
            url,
            content_type: Some("image/png"),
            content_disposition: None,
            declared_len: None,
            truncated: false,
            file_type: "png".to_string(),
            extension: Some("png".to_string()),
            max_bytes: 8 * 1024 * 1024,
            max_pixels: 100_000_000,
        }
    }

    #[test]
    fn flags_remote_image_proxy_parameter() {
        let mut findings = Vec::new();
        check_ssrf_surface(
            &ctx("https://x.test/fetch?url=http%3A%2F%2F169.254.169.254%2Flatest%2Fmeta-data%2F"),
            &mut findings,
        );
        assert!(findings
            .iter()
            .any(|f| f.corruption_type == CorruptionType::SsrfSurface));
    }

    #[test]
    fn ignores_benign_query() {
        let mut findings = Vec::new();
        check_ssrf_surface(
            &ctx("https://x.test/a.png?width=100&quality=80"),
            &mut findings,
        );
        assert!(findings.is_empty());
    }
}
