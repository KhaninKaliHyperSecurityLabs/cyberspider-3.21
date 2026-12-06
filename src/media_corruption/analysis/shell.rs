use crate::media_corruption::{CorruptionType, MediaCorruptionFinding, MediaSeverity};

use super::util::find_subslice_ignore_ascii_case;
use super::AnalysisContext;

const SUSPICIOUS_PATTERNS: &[&str] = &[
    "<?php",
    "<?=",
    "eval(",
    "base64_decode(",
    "gzinflate(",
    "str_rot13(",
    "shell_exec(",
    "passthru(",
    "system(",
    "popen(",
    "proc_open(",
    "assert(",
    "cmd.exe",
    "powershell",
    "wscript.shell",
    "mshta",
    "certutil",
    "bitsadmin",
    "/bin/sh",
    "/bin/bash",
    "nc -e",
    "bash -i",
    "python -c",
    "perl -e",
    "runtime.getruntime().exec",
    "processbuilder",
    "document.cookie",
    "xmlhttprequest",
    "<script",
    "new function(",
    "atob(",
    "fromcharcode(",
    "srcdoc=",
    "onerror=",
    "onload=",
];

pub fn check_suspicious_strings(
    ctx: &AnalysisContext<'_>,
    bytes: &[u8],
    findings: &mut Vec<MediaCorruptionFinding>,
) {
    let scan = &bytes[..bytes.len().min(2 * 1024 * 1024)];
    let mut hits = 0;

    for pattern in SUSPICIOUS_PATTERNS {
        if hits >= 5 {
            break;
        }
        if let Some(pos) = find_subslice_ignore_ascii_case(scan, pattern.as_bytes()) {
            findings.push(MediaCorruptionFinding::new(
                ctx.url,
                &ctx.file_type,
                CorruptionType::ExecutableEmbedded,
                MediaSeverity::High,
                format!("Suspicious '{}' pattern inside media", pattern),
                format!("pattern={} offset={}", pattern, pos),
                Some(
                    "Treat as untrusted content and analyze in an isolated environment".to_string(),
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
    fn detects_webshell_and_script_patterns() {
        let data = b"\x89PNG\r\n\x1a\n<?php system($_GET['cmd']); ?>";
        let mut findings = Vec::new();
        check_suspicious_strings(&ctx("https://x.test/a.png"), data, &mut findings);
        assert!(findings.iter().any(|f| f.evidence.contains("<?php")));
        assert!(findings.iter().any(|f| f.evidence.contains("system(")));
    }

    #[test]
    fn cap_is_enforced() {
        let data = b"eval( base64_decode( shell_exec( system( popen( assert( ";
        let mut findings = Vec::new();
        check_suspicious_strings(&ctx("https://x.test/a.png"), data, &mut findings);
        assert!(findings.len() <= 5);
    }
}
