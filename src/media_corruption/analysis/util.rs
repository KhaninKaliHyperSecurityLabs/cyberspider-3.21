use std::collections::HashSet;

use crate::media_corruption::{CorruptionType, MediaCorruptionFinding};

pub fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

pub fn rfind_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).rposition(|w| w == needle)
}

pub fn find_subslice_ignore_ascii_case(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|w| w.eq_ignore_ascii_case(needle))
}

pub fn contains_ignore_ascii_case(haystack: &[u8], needle: &[u8]) -> bool {
    find_subslice_ignore_ascii_case(haystack, needle).is_some()
}

pub fn starts_with_ignore_ascii_case(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.len() >= needle.len() && haystack[..needle.len()].eq_ignore_ascii_case(needle)
}

pub fn read_u16_le(bytes: &[u8], offset: usize) -> Option<u16> {
    let slice = bytes.get(offset..offset + 2)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

pub fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes.get(offset..offset + 4)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

pub fn read_u32_be(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes.get(offset..offset + 4)?;
    Some(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// Shannon entropy in bits per byte. Values above ~7.2 indicate compressed or
/// encrypted payloads.
pub fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for byte in bytes {
        counts[*byte as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0;
    for count in counts.iter().filter(|c| **c > 0) {
        let p = *count as f64 / len;
        entropy -= p * p.log2();
    }
    entropy
}

pub fn truncate(value: &str, max: usize) -> String {
    if value.chars().count() <= max {
        value.to_string()
    } else {
        let head: String = value.chars().take(max).collect();
        format!("{}...", head)
    }
}

pub fn redact_secret(value: &str) -> String {
    let chars: Vec<char> = value.chars().collect();
    if chars.len() <= 10 {
        return "***".to_string();
    }
    let head: String = chars.iter().take(6).collect();
    let tail: String = chars.iter().skip(chars.len() - 4).collect();
    format!("{}...{}", head, tail)
}

pub fn redact_email(email: &str) -> String {
    match email.split_once('@') {
        Some((local, domain)) => {
            let first = local.chars().next().unwrap_or('*');
            format!("{}***@{}", first, domain)
        }
        None => "***".to_string(),
    }
}

pub fn is_ssrf_value(value: &str) -> bool {
    let v = value.trim().to_ascii_lowercase();
    if v.is_empty() {
        return false;
    }
    v.starts_with("http://")
        || v.starts_with("https://")
        || v.starts_with("//")
        || v.starts_with('/')
        || v.starts_with("./")
        || v.starts_with("../")
        || v.starts_with("file:")
        || v.starts_with("gopher:")
        || v.starts_with("ftp:")
        || v.contains("127.0.0.1")
        || v.contains("169.254.169.254")
        || v.contains("localhost")
        || v.contains("[::1]")
        || v.contains("0.0.0.0")
}

pub fn dedupe_and_sort(findings: &mut Vec<MediaCorruptionFinding>) {
    let mut seen = HashSet::new();
    findings.retain(|f| seen.insert((f.corruption_type, f.description.clone())));
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.corruption_type.label().cmp(b.corruption_type.label()))
            .then_with(|| a.description.cmp(&b.description))
    });
}

pub fn has_corruption(findings: &[MediaCorruptionFinding], kind: CorruptionType) -> bool {
    findings.iter().any(|f| f.corruption_type == kind)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_and_rfinds_subslice() {
        let data = b"abcPK\x03\x04defPK\x03\x04";
        assert_eq!(find_subslice(data, b"PK\x03\x04"), Some(3));
        assert_eq!(rfind_subslice(data, b"PK\x03\x04"), Some(10));
        assert_eq!(find_subslice(data, b"missing"), None);
    }

    #[test]
    fn case_insensitive_search() {
        assert!(contains_ignore_ascii_case(b"<ScRiPt>", b"<script"));
        assert!(starts_with_ignore_ascii_case(b"MZ\x90\x00", b"mz"));
    }

    #[test]
    fn entropy_separates_text_and_random() {
        let text = b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let random: Vec<u8> = (0..=255).collect();
        assert!(shannon_entropy(text) < 1.0);
        assert!(shannon_entropy(&random) > 7.9);
    }

    #[test]
    fn redaction_does_not_leak_full_secret() {
        let redacted = redact_secret("AKIAIOSFODNN7EXAMPLE");
        assert!(redacted.starts_with("AKIAIO"));
        assert!(!redacted.contains("FODNN7EXAMPLE"));
    }

    #[test]
    fn ssrf_values_cover_remote_and_local() {
        assert!(is_ssrf_value("http://169.254.169.254/latest/meta-data/"));
        assert!(is_ssrf_value("/etc/passwd"));
        assert!(is_ssrf_value("//localhost:8080/admin"));
        assert!(!is_ssrf_value("image.png"));
    }

    #[test]
    fn little_and_big_endian_reads() {
        let data = [0x01, 0x02, 0x03, 0x04];
        assert_eq!(read_u16_le(&data, 0), Some(0x0201));
        assert_eq!(read_u32_le(&data, 0), Some(0x04030201));
        assert_eq!(read_u32_be(&data, 0), Some(0x01020304));
    }
}
