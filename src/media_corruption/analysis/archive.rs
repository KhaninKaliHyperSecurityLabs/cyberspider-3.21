use crate::media_corruption::{CorruptionType, MediaCorruptionFinding, MediaSeverity};

use super::util::{find_subslice, read_u16_le, read_u32_le, rfind_subslice};
use super::AnalysisContext;

#[derive(Debug, Clone)]
pub struct ZipEntry {
    pub name: String,
    pub compressed: u64,
    pub uncompressed: u64,
    pub flags: u16,
}

pub fn check_zip(
    ctx: &AnalysisContext<'_>,
    bytes: &[u8],
    findings: &mut Vec<MediaCorruptionFinding>,
) {
    let entries = parse_zip_entries(bytes);
    if entries.is_empty() {
        if bytes.len() > 30 {
            findings.push(MediaCorruptionFinding::new(
                ctx.url,
                "zip",
                CorruptionType::MissingRequiredChunks,
                MediaSeverity::Medium,
                "ZIP magic present but no entries could be parsed",
                format!(
                    "{} bytes, magic={:02X?}",
                    bytes.len(),
                    &bytes[..4.min(bytes.len())]
                ),
                Some("Reject truncated archives and verify the upload pipeline".to_string()),
            ));
        }
        return;
    }

    let mut total_uncompressed = 0u64;
    let mut total_compressed = 0u64;
    let mut bomb_evidence = None;
    let mut slip = Vec::new();
    let mut dangerous = Vec::new();
    let mut macro_present = false;

    for entry in &entries {
        total_uncompressed = total_uncompressed.saturating_add(entry.uncompressed);
        total_compressed = total_compressed.saturating_add(entry.compressed);
        let lower = entry.name.to_ascii_lowercase();

        if (lower.contains("../") || lower.contains("..\\") || lower.starts_with('/'))
            && slip.len() < 5
        {
            slip.push(entry.name.clone());
        }
        if is_dangerous_archive_entry(&lower) && dangerous.len() < 5 {
            dangerous.push(entry.name.clone());
        }
        if lower.contains("vbaproject.bin")
            || lower.ends_with(".docm")
            || lower.ends_with(".xlsm")
            || lower.ends_with(".pptm")
        {
            macro_present = true;
        }

        if entry.compressed > 0
            && entry.uncompressed > 10 * 1024 * 1024
            && entry.uncompressed / entry.compressed > 200
            && bomb_evidence.is_none()
        {
            bomb_evidence = Some(format!(
                "{} expands from {} to {} bytes (ratio {})",
                entry.name,
                entry.compressed,
                entry.uncompressed,
                entry.uncompressed / entry.compressed
            ));
        } else if entry.compressed == 0
            && entry.uncompressed > 10 * 1024 * 1024
            && bomb_evidence.is_none()
        {
            bomb_evidence = Some(format!(
                "{} declares {} uncompressed bytes",
                entry.name, entry.uncompressed
            ));
        }
    }

    if total_uncompressed > 2 * 1024 * 1024 * 1024 {
        bomb_evidence = Some(format!(
            "archive declares {} bytes total uncompressed across {} entries",
            total_uncompressed,
            entries.len()
        ));
    } else if total_compressed > 0
        && total_uncompressed > 100 * 1024 * 1024
        && total_uncompressed / total_compressed > 200
    {
        bomb_evidence = Some(format!(
            "archive ratio {}:1 ({} -> {})",
            total_uncompressed / total_compressed,
            total_compressed,
            total_uncompressed
        ));
    }

    if let Some(evidence) = bomb_evidence {
        findings.push(MediaCorruptionFinding::new(
            ctx.url,
            "zip",
            CorruptionType::ArchiveBomb,
            MediaSeverity::High,
            "Archive bomb indicators detected",
            evidence,
            Some(
                "Enforce compressed/uncompressed size and nesting limits before extraction"
                    .to_string(),
            ),
        ));
    }
    if !slip.is_empty() {
        findings.push(MediaCorruptionFinding::new(
            ctx.url,
            "zip",
            CorruptionType::ArchiveSlip,
            MediaSeverity::High,
            "Archive contains path traversal entries",
            format!("entries={}", slip.join(", ")),
            Some(
                "Reject entries containing ../, absolute paths, or backslash traversal".to_string(),
            ),
        ));
    }
    if !dangerous.is_empty() {
        findings.push(MediaCorruptionFinding::new(
            ctx.url,
            "zip",
            CorruptionType::ExecutableEmbedded,
            MediaSeverity::High,
            "Archive contains executable or active file types",
            format!("entries={}", dangerous.join(", ")),
            Some("Extract in a sandbox and block executable content in media archives".to_string()),
        ));
    }
    if macro_present {
        findings.push(MediaCorruptionFinding::new(
            ctx.url,
            "zip",
            CorruptionType::ActiveContent,
            MediaSeverity::High,
            "Office document contains a macro project",
            "vbaProject.bin or macro-enabled document entry",
            Some("Disable macros and sanitize Office documents before storage".to_string()),
        ));
    }
}

pub fn parse_zip_entries(bytes: &[u8]) -> Vec<ZipEntry> {
    let central = parse_central_directory(bytes);
    if !central.is_empty() {
        return central;
    }
    parse_local_headers(bytes)
}

fn parse_central_directory(bytes: &[u8]) -> Vec<ZipEntry> {
    let mut entries = Vec::new();
    let Some(eocd) = rfind_subslice(bytes, b"PK\x05\x06") else {
        return entries;
    };
    if eocd + 22 > bytes.len() {
        return entries;
    }
    let total = read_u16_le(bytes, eocd + 10).unwrap_or(0) as usize;
    if total == 0xFFFF {
        return entries;
    }
    let cd_size = read_u32_le(bytes, eocd + 12).unwrap_or(0) as usize;
    let cd_offset = read_u32_le(bytes, eocd + 16).unwrap_or(0) as usize;
    if cd_offset >= bytes.len() {
        return entries;
    }
    let end = cd_offset.saturating_add(cd_size).min(bytes.len());
    let mut offset = cd_offset;
    while offset + 46 <= end && entries.len() < total.min(10_000) {
        if &bytes[offset..offset + 4] != b"PK\x01\x02" {
            break;
        }
        let flags = read_u16_le(bytes, offset + 8).unwrap_or(0);
        let compressed = read_u32_le(bytes, offset + 20).unwrap_or(0) as u64;
        let uncompressed = read_u32_le(bytes, offset + 24).unwrap_or(0) as u64;
        let name_len = read_u16_le(bytes, offset + 28).unwrap_or(0) as usize;
        let extra_len = read_u16_le(bytes, offset + 30).unwrap_or(0) as usize;
        let comment_len = read_u16_le(bytes, offset + 32).unwrap_or(0) as usize;
        let name_start = offset + 46;
        let name_end = name_start.saturating_add(name_len).min(end);
        let name = if name_start < name_end {
            String::from_utf8_lossy(&bytes[name_start..name_end]).to_string()
        } else {
            String::new()
        };
        entries.push(ZipEntry {
            name,
            compressed,
            uncompressed,
            flags,
        });
        let next = name_end
            .saturating_add(extra_len)
            .saturating_add(comment_len);
        if next <= offset {
            break;
        }
        offset = next;
    }
    entries
}

fn parse_local_headers(bytes: &[u8]) -> Vec<ZipEntry> {
    let mut entries = Vec::new();
    let mut search_from = 0usize;
    while entries.len() < 10_000 {
        if search_from >= bytes.len() {
            break;
        }
        let Some(rel) = find_subslice(&bytes[search_from..], b"PK\x03\x04") else {
            break;
        };
        let offset = search_from + rel;
        if offset.saturating_add(30) > bytes.len() {
            break;
        }
        let flags = read_u16_le(bytes, offset + 6).unwrap_or(0);
        let compressed = read_u32_le(bytes, offset + 18).unwrap_or(0) as u64;
        let uncompressed = read_u32_le(bytes, offset + 22).unwrap_or(0) as u64;
        let name_len = read_u16_le(bytes, offset + 26).unwrap_or(0) as usize;
        let extra_len = read_u16_le(bytes, offset + 28).unwrap_or(0) as usize;
        let name_start = offset + 30;
        let name_end = name_start.saturating_add(name_len).min(bytes.len());
        let name = if name_start < name_end {
            String::from_utf8_lossy(&bytes[name_start..name_end]).to_string()
        } else {
            String::new()
        };
        entries.push(ZipEntry {
            name,
            compressed,
            uncompressed,
            flags,
        });
        let next = name_end.saturating_add(extra_len);
        if next <= offset {
            break;
        }
        search_from = next;
    }
    entries
}

pub fn is_dangerous_archive_entry(name: &str) -> bool {
    matches!(
        name.rsplit_once('.').map(|(_, e)| e).unwrap_or(""),
        "exe"
            | "dll"
            | "scr"
            | "bat"
            | "cmd"
            | "ps1"
            | "vbs"
            | "js"
            | "jsp"
            | "jspx"
            | "php"
            | "phtml"
            | "phar"
            | "sh"
            | "jar"
            | "class"
            | "hta"
            | "lnk"
            | "wsf"
            | "msi"
            | "apk"
            | "dex"
            | "so"
            | "dylib"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx<'a>(url: &'a str) -> AnalysisContext<'a> {
        AnalysisContext {
            url,
            content_type: Some("application/zip"),
            content_disposition: None,
            declared_len: None,
            truncated: false,
            file_type: "zip".to_string(),
            extension: Some("zip".to_string()),
            max_bytes: 8 * 1024 * 1024,
            max_pixels: 100_000_000,
        }
    }

    fn local_header(name: &str, compressed: u32, uncompressed: u32) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"PK\x03\x04");
        bytes.extend_from_slice(&20u16.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&compressed.to_le_bytes());
        bytes.extend_from_slice(&uncompressed.to_le_bytes());
        bytes.extend_from_slice(&(name.len() as u16).to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(name.as_bytes());
        bytes
    }

    #[test]
    fn parses_local_headers_and_flags_slip_and_executable() {
        let mut zip = local_header("../evil.php", 100, 200);
        zip.extend_from_slice(&[0u8; 100]);
        let entries = parse_zip_entries(&zip);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "../evil.php");

        let mut findings = Vec::new();
        check_zip(&ctx("https://x.test/a.zip"), &zip, &mut findings);
        assert!(findings
            .iter()
            .any(|f| f.corruption_type == CorruptionType::ArchiveSlip));
        assert!(findings
            .iter()
            .any(|f| f.corruption_type == CorruptionType::ExecutableEmbedded));
    }

    #[test]
    fn detects_archive_bomb_ratio() {
        let zip = local_header("bomb.txt", 1, 2_000_000_000);
        let mut findings = Vec::new();
        check_zip(&ctx("https://x.test/a.zip"), &zip, &mut findings);
        assert!(findings
            .iter()
            .any(|f| f.corruption_type == CorruptionType::ArchiveBomb));
    }

    #[test]
    fn parses_central_directory() {
        let name = b"image.png";
        let mut cd = Vec::new();
        cd.extend_from_slice(b"PK\x01\x02");
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&10u32.to_le_bytes());
        cd.extend_from_slice(&20u32.to_le_bytes());
        cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(name);

        let cd_size = cd.len() as u32;
        let mut eocd = Vec::new();
        eocd.extend_from_slice(b"PK\x05\x06");
        eocd.extend_from_slice(&0u16.to_le_bytes());
        eocd.extend_from_slice(&0u16.to_le_bytes());
        eocd.extend_from_slice(&1u16.to_le_bytes());
        eocd.extend_from_slice(&1u16.to_le_bytes());
        eocd.extend_from_slice(&cd_size.to_le_bytes());
        eocd.extend_from_slice(&0u32.to_le_bytes());
        eocd.extend_from_slice(&0u16.to_le_bytes());

        cd.extend_from_slice(&eocd);
        let entries = parse_zip_entries(&cd);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "image.png");
    }
}
