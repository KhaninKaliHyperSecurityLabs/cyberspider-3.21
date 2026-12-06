//! Network layer for passive media intelligence.
//!
//! The detector downloads a bounded prefix, then hands the bytes to the pure
//! analyzers in [`crate::media_corruption::analysis`]. No active mutation happens
//! here. Active upload testing lives in `media_corruption::offensive`.

use anyhow::{anyhow, Result};
use futures::StreamExt;
use reqwest::Client;
use std::time::Duration;

use crate::media_corruption::analysis::{analyze_all, magic, AnalysisContext};
use crate::media_corruption::MediaScanReport;

#[derive(Debug, Clone)]
pub struct MediaCorruptionDetector {
    client: Client,
    max_bytes: usize,
    max_pixels: u64,
}

impl MediaCorruptionDetector {
    pub fn new() -> Result<Self> {
        let client = Client::builder()
            .timeout(Duration::from_secs(20))
            .user_agent("CyberSpider/3.21.2 MediaIntel")
            .build()?;
        Ok(Self {
            client,
            max_bytes: 8 * 1024 * 1024,
            max_pixels: 100_000_000,
        })
    }

    pub fn with_limits(max_bytes: usize, max_pixels: u64) -> Result<Self> {
        let mut detector = Self::new()?;
        detector.max_bytes = max_bytes;
        detector.max_pixels = max_pixels;
        Ok(detector)
    }

    pub async fn check_url(&self, url: &str) -> Result<MediaScanReport> {
        let parsed =
            url::Url::parse(url).map_err(|e| anyhow!("Invalid media URL '{}': {}", url, e))?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(anyhow!("Unsupported media scheme: {}", parsed.scheme()));
        }

        let response = self
            .client
            .get(url)
            .header(reqwest::header::ACCEPT, "*/*")
            .send()
            .await?;

        let status = response.status();
        let content_type = header_string(&response, reqwest::header::CONTENT_TYPE);
        let disposition = header_string(&response, reqwest::header::CONTENT_DISPOSITION);
        let declared_len = header_string(&response, reqwest::header::CONTENT_LENGTH)
            .and_then(|v| v.parse::<u64>().ok());

        let mut bytes = Vec::new();
        let mut truncated = false;
        let mut stream = response.bytes_stream();
        while let Some(chunk) = stream.next().await {
            match chunk {
                Ok(chunk) => {
                    if bytes.len() + chunk.len() > self.max_bytes {
                        let take = self.max_bytes.saturating_sub(bytes.len());
                        bytes.extend_from_slice(&chunk[..take]);
                        truncated = true;
                        break;
                    }
                    bytes.extend_from_slice(&chunk);
                }
                Err(_) => break,
            }
        }

        let mut findings = self.analyze_bytes(
            url,
            content_type.as_deref(),
            disposition.as_deref(),
            declared_len,
            &bytes,
            truncated,
        );

        if !status.is_success() {
            findings.push(crate::media_corruption::MediaCorruptionFinding::new(
                url,
                "unknown",
                crate::media_corruption::CorruptionType::InvalidHeader,
                crate::media_corruption::MediaSeverity::High,
                format!("Media request returned HTTP {}", status),
                format!("status={}", status),
                Some("Verify the object exists and the CDN/origin is serving it".to_string()),
            ));
        }

        Ok(MediaScanReport::new(url, bytes.len(), truncated, findings))
    }

    pub fn analyze_bytes(
        &self,
        url: &str,
        content_type: Option<&str>,
        content_disposition: Option<&str>,
        declared_len: Option<u64>,
        bytes: &[u8],
        truncated: bool,
    ) -> Vec<crate::media_corruption::MediaCorruptionFinding> {
        let sniffed = magic::sniff_file_type(bytes);
        let extension = magic::extension_from_url(url);
        let file_type = if sniffed != "unknown" {
            sniffed.to_string()
        } else {
            extension.clone().unwrap_or_else(|| "unknown".to_string())
        };

        let ctx = AnalysisContext {
            url,
            content_type,
            content_disposition,
            declared_len,
            truncated,
            file_type,
            extension,
            max_bytes: self.max_bytes,
            max_pixels: self.max_pixels,
        };
        analyze_all(&ctx, bytes)
    }

    pub async fn check_urls_batch(&self, urls: &[String]) -> Vec<MediaScanReport> {
        let futures = urls.iter().map(|url| self.check_url(url));
        futures::future::join_all(futures)
            .await
            .into_iter()
            .filter_map(|result| result.ok())
            .collect()
    }
}

fn header_string(
    response: &reqwest::Response,
    name: reqwest::header::HeaderName,
) -> Option<String> {
    response
        .headers()
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::media_corruption::CorruptionType;

    fn png_bytes(width: u32, height: u32) -> Vec<u8> {
        let mut png = vec![0u8; 33];
        png[0..8].copy_from_slice(b"\x89PNG\r\n\x1a\n");
        png[12..16].copy_from_slice(b"IHDR");
        png[16..20].copy_from_slice(&width.to_be_bytes());
        png[20..24].copy_from_slice(&height.to_be_bytes());
        png[24..29].copy_from_slice(b"IEND\xae");
        png
    }

    #[test]
    fn detects_appended_payload_in_png() {
        let detector = MediaCorruptionDetector::new().unwrap();
        let mut png = png_bytes(100, 100);
        png.extend_from_slice(b"PK\x03\x04");
        png.extend_from_slice(&[0u8; 200]);
        let findings = detector.analyze_bytes(
            "https://x.test/a.png",
            Some("image/png"),
            None,
            None,
            &png,
            false,
        );
        assert!(findings
            .iter()
            .any(|f| f.corruption_type == CorruptionType::AppendedData));
    }

    #[test]
    fn detects_svg_active_content() {
        let detector = MediaCorruptionDetector::new().unwrap();
        let svg = br#"<svg xmlns="http://www.w3.org/2000/svg"><script>alert(document.domain)</script></svg>"#;
        let findings = detector.analyze_bytes(
            "https://x.test/a.svg",
            Some("image/svg+xml"),
            None,
            None,
            svg,
            false,
        );
        assert!(findings
            .iter()
            .any(|f| f.corruption_type == CorruptionType::ActiveContent));
    }

    #[test]
    fn detects_secret_in_media() {
        let detector = MediaCorruptionDetector::new().unwrap();
        let data = b"\xFF\xD8\xFF\xE0\x00\x10JFIF\x00AKIAIOSFODNN7EXAMPLE";
        let findings = detector.analyze_bytes(
            "https://x.test/a.jpg",
            Some("image/jpeg"),
            None,
            None,
            data,
            false,
        );
        assert!(findings
            .iter()
            .any(|f| f.corruption_type == CorruptionType::SecretExposure));
    }

    #[test]
    fn flags_oversized_dimensions() {
        let detector = MediaCorruptionDetector::new().unwrap();
        let png = png_bytes(60_000, 60_000);
        let findings = detector.analyze_bytes(
            "https://x.test/a.png",
            Some("image/png"),
            None,
            None,
            &png,
            false,
        );
        assert!(findings
            .iter()
            .any(|f| f.corruption_type == CorruptionType::DecompressionBomb));
    }
}
