pub mod analysis;
pub mod detector;
pub mod offensive;

pub use detector::MediaCorruptionDetector;
pub use offensive::{Authorization, RunConfig, Runner};

use serde::{Deserialize, Serialize};

/// A single passive media-intelligence finding.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MediaCorruptionFinding {
    pub url: String,
    pub file_type: String,
    pub corruption_type: CorruptionType,
    pub severity: MediaSeverity,
    pub description: String,
    pub evidence: String,
    pub recommendation: Option<String>,
}

impl MediaCorruptionFinding {
    pub fn new(
        url: impl Into<String>,
        file_type: impl Into<String>,
        corruption_type: CorruptionType,
        severity: MediaSeverity,
        description: impl Into<String>,
        evidence: impl Into<String>,
        recommendation: Option<String>,
    ) -> Self {
        Self {
            url: url.into(),
            file_type: file_type.into(),
            corruption_type,
            severity,
            description: description.into(),
            evidence: evidence.into(),
            recommendation,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub enum CorruptionType {
    InvalidHeader,
    TruncatedContent,
    BrokenMagicBytes,
    MimeMismatch,
    ExecutableEmbedded,
    SuspiciousMetadata,
    CorruptImageData,
    MissingRequiredChunks,
    ZeroLength,
    Polyglot,
    ActiveContent,
    DecompressionBomb,
    AppendedData,
    ArchiveBomb,
    ArchiveSlip,
    SsrfSurface,
    SecretExposure,
    ParserExploit,
    OversizedMedia,
    InsecureTransport,
    SuspiciousFilename,
}

impl CorruptionType {
    pub fn label(&self) -> &'static str {
        match self {
            Self::InvalidHeader => "invalid-header",
            Self::TruncatedContent => "truncated",
            Self::BrokenMagicBytes => "magic-mismatch",
            Self::MimeMismatch => "mime-mismatch",
            Self::ExecutableEmbedded => "embedded-executable",
            Self::SuspiciousMetadata => "metadata",
            Self::CorruptImageData => "corrupt-image",
            Self::MissingRequiredChunks => "missing-chunks",
            Self::ZeroLength => "zero-length",
            Self::Polyglot => "polyglot",
            Self::ActiveContent => "active-content",
            Self::DecompressionBomb => "decompression-bomb",
            Self::AppendedData => "appended-data",
            Self::ArchiveBomb => "archive-bomb",
            Self::ArchiveSlip => "archive-slip",
            Self::SsrfSurface => "ssrf-surface",
            Self::SecretExposure => "secret-exposure",
            Self::ParserExploit => "parser-exploit",
            Self::OversizedMedia => "oversized",
            Self::InsecureTransport => "cleartext",
            Self::SuspiciousFilename => "suspicious-filename",
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MediaSeverity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl MediaSeverity {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Info => "INFO",
            Self::Low => "LOW",
            Self::Medium => "MEDIUM",
            Self::High => "HIGH",
            Self::Critical => "CRITICAL",
        }
    }

    pub fn weight(&self) -> u32 {
        match self {
            Self::Info => 1,
            Self::Low => 3,
            Self::Medium => 8,
            Self::High => 20,
            Self::Critical => 40,
        }
    }
}

/// Aggregate counters for a media scan.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct MediaScanStats {
    pub findings: usize,
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub info: usize,
    pub risk_score: u32,
}

impl MediaScanStats {
    pub fn from_findings(findings: &[MediaCorruptionFinding]) -> Self {
        let mut stats = Self {
            findings: findings.len(),
            ..Self::default()
        };
        for finding in findings {
            match finding.severity {
                MediaSeverity::Critical => stats.critical += 1,
                MediaSeverity::High => stats.high += 1,
                MediaSeverity::Medium => stats.medium += 1,
                MediaSeverity::Low => stats.low += 1,
                MediaSeverity::Info => stats.info += 1,
            }
            stats.risk_score = stats.risk_score.saturating_add(finding.severity.weight());
        }
        stats.risk_score = stats.risk_score.min(100);
        stats
    }

    pub fn risk_label(&self) -> &'static str {
        match self.risk_score {
            80..=100 => "CRITICAL",
            55..=79 => "HIGH",
            30..=54 => "MEDIUM",
            10..=29 => "LOW",
            1..=9 => "INFO",
            _ => "CLEAN",
        }
    }
}

/// A complete passive scan result for one media object.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MediaScanReport {
    pub url: String,
    pub scanned_bytes: usize,
    pub truncated: bool,
    pub findings: Vec<MediaCorruptionFinding>,
    pub stats: MediaScanStats,
}

impl MediaScanReport {
    pub fn new(
        url: impl Into<String>,
        scanned_bytes: usize,
        truncated: bool,
        findings: Vec<MediaCorruptionFinding>,
    ) -> Self {
        let stats = MediaScanStats::from_findings(&findings);
        Self {
            url: url.into(),
            scanned_bytes,
            truncated,
            findings,
            stats,
        }
    }
}
