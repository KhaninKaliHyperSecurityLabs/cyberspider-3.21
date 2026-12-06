// media/report.rs
//! Findings and their dedupe. Author: khaninkali
//!
//! A run produces a lot of near-identical noise: the same corruptor against
//! the same sample at four slightly different lengths. All four are the same
//! finding. Fingerprinting collapses them without losing the first one.
//!
//! Severity is derived, never authored. A corruptor declaring one expectation
//! and getting a different verdict is a mismatch, and mismatches are as
//! interesting as hits — they mean the pipeline diverged from the docs.

use std::collections::HashSet;
use std::fmt::Write as _;

use serde::Serialize;

use super::corrupt::{Family, Variant};
use super::oracle::{CacheProbe, Verdict};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Serialize)]
pub struct Finding {
    pub fingerprint: String,
    pub corruptor: &'static str,
    pub family: Family,
    pub severity: Severity,
    pub expected: &'static str,
    pub verdict: &'static str,
    pub cache_hit: bool,
    pub age: Option<u64>,
    pub sample: String,
    pub note: String,
}

/// FNV-1a over the identity fields. Not cryptographic, does not need to be.
fn fingerprint(v: &Variant, sample_id: &str) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mut mix = |s: &str| {
        for b in s.as_bytes() {
            h ^= *b as u64;
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
    };
    mix(v.corruptor);
    mix(sample_id);
    // Mime variants are byte-identical to the input, so length is useless as
    // a discriminator there. The note carries the label that actually differs.
    if v.family == Family::Mime {
        mix(v.note.as_ref());
    }
    format!("{:016x}", h)
}

#[derive(Debug)]
pub struct Report {
    findings: Vec<Finding>,
    seen: HashSet<String>,
    dropped: u32,
}

impl Report {
    pub fn new() -> Self {
        Self {
            findings: Vec::new(),
            seen: HashSet::new(),
            dropped: 0,
        }
    }

    pub fn push(
        &mut self,
        v: &Variant,
        sample_id: &str,
        verdict: Verdict,
        cache: CacheProbe,
        expected: &'static str,
    ) {
        let fp = fingerprint(v, sample_id);
        if !self.seen.insert(fp.clone()) {
            self.dropped += 1;
            return;
        }
        let severity = severity_for(expected, verdict, cache);
        self.findings.push(Finding {
            fingerprint: fp,
            corruptor: v.corruptor,
            family: v.family,
            severity,
            expected,
            verdict: verdict_name(verdict),
            cache_hit: cache.hit,
            age: cache.age,
            sample: sample_id.to_string(),
            note: v.note.to_string(),
        });
    }

    pub fn findings(&self) -> &[Finding] {
        &self.findings
    }

    pub fn dropped(&self) -> u32 {
        self.dropped
    }

    pub fn count(&self, at_least: Severity) -> usize {
        self.findings
            .iter()
            .filter(|f| f.severity >= at_least)
            .count()
    }

    /// JSON Lines. One finding per line so a partial run is still parseable.
    pub fn to_jsonl(&self) -> String {
        let mut s = String::new();
        for f in &self.findings {
            let _ = writeln!(s, "{}", serde_json::to_string(f).unwrap_or_default());
        }
        s
    }
}

impl Default for Report {
    fn default() -> Self {
        Self::new()
    }
}

fn verdict_name(v: Verdict) -> &'static str {
    match v {
        Verdict::Accepted => "accepted",
        Verdict::AcceptedCorrupt => "accepted_corrupt",
        Verdict::Rejected => "rejected",
        Verdict::SoftFail => "soft_fail",
        Verdict::ServerError => "server_error",
        Verdict::Stall => "stall",
        Verdict::RateLimited => "rate_limited",
    }
}

/// Expectation vs reality. Agreement is a confirmed hit; disagreement still
/// scores, because a corruptor that predicted a rejection and got a 200 is
/// telling you something about the front door.
fn severity_for(expected: &str, verdict: Verdict, cache: CacheProbe) -> Severity {
    let matched = match expected {
        "accepted_corrupt" => verdict == Verdict::AcceptedCorrupt,
        "stall" => verdict == Verdict::Stall,
        "server_error" => verdict == Verdict::ServerError,
        "metadata_drift" => matches!(verdict, Verdict::Accepted | Verdict::AcceptedCorrupt),
        "preview_drift" => matches!(verdict, Verdict::Accepted | Verdict::AcceptedCorrupt),
        _ => false,
    };

    match (matched, verdict) {
        // A confirmed corruption that the CDN then cached is the worst case:
        // every subsequent viewer gets the broken artifact.
        (true, Verdict::AcceptedCorrupt) if cache.hit => Severity::Critical,
        (true, Verdict::AcceptedCorrupt) => Severity::High,
        (true, Verdict::Stall) => Severity::Medium,
        (true, Verdict::ServerError) => Severity::Medium,
        (true, _) => Severity::Low,
        (false, Verdict::AcceptedCorrupt) => Severity::Medium,
        (false, Verdict::ServerError) => Severity::Low,
        (false, Verdict::Stall) => Severity::Low,
        (false, _) => Severity::Info,
    }
}
