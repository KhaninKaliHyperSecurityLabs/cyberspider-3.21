//! The corruptor contract. Author: khaninkali
//!
//! A corruptor is a pure function: sample in, variants out, no I/O, no clock,
//! no globals. That is the only reason the registry can be exercised in tests
//! without a socket.

use anyhow::Result;
use rand::rngs::SmallRng;
use serde::Serialize;

use super::sample::{MediaKind, Sample};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Family {
    Bomb,
    Truncate,
    Metadata,
    Mime,
    Polyglot,
    Container,
    Manifest,
    Checksum,
    Sprite,
}

impl Family {
    /// Relative cost. The runner multiplies this by the oracle's current
    /// confidence before sorting, so a family that keeps getting rejected
    /// sinks on its own without any explicit blacklist.
    pub fn weight(self) -> u32 {
        match self {
            Family::Mime => 1,
            Family::Bomb => 2,
            Family::Truncate => 3,
            Family::Metadata => 4,
            Family::Checksum => 5,
            Family::Polyglot => 8,
            Family::Container => 10,
            Family::Manifest => 12,
            Family::Sprite => 14,
        }
    }
}

/// What we *believe* the variant will do. The oracle compares this against
/// what actually happened, so a mismatch is itself a finding — it means the
/// pipeline diverged from the documented behaviour.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expect {
    /// Still passes the sniff, corrupt inside. The interesting one.
    AcceptedCorrupt,
    /// Rejected at the front door, but with a 5xx rather than a 4xx.
    RejectServerError,
    /// Hangs or exceeds the platform's own processing timeout.
    Stall,
    /// Accepted, then served back with wrong metadata.
    MetadataDrift,
    /// Accepted, and the thumbnail differs from the original geometry.
    PreviewDrift,
}

impl Expect {
    pub fn label(self) -> &'static str {
        match self {
            Expect::AcceptedCorrupt => "accepted_corrupt",
            Expect::RejectServerError => "server_error",
            Expect::Stall => "stall",
            Expect::MetadataDrift => "metadata_drift",
            Expect::PreviewDrift => "preview_drift",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Variant {
    pub family: Family,
    pub corruptor: &'static str,
    pub bytes: Vec<u8>,
    pub expect: Expect,
    /// Free-form operator note, lands in the report verbatim.
    pub note: &'static str,
}

pub trait Corruptor: Send + Sync {
    fn name(&self) -> &'static str;
    fn family(&self) -> Family;

    /// Media kinds this corruptor can consume. Implementors that need a
    /// structural precheck can also override `applies`.
    fn kinds(&self) -> &'static [MediaKind] {
        &[]
    }

    /// Cheap precheck. Return false and we never even look at the bytes.
    fn applies(&self, sample: &Sample) -> bool {
        self.kinds().contains(&sample.kind)
    }

    /// Produce zero or more variants. Empty vec is legal and means
    /// "applied, nothing to say about this sample".
    fn corrupt(&self, sample: &Sample, rng: &mut SmallRng) -> Result<Vec<Variant>>;
}

pub struct Registry {
    corruptors: Vec<Box<dyn Corruptor>>,
}

impl std::fmt::Debug for Registry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let names: Vec<&'static str> = self.corruptors.iter().map(|c| c.name()).collect();
        f.debug_struct("Registry")
            .field("corruptors", &names)
            .finish()
    }
}

impl Registry {
    pub fn new() -> Self {
        Self {
            corruptors: Vec::new(),
        }
    }

    /// Registration is fallible on purpose. A corruptor that forgets to
    /// declare its media kinds is caught here, not in the field.
    pub fn register(&mut self, c: Box<dyn Corruptor>) -> Result<()> {
        if c.kinds().is_empty() {
            anyhow::bail!("corruptor {} does not declare any media kinds", c.name());
        }
        self.corruptors.push(c);
        Ok(())
    }

    pub fn for_sample<'a>(
        &'a self,
        sample: &'a Sample,
    ) -> impl Iterator<Item = &'a dyn Corruptor> + 'a {
        self.corruptors
            .iter()
            .map(|b| b.as_ref())
            .filter(move |c| c.applies(sample))
    }

    /// Ordered plan. Cheap families first, ties broken by name so runs are
    /// reproducible and diffs between runs are readable.
    pub fn plan<'a>(&'a self, sample: &'a Sample) -> Vec<&'a dyn Corruptor> {
        let mut v: Vec<&dyn Corruptor> = self.for_sample(sample).collect();
        v.sort_by_key(|c| (c.family().weight(), c.name()));
        v
    }
}

impl Default for Registry {
    fn default() -> Self {
        Self::new()
    }
}

/// Every corruptor that touches a raster format must clear this before it is
/// allowed to emit. Keeps "corrupt" from silently meaning "destroyed".
pub fn magic_intact(kind: MediaKind, bytes: &[u8]) -> bool {
    MediaKind::sniff(bytes) == kind
}

/// First occurrence of `needle` in `hay`.
pub fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Bounds check that cannot overflow.
pub fn in_bounds(buf: &[u8], off: usize, len: usize) -> bool {
    off.checked_add(len).map_or(false, |end| end <= buf.len())
}

#[cfg(feature = "fast-crc")]
pub fn crc32(data: &[u8]) -> u32 {
    let mut hasher = crc32fast::Hasher::new();
    hasher.update(data);
    hasher.finalize()
}

#[cfg(not(feature = "fast-crc"))]
pub fn crc32(data: &[u8]) -> u32 {
    let mut c = !0u32;
    for &b in data {
        c ^= b as u32;
        for _ in 0..8 {
            let m = (c & 1).wrapping_neg();
            c = (c >> 1) ^ (0xEDB8_8320 & m);
        }
    }
    !c
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn find_and_bounds_are_checked() {
        let data = b"abcdef";
        assert_eq!(find(data, b"cd"), Some(2));
        assert_eq!(find(data, b"zz"), None);
        assert!(in_bounds(data, 4, 2));
        assert!(!in_bounds(data, 5, 2));
        assert!(!in_bounds(data, usize::MAX, 2));
    }

    #[test]
    fn crc32_matches_known_value() {
        // CRC-32 of "123456789" is 0xCBF43926.
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn expect_labels_are_stable() {
        assert_eq!(Expect::AcceptedCorrupt.label(), "accepted_corrupt");
        assert_eq!(Expect::Stall.label(), "stall");
    }
}
