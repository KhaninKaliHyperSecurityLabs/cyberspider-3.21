//! media/ — the offensive half of the spider.
//!
//! Author: khaninkali
//!
//! Ground rules, because they are easy to forget three files deep:
//!
//! 1. Nothing here runs passively. Every entry point takes an
//!    `Authorization` and the runner hands it a fresh one per request.
//! 2. A corruptor that produces bytes failing the magic precheck is a bug,
//!    not a finding. We want files that get *accepted* and break later.
//! 3. We never hold a whole media library in RAM. Samples are borrowed,
//!    variants are capped by `budget`, and big sources get streamed.
//!
//! Module order below is dependency order. Do not re-sort it alphabetically,
//! `bomb` genuinely has to be cheaper than `polyglot` or the runner picks the
//! wrong thing to try first.

pub const AUTHOR: &str = "khaninkali";

pub mod budget;
pub mod corrupt;
pub mod guard;
pub mod sample;

// cheap, structural corruptions first
pub mod bomb;
pub mod metadata;
pub mod mime;
pub mod truncate;

// expensive / high-signal families after
pub mod checksum;
pub mod container;
pub mod polyglot;
pub mod sprite;

// evaluation and bookkeeping
pub mod oracle;
pub mod report;

// the only module allowed to call into guard
pub mod runner;

pub use corrupt::{Corruptor, Expect, Family, Registry, Variant};
pub use guard::Authorization;
pub use report::{Finding, Report, Severity};
pub use runner::{RunConfig, Runner};
pub use sample::{MediaKind, Sample};

/// Hard ceiling on anything a corruptor is allowed to emit. A "bomb" that
/// pushes a 400 MB PNG over a mobile connection is a different test than one
/// that pushes 90 KB, so this is a knob and not a constant.
pub const MAX_VARIANT_BYTES: usize = 64 * 1024 * 1024;

/// Families that survive an `imagecreatefrom*` / libvips pass and land in the
/// transcoder. Used by the runner to bias its ordering once the oracle has
/// told us we are past the front door.
pub const POST_ACCEPT_FAMILIES: &[Family] = &[
    Family::Bomb,
    Family::Container,
    Family::Checksum,
    Family::Sprite,
];
