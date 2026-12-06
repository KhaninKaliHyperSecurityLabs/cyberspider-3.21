// media/budget.rs
//! Ceilings. Author: khaninkali
//!
//! Four independent limits, any one of which can stop the run. They are
//! separate fields rather than one score because they fail for different
//! reasons: a byte ceiling protects the operator's uplink, a request ceiling
//! protects the target, a variant ceiling keeps one pathological sample from
//! eating the whole plan, and the deadline protects the wall clock.

use std::time::{Duration, Instant};

use rand::rngs::SmallRng;
use rand::Rng;

#[derive(Debug)]
pub enum Exhausted {
    Requests,
    Bytes,
    Variants,
    Deadline,
}

#[derive(Debug, Clone)]
pub struct Limits {
    pub max_requests: u32,
    pub max_bytes: u64,
    pub max_variants_per_sample: u32,
    pub deadline: Duration,
    pub backoff_base: Duration,
    pub backoff_cap: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_requests: 400,
            max_bytes: 512 * 1024 * 1024,
            max_variants_per_sample: 24,
            deadline: Duration::from_secs(60 * 20),
            backoff_base: Duration::from_millis(250),
            backoff_cap: Duration::from_secs(8),
        }
    }
}

#[derive(Debug)]
pub struct Budget {
    limits: Limits,
    started: Instant,
    requests: u32,
    bytes: u64,
    per_sample: u32,
    consecutive_soft_fails: u32,
}

impl Budget {
    pub fn new(limits: Limits) -> Self {
        Self {
            limits,
            started: Instant::now(),
            requests: 0,
            bytes: 0,
            per_sample: 0,
            consecutive_soft_fails: 0,
        }
    }

    /// Call before a request. Counts it, then checks every ceiling.
    pub fn acquire(&mut self, payload: usize) -> Result<(), Exhausted> {
        if self.started.elapsed() >= self.limits.deadline {
            return Err(Exhausted::Deadline);
        }
        if self.requests >= self.limits.max_requests {
            return Err(Exhausted::Requests);
        }
        if self.per_sample >= self.limits.max_variants_per_sample {
            return Err(Exhausted::Variants);
        }
        if self.bytes.saturating_add(payload as u64) > self.limits.max_bytes {
            return Err(Exhausted::Bytes);
        }
        self.requests += 1;
        self.bytes += payload as u64;
        self.per_sample += 1;
        Ok(())
    }

    /// Full jitter, exponential, capped. Called only after a soft failure so
    /// a healthy target never sleeps.
    pub async fn backoff(&mut self, rng: &mut SmallRng) {
        self.consecutive_soft_fails = self.consecutive_soft_fails.saturating_add(1);
        let exp =
            self.limits.backoff_base * 2u32.saturating_pow(self.consecutive_soft_fails.min(6));
        let capped = exp.min(self.limits.backoff_cap);
        let ms = rng.gen_range(0..=capped.as_millis().max(1) as u64);
        tokio::time::sleep(Duration::from_millis(ms)).await;
    }

    pub fn clear_fails(&mut self) {
        self.consecutive_soft_fails = 0;
    }
}
