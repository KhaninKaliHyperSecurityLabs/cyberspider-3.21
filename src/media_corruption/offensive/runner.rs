//! Active runner. Author: khaninkali
//!
//! This is the only module that is allowed to make an active request. It
//! checks authorization and scope before every upload, applies a hard budget,
//! and classifies the target's response with the oracle.
//!
//! Nothing here mutates an existing object. The campaign uploads a new probe
//! and then reads it back; production media is never touched.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use anyhow::Result;
use futures::StreamExt;
use rand::rngs::SmallRng;
use rand::SeedableRng;

use crate::spider::scope::Scope;

use super::budget::{Budget, Exhausted, Limits};
use super::corrupt::{Corruptor, Family, Registry, Variant};
use super::guard::Authorization;
use super::oracle::{classify, probe_cache, Verdict};
use super::report::Report;
use super::sample::Sample;

/// Runner knobs. `Limits` protects the target and the operator's uplink;
/// `stall_after` is the only timing value the oracle needs.
#[derive(Debug, Clone)]
pub struct RunConfig {
    pub limits: Limits,
    pub stall_after: Duration,
}

impl Default for RunConfig {
    fn default() -> Self {
        Self {
            limits: Limits::default(),
            stall_after: Duration::from_secs(20),
        }
    }
}

#[derive(Debug)]
pub struct Runner {
    client: reqwest::Client,
    config: RunConfig,
    registry: Registry,
}

impl Runner {
    pub fn new(config: RunConfig) -> Result<Self> {
        Self::with_registry(config, default_registry())
    }

    pub fn with_registry(config: RunConfig, registry: Registry) -> Result<Self> {
        let client = reqwest::Client::builder()
            .timeout(config.stall_after + Duration::from_secs(15))
            .user_agent("CyberSpider/3.21.2 MediaOffensive")
            .build()?;
        Ok(Self {
            client,
            config,
            registry,
        })
    }

    pub fn config(&self) -> &RunConfig {
        &self.config
    }

    /// Upload every applicable variant for `sample` to `endpoint`, classify
    /// each response, and return a deduplicated report.
    ///
    /// `auth` must be `Authorization::Authorized`, and `endpoint` must be
    /// inside `scope`. A passive run never reaches this function.
    pub async fn run_upload(
        &self,
        endpoint: &str,
        sample: &Sample,
        scope: &Scope,
        auth: Authorization,
    ) -> Result<Report> {
        auth.require_in_scope(scope, endpoint)?;

        let mut report = Report::new();
        let mut budget = Budget::new(self.config.limits.clone());
        let mut oracle = super::oracle::Oracle::new(self.config.stall_after);
        let mut rng = SmallRng::from_entropy();
        let sample_id = sample
            .origin
            .clone()
            .unwrap_or_else(|| "inline".to_string());

        let mut plan = self.registry.plan(sample);
        if plan.is_empty() {
            return Ok(report);
        }
        sort_plan(&mut plan, &oracle);

        'plan: while !plan.is_empty() {
            let corruptor = plan.remove(0);
            let variants = match corruptor.corrupt(sample, &mut rng) {
                Ok(variants) => variants,
                Err(error) => {
                    tracing::debug!(
                        corruptor = corruptor.name(),
                        %error,
                        "corruptor skipped sample"
                    );
                    continue;
                }
            };

            for variant in variants {
                if variant.bytes.is_empty() || variant.bytes.len() > super::MAX_VARIANT_BYTES {
                    continue;
                }
                if let Err(exhausted) = budget.acquire(variant.bytes.len()) {
                    tracing::info!(
                        reason = budget_reason(exhausted),
                        "media offensive budget exhausted"
                    );
                    break 'plan;
                }

                let (declared, filename) = declared_and_filename(sample, &variant);
                let started = Instant::now();
                let response = match self
                    .send_variant(endpoint, &variant, &declared, &filename)
                    .await
                {
                    Ok(response) => response,
                    Err(error) => {
                        tracing::debug!(
                            endpoint,
                            corruptor = variant.corruptor,
                            %error,
                            "media upload probe failed"
                        );
                        budget.clear_fails();
                        continue;
                    }
                };

                let status = response.status().as_u16();
                let headers = collect_headers(&response);
                let body = read_capped(response, 512 * 1024).await;
                let elapsed = started.elapsed();
                let verdict =
                    classify(status, &body, sample.kind, elapsed, self.config.stall_after);
                let cache = probe_cache(&headers);
                report.push(&variant, &sample_id, verdict, cache, variant.expect.label());
                oracle.record(variant.family, verdict);
                sort_plan(&mut plan, &oracle);

                match verdict {
                    Verdict::SoftFail | Verdict::RateLimited => {
                        budget.backoff(&mut rng).await;
                    }
                    _ => budget.clear_fails(),
                }
            }
        }

        Ok(report)
    }

    /// Fetch a real, bounded seed sample from the target. Used by the CLI
    /// campaign before it starts generating variants.
    pub async fn fetch_sample(
        &self,
        url: &str,
        scope: &Scope,
        auth: Authorization,
    ) -> Result<Sample> {
        auth.require_in_scope(scope, url)?;
        let response = self.client.get(url).send().await?;
        if !response.status().is_success() {
            anyhow::bail!("sample fetch returned HTTP {}", response.status());
        }
        let content_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or("application/octet-stream")
            .to_string();
        let bytes = read_capped(response, 8 * 1024 * 1024).await;
        if bytes.is_empty() {
            anyhow::bail!("sample fetch returned an empty body");
        }
        Ok(Sample::from_bytes(
            bytes,
            &content_type,
            Some(url.to_string()),
        ))
    }

    /// Check candidate upload paths with OPTIONS. A 2xx, 204, or 405 means the
    /// path exists and is worth probing; 404 and connection failures are
    /// dropped. Authorization is checked before any request is sent.
    pub async fn discover_upload_endpoints(
        &self,
        candidates: &[String],
        scope: &Scope,
        auth: Authorization,
    ) -> Vec<String> {
        if auth.require().is_err() {
            return Vec::new();
        }
        let mut seen = std::collections::HashSet::new();
        let mut found = Vec::new();
        for candidate in candidates {
            if !scope.is_allowed(candidate) || !seen.insert(candidate.clone()) {
                continue;
            }
            let response = self
                .client
                .request(reqwest::Method::OPTIONS, candidate)
                .send()
                .await;
            let Ok(response) = response else {
                continue;
            };
            let status = response.status();
            if status.is_success()
                || status == reqwest::StatusCode::NO_CONTENT
                || status == reqwest::StatusCode::METHOD_NOT_ALLOWED
            {
                found.push(candidate.clone());
            }
        }
        found
    }

    async fn send_variant(
        &self,
        endpoint: &str,
        variant: &Variant,
        declared: &str,
        filename: &str,
    ) -> Result<reqwest::Response> {
        let part = reqwest::multipart::Part::bytes(variant.bytes.clone())
            .file_name(filename.to_string())
            .mime_str(declared)?;
        let form = reqwest::multipart::Form::new().part("file", part);
        let response = self.client.post(endpoint).multipart(form).send().await?;

        // Some upload handlers only expose PUT. Falling back here keeps the
        // probe real without turning a 405 into a fake "rejected" result.
        if matches!(
            response.status(),
            reqwest::StatusCode::METHOD_NOT_ALLOWED | reqwest::StatusCode::NOT_IMPLEMENTED
        ) {
            let response = self
                .client
                .put(endpoint)
                .header(reqwest::header::CONTENT_TYPE, declared)
                .header("X-CyberSpider-Filename", filename)
                .body(variant.bytes.clone())
                .send()
                .await?;
            return Ok(response);
        }

        Ok(response)
    }
}

/// Re-rank the remaining plan after each verdict. A family that keeps getting
/// rejected sinks on its own; one that produces accepted corruption moves up.
fn sort_plan(plan: &mut [&dyn Corruptor], oracle: &super::oracle::Oracle) {
    plan.sort_by(|a, b| {
        let a_cost = a.family().weight() as f32 * oracle.bias(a.family());
        let b_cost = b.family().weight() as f32 * oracle.bias(b.family());
        a_cost
            .partial_cmp(&b_cost)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.name().cmp(b.name()))
    });
}

/// The Mime family encodes its chosen label in the note. Keep this mapping in
/// one place so the transport and the corruptor cannot drift apart.
fn declared_and_filename(sample: &Sample, variant: &Variant) -> (String, String) {
    let mut declared = if sample.declared_mime.is_empty() {
        sample.kind.mime().to_string()
    } else {
        sample.declared_mime.clone()
    };
    let mut filename = format!("cyberspider-probe.{}", sample.kind.extension());

    if variant.family == Family::Mime {
        let note = variant.note.to_ascii_lowercase();
        for label in [
            "text/html",
            "image/jpeg",
            "image/png",
            "image/gif",
            "image/webp",
            "application/octet-stream",
        ] {
            if note.contains(label) {
                declared = label.to_string();
                break;
            }
        }
        if note.contains("charset=utf-16") {
            declared = "image/svg+xml; charset=utf-16".to_string();
        }
        if note.contains("filename x.jpg.html") {
            filename = "cyberspider-probe.jpg.html".to_string();
        }
    }

    (declared, filename)
}

fn collect_headers(response: &reqwest::Response) -> HashMap<String, String> {
    response
        .headers()
        .iter()
        .filter_map(|(name, value)| {
            value
                .to_str()
                .ok()
                .map(|value| (name.as_str().to_ascii_lowercase(), value.to_string()))
        })
        .collect()
}

async fn read_capped(response: reqwest::Response, limit: usize) -> Vec<u8> {
    let mut body = Vec::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let Ok(chunk) = chunk else {
            break;
        };
        if body.len() + chunk.len() > limit {
            let take = limit.saturating_sub(body.len());
            body.extend_from_slice(&chunk[..take]);
            break;
        }
        body.extend_from_slice(&chunk);
    }
    body
}

/// All registered corruptors. The order here is irrelevant; `Registry::plan`
/// sorts by cost and name.
fn default_registry() -> Registry {
    use super::bomb::{GifLsd, PngIhdr, SvgNest, WebpVp8x};
    use super::checksum::{GifLzwMinLie, JpegRstStrip, PngAdlerBreak, PngCrcFlip, PngCrcZero};
    use super::container::{BoxSizeLie, MoovReorder, StcoDesync, WebmSegmentLie};
    use super::metadata::{
        ExifCountLie, ExifOffsetOverrun, IccDeclaredSize, PngTextLengthLie, XmpEntityNest,
    };
    use super::mime::{CharsetAbuse, ExtensionSwap, MimeSwap};
    use super::polyglot::Gifar;
    use super::sprite::{AspectLie, ExifOrientationLie, GifFrameFlood};
    use super::truncate::{GifFrameCut, JpegHeaderCut, JpegScanCut, Mp4MdatCut, PngIdatCut};

    let mut registry = Registry::new();
    let corruptors: Vec<Box<dyn Corruptor>> = vec![
        Box::new(PngIhdr),
        Box::new(GifLsd),
        Box::new(WebpVp8x),
        Box::new(SvgNest),
        Box::new(JpegScanCut),
        Box::new(JpegHeaderCut),
        Box::new(PngIdatCut),
        Box::new(GifFrameCut),
        Box::new(Mp4MdatCut),
        Box::new(ExifCountLie),
        Box::new(ExifOffsetOverrun),
        Box::new(IccDeclaredSize),
        Box::new(XmpEntityNest),
        Box::new(PngTextLengthLie),
        Box::new(MimeSwap),
        Box::new(ExtensionSwap),
        Box::new(CharsetAbuse),
        Box::new(Gifar),
        Box::new(StcoDesync),
        Box::new(MoovReorder),
        Box::new(BoxSizeLie),
        Box::new(WebmSegmentLie),
        Box::new(PngCrcZero),
        Box::new(PngCrcFlip),
        Box::new(PngAdlerBreak),
        Box::new(JpegRstStrip),
        Box::new(GifLzwMinLie),
        Box::new(ExifOrientationLie),
        Box::new(AspectLie),
        Box::new(GifFrameFlood),
    ];

    for corruptor in corruptors {
        if let Err(error) = registry.register(corruptor) {
            tracing::warn!(%error, "media corruptor rejected at registration");
        }
    }
    registry
}

/// Exhausted is intentionally not an error: a budget stop is a normal end to
/// a run, not a failed request.
fn budget_reason(exhausted: Exhausted) -> &'static str {
    match exhausted {
        Exhausted::Requests => "request ceiling",
        Exhausted::Bytes => "byte ceiling",
        Exhausted::Variants => "per-sample variant ceiling",
        Exhausted::Deadline => "deadline",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::media_corruption::offensive::corrupt::Expect;
    use crate::media_corruption::offensive::sample::MediaKind;

    fn sample() -> Sample {
        Sample::sniff_only(MediaKind::Png)
    }

    #[test]
    fn default_registry_plans_a_png() {
        let registry = default_registry();
        let sample = sample();
        let plan = registry.plan(&sample);
        assert!(!plan.is_empty());
        assert!(plan.iter().any(|c| c.name() == "mime.extension_swap"));
    }

    #[test]
    fn mime_note_drives_the_declared_label() {
        let variant = Variant {
            family: Family::Mime,
            corruptor: "mime.type_swap",
            bytes: vec![1, 2, 3],
            expect: Expect::MetadataDrift,
            note: "declared text/html over raster bytes",
        };
        let (declared, _filename) = declared_and_filename(&sample(), &variant);
        assert_eq!(declared, "text/html");
    }

    #[tokio::test]
    async fn passive_runner_rejects_active_upload() {
        let runner = Runner::new(RunConfig::default()).unwrap();
        let mut scope = Scope::new();
        scope.add_target("https://example.com").unwrap();
        let error = runner
            .run_upload(
                "https://example.com/upload",
                &sample(),
                &scope,
                Authorization::Passive,
            )
            .await
            .unwrap_err();
        assert!(error.to_string().contains("requires --tag"));
    }

    #[tokio::test]
    async fn runner_rejects_out_of_scope_upload() {
        let runner = Runner::new(RunConfig::default()).unwrap();
        let mut scope = Scope::new();
        scope.add_target("https://example.com").unwrap();
        let error = runner
            .run_upload(
                "https://evil.test/upload",
                &sample(),
                &scope,
                Authorization::Authorized,
            )
            .await
            .unwrap_err();
        assert!(error.to_string().contains("out-of-scope"));
    }
}
