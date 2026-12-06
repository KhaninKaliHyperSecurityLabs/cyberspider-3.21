use anyhow::Result;
use futures::future::join_all;
use reqwest::Client;
use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;
use url::Url;

use super::scope::Scope;
use super::url_extractor::UrlExtractor;
use crate::media_corruption::MediaCorruptionDetector;
use crate::sources::ExternalSource;
use crate::{progress::BrailleSpinner, theme, DiscoveredUrl, SpiderConfig};

#[cfg(feature = "browser")]
use crate::browser::{driver::ChromeDriver, BrowserConfig, BrowserEngine};

#[cfg(feature = "browser")]
type BrowserHandle = Option<Arc<tokio::sync::Mutex<ChromeDriver>>>;

#[cfg(not(feature = "browser"))]
type BrowserHandle = Option<Arc<tokio::sync::Mutex<()>>>;

fn safe_mutex_lock<T>(mutex: &std::sync::Mutex<T>) -> Result<std::sync::MutexGuard<'_, T>>
where
    T: std::fmt::Debug,
{
    mutex
        .lock()
        .map_err(|e| anyhow::anyhow!("Mutex poisoned: {:?}", e))
}

#[derive(Debug)]
pub struct Crawler {
    client: Client,
    config: Arc<SpiderConfig>,
    url_extractor: UrlExtractor,
    wayback: crate::sources::wayback::WaybackMachine,
    commoncrawl: crate::sources::commoncrawl::CommonCrawl,
    virustotal: crate::sources::virustotal::VirusTotal,
    discovered_urls: Arc<std::sync::Mutex<Vec<DiscoveredUrl>>>,
    url_relationships: Arc<std::sync::Mutex<Vec<(String, String)>>>,
}

#[derive(Debug)]
pub struct CrawlResult {
    pub base_domain: String,
    pub discovered_urls: Vec<DiscoveredUrl>,
    pub subdomains: Vec<String>,
    pub s3_buckets: Vec<String>,
    pub total_requests: usize,
    pub successful_requests: usize,
    pub failed_requests: usize,
}

impl Crawler {
    pub fn new(config: &SpiderConfig) -> Result<Self> {
        let client = Client::builder()
            .timeout(Duration::from_secs(config.timeout))
            .user_agent("CyberSpider/3.21.2")
            .build()
            .map_err(|e| anyhow::anyhow!("Failed to create HTTP client: {}", e))?;

        let config = Arc::new(config.clone());
        let url_extractor = UrlExtractor::new(config.clone());

        let wayback = crate::sources::wayback::WaybackMachine::new()?;
        let commoncrawl = crate::sources::commoncrawl::CommonCrawl::new()?;
        let virustotal = crate::sources::virustotal::VirusTotal::new(None)?;

        Ok(Self {
            client,
            config,
            url_extractor,
            wayback,
            commoncrawl,
            virustotal,
            discovered_urls: Arc::new(std::sync::Mutex::new(Vec::new())),
            url_relationships: Arc::new(std::sync::Mutex::new(Vec::new())),
        })
    }

    pub async fn crawl_targets(
        &mut self,
        targets: Vec<String>,
        spinner: &BrailleSpinner,
    ) -> Result<CrawlResult> {
        let mut all_urls = HashSet::new();
        let mut processed_urls = HashSet::new();
        let mut subdomains = HashSet::new();
        let mut s3_buckets = HashSet::new();
        let mut total_requests = 0;
        let mut successful_requests = 0;
        let mut failed_requests = 0;

        spinner.set_bar_visible(true);

        let url_tag = theme::paint_solid("[URL]", theme::TOKIWA_MIDORI);
        let status_tag = theme::paint_solid("[+]", theme::WAKATAKE);
        let err_tag = theme::paint_solid("[-]", theme::PURE_RED);
        let wayback_tag = theme::paint_solid("[WAYBACK]", theme::RP_IRIS);
        let commoncrawl_tag = theme::paint_solid("[COMMONCRAWL]", theme::RP_PINE);
        let virustotal_tag = theme::paint_solid("[VIRUSTOTAL]", theme::RP_IRIS);

        #[cfg(feature = "browser")]
        let browser: BrowserHandle = if self.config.browser_enabled {
            let browser_config = BrowserConfig {
                headless: self.config.browser_headless,
                user_agent: "CyberSpider/3.21.2".to_string(),
                viewport_width: 1280,
                viewport_height: 800,
                timeout_seconds: self.config.timeout.max(1),
                enable_javascript: true,
                enable_images: false,
            };
            Some(Arc::new(tokio::sync::Mutex::new(
                ChromeDriver::new(browser_config).await?,
            )))
        } else {
            None
        };

        #[cfg(not(feature = "browser"))]
        let browser: BrowserHandle = None;

        if browser.is_some() && (self.config.verbose || self.config.show_modules) {
            let mode = if self.config.browser_headless {
                "headless"
            } else {
                "headed"
            };
            spinner.log(&format!(
                "{} {} browser crawling enabled",
                theme::paint_solid("[BROWSER]", theme::AI),
                mode
            ));
        }

        for target in targets {
            let base_domain = self.extract_base_domain(&target)?;
            let mut scope = Scope::new();
            scope.add_target(&target)?;

            all_urls.insert(target.clone());

            for depth in 0..=self.config.depth {
                if depth == 0 {
                    if self.config.verbose || self.config.show_modules {
                        spinner.log(&format!(
                            "Targeting {}",
                            theme::paint(
                                &target,
                                &[theme::TOKIWA_MIDORI, theme::WAKATAKE, theme::WASABI]
                            )
                        ));
                    }
                    continue;
                }

                let urls_to_process: Vec<String> = all_urls
                    .iter()
                    .filter(|url| !processed_urls.contains(*url))
                    .cloned()
                    .collect();

                if urls_to_process.is_empty() {
                    spinner.set_message(&format!("Depth {}: no new URLs", depth));
                    continue;
                }

                spinner.set_message(&format!(
                    "Depth {} — {} URLs to process",
                    depth,
                    urls_to_process.len()
                ));
                spinner.set_crawl_window(
                    processed_urls.len() as u64,
                    all_urls.len() as u64,
                    urls_to_process.len() as u64,
                    depth,
                );

                if self.config.verbose || self.config.show_modules {
                    spinner.log(&format!(
                        "{} Depth {}: processing {} URLs ({} discovered, {} done)",
                        status_tag,
                        depth,
                        urls_to_process.len(),
                        all_urls.len(),
                        processed_urls.len()
                    ));
                }

                let semaphore = Arc::new(Semaphore::new(self.config.concurrent));

                let tasks: Vec<_> = urls_to_process
                    .clone()
                    .into_iter()
                    .map(|url| {
                        let client = self.client.clone();
                        let config = self.config.clone();
                        let semaphore = semaphore.clone();
                        let url_extractor = self.url_extractor.clone();
                        let discovered_urls = self.discovered_urls.clone();
                        let url_relationships = self.url_relationships.clone();
                        let scope = scope.clone();
                        let spinner = spinner.clone();
                        let browser = browser.clone();

                        async move {
                            let _permit = semaphore.acquire().await.map_err(|e| {
                                anyhow::anyhow!("Failed to acquire semaphore permit: {}", e)
                            })?;

                            if config.delay > 0 {
                                tokio::time::sleep(Duration::from_secs(config.delay)).await;
                            }

                            spinner.begin_request(&url);
                            let result = Self::crawl_url(
                                &client,
                                &url,
                                &url_extractor,
                                &config,
                                &scope,
                                discovered_urls,
                                url_relationships,
                                &browser,
                                &spinner,
                            )
                            .await;
                            spinner.finish_request(result.is_ok());

                            result
                        }
                    })
                    .collect();

                let results = join_all(tasks).await;

                for (url, result) in urls_to_process.iter().zip(results) {
                    processed_urls.insert(url.clone());
                    total_requests += 1;

                    match result {
                        Ok((discovered, new_subdomains, new_s3_buckets)) => {
                            successful_requests += 1;

                            let initial_len = all_urls.len();
                            for u in &discovered {
                                if !all_urls.contains(u) {
                                    all_urls.insert(u.clone());
                                }
                            }
                            let new_urls_count = all_urls.len() - initial_len;

                            subdomains.extend(new_subdomains);
                            s3_buckets.extend(new_s3_buckets);

                            if self.config.verbose || self.config.show_modules {
                                spinner.log(&format!(
                                    "{} {}",
                                    url_tag,
                                    theme::paint(
                                        &url,
                                        &[theme::TOKIWA_MIDORI, theme::WAKATAKE, theme::WASABI]
                                    )
                                ));
                                if new_urls_count > 0 {
                                    spinner.log(&format!(
                                        "  {} Found {} URLs",
                                        status_tag,
                                        theme::paint_solid(
                                            &new_urls_count.to_string(),
                                            theme::WASABI
                                        )
                                    ));
                                }
                            }
                        }
                        Err(e) => {
                            failed_requests += 1;
                            if self.config.verbose {
                                spinner.log(&format!(
                                    "{} {} — {}",
                                    err_tag,
                                    theme::paint(
                                        &url,
                                        &[theme::TOKIWA_MIDORI, theme::WAKATAKE, theme::WASABI]
                                    ),
                                    theme::paint_solid(&e.to_string(), theme::PURE_RED)
                                ));
                            }
                        }
                    }
                }

                spinner.sync_crawl_totals(processed_urls.len() as u64, all_urls.len() as u64);
            }

            if self.config.other_sources_enabled {
                let domain = url::Url::parse(&base_domain)
                    .map(|u| u.host_str().unwrap_or(&base_domain).to_string())
                    .unwrap_or_else(|_| base_domain.clone());

                if self.config.verbose || self.config.show_modules {
                    spinner.log(&format!(
                        "{} Fetching external sources for {}",
                        wayback_tag,
                        theme::paint(
                            &domain,
                            &[theme::TOKIWA_MIDORI, theme::WAKATAKE, theme::WASABI]
                        )
                    ));
                }

                if let Ok(wayback_urls) = self.wayback.fetch_urls(&domain).await {
                    let initial_len = all_urls.len();
                    for url in &wayback_urls {
                        if !all_urls.contains(url) {
                            all_urls.insert(url.clone());
                        }
                    }
                    let new_urls_count = all_urls.len() - initial_len;
                    if self.config.verbose || self.config.show_modules {
                        spinner.log(&format!(
                            "{} {} new unique URLs from Wayback Machine",
                            wayback_tag,
                            theme::paint_solid(&new_urls_count.to_string(), theme::WASABI)
                        ));
                    }
                } else if self.config.verbose {
                    spinner.log(&format!(
                        "{} Failed to fetch from Wayback Machine",
                        wayback_tag
                    ));
                }

                if let Ok(commoncrawl_urls) = self.commoncrawl.fetch_urls(&domain).await {
                    let initial_len = all_urls.len();
                    for url in &commoncrawl_urls {
                        if !all_urls.contains(url) {
                            all_urls.insert(url.clone());
                        }
                    }
                    let new_urls_count = all_urls.len() - initial_len;
                    if self.config.verbose || self.config.show_modules {
                        spinner.log(&format!(
                            "{} {} new unique URLs from Common Crawl",
                            commoncrawl_tag,
                            theme::paint_solid(&new_urls_count.to_string(), theme::WASABI)
                        ));
                    }
                } else if self.config.verbose {
                    spinner.log(&format!(
                        "{} Failed to fetch from Common Crawl",
                        commoncrawl_tag
                    ));
                }

                if let Ok(virustotal_urls) = self.virustotal.fetch_urls(&domain).await {
                    let initial_len = all_urls.len();
                    for url in &virustotal_urls {
                        if !all_urls.contains(url) {
                            all_urls.insert(url.clone());
                        }
                    }
                    let new_urls_count = all_urls.len() - initial_len;
                    if self.config.verbose || self.config.show_modules {
                        spinner.log(&format!(
                            "{} {} new unique URLs from VirusTotal",
                            virustotal_tag,
                            theme::paint_solid(&new_urls_count.to_string(), theme::WASABI)
                        ));
                    }
                } else if self.config.verbose {
                    spinner.log(&format!(
                        "{} Failed to fetch from VirusTotal (no API key?)",
                        virustotal_tag
                    ));
                }

                spinner.set_message(&format!(
                    "{} unique URLs after external sources",
                    all_urls.len()
                ));
            }

            #[cfg(feature = "browser")]
            if let Some(shared_browser) = &browser {
                let mut driver = shared_browser.lock().await;
                let _ = driver.close().await;
            }

            let discovered_urls_final: Vec<DiscoveredUrl> = {
                let discovered = safe_mutex_lock(&self.discovered_urls)?;
                discovered.clone()
            };

            spinner.set_bar_visible(false);
            spinner.log(&format!(
                "{} Crawl complete — {} URLs, {} subdomains, {} S3 buckets",
                status_tag,
                theme::paint_solid(&all_urls.len().to_string(), theme::WASABI),
                theme::paint_solid(&subdomains.len().to_string(), theme::WAKATAKE),
                theme::paint_solid(&s3_buckets.len().to_string(), theme::RP_IRIS)
            ));

            return Ok(CrawlResult {
                base_domain,
                discovered_urls: discovered_urls_final,
                subdomains: subdomains.into_iter().collect(),
                s3_buckets: s3_buckets.into_iter().collect(),
                total_requests,
                successful_requests,
                failed_requests,
            });
        }

        #[cfg(feature = "browser")]
        if let Some(shared_browser) = browser {
            let mut driver = shared_browser.lock().await;
            let _ = driver.close().await;
        }

        Err(anyhow::anyhow!("No targets to crawl"))
    }

    async fn crawl_url(
        client: &Client,
        url: &str,
        url_extractor: &UrlExtractor,
        config: &SpiderConfig,
        scope: &Scope,
        discovered_urls: Arc<std::sync::Mutex<Vec<DiscoveredUrl>>>,
        url_relationships: Arc<std::sync::Mutex<Vec<(String, String)>>>,
        browser: &BrowserHandle,
        spinner: &BrailleSpinner,
    ) -> Result<(Vec<String>, Vec<String>, Vec<String>)> {
        if config.verbose {
            spinner.log(&format!("Crawling: {}", url));
        }

        if !scope.is_allowed(url) {
            spinner.set_active_status("SKIP out of scope");
            if config.verbose {
                spinner.log(&format!("Skipping out-of-scope URL: {}", url));
            }
            return Ok((Vec::new(), Vec::new(), Vec::new()));
        }

        let started = Instant::now();
        let response = match client.get(url).send().await {
            Ok(resp) => {
                if config.verbose {
                    spinner.log(&format!(
                        "Response: {} - {} ({})",
                        url,
                        resp.status(),
                        resp.status().canonical_reason().unwrap_or("Unknown")
                    ));
                }
                resp
            }
            Err(e) => {
                spinner.set_active_status(&format!("ERR {}", e));
                if config.verbose {
                    spinner.log(&format!("Failed to fetch {}: {}", url, e));
                }
                return Err(e.into());
            }
        };

        let status = response.status();
        let status_code = status.as_u16();
        let status_reason = status.canonical_reason().unwrap_or("").to_string();
        spinner.set_active_status(&format!("{} {}", status_code, status_reason));
        let content_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|ct| ct.to_str().ok())
            .map(|ct| ct.to_string());

        let content = match response.text().await {
            Ok(text) => {
                if config.verbose {
                    spinner.log(&format!("Retrieved {} bytes from {}", text.len(), url));
                }
                text
            }
            Err(e) => {
                spinner.set_active_status(&format!("ERR body: {}", e));
                if config.verbose {
                    spinner.log(&format!("Failed to read response body from {}: {}", url, e));
                }
                return Err(e.into());
            }
        };

        let content = Self::render_browser_content(
            browser,
            url,
            content,
            content_type.as_deref(),
            config,
            spinner,
        )
        .await;

        let size = if content.len() >= 1024 * 1024 {
            format!("{:.1}M", content.len() as f64 / (1024.0 * 1024.0))
        } else if content.len() >= 1024 {
            format!("{:.1}K", content.len() as f64 / 1024.0)
        } else {
            format!("{}B", content.len())
        };
        spinner.set_active_status(&format!(
            "{} {} | {}ms | {}",
            status_code,
            status_reason,
            started.elapsed().as_millis(),
            size
        ));

        let title = if content_type
            .as_ref()
            .map_or(false, |ct| ct.contains("text/html"))
        {
            extract_title_from_html(&content)
        } else {
            None
        };

        let discovered_urls_list = url_extractor.extract_urls(&content, url, scope)?;
        let subdomains = url_extractor.extract_subdomains(&content, scope)?;
        let s3_buckets = url_extractor.extract_s3_buckets(&content)?;

        {
            let mut discovered = safe_mutex_lock(&discovered_urls)?;
            discovered.push(DiscoveredUrl {
                url: url.to_string(),
                source: "crawl".to_string(),
                status_code: Some(status_code),
                content_type: content_type.clone(),
                title,
                method: "GET".to_string(),
            });
        }

        {
            let mut relationships = safe_mutex_lock(&url_relationships)?;
            for discovered_url in &discovered_urls_list {
                relationships.push((url.to_string(), discovered_url.clone()));
            }
        }

        let url_tag = theme::paint_solid("[URL]", theme::TOKIWA_MIDORI);
        let sub_tag = theme::paint_solid("[SUBDOMAIN]", theme::WAKATAKE);
        let s3_tag = theme::paint_solid("[S3]", theme::WASABI);
        let media_tag = theme::paint_solid("[OPS]", theme::PURE_ORANGE);
        let extract_tag = theme::paint_solid("[EXTRACT]", theme::TOKIWA_MIDORI);

        if config.verbose || config.show_modules {
            spinner.log(&format!(
                "{} {} URLs, {} {}, {} {} from {}",
                extract_tag,
                theme::paint_solid(&discovered_urls_list.len().to_string(), theme::WASABI),
                theme::paint_solid(&subdomains.len().to_string(), theme::WAKATAKE),
                sub_tag,
                theme::paint_solid(&s3_buckets.len().to_string(), theme::RP_IRIS),
                s3_tag,
                theme::paint(
                    &url,
                    &[theme::TOKIWA_MIDORI, theme::WAKATAKE, theme::WASABI]
                )
            ));

            if !discovered_urls_list.is_empty() {
                spinner.log(&format!(
                    "   {} {} URLs:",
                    url_tag,
                    discovered_urls_list.len()
                ));
                for (i, discovered_url) in discovered_urls_list.iter().take(5).enumerate() {
                    spinner.log(&format!(
                        "     {}. {}",
                        i + 1,
                        theme::paint(
                            discovered_url,
                            &[theme::TOKIWA_MIDORI, theme::WAKATAKE, theme::WASABI]
                        )
                    ));
                }
                if discovered_urls_list.len() > 5 {
                    spinner.log(&format!(
                        "     ... and {} more",
                        discovered_urls_list.len() - 5
                    ));
                }
            }
        }

        if is_media_extension(url) && config.media_check {
            let detector = MediaCorruptionDetector::new()?;
            if let Ok(report) = detector.check_url(url).await {
                for finding in &report.findings {
                    spinner.log(&format!(
                        "{} {} - {}",
                        media_tag,
                        theme::paint(
                            &finding.url,
                            &[theme::TOKIWA_MIDORI, theme::WAKATAKE, theme::WASABI]
                        ),
                        theme::paint_solid(&finding.description, theme::PURE_RED)
                    ));
                    if let Some(rec) = &finding.recommendation {
                        spinner.log(&format!("  {}", theme::paint_solid(rec, theme::GEPPAKU)));
                    }
                }
            }
        }

        Ok((discovered_urls_list, subdomains, s3_buckets))
    }

    #[cfg(feature = "browser")]
    async fn render_browser_content(
        browser: &BrowserHandle,
        url: &str,
        raw: String,
        content_type: Option<&str>,
        config: &SpiderConfig,
        spinner: &BrailleSpinner,
    ) -> String {
        let Some(shared_browser) = browser else {
            return raw;
        };

        let is_html = content_type
            .map(|ct| ct.contains("text/html") || ct.contains("application/xhtml"))
            .unwrap_or_else(|| raw.trim_start().starts_with('<'));
        if !is_html {
            return raw;
        }

        let mut driver = shared_browser.lock().await;
        if config.verbose {
            spinner.log(&format!("[BROWSER] Rendering {}", url));
        }

        if let Err(error) = driver.navigate_to(url).await {
            if config.verbose {
                spinner.log(&format!(
                    "[BROWSER] Navigation failed for {}: {}",
                    url, error
                ));
            }
            let _ = driver.close().await;
            return raw;
        }

        match driver.get_page_source().await {
            Ok(rendered) if !rendered.trim().is_empty() => {
                if config.verbose {
                    spinner.log(&format!(
                        "[BROWSER] Rendered {} bytes (raw was {})",
                        rendered.len(),
                        raw.len()
                    ));
                }
                rendered
            }
            Ok(_) => raw,
            Err(error) => {
                if config.verbose {
                    spinner.log(&format!(
                        "[BROWSER] Could not read DOM for {}: {}",
                        url, error
                    ));
                }
                raw
            }
        }
    }

    #[cfg(not(feature = "browser"))]
    async fn render_browser_content(
        _browser: &BrowserHandle,
        _url: &str,
        raw: String,
        _content_type: Option<&str>,
        _config: &SpiderConfig,
        _spinner: &BrailleSpinner,
    ) -> String {
        raw
    }

    fn extract_base_domain(&self, url: &str) -> Result<String> {
        let parsed_url = Url::parse(url)?;
        Ok(parsed_url.host_str().unwrap_or("unknown").to_string())
    }
}

fn is_media_extension(url: &str) -> bool {
    let lower = url.to_lowercase();
    let without_query = lower.split(&['?', '#'][..]).next().unwrap_or(&lower);
    if let Some(dot_pos) = without_query.rfind('.') {
        let ext = &without_query[dot_pos + 1..];
        matches!(
            ext,
            "jpg"
                | "jpeg"
                | "png"
                | "gif"
                | "webp"
                | "bmp"
                | "svg"
                | "ico"
                | "mp4"
                | "webm"
                | "mp3"
                | "wav"
                | "ogg"
                | "pdf"
                | "zip"
                | "tiff"
                | "tif"
                | "mov"
                | "avi"
        )
    } else {
        false
    }
}

fn extract_title_from_html(html: &str) -> Option<String> {
    let title_regex = regex::Regex::new(r"<title[^>]*>(.*?)</title>").ok()?;
    if let Some(captures) = title_regex.captures(html) {
        if let Some(title_match) = captures.get(1) {
            let title = title_match.as_str().trim();
            if !title.is_empty() {
                let decoded = title
                    .replace("&lt;", "<")
                    .replace("&gt;", ">")
                    .replace("&amp;", "&")
                    .replace("&quot;", "\"")
                    .replace("&#39;", "'");
                return Some(decoded);
            }
        }
    }
    None
}
