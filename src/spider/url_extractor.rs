//! Link, subdomain, and cloud-bucket extraction.
//!
//! The extractor is deliberately scope-aware: a link is only returned when it
//! resolves to the crawled host or one of its subdomains. This keeps the crawler
//! on target and avoids accidental requests to third-party infrastructure.

use anyhow::Result;
use regex::Regex;
use std::collections::HashSet;
use std::sync::Arc;

use super::scope::Scope;
use crate::SpiderConfig;

#[derive(Debug, Clone)]
pub struct UrlExtractor {
    config: Arc<SpiderConfig>,
    absolute_regex: Regex,
    script_style_regex: Regex,
    attribute_regex: Regex,
    srcset_regex: Regex,
    css_url_regex: Regex,
    meta_refresh_regex: Regex,
    js_string_regex: Regex,
    js_asset_regex: Regex,
    host_regex: Regex,
    s3_regex: Regex,
    s3_path_regex: Regex,
}

impl UrlExtractor {
    pub fn new(config: Arc<SpiderConfig>) -> Self {
        Self {
            config,
            // Absolute HTTP(S) URLs. Quotes, spaces, and common JavaScript
            // punctuation terminate a match so inline script fragments cannot
            // become fake crawl targets.
            absolute_regex: Regex::new(r#"https?://[^\s<>"'`;{}()|\\^]+"#).unwrap(),
            // Inline script/style bodies are not HTML links. They are stripped
            // before the broad absolute-URL pass; quoted JS URLs are handled by
            // js_string_regex only when JS extraction is enabled.
            script_style_regex: Regex::new(
                r"(?is)<script\b[^>]*>.*?</script\s*>|<style\b[^>]*>.*?</style\s*>",
            )
            .unwrap(),
            // HTML attributes that normally carry a URL.
            attribute_regex: Regex::new(
                r#"(?i)(?:href|src|action|poster|formaction|data-src|data-url|data-href)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))"#,
            )
            .unwrap(),
            srcset_regex: Regex::new(r#"(?i)srcset\s*=\s*["']([^"']+)["']"#).unwrap(),
            css_url_regex: Regex::new(r#"(?i)url\(\s*['"]?([^'")\s]+)['"]?\s*\)"#).unwrap(),
            meta_refresh_regex: Regex::new(
                r#"(?i)<meta[^>]+http-equiv\s*=\s*["']?refresh["']?[^>]*content\s*=\s*["'][^"']*url\s*=\s*([^"';]+)"#,
            )
            .unwrap(),
            // Quoted strings from JavaScript bundles. Only used when JS extraction
            // is enabled; the scope filter removes third-party noise.
            js_string_regex: Regex::new(
                r#"(?i)["']((?:https?://|//|\.{0,2}/)[^"'\s]{1,2048})["']"#,
            )
            .unwrap(),
            js_asset_regex: Regex::new(
                r#"(?i)["']([a-z0-9_./-]{2,512}\.(?:json|js|mjs|css|php|aspx?|jsp|do|action|xml|txt|map|wasm|png|jpe?g|gif|webp|svg|ico|pdf|zip|mp4|webm|mp3|wav|ogg))["']"#,
            )
            .unwrap(),
            host_regex: Regex::new(
                r"(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\b",
            )
            .unwrap(),
            s3_regex: Regex::new(
                r"(?i)\b([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])\.s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com\b",
            )
            .unwrap(),
            s3_path_regex: Regex::new(
                r"(?i)\bs3(?:[.-][a-z0-9-]+)?\.amazonaws\.com/([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])",
            )
            .unwrap(),
        }
    }

    /// Extract in-scope links, resolving relative and protocol-relative forms
    /// against `base_url`.
    pub fn extract_urls(
        &self,
        content: &str,
        base_url: &str,
        scope: &Scope,
    ) -> Result<Vec<String>> {
        let mut urls = HashSet::new();
        let markup = self.script_style_regex.replace_all(content, " ");

        for captures in self.absolute_regex.captures_iter(&markup) {
            if let Some(url_match) = captures.get(0) {
                self.insert_resolved(&mut urls, url_match.as_str(), base_url, scope);
            }
        }

        for captures in self.attribute_regex.captures_iter(content) {
            for index in 1..=3 {
                if let Some(value) = captures.get(index) {
                    self.insert_resolved(&mut urls, value.as_str(), base_url, scope);
                }
            }
        }

        for captures in self.srcset_regex.captures_iter(content) {
            if let Some(value) = captures.get(1) {
                for candidate in value.as_str().split(',') {
                    let candidate = candidate.trim().split_whitespace().next().unwrap_or("");
                    self.insert_resolved(&mut urls, candidate, base_url, scope);
                }
            }
        }

        for captures in self.css_url_regex.captures_iter(content) {
            if let Some(value) = captures.get(1) {
                self.insert_resolved(&mut urls, value.as_str(), base_url, scope);
            }
        }

        for captures in self.meta_refresh_regex.captures_iter(content) {
            if let Some(value) = captures.get(1) {
                self.insert_resolved(&mut urls, value.as_str(), base_url, scope);
            }
        }

        if self.config.js_enabled {
            for captures in self.js_string_regex.captures_iter(content) {
                if let Some(value) = captures.get(1) {
                    self.insert_resolved(&mut urls, value.as_str(), base_url, scope);
                }
            }
            for captures in self.js_asset_regex.captures_iter(content) {
                if let Some(value) = captures.get(1) {
                    self.insert_resolved(&mut urls, value.as_str(), base_url, scope);
                }
            }
        }

        let mut urls: Vec<String> = urls.into_iter().collect();
        urls.sort();
        Ok(urls)
    }

    /// Extract subdomains of the scoped roots that appear in page content.
    pub fn extract_subdomains(&self, content: &str, scope: &Scope) -> Result<Vec<String>> {
        let mut subdomains = HashSet::new();
        let roots = scope.roots();
        let markup = self.script_style_regex.replace_all(content, " ");

        let mut consider_host = |host: &str| {
            let host = host.trim_end_matches('.').to_ascii_lowercase();
            if host.is_empty() {
                return;
            }
            for root in &roots {
                if host != *root && host.ends_with(&format!(".{}", root)) {
                    subdomains.insert(host.clone());
                    break;
                }
            }
        };

        for captures in self.absolute_regex.captures_iter(&markup) {
            if let Some(url_match) = captures.get(0) {
                if let Ok(parsed) = url::Url::parse(url_match.as_str()) {
                    if let Some(host) = parsed.host_str() {
                        consider_host(host);
                    }
                }
            }
        }

        for captures in self.host_regex.captures_iter(&markup) {
            if let Some(host_match) = captures.get(0) {
                consider_host(host_match.as_str());
            }
        }

        let mut subdomains: Vec<String> = subdomains.into_iter().collect();
        subdomains.sort();
        Ok(subdomains)
    }

    /// Extract S3 bucket names from URLs and CNAME-style references.
    pub fn extract_s3_buckets(&self, content: &str) -> Result<Vec<String>> {
        let mut buckets = HashSet::new();

        for captures in self.s3_regex.captures_iter(content) {
            if let Some(bucket) = captures.get(1) {
                buckets.insert(bucket.as_str().to_ascii_lowercase());
            }
        }

        for captures in self.s3_path_regex.captures_iter(content) {
            if let Some(bucket) = captures.get(1) {
                buckets.insert(bucket.as_str().to_ascii_lowercase());
            }
        }

        let mut buckets: Vec<String> = buckets.into_iter().collect();
        buckets.sort();
        Ok(buckets)
    }

    fn insert_resolved(
        &self,
        urls: &mut HashSet<String>,
        raw: &str,
        base_url: &str,
        scope: &Scope,
    ) {
        let cleaned = clean_candidate(raw);
        if cleaned.is_empty() {
            return;
        }
        if let Some(resolved) = scope.resolve(&cleaned, Some(base_url)) {
            urls.insert(resolved);
        }
    }
}

fn clean_candidate(raw: &str) -> String {
    let mut value = raw.trim().to_string();

    // HTML entity decoding for the handful of sequences that matter in URLs.
    value = value
        .replace("&amp;", "&")
        .replace("&#38;", "&")
        .replace("&#x2F;", "/")
        .replace("&#47;", "/")
        .replace("&#x3A;", ":")
        .replace("&#58;", ":")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&#x27;", "'");

    // Strip wrappers and sentence punctuation.
    value = value
        .trim_matches(|c: char| {
            matches!(
                c,
                '"' | '\'' | '`' | '(' | ')' | '[' | ']' | '{' | '}' | '<' | '>'
            )
        })
        .to_string();
    value = value
        .trim_end_matches(|c: char| matches!(c, '.' | ',' | ';' | '!' | '?'))
        .to_string();

    // Drop fragments and whitespace inside the candidate.
    if let Some((head, _)) = value.split_once('#') {
        value = head.to_string();
    }
    value.retain(|c| !c.is_whitespace());
    value
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::spider::scope::Scope;
    use std::sync::Arc;

    fn extractor(js_enabled: bool) -> UrlExtractor {
        let mut config = SpiderConfig::default();
        config.js_enabled = js_enabled;
        UrlExtractor::new(Arc::new(config))
    }

    fn scope() -> Scope {
        let mut scope = Scope::new();
        scope.add_target("https://example.com").unwrap();
        scope
    }

    #[test]
    fn extracts_relative_protocol_relative_and_css_urls() {
        let html = r#"
            <html><body>
              <a href="/about">About</a>
              <img src="images/logo.png">
              <script src="//cdn.example.com/app.js"></script>
              <div style="background:url('../bg.webp')"></div>
              <img srcset="small.jpg 1x, large.jpg 2x" src="fallback.jpg">
              <a href="https://evil.net/phish">external</a>
            </body></html>
        "#;
        let urls = extractor(false)
            .extract_urls(html, "https://example.com/dir/page.html", &scope())
            .unwrap();

        assert!(urls.contains(&"https://example.com/about".to_string()));
        assert!(urls.contains(&"https://example.com/dir/images/logo.png".to_string()));
        assert!(urls.contains(&"https://cdn.example.com/app.js".to_string()));
        assert!(urls.contains(&"https://example.com/bg.webp".to_string()));
        assert!(urls.contains(&"https://example.com/dir/small.jpg".to_string()));
        assert!(urls.contains(&"https://example.com/dir/large.jpg".to_string()));
        assert!(!urls.iter().any(|u| u.contains("evil.net")));
    }

    #[test]
    fn ignores_unquoted_javascript_url_fragments() {
        let html = r#"
            <script>
              var junk = https://example.com/_.af(b).toString()%7D;_.hk=function(a)%7Bvar
              var real = "https://example.com/app.js";
            </script>
            <a href="/ok">ok</a>
        "#;

        let without = extractor(false)
            .extract_urls(html, "https://example.com/", &scope())
            .unwrap();
        assert!(without.contains(&"https://example.com/ok".to_string()));
        assert!(!without.iter().any(|u| u.contains("_.af")));
        assert!(!without.iter().any(|u| u.contains("app.js")));

        let with = extractor(true)
            .extract_urls(html, "https://example.com/", &scope())
            .unwrap();
        assert!(with.contains(&"https://example.com/app.js".to_string()));
        assert!(!with.iter().any(|u| u.contains("_.af")));
    }

    #[test]
    fn extracts_javascript_strings_only_when_enabled() {
        let js = r#"fetch("/api/v1/users").then(r => r.json()); const asset = "static/app.js";"#;

        let without = extractor(false)
            .extract_urls(js, "https://example.com/app/", &scope())
            .unwrap();
        assert!(!without.iter().any(|u| u.contains("/api/v1/users")));

        let with = extractor(true)
            .extract_urls(js, "https://example.com/app/", &scope())
            .unwrap();
        assert!(with.contains(&"https://example.com/api/v1/users".to_string()));
        assert!(with.contains(&"https://example.com/app/static/app.js".to_string()));
    }

    #[test]
    fn finds_only_in_scope_subdomains() {
        let html = "https://api.example.com/v1 https://evil.example.net/ https://cdn.example.com/x";
        let subdomains = extractor(false).extract_subdomains(html, &scope()).unwrap();
        assert_eq!(
            subdomains,
            vec!["api.example.com".to_string(), "cdn.example.com".to_string()]
        );
    }

    #[test]
    fn extracts_s3_buckets_from_both_url_styles() {
        let html = r#"
            https://acme-backups.s3.amazonaws.com/db.tar.gz
            https://s3.eu-west-1.amazonaws.com/acme-media/logo.png
            https://acme-logs.s3-website-us-east-1.amazonaws.com/
        "#;
        let buckets = extractor(false).extract_s3_buckets(html).unwrap();
        assert!(buckets.contains(&"acme-backups".to_string()));
        assert!(buckets.contains(&"acme-media".to_string()));
        assert!(buckets.contains(&"acme-logs".to_string()));
    }

    #[test]
    fn strips_quotes_punctuation_and_entities() {
        assert_eq!(
            clean_candidate("\"https://example.com/a?x=1&amp;y=2\"."),
            "https://example.com/a?x=1&y=2"
        );
    }
}
