use crate::{output::OutputFormatter, SpiderResult};
use anyhow::Result;

#[derive(Debug)]
pub struct TextFormatter;

impl OutputFormatter for TextFormatter {
    fn format(&self, result: &SpiderResult) -> Result<String> {
        let mut output = String::new();

        output.push_str(&format!("[SPIDER] Results for {}\n\n", result.base_domain));

        // Statistics
        output.push_str("[STATS]\n");
        output.push_str(&format!("  requests   {}\n", result.total_requests));
        output.push_str(&format!("  successful {}\n", result.successful_requests));
        output.push_str(&format!("  failed     {}\n", result.failed_requests));
        output.push_str(&format!("  duration   {}ms\n\n", result.duration_ms));

        // Discovered URLs
        output.push_str(&format!(
            "[URLS] {} discovered\n",
            result.discovered_urls.len()
        ));
        for url in &result.discovered_urls {
            output.push_str(&format!("  {} [{}]\n", url.url, url.source));
        }
        output.push('\n');

        // Subdomains
        if !result.subdomains.is_empty() {
            output.push_str(&format!("[SUBDOMAINS] {}\n", result.subdomains.len()));
            for subdomain in &result.subdomains {
                output.push_str(&format!("  {}\n", subdomain));
            }
            output.push('\n');
        }

        // S3 Buckets
        if !result.s3_buckets.is_empty() {
            output.push_str(&format!("[S3] {}\n", result.s3_buckets.len()));
            for bucket in &result.s3_buckets {
                output.push_str(&format!("  {}\n", bucket));
            }
            output.push('\n');
        }

        Ok(output)
    }
}
