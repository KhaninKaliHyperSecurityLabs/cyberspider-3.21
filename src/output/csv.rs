use crate::{output::OutputFormatter, SpiderResult};
use anyhow::Result;

#[derive(Debug)]
pub struct CsvFormatter;

impl OutputFormatter for CsvFormatter {
    fn format(&self, result: &SpiderResult) -> Result<String> {
        let mut output = String::new();
        output.push_str(
            "base_domain,record_type,value,source,status_code,content_type,title,method\n",
        );

        for url in &result.discovered_urls {
            let status_code = url
                .status_code
                .map(|code| code.to_string())
                .unwrap_or_default();
            push_row(
                &mut output,
                &[
                    result.base_domain.as_str(),
                    "url",
                    url.url.as_str(),
                    url.source.as_str(),
                    status_code.as_str(),
                    url.content_type.as_deref().unwrap_or(""),
                    url.title.as_deref().unwrap_or(""),
                    url.method.as_str(),
                ],
            );
        }

        for subdomain in &result.subdomains {
            push_row(
                &mut output,
                &[
                    result.base_domain.as_str(),
                    "subdomain",
                    subdomain.as_str(),
                    "crawl",
                    "",
                    "",
                    "",
                    "",
                ],
            );
        }

        for bucket in &result.s3_buckets {
            push_row(
                &mut output,
                &[
                    result.base_domain.as_str(),
                    "s3_bucket",
                    bucket.as_str(),
                    "crawl",
                    "",
                    "",
                    "",
                    "",
                ],
            );
        }

        Ok(output)
    }
}

fn push_row(output: &mut String, fields: &[&str]) {
    for (index, field) in fields.iter().enumerate() {
        if index > 0 {
            output.push(',');
        }
        output.push_str(&escape(field));
    }
    output.push('\n');
}

fn escape(value: &str) -> String {
    if value.contains(',') || value.contains('"') || value.contains('\n') || value.contains('\r') {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_string()
    }
}
