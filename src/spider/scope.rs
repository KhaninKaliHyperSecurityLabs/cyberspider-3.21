//! Crawl scope enforcement.
//!
//! Every request must stay inside the host that the operator explicitly
//! nominated, plus its subdomains. This module is intentionally independent of
//! the crawler so it can be unit-tested and reused by media/security modules.

use anyhow::{anyhow, Result};
use std::collections::HashSet;
use url::Url;

#[derive(Debug, Clone, Default)]
pub struct Scope {
    roots: HashSet<String>,
}

impl Scope {
    pub fn new() -> Self {
        Self {
            roots: HashSet::new(),
        }
    }

    /// Register a target and return its normalised URL.
    ///
    /// If the target is `www.example.com`, the apex `example.com` is also
    /// registered. This is the common deployment pattern where the seed is the
    /// `www` host but the site links back to the apex.
    pub fn add_target(&mut self, target: &str) -> Result<String> {
        let normalized = normalize_target(target)?;
        let host = host_of(&normalized).ok_or_else(|| anyhow!("Target has no host: {}", target))?;
        self.roots.insert(host.clone());
        if let Some(apex) = host.strip_prefix("www.") {
            self.roots.insert(apex.to_string());
        }
        Ok(normalized)
    }

    pub fn roots(&self) -> Vec<String> {
        let mut roots: Vec<String> = self.roots.iter().cloned().collect();
        roots.sort();
        roots
    }

    pub fn is_empty(&self) -> bool {
        self.roots.is_empty()
    }

    pub fn is_allowed(&self, url: &str) -> bool {
        let parsed = match Url::parse(url) {
            Ok(parsed) => parsed,
            Err(_) => return false,
        };
        if !matches!(parsed.scheme(), "http" | "https") {
            return false;
        }
        match parsed.host_str() {
            Some(host) => self.host_allowed(host),
            None => false,
        }
    }

    pub fn host_allowed(&self, host: &str) -> bool {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        self.roots
            .iter()
            .any(|root| host == *root || host.ends_with(&format!(".{}", root)))
    }

    /// Resolve a link against a base URL and return it only when it is in scope.
    pub fn resolve(&self, input: &str, base: Option<&str>) -> Option<String> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return None;
        }

        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("javascript:")
            || lower.starts_with("mailto:")
            || lower.starts_with("tel:")
            || lower.starts_with("data:")
            || lower.starts_with("blob:")
            || lower.starts_with("about:")
            || lower.starts_with("file:")
        {
            return None;
        }

        let candidate = if trimmed.starts_with("//") {
            let scheme = base
                .and_then(|b| Url::parse(b).ok())
                .map(|u| u.scheme().to_string())
                .unwrap_or_else(|| "https".to_string());
            format!("{}:{}", scheme, trimmed)
        } else if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
            trimmed.to_string()
        } else if let Some(base_url) = base {
            match Url::parse(base_url) {
                Ok(base_parsed) => match base_parsed.join(trimmed) {
                    Ok(joined) => joined.to_string(),
                    Err(_) => return None,
                },
                Err(_) => return None,
            }
        } else if trimmed.contains('.') && !trimmed.contains(char::is_whitespace) {
            format!("https://{}", trimmed)
        } else {
            return None;
        };

        let mut parsed = Url::parse(&candidate).ok()?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return None;
        }
        parsed.set_fragment(None);

        if let Some(host) = parsed
            .host_str()
            .map(|h| h.trim_end_matches('.').to_ascii_lowercase())
        {
            parsed.set_host(Some(&host)).ok()?;
        }

        let default_port = match parsed.scheme() {
            "http" => 80,
            "https" => 443,
            _ => 0,
        };
        if parsed.port() == Some(default_port) {
            parsed.set_port(None).ok()?;
        }

        let normalized = parsed.to_string();
        if self.is_allowed(&normalized) {
            Some(normalized)
        } else {
            None
        }
    }
}

/// Normalise a user-supplied target. Bare hosts get `https://` and a trailing
/// slash; fragments are discarded.
pub fn normalize_target(target: &str) -> Result<String> {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return Err(anyhow!("Empty target"));
    }

    let candidate = if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        trimmed.to_string()
    } else if trimmed.starts_with("//") {
        format!("https:{}", trimmed)
    } else {
        format!("https://{}", trimmed)
    };

    let mut parsed =
        Url::parse(&candidate).map_err(|e| anyhow!("Invalid target '{}': {}", target, e))?;

    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(anyhow!("Unsupported target scheme: {}", parsed.scheme()));
    }
    if parsed.host_str().is_none() {
        return Err(anyhow!("Target has no host: {}", target));
    }

    parsed.set_fragment(None);
    if let Some(host) = parsed
        .host_str()
        .map(|h| h.trim_end_matches('.').to_ascii_lowercase())
    {
        parsed
            .set_host(Some(&host))
            .map_err(|e| anyhow!("Invalid target host: {}", e))?;
    }

    Ok(parsed.to_string())
}

pub fn host_of(url: &str) -> Option<String> {
    Url::parse(url).ok().and_then(|u| {
        u.host_str()
            .map(|h| h.trim_end_matches('.').to_ascii_lowercase())
    })
}

pub fn is_http_url(input: &str) -> bool {
    Url::parse(input)
        .map(|u| matches!(u.scheme(), "http" | "https") && u.host_str().is_some())
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalises_bare_host() {
        assert_eq!(
            normalize_target("example.com").unwrap(),
            "https://example.com/"
        );
        assert_eq!(
            normalize_target("  HTTPS://Example.COM/path#frag ").unwrap(),
            "https://example.com/path"
        );
    }

    #[test]
    fn rejects_non_http_targets() {
        assert!(normalize_target("ftp://example.com").is_err());
        assert!(normalize_target("").is_err());
    }

    #[test]
    fn allows_root_and_subdomains_only() {
        let mut scope = Scope::new();
        scope.add_target("https://example.com").unwrap();

        assert!(scope.is_allowed("https://example.com/"));
        assert!(scope.is_allowed("https://api.example.com/v1"));
        assert!(scope.is_allowed("http://deep.api.example.com/"));
        assert!(!scope.is_allowed("https://evil-example.com/"));
        assert!(!scope.is_allowed("https://example.com.evil.net/"));
        assert!(!scope.is_allowed("ftp://example.com/"));
    }

    #[test]
    fn www_target_also_covers_apex() {
        let mut scope = Scope::new();
        scope.add_target("https://www.example.com").unwrap();

        assert!(scope.is_allowed("https://www.example.com/"));
        assert!(scope.is_allowed("https://example.com/"));
        assert!(scope.is_allowed("https://cdn.example.com/asset.png"));
        assert!(!scope.is_allowed("https://example.org/"));
    }

    #[test]
    fn resolves_relative_and_protocol_relative_links() {
        let mut scope = Scope::new();
        scope.add_target("https://example.com").unwrap();
        let base = "https://example.com/dir/page.html";

        assert_eq!(
            scope.resolve("../img/logo.png", Some(base)).unwrap(),
            "https://example.com/img/logo.png"
        );
        assert_eq!(
            scope
                .resolve("//cdn.example.com/app.js", Some(base))
                .unwrap(),
            "https://cdn.example.com/app.js"
        );
        assert!(scope
            .resolve("mailto:security@example.com", Some(base))
            .is_none());
        assert!(scope.resolve("javascript:alert(1)", Some(base)).is_none());
        assert!(scope.resolve("https://evil.net/x", Some(base)).is_none());
    }

    #[test]
    fn strips_default_ports_and_fragments() {
        let mut scope = Scope::new();
        scope.add_target("https://example.com").unwrap();
        assert_eq!(
            scope.resolve("https://example.com:443/a#b", None).unwrap(),
            "https://example.com/a"
        );
    }
}
