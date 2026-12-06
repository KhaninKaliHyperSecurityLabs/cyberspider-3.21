use anyhow::{anyhow, Context, Result};
use async_trait::async_trait;
use std::path::PathBuf;
use std::process::Command;

use crate::browser::{BrowserConfig, BrowserEngine, Cookie};

pub struct ChromeDriver {
    config: BrowserConfig,
    executable: Option<PathBuf>,
    html: String,
    title: String,
}

impl std::fmt::Debug for ChromeDriver {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ChromeDriver")
            .field("executable", &self.executable)
            .field("config", &self.config)
            .finish()
    }
}

impl ChromeDriver {
    pub async fn new(config: BrowserConfig) -> Result<Self> {
        Ok(Self {
            config,
            executable: find_browser_executable(),
            html: String::new(),
            title: String::new(),
        })
    }

    pub fn executable(&self) -> Option<&std::path::Path> {
        self.executable.as_deref()
    }

    fn dump_dom(&self, url: &str) -> Result<String> {
        let executable = self.executable.as_ref().ok_or_else(|| {
            anyhow!(
                "no Chromium/Chrome executable found; set CYBERSPIDER_BROWSER or install chromium"
            )
        })?;

        let mut command = Command::new(executable);
        if self.config.headless {
            command.arg("--headless");
        }
        command
            .arg("--disable-gpu")
            .arg("--disable-dev-shm-usage")
            .arg("--hide-scrollbars")
            .arg("--no-sandbox")
            .arg(format!(
                "--window-size={},{}",
                self.config.viewport_width, self.config.viewport_height
            ))
            .arg(format!(
                "--virtual-time-budget={}",
                self.config.timeout_seconds.saturating_mul(1000).max(1000)
            ))
            .arg(format!("--user-agent={}", self.config.user_agent))
            .arg("--dump-dom")
            .arg(url);

        let output = command
            .output()
            .with_context(|| format!("failed to launch {}", executable.display()))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(anyhow!(
                "browser exited with {}: {}",
                output.status,
                stderr.trim()
            ));
        }

        let html = String::from_utf8_lossy(&output.stdout).to_string();
        if html.trim().is_empty() {
            return Err(anyhow!("browser returned an empty DOM"));
        }

        Ok(html)
    }
}

#[async_trait]
impl BrowserEngine for ChromeDriver {
    async fn navigate_to(&mut self, url: &str) -> Result<()> {
        let html = self.dump_dom(url)?;
        self.title = extract_title(&html);
        self.html = html;
        Ok(())
    }

    async fn get_page_source(&self) -> Result<String> {
        if self.html.is_empty() {
            return Err(anyhow!("browser has not navigated to a page"));
        }
        Ok(self.html.clone())
    }

    async fn get_title(&self) -> Result<String> {
        Ok(self.title.clone())
    }

    async fn execute_script(&self, _script: &str) -> Result<String> {
        Err(anyhow!(
            "execute_script is unavailable in the CLI browser backend"
        ))
    }

    async fn wait_for_load(&mut self) -> Result<()> {
        Ok(())
    }

    async fn screenshot(&self) -> Result<Vec<u8>> {
        Err(anyhow!(
            "screenshots are unavailable in the CLI browser backend"
        ))
    }

    async fn get_cookies(&self) -> Result<Vec<Cookie>> {
        Ok(Vec::new())
    }

    async fn set_cookies(&mut self, _cookies: &[Cookie]) -> Result<()> {
        Ok(())
    }

    async fn close(&mut self) -> Result<()> {
        self.html.clear();
        self.title.clear();
        Ok(())
    }
}

fn find_browser_executable() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("CYBERSPIDER_BROWSER") {
        let path = PathBuf::from(path);
        if path.is_file() {
            return Some(path);
        }
    }

    let path = std::env::var_os("PATH")?;
    let candidates = [
        "chromium",
        "chromium-browser",
        "google-chrome-stable",
        "google-chrome",
        "chrome",
    ];

    std::env::split_paths(&path).find_map(|directory| {
        candidates
            .iter()
            .map(|candidate| directory.join(candidate))
            .find(|candidate| candidate.is_file())
    })
}

fn extract_title(html: &str) -> String {
    let lower = html.to_ascii_lowercase();
    let Some(open) = lower.find("<title") else {
        return String::new();
    };
    let Some(content_start) = lower[open..].find('>').map(|offset| open + offset + 1) else {
        return String::new();
    };
    let Some(content_end) = lower[content_start..]
        .find("</title>")
        .map(|offset| content_start + offset)
    else {
        return String::new();
    };

    html[content_start..content_end].trim().to_string()
}
