use crate::theme::EVERGREEN_INFO;
use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::r#box::DiagonalBox;
use crate::theme::{
    self, ALERT, EVERGREEN, EVERGREEN_DIM, GEPPAKU, TOKIWA_MIDORI, WAKATAKE, WASABI,
};

/// Evergreen highlight used for URLs across the whole tool.
pub const URL_GREEN: (u8, u8, u8) = WAKATAKE;
const SPINNER_TICK_MS: u64 = 120;
const BAR_LINES: usize = 4;
const BAR_WIDTH: usize = 24;

/// Global stdout lock to prevent interleaved terminal writes between spinner + logs.
fn with_stdout<F: FnOnce(&mut std::io::StdoutLock<'_>)>(f: F) {
    let stdout = std::io::stdout();
    let mut handle = stdout.lock();
    f(&mut handle);
    handle.flush().ok();
}

#[derive(Debug)]
pub struct CyberWaveProgress {
    theme: ProgressTheme,
}

#[derive(Debug, Clone)]
pub enum ProgressTheme {
    /// The single offensive-security palette. There is deliberately no theme
    /// selector: a scan must never fail because a cosmetic setting is wrong.
    Evergreen,
}

impl CyberWaveProgress {
    pub fn new(theme: ProgressTheme) -> Self {
        Self { theme }
    }

    pub fn display_cyberwave_logo(&self) {
        // The banner frame and logo stay evergreen. Pure warning/blossom
        // accents supply the blazing yellow, orange, red, and Hinomaru red.
        let border = EVERGREEN_DIM;
        let logo = theme::EVERGREEN_LOGO;
        let info = theme::EVERGREEN_INFO;
        let warning = theme::ROSEPINE_WARNING;
        let blossom = theme::ROSEPINE_BLOSSOM;

        for (line, kind) in build_banner() {
            let stops = match kind {
                BannerKind::Border => border,
                BannerKind::Logo => logo,
                BannerKind::Info => info,
                BannerKind::Warning => warning,
                BannerKind::Blossom => blossom,
            };
            println!("{}", theme::paint(&line, stops));
        }
        println!();
    }

    pub fn display_scanning_status(
        &self,
        current_url: &str,
        total_urls: usize,
        processed_urls: usize,
        depth: usize,
    ) {
        let percentage = if total_urls > 0 {
            (processed_urls as f64 / total_urls as f64) * 100.0
        } else {
            0.0
        };

        println!(
            "{} {}  {}/{} {:.1}%  depth {}",
            theme::paint("[OPS]", EVERGREEN_INFO),
            theme::paint(
                &theme::truncate(current_url, 96),
                &[TOKIWA_MIDORI, WAKATAKE, WASABI]
            ),
            theme::paint_solid(&processed_urls.to_string(), WASABI),
            theme::paint_solid(&total_urls.to_string(), GEPPAKU),
            percentage,
            theme::paint_solid(&depth.to_string(), WAKATAKE),
        );
    }

    pub fn display_media_status(&self, url: &str, detail: &str) {
        println!(
            "{} media {}  {}",
            theme::paint("[OPS]", EVERGREEN_INFO),
            theme::paint(
                &theme::truncate(url, 96),
                &[TOKIWA_MIDORI, WAKATAKE, WASABI]
            ),
            theme::paint_solid(detail, GEPPAKU),
        );
    }

    pub fn display_security_status(&self, severity: &str, url: &str, finding: &str) {
        let sev = severity.to_ascii_uppercase();
        let stops: &[theme::Rgb] = match sev.as_str() {
            "CRITICAL" | "HIGH" => ALERT,
            _ => EVERGREEN,
        };
        println!(
            "{} {} {}  {}",
            theme::paint("[OPS]", EVERGREEN_INFO),
            theme::paint(&sev, stops),
            theme::paint(
                &theme::truncate(url, 80),
                &[TOKIWA_MIDORI, WAKATAKE, WASABI]
            ),
            theme::paint_solid(finding, GEPPAKU),
        );
    }

    pub fn display_discovery_alert(&self, url_count: usize, source: &str) {
        println!(
            "{} {} new URLs from {}",
            theme::paint("[OPS]", EVERGREEN_INFO),
            theme::paint_solid(&url_count.to_string(), WASABI),
            theme::paint_solid(source, TOKIWA_MIDORI),
        );
    }

    pub fn display_error_alert(&self, error: &str, url: &str) {
        println!(
            "{} {} — {}",
            theme::paint("[OPS]", theme::ROSEPINE_WARNING),
            theme::paint(
                &theme::truncate(url, 96),
                &[TOKIWA_MIDORI, WAKATAKE, WASABI]
            ),
            theme::paint_solid(error, theme::PURE_RED),
        );
    }

    fn get_default_banner(&self) -> Vec<&'static str> {
        vec![
            "┏━╸╻ ╻┏┓ ┏━╸┏━┓ ┏━┓┏━┓╻╺┳┓┏━╸┏━┓",
            "┃  ┗┳┛┣┻┓┣╸ ┣┳┛ ┗━┓┣━┛┃ ┃┃┣╸ ┣┳┛",
            "┗━╸ ╹ ┗━┛┗━╸╹┗╸╹┗━┛╹  ╹╺┻┛┗━╸╹┗╸",
        ]
    }

    pub fn create_spinner(&self, message: &str) -> BrailleSpinner {
        let frames: &'static [&'static str] = &["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
        let color = match self.theme {
            ProgressTheme::Evergreen => TOKIWA_MIDORI,
        };
        BrailleSpinner::new(message, frames, color)
    }

    pub fn print_success(&self, message: &str) {
        let box_lines = DiagonalBox::create_diagonal_success_box(message);
        for line in box_lines {
            println!("{}", line);
        }
    }

    pub fn print_error(&self, message: &str) {
        let box_lines = DiagonalBox::create_diagonal_error_box(message);
        for line in box_lines {
            println!("{}", line);
        }
    }

    pub fn print_warning(&self, message: &str) {
        let box_lines = DiagonalBox::create_diagonal_warning_box(message);
        for line in box_lines {
            println!("{}", line);
        }
    }

    pub fn print_info(&self, message: &str) {
        println!("{} {}", theme::paint_solid("[OPS]", TOKIWA_MIDORI), message);
    }

    pub fn display_stats(&self, stats: &CrawlStats) {
        let total_str = stats.total_requests.to_string();
        let success_str = stats.successful_requests.to_string();
        let failed_str = stats.failed_requests.to_string();
        let urls_str = stats.urls_discovered.to_string();
        let subdomains_str = stats.subdomains_found.to_string();
        let s3_str = stats.s3_buckets_found.to_string();
        let duration_str = stats.duration_ms.to_string();
        let rps_str = format!("{:.2}", stats.requests_per_second);

        let stats_data = vec![
            ("Total Requests", total_str.as_str()),
            ("Successful", success_str.as_str()),
            ("Failed", failed_str.as_str()),
            ("URLs Discovered", urls_str.as_str()),
            ("Subdomains Found", subdomains_str.as_str()),
            ("S3 Buckets", s3_str.as_str()),
            ("Duration (ms)", duration_str.as_str()),
            ("Requests/sec", rps_str.as_str()),
        ];

        let box_lines = DiagonalBox::create_diagonal_stats_box(&stats_data);
        for line in box_lines {
            println!("{}", line);
        }
    }

    pub fn display_completion_box(&self, message: &str) {
        let box_lines = DiagonalBox::create_double_diagonal_box(
            60,
            5,
            Some("CYBERSPIDER COMPLETE"),
            &[message.to_string()],
        );
        for line in box_lines {
            println!("{}", line);
        }
    }

    pub fn display_error_box(&self, message: &str) {
        let box_lines = DiagonalBox::create_zigzag_box(
            60,
            5,
            Some("CYBERSPIDER ERROR"),
            &[message.to_string()],
        );
        for line in box_lines {
            println!("{}", line);
        }
    }

    pub fn display_warning_box(&self, message: &str) {
        let box_lines = DiagonalBox::create_mixed_diagonal_box(
            60,
            5,
            Some("CYBERSPIDER WARNING"),
            &[message.to_string()],
        );
        for line in box_lines {
            println!("{}", line);
        }
    }

    pub fn display_info_box(&self, message: &str) {
        let box_lines = DiagonalBox::create_diagonal_box(
            60,
            5,
            Some("CYBERSPIDER INFO"),
            &[message.to_string()],
        );
        for line in box_lines {
            println!("{}", line);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BannerKind {
    Border,
    Logo,
    Info,
    Warning,
    Blossom,
}

fn build_banner() -> Vec<(String, BannerKind)> {
    let logo: Vec<String> = if std::path::Path::new("banner.txt").exists() {
        match std::fs::read_to_string("banner.txt") {
            Ok(content) => {
                let lines: Vec<String> = content.lines().map(|s| s.to_string()).collect();
                if lines.is_empty() {
                    CyberWaveProgress::new(ProgressTheme::Evergreen)
                        .get_default_banner()
                        .into_iter()
                        .map(|s| s.to_string())
                        .collect()
                } else {
                    lines
                }
            }
            Err(_) => CyberWaveProgress::new(ProgressTheme::Evergreen)
                .get_default_banner()
                .into_iter()
                .map(|s| s.to_string())
                .collect(),
        }
    } else {
        CyberWaveProgress::new(ProgressTheme::Evergreen)
            .get_default_banner()
            .into_iter()
            .map(|s| s.to_string())
            .collect()
    };

    let side = [
        "EVERGREEN EDITION",
        "3.21.2",
        "some hacker at 3AM, probably",
    ];

    let logo_w = logo.iter().map(|l| l.chars().count()).max().unwrap_or(32);
    let side_w = side.iter().map(|l| l.chars().count()).max().unwrap_or(24);
    let inner = (logo_w + 2 + side_w).max(66);
    let border = format!(" +{}+", "-".repeat(inner + 2));
    let mut out: Vec<(String, BannerKind)> = vec![(border.clone(), BannerKind::Border)];

    for i in 0..logo.len().max(side.len()) {
        let left = logo.get(i).map(String::as_str).unwrap_or("");
        let right = side.get(i).copied().unwrap_or("");
        let content = format!(
            "{}{}{}",
            theme::pad_visible(left, logo_w),
            "  ",
            theme::pad_visible(right, side_w)
        );
        out.push((
            format!(" | {}{} |", theme::pad_visible(&content, inner), ""),
            BannerKind::Logo,
        ));
    }

    out.push((border.clone(), BannerKind::Border));

    let info = [
        (
            " A blazing-fast web reconnaissance crawler  ❀",
            BannerKind::Blossom,
        ),
        (
            " [!] Authorized security testing only — stay in scope.",
            BannerKind::Warning,
        ),
        (
            " author: Khaninkali  ·  build: Evergreen / DEF CON edition",
            BannerKind::Info,
        ),
    ];
    for (text, kind) in info {
        out.push((format!(" | {} |", theme::pad_visible(text, inner)), kind));
    }

    out.push((format!(" +{}+", "-".repeat(inner + 2)), BannerKind::Border));
    out
}

#[derive(Debug, Clone)]
pub struct BrailleSpinner {
    message: Arc<Mutex<String>>,
    tag: Arc<Mutex<String>>,
    running: Arc<AtomicBool>,
    chars: &'static [&'static str],
    color: (u8, u8, u8),
    phase: Arc<AtomicUsize>,
    hex: Arc<Mutex<Option<Vec<u8>>>>,
    hexdump_enabled: Arc<AtomicBool>,
    bar_visible: Arc<AtomicBool>,
    bar_drawn: Arc<AtomicBool>,
    done: Arc<AtomicU64>,
    total: Arc<AtomicU64>,
    pending: Arc<AtomicU64>,
    in_flight: Arc<AtomicU64>,
    depth: Arc<AtomicU64>,
    failures: Arc<AtomicU64>,
    active_url: Arc<Mutex<String>>,
    active_status: Arc<Mutex<String>>,
    terminal_lock: Arc<Mutex<()>>,
}

fn render_spinner(
    message: &Arc<Mutex<String>>,
    tag: &Arc<Mutex<String>>,
    hex: &Arc<Mutex<Option<Vec<u8>>>>,
    hexdump_enabled: &Arc<AtomicBool>,
    chars: &'static [&'static str],
    color: (u8, u8, u8),
    phase: usize,
) {
    let frame = chars[phase % chars.len()];
    let tag_str = tag
        .lock()
        .map(|s| s.clone())
        .unwrap_or_else(|_| "OPS".to_string());
    let message_str = message.lock().map(|s| s.clone()).unwrap_or_default();
    let body = theme::truncate(&message_str, 96);

    let mut line = format!(
        "\r{}{} {}",
        theme::paint_solid(frame, color),
        theme::paint(&format!("[{}]", tag_str), EVERGREEN),
        theme::paint_solid(&body, GEPPAKU)
    );

    if hexdump_enabled.load(Ordering::Relaxed) {
        let explicit = hex.lock().ok().and_then(|guard| guard.clone());
        let (block, label) = match explicit {
            Some(bytes) if !bytes.is_empty() => {
                let window = bytes.len().min(8);
                let start = if bytes.len() > window {
                    (phase * 3) % (bytes.len() - window + 1)
                } else {
                    0
                };
                (
                    theme::compact_hex(&bytes[start..start + window], window),
                    "raw",
                )
            }
            _ => {
                let seed = theme::hash_bytes(&message_str);
                let start = (phase * 3) % (seed.len() - 8 + 1);
                (theme::compact_hex(&seed[start..start + 8], 8), "hex")
            }
        };
        line.push_str(&format!(
            "  {} {} {}",
            theme::paint_solid("┃", theme::AI),
            theme::paint_solid(&label, TOKIWA_MIDORI),
            theme::paint_solid(&block, WASABI)
        ));
    }

    with_stdout(|handle| {
        write!(handle, "{}\x1b[K", line).ok();
    });
}

impl BrailleSpinner {
    pub fn new(message: &str, chars: &'static [&'static str], color: (u8, u8, u8)) -> Self {
        let spinner = Self {
            message: Arc::new(Mutex::new(message.to_string())),
            tag: Arc::new(Mutex::new("OPS".to_string())),
            running: Arc::new(AtomicBool::new(true)),
            chars,
            color,
            phase: Arc::new(AtomicUsize::new(0)),
            hex: Arc::new(Mutex::new(None)),
            hexdump_enabled: Arc::new(AtomicBool::new(true)),
            bar_visible: Arc::new(AtomicBool::new(false)),
            bar_drawn: Arc::new(AtomicBool::new(false)),
            done: Arc::new(AtomicU64::new(0)),
            total: Arc::new(AtomicU64::new(0)),
            pending: Arc::new(AtomicU64::new(0)),
            in_flight: Arc::new(AtomicU64::new(0)),
            depth: Arc::new(AtomicU64::new(0)),
            failures: Arc::new(AtomicU64::new(0)),
            active_url: Arc::new(Mutex::new(String::new())),
            active_status: Arc::new(Mutex::new("waiting".to_string())),
            terminal_lock: Arc::new(Mutex::new(())),
        };

        let task = spinner.clone();
        tokio::spawn(async move {
            while task.running.load(Ordering::Relaxed) {
                task.render();
                let idx = task.phase.load(Ordering::Relaxed);
                task.phase.store(idx.wrapping_add(1), Ordering::Relaxed);
                tokio::time::sleep(Duration::from_millis(SPINNER_TICK_MS)).await;
                tokio::task::yield_now().await;
            }
        });

        spinner
    }

    pub fn set_message(&self, message: &str) {
        if let Ok(mut m) = self.message.lock() {
            *m = message.to_string();
        }
    }

    pub fn set_tag(&self, tag: &str) {
        if let Ok(mut t) = self.tag.lock() {
            *t = tag
                .trim_matches(|c| c == '[' || c == ']')
                .to_ascii_uppercase();
        }
    }

    pub fn set_bar_visible(&self, visible: bool) {
        self.bar_visible.store(visible, Ordering::Relaxed);
    }

    pub fn set_crawl_window(&self, done: u64, total: u64, pending: u64, depth: usize) {
        self.done.store(done, Ordering::Relaxed);
        self.total.store(total, Ordering::Relaxed);
        self.pending.store(pending, Ordering::Relaxed);
        self.depth.store(depth as u64, Ordering::Relaxed);
    }

    pub fn sync_crawl_totals(&self, done: u64, total: u64) {
        self.done.store(done, Ordering::Relaxed);
        self.total.store(total, Ordering::Relaxed);
    }

    pub fn begin_request(&self, url: &str) {
        if let Ok(mut active) = self.active_url.lock() {
            *active = url.to_string();
        }
        if let Ok(mut status) = self.active_status.lock() {
            *status = "connecting".to_string();
        }
        self.in_flight.fetch_add(1, Ordering::Relaxed);
    }

    pub fn finish_request(&self, ok: bool) {
        self.in_flight
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                Some(v.saturating_sub(1))
            })
            .ok();
        self.done.fetch_add(1, Ordering::Relaxed);
        self.pending
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                Some(v.saturating_sub(1))
            })
            .ok();
        if !ok {
            self.failures.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn set_active_status(&self, status: &str) {
        if let Ok(mut active) = self.active_status.lock() {
            *active = status.to_string();
        }
    }

    fn render(&self) {
        let _guard = self.terminal_lock.lock();
        self.render_unlocked();
    }

    fn render_unlocked(&self) {
        if !self.running.load(Ordering::Relaxed) {
            return;
        }
        if self.bar_visible.load(Ordering::Relaxed) {
            self.render_bar();
            return;
        }
        if self.bar_drawn.load(Ordering::Relaxed) {
            self.clear_bar();
        }
        render_spinner(
            &self.message,
            &self.tag,
            &self.hex,
            &self.hexdump_enabled,
            self.chars,
            self.color,
            self.phase.load(Ordering::Relaxed),
        );
    }

    fn clear_bar(&self) {
        if !self.bar_drawn.swap(false, Ordering::Relaxed) {
            return;
        }
        with_stdout(|handle| {
            write!(handle, "\x1b[{}A", BAR_LINES).ok();
            for _ in 0..BAR_LINES {
                write!(handle, "\r\x1b[2K\n").ok();
            }
            write!(handle, "\x1b[{}A", BAR_LINES).ok();
        });
    }

    fn render_bar(&self) {
        let tag = self
            .tag
            .lock()
            .map(|s| s.clone())
            .unwrap_or_else(|_| "OPS".to_string());
        let done = self.done.load(Ordering::Relaxed);
        let total = self.total.load(Ordering::Relaxed);
        let pending = self.pending.load(Ordering::Relaxed);
        let live = self.in_flight.load(Ordering::Relaxed);
        let depth = self.depth.load(Ordering::Relaxed);
        let failures = self.failures.load(Ordering::Relaxed);
        let ratio = if total == 0 {
            0.0
        } else {
            (done as f64 / total as f64).clamp(0.0, 1.0)
        };
        let filled = ((ratio * BAR_WIDTH as f64).round() as usize).min(BAR_WIDTH);
        let empty = BAR_WIDTH - filled;
        let fill = theme::paint(
            &"█".repeat(filled),
            &[theme::TOKIWA, TOKIWA_MIDORI, WAKATAKE, WASABI],
        );
        let rest = theme::paint_solid(&"░".repeat(empty), theme::AI);
        let pct = format!("{:>5.1}%", ratio * 100.0);
        let url = self
            .active_url
            .lock()
            .map(|s| s.clone())
            .unwrap_or_default();
        let url = if url.is_empty() {
            "waiting for next URL".to_string()
        } else {
            theme::truncate(&url, 110)
        };
        let status = self
            .active_status
            .lock()
            .map(|s| s.clone())
            .unwrap_or_else(|_| "waiting".to_string());
        let status = theme::truncate(&status, 110);

        let lines = [
            format!(
                "{} {} | done {}/{} | pending {} | live {} | depth {} | fail {}",
                theme::paint_solid(&format!("[{}]", tag), WASABI),
                theme::paint_solid("crawler", TOKIWA_MIDORI),
                theme::paint_solid(&done.to_string(), WASABI),
                theme::paint_solid(&total.to_string(), GEPPAKU),
                theme::paint_solid(&pending.to_string(), GEPPAKU),
                theme::paint_solid(&live.to_string(), GEPPAKU),
                theme::paint_solid(&depth.to_string(), GEPPAKU),
                theme::paint_solid(&failures.to_string(), theme::PURE_RED),
            ),
            format!(
                "      {} {}",
                theme::paint_solid("GET", TOKIWA_MIDORI),
                theme::paint_solid(&url, WAKATAKE)
            ),
            format!("      {}", theme::paint_solid(&status, GEPPAKU)),
            format!(
                "      [{}{}] {}",
                fill,
                rest,
                theme::paint_solid(&pct, WASABI)
            ),
        ];

        with_stdout(|handle| {
            if self.bar_drawn.swap(true, Ordering::Relaxed) {
                write!(handle, "\x1b[{}A", BAR_LINES).ok();
                for _ in 0..BAR_LINES {
                    write!(handle, "\r\x1b[2K\n").ok();
                }
                write!(handle, "\x1b[{}A", BAR_LINES).ok();
            } else {
                write!(handle, "\r\x1b[K").ok();
            }
            for line in lines {
                writeln!(handle, "{}", line).ok();
            }
        });
    }

    /// Feed real response bytes to the spinner so the hexdump is live data.
    pub fn set_hexdump(&self, bytes: &[u8]) {
        if let Ok(mut h) = self.hex.lock() {
            *h = Some(bytes.to_vec());
        }
    }

    pub fn clear_hexdump(&self) {
        if let Ok(mut h) = self.hex.lock() {
            *h = None;
        }
    }

    pub fn set_hexdump_enabled(&self, enabled: bool) {
        self.hexdump_enabled.store(enabled, Ordering::Relaxed);
    }

    pub fn log(&self, message: &str) {
        let _guard = self.terminal_lock.lock();
        let had_bar = self.bar_drawn.load(Ordering::Relaxed);
        if had_bar {
            self.clear_bar();
        }
        with_stdout(|handle| {
            if !had_bar {
                write!(handle, "\r\x1b[K\n").ok();
            }
            writeln!(handle, "{}", message).ok();
        });
        self.render_unlocked();
    }

    /// Throttled log — tracks last-log time and skips if called too fast.
    pub fn log_throttled(
        &self,
        message: &str,
        last: &mut std::time::Instant,
        min_interval_ms: u64,
    ) {
        let now = std::time::Instant::now();
        if now.duration_since(*last).as_millis() as u64 >= min_interval_ms {
            self.log(message);
            *last = now;
        } else {
            self.set_message(message);
        }
    }

    pub fn finish(&self) {
        let _guard = self.terminal_lock.lock();
        self.running.store(false, Ordering::Relaxed);
        self.bar_visible.store(false, Ordering::Relaxed);
        if self.bar_drawn.load(Ordering::Relaxed) {
            self.clear_bar();
        } else {
            with_stdout(|handle| {
                write!(handle, "\r\x1b[K").ok();
            });
        }
    }
}

#[derive(Debug, Default)]
pub struct CrawlStats {
    pub total_requests: usize,
    pub successful_requests: usize,
    pub failed_requests: usize,
    pub urls_discovered: usize,
    pub subdomains_found: usize,
    pub s3_buckets_found: usize,
    pub duration_ms: u64,
    pub requests_per_second: f64,
}

impl CrawlStats {
    pub fn calculate_rps(&mut self) {
        if self.duration_ms > 0 {
            self.requests_per_second =
                (self.total_requests as f64) / (self.duration_ms as f64 / 1000.0);
        }
    }

    pub fn display_with_progress(&self, progress: &CyberWaveProgress) {
        progress.display_stats(self);
    }

    pub fn create_summary_message(&self) -> String {
        format!(
            "Scan completed: {} URLs discovered, {} successful, {} failed in {}ms",
            self.urls_discovered, self.successful_requests, self.failed_requests, self.duration_ms
        )
    }
}

/// Functional progress bar used by callers that want a classic bar instead of
/// the live spinner.
#[derive(Debug)]
pub struct ProgressBar {
    total: AtomicU64,
    position: AtomicU64,
    message: Mutex<String>,
}

impl ProgressBar {
    pub fn new(total: u64) -> Self {
        Self {
            total: AtomicU64::new(total),
            position: AtomicU64::new(0),
            message: Mutex::new(String::new()),
        }
    }

    pub fn set_length(&self, len: u64) {
        self.total.store(len, Ordering::Relaxed);
    }

    pub fn set_position(&self, pos: u64) {
        self.position.store(pos, Ordering::Relaxed);
        self.render();
    }

    pub fn set_message(&self, msg: &str) {
        if let Ok(mut m) = self.message.lock() {
            *m = msg.to_string();
        }
    }

    pub fn inc(&self, delta: u64) {
        let pos = self.position.fetch_add(delta, Ordering::Relaxed) + delta;
        self.position.store(pos, Ordering::Relaxed);
        self.render();
    }

    fn render(&self) {
        let total = self.total.load(Ordering::Relaxed);
        let pos = self.position.load(Ordering::Relaxed);
        let ratio = if total == 0 {
            0.0
        } else {
            (pos as f64 / total as f64).clamp(0.0, 1.0)
        };
        let width = 32usize;
        let filled = (ratio * width as f64).round() as usize;
        let bar = format!(
            "{}{}",
            theme::paint(
                &"█".repeat(filled),
                &[theme::TOKIWA, TOKIWA_MIDORI, WAKATAKE, WASABI]
            ),
            theme::paint_solid(&"░".repeat(width - filled), theme::AI)
        );
        let msg = self.message.lock().map(|m| m.clone()).unwrap_or_default();
        with_stdout(|handle| {
            write!(
                handle,
                "\r{} {} {:>5.1}% {}",
                bar,
                theme::paint_solid(&format!("{}/{}", pos, total), WASABI),
                ratio * 100.0,
                theme::paint_solid(&theme::truncate(&msg, 72), GEPPAKU)
            )
            .ok();
        });
    }

    pub fn finish(&self) {
        with_stdout(|handle| {
            write!(handle, "\r\x1b[K").ok();
        });
    }

    pub fn finish_and_clear(&self) {
        self.finish();
    }

    pub fn println(&self, msg: &str) {
        with_stdout(|handle| {
            write!(handle, "\r\x1b[K").ok();
            writeln!(handle, "{}", msg).ok();
        });
    }
}
