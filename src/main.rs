use clap::builder::styling::{AnsiColor, Effects, Styles};
use clap::{Arg, Command};
use cyberspider::config::validator::ConfigValidator;
use cyberspider::config::{ConfigLoader, CyberSpiderConfig};
use cyberspider::cyberwave_progress::{
    BrailleSpinner, CrawlStats, CyberWaveProgress, ProgressTheme,
};
#[cfg(feature = "store")]
use cyberspider::database::{sqlite::SQLiteDatabase, Database};
#[cfg(feature = "distributed")]
use cyberspider::distributed::{DistributedConfig, DistributedSpider, NodeType};
use cyberspider::media_corruption::offensive::budget::Limits;
use cyberspider::media_corruption::{Authorization, RunConfig, Runner};
use cyberspider::monitoring::logger::StructuredLogger;
use cyberspider::monitoring::metrics::InMemoryMetricsCollector;
use cyberspider::monitoring::MonitoringManager;
use cyberspider::output::{csv::CsvFormatter, json::JsonFormatter, OutputFormatter};
use cyberspider::proxy::{ProxyConfig, ProxyManager, ProxyPool};
use cyberspider::spider::scope::Scope;
use cyberspider::theme;
use cyberspider::visualization::GraphExport;
use cyberspider::webhooks::WebhookManager;
use cyberspider::{DiscoveredUrl, Spider, SpiderConfig};
use std::error::Error;
use std::process;
use url::Url;

const CLI_STYLES: Styles = Styles::styled()
    .header(AnsiColor::BrightGreen.on_default().effects(Effects::BOLD))
    .usage(AnsiColor::BrightGreen.on_default().effects(Effects::BOLD))
    .literal(AnsiColor::BrightMagenta.on_default().effects(Effects::BOLD))
    .placeholder(AnsiColor::BrightGreen.on_default())
    .error(AnsiColor::BrightRed.on_default().effects(Effects::BOLD))
    .valid(AnsiColor::BrightGreen.on_default())
    .invalid(AnsiColor::BrightYellow.on_default());

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    // Check for --no-banner / --quiet before clap parsing so the banner shows even on errors
    if !std::env::args().any(|a| a == "--no-banner" || a == "--quiet" || a == "-q") {
        display_banner();
    }

    let matches = Command::new("CyberSpider")
        .version("3.21.2")
        .author("Khaninkali")
        .about("CyberSpider 3.21.2 — Evergreen offensive reconnaissance")
        .styles(CLI_STYLES)
        .before_help("CYBERSPIDER 3.21.2\nEvergreen offensive reconnaissance\n")
        .after_help(
            "Examples\n  › cyberspider -s https://example.com -d 2 -v\n  › cyberspider -S targets.txt -a\n  › cyberspider -s https://example.com --media-check\n  › cyberspider -s https://example.com --tag media-corruption\n\nNotes\n  Authorized targets only. Scope is enforced to the target host and its subdomains.\n  Use --no-banner for clean CI output. Use --no-hexdump for a plain spinner.\n"
        )
        .help_template(
            "{before-help}\n{about-with-newline}\n{usage-heading} {usage}\n\n{all-args}\n{after-help}"
        )
        .arg(
            Arg::new("config")
                .short('c')
                .long("config")
                .value_name("FILE")
                .help("Configuration file. Accepts YAML, TOML, or JSON.\n       Usage: -c cyberspider.toml")
                .help_heading("TARGET")
        )
        .arg(
            Arg::new("site")
                .short('s')
                .long("site")
                .value_name("URL")
                .help("Target URL. Scope is enforced to this host and its subdomains.\n       Usage: -s https://example.com")
                .required_unless_present_any(&["config", "sites", "distributed"])
                .help_heading("TARGET")
        )
        .arg(
            Arg::new("sites")
                .short('S')
                .long("sites")
                .value_name("FILE")
                .help("File containing one target URL per line. Blank lines and # comments are ignored.\n       Usage: -S targets.txt")
                .help_heading("TARGET")
        )
        .arg(
            Arg::new("threads")
                .short('j')
                .long("threads")
                .value_name("NUM")
                .help("Worker threads. Use 1 on low-power systems.\n       Usage: -j 1")
                .default_value("2")
                .value_parser(clap::value_parser!(usize))
                .help_heading("REQUEST")
        )
        .arg(
            Arg::new("concurrent")
                .short('C')
                .long("concurrent")
                .value_name("NUM")
                .help("Maximum concurrent requests per target.\n       Usage: -C 5")
                .default_value("5")
                .value_parser(clap::value_parser!(usize))
                .help_heading("REQUEST")
        )
        .arg(
            Arg::new("delay")
                .short('k')
                .long("delay")
                .value_name("SEC")
                .help("Delay between requests, in seconds. 0 means no delay.\n       Usage: -k 1")
                .default_value("0")
                .value_parser(clap::value_parser!(u64))
                .help_heading("REQUEST")
        )
        .arg(
            Arg::new("timeout")
                .short('m')
                .long("timeout")
                .value_name("SEC")
                .help("Per-request timeout, in seconds.\n       Usage: -m 10")
                .default_value("10")
                .value_parser(clap::value_parser!(u64))
                .help_heading("REQUEST")
        )
        .arg(
            Arg::new("depth")
                .short('d')
                .long("depth")
                .value_name("NUM")
                .help("Maximum crawl depth. 0 means discover until the queue is exhausted.\n       Usage: -d 3")
                .default_value("1")
                .value_parser(clap::value_parser!(usize))
                .help_heading("DISCOVERY")
        )
        .arg(
            Arg::new("js")
                .long("js")
                .help("Also extract links from JavaScript and CSS assets.\n       Usage: --js")
                .action(clap::ArgAction::SetTrue)
                .help_heading("DISCOVERY")
        )
        .arg(
            Arg::new("sitemap")
                .long("sitemap")
                .help("Seed the queue from sitemap.xml when present.\n       Usage: --sitemap")
                .action(clap::ArgAction::SetTrue)
                .help_heading("DISCOVERY")
        )
        .arg(
            Arg::new("robots")
                .long("robots")
                .help("Read robots.txt and seed sitemap entries.\n       Usage: --robots")
                .action(clap::ArgAction::SetTrue)
                .help_heading("DISCOVERY")
        )
        .arg(
            Arg::new("other-sources")
                .short('a')
                .long("other-sources")
                .help("Query Wayback Machine, Common Crawl, and VirusTotal.\n       Usage: -a")
                .action(clap::ArgAction::SetTrue)
                .help_heading("DISCOVERY")
        )
        .arg(
            Arg::new("deep-scan")
                .long("deep-scan")
                .help("Enable extended analysis on discovered pages.\n       Usage: --deep-scan")
                .action(clap::ArgAction::SetTrue)
                .help_heading("DISCOVERY")
        )
        .arg(
            Arg::new("media-check")
                .long("media-check")
                .help("Passive media inspection: magic bytes, MIME drift, embedded code, metadata.\n       Usage: --media-check")
                .action(clap::ArgAction::SetTrue)
                .help_heading("MEDIA")
        )
        .arg(
            Arg::new("tag")
                .long("tag")
                .value_name("MODE")
                .help("Specialist campaign. media-corruption is active and requires authorization.\n       Usage: --tag media-corruption")
                .value_parser(["media-corruption", "deep-scan"])
                .help_heading("MEDIA")
        )
        .arg(
            Arg::new("output")
                .short('o')
                .long("output")
                .value_name("DIR")
                .help("Directory for results and the SQLite database.\n       Usage: -o out/")
                .help_heading("OUTPUT")
        )
        .arg(
            Arg::new("json")
                .long("json")
                .help("Write machine-readable JSON results.\n       Usage: --json")
                .action(clap::ArgAction::SetTrue)
                .help_heading("OUTPUT")
        )
        .arg(
            Arg::new("csv")
                .long("csv")
                .help("Write spreadsheet-friendly CSV results.\n       Usage: --csv")
                .action(clap::ArgAction::SetTrue)
                .help_heading("OUTPUT")
        )
        .arg(
            Arg::new("visualize")
                .long("visualize")
                .help("Export a URL relationship graph (Graphviz DOT).\n       Usage: --visualize")
                .action(clap::ArgAction::SetTrue)
                .help_heading("OUTPUT")
        )
        .arg(
            Arg::new("show-modules")
                .long("show-modules")
                .help("Show active module phases during the crawl.\n       Usage: --show-modules")
                .action(clap::ArgAction::SetTrue)
                .help_heading("MODULES")
        )
        .arg(
            Arg::new("verbose")
                .short('v')
                .long("verbose")
                .help("Power verbose: module phases, source counts, link detail, live hexdump.\n       Usage: -v")
                .action(clap::ArgAction::SetTrue)
                .help_heading("MODULES")
        )
        .arg(
            Arg::new("quiet")
                .short('q')
                .long("quiet")
                .help("Minimal output: no banner and no live chrome.\n       Usage: -q")
                .action(clap::ArgAction::SetTrue)
                .help_heading("MODULES")
        )
        .arg(
            // Backward-compatible no-op: old scripts passed --theme <name>.
            // The palette is fixed now, so the value is accepted and ignored.
            Arg::new("theme")
                .long("theme")
                .value_name("NAME")
                .hide(true)
                .num_args(1)
                .default_value("evergreen")
                .help_heading("MODULES")
        )
        .arg(
            Arg::new("no-banner")
                .long("no-banner")
                .help("Suppress the startup banner.\n       Usage: --no-banner")
                .action(clap::ArgAction::SetTrue)
                .help_heading("MODULES")
        )
        .arg(
            Arg::new("no-hexdump")
                .long("no-hexdump")
                .help("Disable the live hexdump stream in the spinner.\n       Usage: --no-hexdump")
                .action(clap::ArgAction::SetTrue)
                .help_heading("MODULES")
        )
        .arg(
            Arg::new("browser")
                .long("browser")
                .visible_alias("headless")
                .help("Enable headless-browser crawling for JavaScript-heavy pages.\n       Requires a browser-enabled build. Usage: --headless")
                .action(clap::ArgAction::SetTrue)
                .help_heading("INTEGRATIONS")
        )
        .arg(
            Arg::new("security")
                .long("security")
                .help("Enable security analysis on discovered content.\n       Usage: --security")
                .action(clap::ArgAction::SetTrue)
                .help_heading("INTEGRATIONS")
        )
        .arg(
            Arg::new("database")
                .long("database")
                .help("Persist results to SQLite.\n       Usage: --database")
                .action(clap::ArgAction::SetTrue)
                .help_heading("INTEGRATIONS")
        )
        .arg(
            Arg::new("plugins")
                .long("plugins")
                .value_name("DIR")
                .help("Load plugins from a directory. Disabled by default.\n       Usage: --plugins ./plugins")
                .help_heading("INTEGRATIONS")
        )
        .arg(
            Arg::new("webhooks")
                .long("webhooks")
                .help("Enable webhook notifications.\n       Usage: --webhooks --webhook-url https://hooks.example/x")
                .action(clap::ArgAction::SetTrue)
                .help_heading("INTEGRATIONS")
        )
        .arg(
            Arg::new("webhook-url")
                .long("webhook-url")
                .value_name("URL")
                .help("Webhook endpoint. Required when --webhooks is set.\n       Usage: --webhook-url https://hooks.example/x")
                .help_heading("INTEGRATIONS")
        )
        .arg(
            Arg::new("proxy")
                .long("proxy")
                .value_name("URL")
                .help("Route requests through an HTTP proxy.\n       Usage: --proxy http://127.0.0.1:8080")
                .help_heading("INTEGRATIONS")
        )
        .arg(
            Arg::new("distributed")
                .long("distributed")
                .help("Run in distributed coordinator or worker mode.\n       Usage: --distributed --node-type worker")
                .action(clap::ArgAction::SetTrue)
                .help_heading("INTEGRATIONS")
        )
        .arg(
            Arg::new("node-type")
                .long("node-type")
                .value_name("TYPE")
                .help("Distributed role: coordinator or worker.\n       Usage: --node-type worker")
                .value_parser(["coordinator", "worker"])
                .help_heading("INTEGRATIONS")
        )
        .get_matches();

    // Handle distributed mode
    #[cfg(feature = "distributed")]
    if matches.get_flag("distributed") {
        return run_distributed_mode(&matches).await;
    }
    #[cfg(not(feature = "distributed"))]
    if matches.get_flag("distributed") {
        return Err("distributed mode requires rebuilding with --features distributed".into());
    }

    let quiet = matches.get_flag("quiet");
    let progress = CyberWaveProgress::new(ProgressTheme::Evergreen);
    let spinner = progress.create_spinner("CyberSpider 3.21.2 Evergreen - Initializing...");
    spinner.set_tag("OPS");
    spinner.set_hexdump_enabled(!quiet && !matches.get_flag("no-hexdump"));

    // Load configuration
    let mut cyber_config = if let Some(config_file) = matches.get_one::<String>("config") {
        match CyberSpiderConfig::load_from_file(config_file) {
            Ok(config) => {
                spinner.set_message("Configuration loaded");
                config
            }
            Err(e) => {
                eprintln!("Error loading config file: {}", e);
                process::exit(1);
            }
        }
    } else {
        spinner.set_message("Using default configuration");
        CyberSpiderConfig::default()
    };

    // Override config with command line arguments
    if let Some(site) = matches.get_one::<String>("site") {
        cyber_config.spider.site = Some(site.clone());
    }
    if let Some(sites_file) = matches.get_one::<String>("sites") {
        cyber_config.spider.sites_file = Some(sites_file.clone());
    }
    if let Some(output_dir) = matches.get_one::<String>("output") {
        cyber_config.spider.output_dir = Some(output_dir.clone());
    }

    cyber_config.spider.threads = *matches.get_one::<usize>("threads").unwrap_or(&2);
    cyber_config.spider.concurrent = *matches.get_one::<usize>("concurrent").unwrap_or(&5);
    cyber_config.spider.depth = *matches.get_one::<usize>("depth").unwrap_or(&1);
    cyber_config.spider.delay = *matches.get_one::<u64>("delay").unwrap_or(&0);
    cyber_config.spider.timeout = *matches.get_one::<u64>("timeout").unwrap_or(&10);
    cyber_config.spider.json_output = matches.get_flag("json");
    cyber_config.spider.verbose = matches.get_flag("verbose") && !quiet;

    cyber_config.spider.js_enabled = matches.get_flag("js");
    cyber_config.spider.sitemap_enabled = matches.get_flag("sitemap");
    cyber_config.spider.robots_enabled = matches.get_flag("robots");
    cyber_config.spider.other_sources_enabled = matches.get_flag("other-sources");

    cyber_config.spider.progress_theme = "evergreen".to_string();

    cyber_config.spider.deep_scan = matches.get_flag("deep-scan");
    cyber_config.spider.media_check = matches.get_flag("media-check");
    cyber_config.spider.show_modules = matches.get_flag("show-modules") && !quiet;

    cyber_config.browser.enabled = matches.get_flag("browser");

    #[cfg(not(feature = "browser"))]
    if cyber_config.browser.enabled {
        eprintln!("[OPS] ERROR: --headless/--browser requires a browser-enabled build.");
        eprintln!("      Rebuild with: cargo build --release --features browser");
        process::exit(2);
    }

    cyber_config.security.enabled = matches.get_flag("security");
    cyber_config.database.enabled = matches.get_flag("database");
    cyber_config.webhooks.enabled = matches.get_flag("webhooks");

    if let Some(webhook_url) = matches.get_one::<String>("webhook-url") {
        cyber_config.webhooks.url = Some(webhook_url.clone());
    }

    cyber_config.monitoring.enabled = !quiet;

    spinner.set_message("Validating configuration...");

    let validation_report = ConfigValidator::validate(&cyber_config);
    let report = validation_report?;
    if !report.is_valid {
        eprintln!("Configuration validation failed:");
        report.print_report();
        process::exit(1);
    }

    spinner.set_message("CyberSpider engine ready - Starting reconnaissance...");
    let run_result = run_cyberspider_v7(cyber_config, &matches, &spinner).await;
    spinner.finish();
    match run_result {
        Ok(_) => {
            if !quiet {
                println!("[OPS] CyberSpider 3.21.2 completed successfully");
            }
            Ok(())
        }
        Err(e) => {
            eprintln!("[OPS] ERROR: {}", e);
            Err(e)
        }
    }
}

#[cfg(feature = "distributed")]
async fn run_distributed_mode(args: &clap::ArgMatches) -> Result<(), Box<dyn std::error::Error>> {
    let node_type = args
        .get_one::<String>("node-type")
        .map(|s| s.as_str())
        .unwrap_or("coordinator");

    let node_type_enum = match node_type {
        "coordinator" => NodeType::Coordinator,
        "worker" => NodeType::Worker,
        _ => NodeType::Hybrid,
    };

    let distributed_config = DistributedConfig {
        node_id: format!("node_{}", uuid::Uuid::new_v4()),
        node_type: node_type_enum,
        coordinator_address: None,
        worker_address: "127.0.0.1:8080".to_string(),
        heartbeat_interval_seconds: 30,
        task_timeout_seconds: 300,
        max_concurrent_tasks: 10,
        enable_auto_scaling: false,
    };

    let mut distributed_spider = DistributedSpider::new(distributed_config);
    distributed_spider.start().await?;

    Ok(())
}

/// Write the effective configuration next to the binary after the store
/// feature creates an auto-generated database. Only the `store` build needs
/// this, so the function is gated instead of silenced as dead code.
#[cfg(feature = "store")]
fn generate_yaml_config(
    config: &CyberSpiderConfig,
    _matches: &clap::ArgMatches,
) -> Result<(), Box<dyn std::error::Error>> {
    let config_content = serde_yaml::to_string(config)?;
    let config_filename = "cyberspider_auto_config.yaml";
    std::fs::write(config_filename, config_content)?;
    println!("[+] Auto-generated configuration file: {}", config_filename);
    println!(
        "[+] You can reuse this configuration with: --config {}",
        config_filename
    );
    Ok(())
}

async fn run_cyberspider_v7(
    config: CyberSpiderConfig,
    matches: &clap::ArgMatches,
    spinner: &BrailleSpinner,
) -> Result<(), Box<dyn std::error::Error>> {
    // Initialize CyberWave progress. The palette is fixed; it is not a
    // user-tunable visualization setting.
    let progress = CyberWaveProgress::new(ProgressTheme::Evergreen);

    // Initialize monitoring
    let logger_config = cyberspider::monitoring::logger::LoggerConfig {
        file_path: Some("cyberspider.log".to_string()),
        console_output: config.spider.verbose,
        log_level: match config.monitoring.log_level.as_str() {
            "trace" => cyberspider::monitoring::LogLevel::Trace,
            "debug" => cyberspider::monitoring::LogLevel::Debug,
            "warn" => cyberspider::monitoring::LogLevel::Warn,
            "error" => cyberspider::monitoring::LogLevel::Error,
            _ => cyberspider::monitoring::LogLevel::Info,
        },
        max_buffer_size: 10000,
        rotation_size_mb: Some(100),
        compression: false,
    };

    let logger = Box::new(StructuredLogger::new(logger_config)?);
    let metrics_collector = Box::new(InMemoryMetricsCollector::new());
    let mut monitoring_manager = MonitoringManager::new(logger, metrics_collector);

    monitoring_manager.log_info("Starting CyberSpider 3.21.2", "main");

    // Initialize database if enabled
    #[cfg(feature = "store")]
    let mut _database: Option<Box<dyn Database>> = None;
    #[cfg(feature = "store")]
    if config.database.enabled {
        // Auto-generate database path if not set
        let db_path = if let Some(path) = &config.database.sqlite_path {
            path.clone()
        } else {
            // Create database in output directory or current directory
            let default_path = if let Some(output_dir) = &config.spider.output_dir {
                format!("{}/cyberspider.db", output_dir)
            } else {
                "cyberspider.db".to_string()
            };
            default_path
        };

        // Ensure directory exists
        if let Some(parent) = std::path::Path::new(&db_path).parent() {
            std::fs::create_dir_all(parent)?;
        }

        // Create empty database file if it doesn't exist
        if !std::path::Path::new(&db_path).exists() {
            std::fs::File::create(&db_path)?;
        }

        // Create database connection
        let connection_string = format!("sqlite:{}", db_path);
        monitoring_manager.log_info(
            &format!("Connecting to database: {}", connection_string),
            "database",
        );

        let db = SQLiteDatabase::new(&connection_string).await?;
        _database = Some(Box::new(db));
        monitoring_manager.log_info(&format!("Database created at: {}", db_path), "database");

        // Update config with actual database path for YAML generation
        let mut config_for_yaml = config.clone();
        config_for_yaml.database.sqlite_path = Some(db_path.clone());

        // Auto-generate YAML config file
        generate_yaml_config(&config_for_yaml, &matches)?;
    }

    // Initialize proxy if configured
    let mut _proxy_manager: Option<Box<dyn ProxyManager>> = None;
    if let Some(proxy_url) = matches.get_one::<String>("proxy") {
        let proxy_url_str: String = proxy_url.clone();
        let proxy_config = ProxyConfig {
            enabled: true,
            rotation_strategy: cyberspider::proxy::RotationStrategy::RoundRobin,
            health_check_interval: 300,
            max_failures: 3,
            timeout_seconds: config.spider.timeout,
            exclude_domains: vec![],
            include_domains: vec![],
        };

        let mut proxy_pool = ProxyPool::new(proxy_config)?;
        let proxy = cyberspider::proxy::Proxy {
            url: proxy_url_str.clone(),
            proxy_type: cyberspider::proxy::ProxyType::Http,
            username: None,
            password: None,
            country: None,
            response_time: None,
            success_rate: 1.0,
            last_used: None,
            is_active: true,
        };
        proxy_pool.add_proxy(proxy).await?;
        _proxy_manager = Some(Box::new(proxy_pool));

        monitoring_manager.log_info(&format!("Proxy configured: {}", proxy_url_str), "proxy");
    }

    // Initialize webhooks if enabled
    let mut _webhook_manager: Option<WebhookManager> = None;
    if config.webhooks.enabled {
        _webhook_manager = Some(WebhookManager::new());
        monitoring_manager.log_info("Webhook notifications enabled", "webhooks");
    }

    // Create spider config
    let spider_config = SpiderConfig {
        site: config.spider.site.clone(),
        sites_file: config.spider.sites_file.clone(),
        output_dir: config.spider.output_dir.clone(),
        threads: config.spider.threads,
        concurrent: config.spider.concurrent,
        depth: config.spider.depth,
        delay: config.spider.delay,
        timeout: config.spider.timeout,
        json_output: config.spider.json_output,
        verbose: config.spider.verbose,
        js_enabled: config.spider.js_enabled,
        sitemap_enabled: config.spider.sitemap_enabled,
        robots_enabled: config.spider.robots_enabled,
        other_sources_enabled: config.spider.other_sources_enabled,
        progress_theme: config.spider.progress_theme.clone(),
        deep_scan: config.spider.deep_scan,
        media_check: config.spider.media_check,
        show_modules: config.spider.show_modules,
        browser_enabled: config.browser.enabled,
        browser_headless: config.browser.headless,
        tag: matches.get_one::<String>("tag").cloned(),
    };

    // Run spider
    let attack_tag = spider_config.tag.clone();
    let mut spider = Spider::new(spider_config);
    let result = spider.run(spinner).await?;

    // TAG MODE: Media Corruption Campaign
    if let Some(tag_mode) = attack_tag.as_deref() {
        if tag_mode == "media-corruption" {
            let seed = result
                .discovered_urls
                .iter()
                .find(|u| is_media_content(u))
                .map(|u| u.url.clone())
                .unwrap_or_else(|| format!("https://{}", result.base_domain));

            let mut scope = Scope::new();
            scope.add_target(&seed)?;
            let base = Url::parse(&seed)
                .ok()
                .map(|u| u.origin().ascii_serialization())
                .unwrap_or_else(|| format!("https://{}", result.base_domain));

            let run_config = RunConfig {
                limits: Limits {
                    max_requests: 80,
                    max_bytes: 32 * 1024 * 1024,
                    max_variants_per_sample: 12,
                    deadline: std::time::Duration::from_secs(120),
                    ..Default::default()
                },
                stall_after: std::time::Duration::from_secs(15),
            };
            let runner = Runner::new(run_config)?;

            let media_urls: Vec<String> = result
                .discovered_urls
                .iter()
                .filter(|u| is_media_content(u))
                .map(|u| u.url.clone())
                .take(2)
                .collect();

            let mut candidates: Vec<String> = result
                .discovered_urls
                .iter()
                .map(|u| u.url.clone())
                .filter(|u| {
                    let lower = u.to_ascii_lowercase();
                    [
                        "upload",
                        "attachment",
                        "/file",
                        "/media",
                        "/image",
                        "/avatar",
                    ]
                    .iter()
                    .any(|needle| lower.contains(needle))
                })
                .take(12)
                .collect();
            for path in [
                "/upload",
                "/api/upload",
                "/api/v1/upload",
                "/upload.php",
                "/admin/upload",
                "/media/upload",
                "/file/upload",
                "/image/upload",
                "/api/media",
                "/api/files",
            ] {
                candidates.push(format!("{}{}", base, path));
            }

            spinner.set_message("[TAG: media-corruption] Discovering upload endpoints...");
            let endpoints = runner
                .discover_upload_endpoints(&candidates, &scope, Authorization::Authorized)
                .await;
            if endpoints.is_empty() {
                spinner.log("[TAG] no upload endpoint answered OPTIONS; nothing active was sent");
            }

            let mut samples = Vec::new();
            for url in &media_urls {
                match runner
                    .fetch_sample(url, &scope, Authorization::Authorized)
                    .await
                {
                    Ok(sample) => samples.push(sample),
                    Err(error) => spinner.log(&format!("[TAG] sample skipped {} — {}", url, error)),
                }
            }
            if samples.is_empty() {
                spinner.log("[TAG] no in-scope media seed could be fetched; upload probes need a seed sample");
            }

            let mut findings = 0usize;
            for endpoint in endpoints.iter().take(3) {
                for sample in samples.iter().take(1) {
                    match runner
                        .run_upload(endpoint, sample, &scope, Authorization::Authorized)
                        .await
                    {
                        Ok(report) => {
                            findings += report.findings().len();
                            for finding in report.findings() {
                                spinner.log(&format!(
                                    "[{}] {} endpoint={} verdict={} — {}",
                                    format!("{:?}", finding.severity).to_uppercase(),
                                    finding.corruptor,
                                    endpoint,
                                    finding.verdict,
                                    finding.note
                                ));
                            }
                        }
                        Err(error) => spinner.log(&format!(
                            "[TAG] upload probe failed {} — {}",
                            endpoint, error
                        )),
                    }
                }
            }
            spinner.log(&format!(
                "[TAG] media-corruption complete: {} endpoint(s), {} sample(s), {} finding(s)",
                endpoints.len(),
                samples.len(),
                findings
            ));
        }
    }

    // Display results with CyberWave styling
    let mut crawl_stats = CrawlStats {
        total_requests: result.total_requests,
        successful_requests: result.successful_requests,
        failed_requests: result.failed_requests,
        urls_discovered: result.discovered_urls.len(),
        subdomains_found: result.subdomains.len(),
        s3_buckets_found: result.s3_buckets.len(),
        duration_ms: result.duration_ms,
        requests_per_second: 0.0,
    };
    crawl_stats.calculate_rps();

    progress.display_stats(&crawl_stats);

    // Display discovered URLs
    if !result.discovered_urls.is_empty() {
        println!(
            "\n{} {}",
            theme::paint("[OPS]", theme::EVERGREEN_INFO),
            theme::paint(
                "discovered urls",
                &[theme::TOKIWA_MIDORI, theme::WAKATAKE, theme::WASABI]
            )
        );
        for (i, url) in result.discovered_urls.iter().enumerate() {
            println!(
                "  {} {} {} {}",
                theme::paint_solid(&format!("{:>3}.", i + 1), theme::TOKIWA_MIDORI),
                theme::paint(
                    &url.url,
                    &[theme::TOKIWA_MIDORI, theme::WAKATAKE, theme::WASABI]
                ),
                theme::paint_solid(
                    &format!("[{}]", url.status_code.unwrap_or(0)),
                    theme::GEPPAKU
                ),
                theme::paint_solid(url.content_type.as_deref().unwrap_or("unknown"), theme::AI),
            );
        }
        println!(
            "{} {} total\n",
            theme::paint("[OPS]", theme::EVERGREEN_INFO),
            theme::paint_solid(&result.discovered_urls.len().to_string(), theme::WASABI)
        );
    } else {
        println!(
            "\n{} {}",
            theme::paint("[OPS]", theme::ROSEPINE_WARNING),
            theme::paint_solid(
                "no URLs discovered; check target accessibility",
                theme::GEPPAKU
            )
        );
    }

    // Display discovered subdomains
    if !result.subdomains.is_empty() {
        println!(
            "\n{} {}",
            theme::paint("[OPS]", theme::EVERGREEN_INFO),
            theme::paint(
                "subdomains",
                &[theme::TOKIWA_MIDORI, theme::WAKATAKE, theme::WASABI]
            )
        );
        for (i, subdomain) in result.subdomains.iter().enumerate() {
            println!(
                "  {} {}",
                theme::paint_solid(&format!("{:>3}.", i + 1), theme::TOKIWA_MIDORI),
                theme::paint(
                    subdomain,
                    &[theme::TOKIWA_MIDORI, theme::WAKATAKE, theme::WASABI]
                ),
            );
        }
        println!(
            "{} {} total\n",
            theme::paint("[OPS]", theme::EVERGREEN_INFO),
            theme::paint_solid(&result.subdomains.len().to_string(), theme::WASABI)
        );
    }

    // Display S3 buckets
    if !result.s3_buckets.is_empty() {
        println!(
            "{} {}",
            theme::paint("[OPS]", theme::EVERGREEN_INFO),
            theme::paint(
                "s3 buckets",
                &[theme::TOKIWA_MIDORI, theme::WAKATAKE, theme::WASABI]
            )
        );
        for (i, bucket) in result.s3_buckets.iter().enumerate() {
            println!(
                "  {} {}",
                theme::paint_solid(&format!("{:>3}.", i + 1), theme::TOKIWA_MIDORI),
                theme::paint(
                    bucket,
                    &[theme::TOKIWA_MIDORI, theme::WAKATAKE, theme::WASABI]
                ),
            );
        }
        println!(
            "{} {} total\n",
            theme::paint("[OPS]", theme::EVERGREEN_INFO),
            theme::paint_solid(&result.s3_buckets.len().to_string(), theme::WASABI)
        );
    }

    write_result_files(&result, &config, matches)?;

    // Generate visualizations if enabled
    if matches.get_flag("visualize") {
        generate_visualizations(&result, &config).await?;
    }

    monitoring_manager.log_info("CyberSpider 3.21.2 completed", "main");

    Ok(())
}

fn write_result_files(
    result: &cyberspider::SpiderResult,
    config: &CyberSpiderConfig,
    matches: &clap::ArgMatches,
) -> Result<(), Box<dyn std::error::Error>> {
    let write_json = matches.get_flag("json") || config.spider.json_output;
    let write_csv = matches.get_flag("csv");

    if !write_json && !write_csv {
        return Ok(());
    }

    let output_dir = config.spider.output_dir.as_deref().unwrap_or(".");
    std::fs::create_dir_all(output_dir)?;

    if write_json {
        let path = std::path::Path::new(output_dir).join("cyberspider-results.json");
        std::fs::write(&path, JsonFormatter.format(result)?)?;
        println!("[OPS] JSON results: {}", path.display());
    }

    if write_csv {
        let path = std::path::Path::new(output_dir).join("cyberspider-results.csv");
        std::fs::write(&path, CsvFormatter.format(result)?)?;
        println!("[OPS] CSV results: {}", path.display());
    }

    Ok(())
}

async fn generate_visualizations(
    result: &cyberspider::SpiderResult,
    config: &CyberSpiderConfig,
) -> Result<(), Box<dyn std::error::Error>> {
    println!("Generating visualizations...");

    // Create URL graph with real data
    let url_nodes: Vec<cyberspider::visualization::UrlNode> = result
        .discovered_urls
        .iter()
        .enumerate()
        .map(|(i, url)| {
            cyberspider::visualization::UrlNode {
                url: url.url.clone(),
                title: url.title.clone(),
                status_code: url.status_code,
                content_type: url.content_type.clone(),
                depth: i, // Use enumeration as depth approximation
                parent_url: None,
                discovered_at: chrono::Utc::now(),
            }
        })
        .collect();

    // Use config for visualization settings
    println!(
        "Using visualization config: threads={}, depth={}",
        config.spider.threads, config.spider.depth
    );

    let mut url_graph = cyberspider::visualization::UrlGraph::new();
    let mut _node_indices = Vec::new();

    // Add nodes
    for node in &url_nodes {
        _node_indices.push(url_graph.add_node(node.clone()));
    }

    // Create edges based on actual URL relationships
    // For now, create logical connections between URLs from the same domain
    let mut edges_created = 0;
    for (i, node_i) in url_nodes.iter().enumerate() {
        for (j, node_j) in url_nodes.iter().enumerate() {
            if i < j {
                // Create edges between URLs from the same domain or related patterns
                if should_create_edge(&node_i.url, &node_j.url) {
                    let edge = cyberspider::visualization::UrlEdge {
                        source: node_i.url.clone(),
                        target: node_j.url.clone(),
                        link_type: determine_link_type(&node_i.url, &node_j.url),
                        anchor_text: Some("discovered".to_string()),
                    };
                    url_graph.add_edge(edge);
                    edges_created += 1;
                }
            }
        }
    }

    println!("Created {} edges between URLs", edges_created);

    // Export graph
    let dot_content = url_graph.to_dot()?;
    std::fs::write("cyberspider_graph.dot", dot_content)?;

    println!("Visualization files generated: cyberspider_graph.dot");

    Ok(())
}

// Helper function to determine if we should create an edge between two URLs
fn should_create_edge(url1: &str, url2: &str) -> bool {
    use url::Url;

    if let (Ok(parsed1), Ok(parsed2)) = (Url::parse(url1), Url::parse(url2)) {
        // Connect URLs from the same domain
        if let (Some(domain1), Some(domain2)) = (parsed1.host_str(), parsed2.host_str()) {
            return domain1 == domain2;
        }
    }

    false
}

// Helper function to determine link type between URLs
fn determine_link_type(url1: &str, url2: &str) -> cyberspider::visualization::LinkType {
    use url::Url;

    if let (Ok(parsed1), Ok(parsed2)) = (Url::parse(url1), Url::parse(url2)) {
        // Different subdomains of same domain
        if let (Some(domain1), Some(domain2)) = (parsed1.host_str(), parsed2.host_str()) {
            if domain1 != domain2 {
                return cyberspider::visualization::LinkType::External;
            }
        }
    }

    cyberspider::visualization::LinkType::Direct
}

/// True when a discovered URL looks like a media/document asset we can use
/// as a seed sample for the active campaign. Content type wins; extension
/// matching is the fallback because some servers omit the header.
fn is_media_content(url: &DiscoveredUrl) -> bool {
    if let Some(content_type) = url.content_type.as_deref() {
        let content_type = content_type.to_ascii_lowercase();
        if content_type.starts_with("image/")
            || content_type.starts_with("video/")
            || content_type.starts_with("audio/")
            || content_type.contains("pdf")
            || content_type.contains("zip")
            || content_type.contains("octet-stream")
        {
            return true;
        }
    }

    let lower = url.url.to_ascii_lowercase();
    [
        ".jpg", ".jpeg", ".png", ".gif", ".webp", ".svg", ".pdf", ".zip", ".mp4", ".webm", ".mp3",
        ".wav", ".ogg",
    ]
    .iter()
    .any(|extension| lower.contains(extension))
}

fn display_banner() {
    let progress = CyberWaveProgress::new(ProgressTheme::Evergreen);
    progress.display_cyberwave_logo();
}
