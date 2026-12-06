# cyberspider-3.21
<div align="center">

<img src="assets/logo.svg" alt="CyberSpider" width="220">

# CyberSpider / サイバースパイダー

<img alt="RoséPine Evergreen" src="https://img.shields.io/badge/Ros%C3%A9Pine-Evergreen-eb6f92?style=for-the-badge&labelColor=191724">
<img alt="Version" src="https://img.shields.io/badge/Version-3.21.2-e0def4?style=for-the-badge&labelColor=191724">
<img alt="Rust" src="https://img.shields.io/badge/Rust-1.75%2B-31748f?style=for-the-badge&logo=rust&logoColor=e0def4&labelColor=191724">
<img alt="Kali Linux" src="https://img.shields.io/badge/Kali_Linux-Ready-9ccfd8?style=for-the-badge&logo=kalilinux&logoColor=191724&labelColor=191724">
<img alt="MIT" src="https://img.shields.io/badge/License-MIT-f6c177?style=for-the-badge&labelColor=191724">

`守破離` &nbsp;·&nbsp; `Authorized Recon` &nbsp;·&nbsp; `Kali / Debian` &nbsp;·&nbsp; `MITRE ATT&CK`

<br>

<i>蜘蛛が糸を巡らすように、認可された対象を静かに観測し、攻撃面を描き出す。</i>

</div>

<br>

---

## ![Prologue](https://img.shields.io/badge/序章-PROLOGUE-31748f?style=flat-square&labelColor=191724&color=31748f)

<table>
<tr>
<td width="100%">

**CyberSpider 3.21.2** is a Rust offensive-security web reconnaissance spider built for **authorized** assessments. It maps attack surface with scoped crawling, URL extraction, subdomain/S3 discovery, passive media inspection, optional headless rendering, and exportable intelligence.

> [!IMPORTANT]
> **Authorized use only.** Obtain written permission before scanning, testing, or running active campaigns.

</td>
</tr>
</table>

<br>

## ![Capabilities](https://img.shields.io/badge/機能-CAPABILITIES-ebbcba?style=flat-square&labelColor=191724)

<table>
<tr>
<td width="50%" valign="top">

### ![Recon](https://img.shields.io/badge/偵察-RECON-31748f?style=flat-square&labelColor=191724)

| | |
|:--|:--|
| ![](https://img.shields.io/badge/●-9ccfd8?style=flat-square&labelColor=191724) | **Scoped Crawl** — target host + subdomain boundary |
| ![](https://img.shields.io/badge/●-9ccfd8?style=flat-square&labelColor=191724) | **URL Extraction** — HTML, JS, CSS discovery |
| ![](https://img.shields.io/badge/●-9ccfd8?style=flat-square&labelColor=191724) | **Sitemap / Robots** — seed from sitemap.xml & robots.txt |
| ![](https://img.shields.io/badge/●-9ccfd8?style=flat-square&labelColor=191724) | **External Sources** — Wayback, Common Crawl, VirusTotal |
| ![](https://img.shields.io/badge/●-9ccfd8?style=flat-square&labelColor=191724) | **Subdomain & S3** — exposed surface detection |
| ![](https://img.shields.io/badge/●-9ccfd8?style=flat-square&labelColor=191724) | **Headless Render** — external Chromium/Chrome CLI |

</td>
<td width="50%" valign="top">

### ![Analysis](https://img.shields.io/badge/分析-ANALYSIS-eb6f92?style=flat-square&labelColor=191724)

| | |
|:--|:--|
| ![](https://img.shields.io/badge/●-ebbcba?style=flat-square&labelColor=191724) | **Media Check** — magic bytes, MIME drift, metadata |
| ![](https://img.shields.io/badge/●-ebbcba?style=flat-square&labelColor=191724) | **Deep Scan** — extended page analysis |
| ![](https://img.shields.io/badge/●-ebbcba?style=flat-square&labelColor=191724) | **Security Modules** — API/form/tech/vuln detection |
| ![](https://img.shields.io/badge/●-ebbcba?style=flat-square&labelColor=191724) | **Export** — JSON, CSV, Graphviz DOT |
| ![](https://img.shields.io/badge/●-ebbcba?style=flat-square&labelColor=191724) | **Campaign Tags** — `media-corruption`, `deep-scan` |
| ![](https://img.shields.io/badge/●-ebbcba?style=flat-square&labelColor=191724) | **Ops Modes** — distributed, proxy, webhooks, plugins |

</td>
</tr>
</table>

<br>

## ![MITRE](https://img.shields.io/badge/陣形-MITRE_ATT%26CK-9ccfd8?style=flat-square&labelColor=191724)

> Mapping for **authorized** defensive/offensive security assessments only.

| Tactic | ID | Technique | CyberSpider Use |
|:--|:--:|:--|:--|
| ![](https://img.shields.io/badge/Recon-31748f?style=flat-square&labelColor=191724) | `T1595.002` | Active Scanning: Vulnerability Scanning | Security/vulnerability modules, deep scan |
| ![](https://img.shields.io/badge/Recon-31748f?style=flat-square&labelColor=191724) | `T1595.003` | Active Scanning: Wordlist Scanning | Authorized endpoint/upload/admin probing |
| ![](https://img.shields.io/badge/Recon-31748f?style=flat-square&labelColor=191724) | `T1592.002` | Gather Victim Host Info: Software | Technology detection/fingerprinting |
| ![](https://img.shields.io/badge/Recon-31748f?style=flat-square&labelColor=191724) | `T1596.001` | Search Open Technical Databases: DNS | Subdomain discovery, source enrichment |
| ![](https://img.shields.io/badge/Recon-31748f?style=flat-square&labelColor=191724) | `T1594` | Search Victim-Owned Websites | Crawling, sitemap/robots, URL extraction |
| ![](https://img.shields.io/badge/Recon-31748f?style=flat-square&labelColor=191724) | `T1593` | Search Open Websites/Domains | Wayback, Common Crawl, VirusTotal |
| ![](https://img.shields.io/badge/Discovery-ebbcba?style=flat-square&labelColor=191724) | `T1083` | File and Directory Discovery | Scoped endpoint/path enumeration |
| ![](https://img.shields.io/badge/Discovery-ebbcba?style=flat-square&labelColor=191724) | `T1046` | Network Service Discovery | HTTP service/content discovery |
| ![](https://img.shields.io/badge/Collection-f6c177?style=flat-square&labelColor=191724) | `T1213` | Data from Information Repositories | Exposed S3 bucket assessment |

<br>

## ![Quickstart](https://img.shields.io/badge/早見表-QUICKSTART-f6c177?style=flat-square&labelColor=191724)

```bash
# Build
cargo build --release -j2

# Scoped recon
./target/release/cyberspider -s https://example.com -d 2 -v

# Targets + external sources + exports
./target/release/cyberspider -S targets.txt -a --json --csv -o results/

# Passive media inspection
./target/release/cyberspider -s https://example.com --media-check

# Headless rendered crawl
./target/release/cyberspider -s https://example.com --headless --js

# Authorized active campaign
./target/release/cyberspider -s https://authorized-target.example --tag media-corruption
```

<br>

## ![CLI](https://img.shields.io/badge/刀-CLI-c4a7e7?style=flat-square&labelColor=191724)

| Flag | Description |
|:--|:--|
| `-c, --config <FILE>` | Load YAML / TOML / JSON config |
| `-s, --site <URL>` | Target URL, scope enforced |
| `-S, --sites <FILE>` | Targets file, one URL per line |
| `-j, --threads <NUM>` | Worker threads, default `2` |
| `-C, --concurrent <NUM>` | Concurrent requests, default `5` |
| `-k, --delay <SEC>` | Delay between requests |
| `-m, --timeout <SEC>` | Per-request timeout |
| `-d, --depth <NUM>` | Crawl depth, `0` = exhaustive |
| `--js` | Extract JS/CSS links |
| `--sitemap` / `--robots` | Seed from sitemap.xml / robots.txt |
| `-a, --other-sources` | Wayback, Common Crawl, VirusTotal |
| `--deep-scan` | Extended analysis |
| `--media-check` | Passive media inspection |
| `--tag <MODE>` | `media-corruption` or `deep-scan` |
| `-o, --output <DIR>` | Output directory |
| `--json` / `--csv` | Export results |
| `--visualize` | Graphviz DOT export |
| `-v, --verbose` / `-q, --quiet` | Output control |
| `--headless` | Rendered-DOM crawl via external browser |
| `--proxy <URL>` | HTTP proxy |
| `--distributed --node-type <TYPE>` | `coordinator` / `worker` |

<br>

## ![Kali Debian](https://img.shields.io/badge/配置-KALI_DEBIAN-ff5c8a?style=flat-square&labelColor=191724)

<table>
<tr>
<td width="50%" valign="top">

### ![Pink Accent](https://img.shields.io/badge/猫色-PINK_ACCENT-ff5c8a?style=flat-square&labelColor=191724) Install Layout

| Path | Purpose |
|:--|:--|
| `/usr/bin/cyberspider` | Main executable |
| `/usr/share/applications/cyberspider.desktop` | Desktop launcher |
| `/usr/share/kali-menu/applications/kali-cyberspider.desktop` | Kali MITRE/Recon menu entry |
| `/usr/share/man/man1/cyberspider.1.gz` | Man page |
| `/usr/share/doc/cyberspider/` | Docs, copyright, changelog |
| `/usr/share/doc/cyberspider/examples/cyberspider.toml` | Example config |
| `/usr/share/icons/hicolor/scalable/apps/cyberspider.svg` | Icon integration |
| `/usr/share/pixmaps/cyberspider.svg` | Legacy pixmap icon |

</td>
<td width="50%" valign="top">

### Build / Install / Verify

```bash
# Build package from source repo
./build-debian.sh --build-binary

# Install / upgrade
sudo dpkg -i dist/cyberspider_3.21.2-1_amd64.deb
sudo apt-get -f install

# Verify
which cyberspider
cyberspider --version
man cyberspider
dpkg -L cyberspider | grep desktop
sudo update-kali-menu
```

</td>
</tr>
</table>

<br>

## ![Architecture](https://img.shields.io/badge/構造-ARCHITECTURE-eb6f92?style=flat-square&labelColor=191724)

```text
                         ┌──────────────────────────┐
                         │      main.rs / CLI       │
                         │  config · scope · theme  │
                         └────────────┬─────────────┘
                                      │
                         ┌────────────▼─────────────┐
                         │      BrailleSpinner      │
                         │   live status / hexdump  │
                         └────────────┬─────────────┘
                                      │
                         ┌────────────▼─────────────┐
                         │       Spider::run()      │
                         └────────────┬─────────────┘
                                      │
              ┌───────────────────────┼───────────────────────┐
              ▼                       ▼                       ▼
      ┌──────────────┐        ┌──────────────┐        ┌──────────────┐
      │   Crawler    │        │ URL Extract  │        │ Ext Sources  │
      │ fetch/parse  │        │  HTML/JS/CSS │        │ WB/CC/VT     │
      └──────┬───────┘        └──────────────┘        └──────────────┘
             │
    ┌────────┼────────┐
    ▼        ▼        ▼
┌────────┐ ┌──────┐ ┌────────┐
│ Media  │ │ Sec  │ │ Output │
│ Check  │ │ Mods │ │JSON/CSV│
└────────┘ └──────┘ └────────┘
```

<br>

## ![Rules](https://img.shields.io/badge/掟-RULES_OF_ENGAGEMENT-f6c177?style=flat-square&labelColor=191724)

| | Rule | Detail |
|:--:|:--|:--|
| ![](https://img.shields.io/badge/01-eb6f92?style=flat-square&labelColor=191724) | **Authorized Use Only** | Written permission before scanning or active campaigns. |
| ![](https://img.shields.io/badge/02-ebbcba?style=flat-square&labelColor=191724) | **Scope Discipline** | Stay within approved target boundaries. |
| ![](https://img.shields.io/badge/03-f6c177?style=flat-square&labelColor=191724) | **Active Mode Warning** | `--tag media-corruption` can alter target media; controlled authorized environments only. |
| ![](https://img.shields.io/badge/04-9ccfd8?style=flat-square&labelColor=191724) | **Evidence Over Noise** | Export results, keep logs, report responsibly. |
| ![](https://img.shields.io/badge/05-31748f?style=flat-square&labelColor=191724) | **Legal Responsibility** | Authors assume no liability for misuse. |

<br>

## ![Credits](https://img.shields.io/badge/献辞-CREDITS-9ccfd8?style=flat-square&labelColor=191724)

<div align="center">

| | |
|:--:|:--|
| **Author** | Khaninkali |
| **Organization** | HyperSecurity Offensive Labs |
| **Telegram** | [@hypersecurity_offsec](https://t.me/hypersecurity_offsec) |
| **GitHub** | [hypersecurityLabs](https://github.com/hypersecurityLabs) |

</div>

<br>

## ![License](https://img.shields.io/badge/許諾-LICENSE-c4a7e7?style=flat-square&labelColor=191724)

MIT License. See [LICENSE](LICENSE).

<div align="center">

<sub><b>CyberSpider 3.21.2</b> · RoséPine Evergreen · Authorized Security Testing Only</sub>

</div>
