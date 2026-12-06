# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html) for public releases.

## [3.21.2] - 2026-11-27

### Why 3.21.2 (and not 7.x)

CyberSpider 3.21.2 is the first properly packaged public release in this line. Earlier 7.x/"Pro" naming was internal/experimental and did not reflect a stable, supportable release process. We reset the public release line to **3.21.2** to mark a clean, auditable baseline: consistent versioning, Debian/Kali packaging, verified desktop integration, and documentation that matches the shipped CLI.

### Added

- **Kali/Debian packaging layout**: hand-rolled `cyberspider-debian/` staging tree with `DEBIAN/control`, `postrm`, `prerm`, desktop entries, icons, man page, docs, and example config.
- **Build script**: `build-debian.sh` to stage and build `dist/cyberspider_<version>_<arch>.deb` (supports `--build-binary`).
- **Desktop integration**: `/usr/share/applications/cyberspider.desktop` and `/usr/share/kali-menu/applications/kali-cyberspider.desktop` with Kali menu categories.
- **Icon coverage**: hicolor scalable/sized icons and pixmap installation for launcher/menu compatibility.
- **Release metadata**: `RELEASE.md` with short release notes and asset/checksum guidance.

### Changed

- **Man page** updated to match CyberSpider 3.21.2 CLI options, aliases (`--browser/--headless`), file paths, examples, and security notes.
- **Project metadata** updated to the new GitLab repository: `https://gitlab.com/hypersecurityoffensivelabs2/cyberspider`.
- **README** refreshed for the 3.21.2 release, Kali/Debian install layout, and verification commands.
- **Package maintainer metadata** normalized for the public package.

### Fixed

- **Desktop icon not appearing in Kali menus**: ensured the desktop file is installed into both application and Kali menu paths, validated categories, and included icon/pixmap assets in the package.
- **Packaging consistency**: build script validates desktop entries, updates installed size, and produces a reproducible `.deb` artifact.

### Security

- CyberSpider is for **authorized security testing only**. Obtain written permission before scanning or testing targets.
- Active campaign modes (e.g., `--tag media-corruption`) can be destructive and must only be used with explicit authorization.