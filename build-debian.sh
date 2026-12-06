#!/usr/bin/env bash
# build-debian.sh — stage and build the Kali/Debian package for CyberSpider
# Hand-rolled staging tree (cyberspider-debian/).
# Produces dist/cyberspider_<version>_<arch>.deb.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

PKG="cyberspider"
DEB_DIR="cyberspider-debian"
VERSION="$(awk -F': ' '/^Version:/ {print $2; exit}' "$DEB_DIR/DEBIAN/control")"
ARCH="$(dpkg --print-architecture)"
DEB_OUT="dist/${PKG}_${VERSION}_${ARCH}.deb"

BUILD_BINARY=0
if [[ "${1:-}" == "--build-binary" ]]; then
  BUILD_BINARY=1
elif [[ "${1:-}" != "" ]]; then
  echo "Usage: $0 [--build-binary]" >&2
  exit 1
fi

echo "[*] Checking prerequisites..."
for cmd in dpkg-deb install gzip find awk sort du md5sum fakeroot; do
  command -v "$cmd" >/dev/null || { echo "[-] Missing: $cmd" >&2; exit 1; }
done

mkdir -p "$DEB_DIR/DEBIAN" \
  "$DEB_DIR/usr/bin" \
  "$DEB_DIR/usr/share/applications" \
  "$DEB_DIR/usr/share/kali-menu/applications" \
  "$DEB_DIR/usr/share/doc/cyberspider/examples" \
  "$DEB_DIR/usr/share/cyberspider" \
  "$DEB_DIR/usr/share/pixmaps" \
  "$DEB_DIR/usr/share/man/man1" \
  "$DEB_DIR/usr/share/icons/hicolor/scalable/apps" \
  "$DEB_DIR/usr/share/icons/scalable/apps" \
  dist
for s in 16 24 32 48 64 128 256 512; do
  mkdir -p "$DEB_DIR/usr/share/icons/${s}x${s}/apps"
done

echo "[*] Selecting binary..."
if [[ "$BUILD_BINARY" -eq 1 ]]; then
  command -v cargo >/dev/null || { echo "[-] cargo required for --build-binary" >&2; exit 1; }
  echo "    cargo build --release -j2"
  cargo build --release -j2
fi

BIN=""
if [[ -x "$ROOT/target/release/cyberspider" ]]; then
  BIN="$ROOT/target/release/cyberspider"
elif [[ -x "$ROOT/dist/cyberspider" ]]; then
  BIN="$ROOT/dist/cyberspider"
elif [[ -x "$DEB_DIR/usr/bin/cyberspider" ]]; then
  BIN="$DEB_DIR/usr/bin/cyberspider"
else
  echo "[-] no cyberspider binary found; run with --build-binary or place dist/cyberspider" >&2
  exit 1
fi
install -m 0755 "$BIN" "$DEB_DIR/usr/bin/cyberspider"
echo "    using $BIN"

echo "[*] Staging docs/man..."
gzip -n -9 -c "$ROOT/man/cyberspider.1" > "$DEB_DIR/usr/share/man/man1/cyberspider.1.gz"
install -m 0644 "$ROOT/README.md" "$DEB_DIR/usr/share/doc/cyberspider/README.md"
install -m 0644 "$ROOT/LICENSE" "$DEB_DIR/usr/share/doc/cyberspider/LICENSE"
install -m 0644 "$ROOT/cyberspider.toml" "$DEB_DIR/usr/share/doc/cyberspider/examples/cyberspider.toml"

echo "[*] Syncing icons..."
ICON_SRC="$ROOT/assets/logo.svg"
[[ -f "$ICON_SRC" ]] || { echo "[-] missing $ICON_SRC" >&2; exit 1; }
for icon in \
  "$DEB_DIR/usr/share/pixmaps/cyberspider.svg" \
  "$DEB_DIR/usr/share/icons/scalable/apps/cyberspider.svg" \
  "$DEB_DIR/usr/share/icons/hicolor/scalable/apps/cyberspider.svg" \
  "$DEB_DIR/usr/share/icons/16x16/apps/cyberspider.svg" \
  "$DEB_DIR/usr/share/icons/24x24/apps/cyberspider.svg" \
  "$DEB_DIR/usr/share/icons/32x32/apps/cyberspider.svg" \
  "$DEB_DIR/usr/share/icons/48x48/apps/cyberspider.svg" \
  "$DEB_DIR/usr/share/icons/64x64/apps/cyberspider.svg" \
  "$DEB_DIR/usr/share/icons/128x128/apps/cyberspider.svg" \
  "$DEB_DIR/usr/share/icons/256x256/apps/cyberspider.svg" \
  "$DEB_DIR/usr/share/icons/512x512/apps/cyberspider.svg"; do
  install -m 0644 "$ICON_SRC" "$icon"
done
install -m 0644 "$ICON_SRC" "$DEB_DIR/usr/share/cyberspider/logo.svg"

echo "[*] Staging desktop entries..."
DESKTOP_SRC="$ROOT/build/cyberspider.desktop"
[[ -f "$DESKTOP_SRC" ]] || { echo "[-] missing $DESKTOP_SRC" >&2; exit 1; }
install -m 0644 "$DESKTOP_SRC" "$DEB_DIR/usr/share/applications/cyberspider.desktop"
install -m 0644 "$DESKTOP_SRC" "$DEB_DIR/usr/share/kali-menu/applications/kali-cyberspider.desktop"

echo "[*] Validating desktop entries..."
for d in "$DEB_DIR"/usr/share/applications/*.desktop "$DEB_DIR"/usr/share/kali-menu/applications/*.desktop; do
  [[ -e "$d" ]] || continue
  if command -v desktop-file-validate >/dev/null 2>&1; then
    out="$(desktop-file-validate "$d" 2>&1 || true)"
    if [[ -n "$out" ]]; then
      filtered="$(echo "$out" | grep -v 'unregistered value "kali-' || true)"
      if echo "$filtered" | grep -q 'error:'; then
        echo "[-] invalid desktop entry: $d" >&2
        echo "$out" >&2
        exit 1
      fi
    fi
  fi
done

echo "[*] Updating Installed-Size..."
INSTALLED_SIZE="$(du -sk "$DEB_DIR" | awk '{print $1}')"
sed -i "s/^Installed-Size:.*/Installed-Size: $INSTALLED_SIZE/" "$DEB_DIR/DEBIAN/control"

echo "[*] Building .deb..."
rm -f "$DEB_OUT"
fakeroot dpkg-deb --root-owner-group --build "$DEB_DIR" "$DEB_OUT"
sha256sum "$DEB_OUT" > "$DEB_OUT.sha256"

echo "[+] Done: $DEB_OUT ($(du -h "$DEB_OUT" | cut -f1))"
dpkg-deb -c "$DEB_OUT" | grep -E 'applications/cyberspider.desktop|kali-menu/applications/kali-cyberspider.desktop|icons/hicolor/scalable/apps/cyberspider.svg'
