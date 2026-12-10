#!/usr/bin/env bash
# Build AEGIS Studio (native) and wrap it in a macOS app bundle.
#
#   scripts/package-studio.sh [--renderer gpui-pre|gpui-fast] [--no-sign] [--out DIR]
#
# Prints the path of "AEGIS Studio.app". Signing is ad hoc (codesign -s -) unless --no-sign.
# Releases ship this ad hoc signed bundle (Studio was source-only until 2.1.0): there is no
# Developer ID signing or notarization yet (docs/install.md tells users how to open it;
# scripts/notarize-studio.sh is the hook for the day there is). No network access beyond
# cargo.
#
# The bundle does not carry aegis-presence: Studio finds the helper of the CLI install
# (owner_client::presence_candidates), and in separate-user mode the root-owned copy that
# `aegis isolation setup|refresh` puts in /usr/local/libexec/aegis. One helper per machine,
# updated with the CLI, and no second binary in the app to sign and keep in step.
set -euo pipefail
cd "$(dirname "$0")/.."

RENDERER=gpui-pre
SIGN=1
OUT=studio/target/bundle
while [ $# -gt 0 ]; do
  case "$1" in
    --renderer) RENDERER="$2"; shift 2 ;;
    --no-sign) SIGN=0; shift ;;
    --out) OUT="$2"; shift 2 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done
case "$RENDERER" in gpui-pre|gpui-fast) ;; *) echo "renderer must be gpui-pre or gpui-fast" >&2; exit 2 ;; esac

VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' studio/Cargo.toml | head -1)
# Its own target folder: the path remapping below would otherwise invalidate development builds.
SUB=target/package/$RENDERER
TARGET_DIR=studio/$SUB
# No build-machine paths in the binary (as scripts/package.sh does for the CLI).
export RUSTFLAGS="--remap-path-prefix=$PWD=/aegis --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo"
(cd studio && CARGO_TARGET_DIR="$SUB" cargo build --release --locked -p aegis-studio \
  --no-default-features --features "$RENDERER")

APP="$OUT/AEGIS Studio.app"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$TARGET_DIR/release/aegis-studio" "$APP/Contents/MacOS/aegis-studio"
cp studio/crates/aegis-studio/resources/AppIcon.icns "$APP/Contents/Resources/AppIcon.icns"
cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>AEGIS Studio</string>
  <key>CFBundleDisplayName</key><string>AEGIS Studio</string>
  <key>CFBundleIdentifier</key><string>dev.aegis.studio</string>
  <key>CFBundleExecutable</key><string>aegis-studio</string>
  <key>CFBundleIconFile</key><string>AppIcon</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>$VERSION</string>
  <key>CFBundleVersion</key><string>$VERSION</string>
  <key>LSMinimumSystemVersion</key><string>12.0</string>
  <key>LSApplicationCategoryType</key><string>public.app-category.developer-tools</string>
  <key>NSHighResolutionCapable</key><true/>
  <key>NSSupportsAutomaticGraphicsSwitching</key><true/>
  <key>AEGISRenderer</key><string>$RENDERER</string>
</dict>
</plist>
PLIST
if [ "$SIGN" = 1 ]; then
  codesign --force --sign - --options runtime "$APP" >/dev/null
fi
echo "$APP"
