#!/usr/bin/env bash
# Developer ID signing and notarization of "AEGIS Studio.app" — a hook kept for the day the
# project has an Apple Developer account. It has none today: releases ship Studio ad hoc
# signed (scripts/package-studio.sh), and docs/install.md says how to open it.
#
# Without the secrets below it prints that it skipped, and exits 0, changing nothing. With
# them (release.yml passes them to this step only, after every build step), it signs with
# the hardened runtime and a timestamp, notarizes and staples, so the zip that
# scripts/package.sh makes afterwards carries the stapled ticket.
#
#   APPLE_CERTIFICATE_P12   base64 of the "Developer ID Application" certificate (.p12)
#   APPLE_CERTIFICATE_PASSWORD
#   APPLE_SIGNING_IDENTITY  e.g. "Developer ID Application: Name (TEAMID)"
#   APPLE_ID, APPLE_TEAM_ID, APPLE_APP_PASSWORD   (an app-specific password, for notarytool)
set -euo pipefail
APP=${1:-studio/target/bundle/AEGIS Studio.app}
for v in APPLE_CERTIFICATE_P12 APPLE_CERTIFICATE_PASSWORD APPLE_SIGNING_IDENTITY APPLE_ID APPLE_TEAM_ID APPLE_APP_PASSWORD; do
  if [ -z "${!v:-}" ]; then
    echo "Developer ID signing skipped: $v is not set (no Apple Developer account; Studio stays ad hoc signed)"
    exit 0
  fi
done
[ -d "$APP" ] || { echo "no app at $APP" >&2; exit 1; }
WORK=$(mktemp -d); KC="$WORK/signing.keychain-db"; KCPASS=$(openssl rand -hex 16)
trap 'security delete-keychain "$KC" 2>/dev/null || true; rm -rf "$WORK"' EXIT
printf '%s' "$APPLE_CERTIFICATE_P12" | base64 --decode > "$WORK/cert.p12"
security create-keychain -p "$KCPASS" "$KC"
security set-keychain-settings -lut 900 "$KC"
security unlock-keychain -p "$KCPASS" "$KC"
security import "$WORK/cert.p12" -k "$KC" -P "$APPLE_CERTIFICATE_PASSWORD" -T /usr/bin/codesign
security set-key-partition-list -S apple-tool:,apple: -s -k "$KCPASS" "$KC" >/dev/null
# keep the user's keychains in the search list, with ours first
KCS=(); while read -r k; do KCS+=("$k"); done < <(security list-keychains -d user | tr -d '"' | awk '{ $1 = $1; print }')
security list-keychains -d user -s "$KC" "${KCS[@]}"
codesign --force --options runtime --timestamp --keychain "$KC" --sign "$APPLE_SIGNING_IDENTITY" "$APP"
codesign --verify --strict --verbose=2 "$APP"
ditto -c -k --keepParent "$APP" "$WORK/notarize.zip"
xcrun notarytool submit "$WORK/notarize.zip" --apple-id "$APPLE_ID" --team-id "$APPLE_TEAM_ID" \
  --password "$APPLE_APP_PASSWORD" --wait
xcrun stapler staple "$APP"
spctl --assess --type execute --verbose "$APP"
