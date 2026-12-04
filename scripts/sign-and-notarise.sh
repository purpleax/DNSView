#!/bin/bash
# Signs DNSView.app with Developer ID and the hardened runtime, has Apple
# notarise it, staples the ticket, and packs it into a signed and notarised
# disk image, so it opens on another Mac with no Gatekeeper warning.
#
# Usage:
#     NOTARY_PROFILE=<profile name> scripts/sign-and-notarise.sh build/DNSView.app
#
# Credentials never enter this repository:
#   - the signing certificate is read from your Keychain. The first
#     "Developer ID Application" identity is used; set SIGN_IDENTITY to
#     choose another.
#   - the notary credentials are a notarytool keychain profile, made once:
#         xcrun notarytool store-credentials <profile name> \
#             --apple-id <your Apple ID> --team-id <your team ID>
#     It asks for an app-specific password and keeps it in your Keychain.
#
# Without NOTARY_PROFILE the app is signed and checked, and notarisation is
# skipped.
set -euo pipefail

APP=${1:?give the path to DNSView.app}
export DEVELOPER_DIR=${DEVELOPER_DIR:-/Applications/Xcode.app/Contents/Developer}
ENGINE="$APP/Contents/Helpers/dnsview"
OUT=$(dirname "$APP")

[ -x "$ENGINE" ] || { echo "error: the engine is missing from $APP; run make app" >&2; exit 1; }

IDENTITY=${SIGN_IDENTITY:-$(security find-identity -v -p codesigning | awk -F'"' '/Developer ID Application/ { print $2; exit }')}
[ -n "$IDENTITY" ] || { echo "error: no Developer ID Application certificate in the Keychain" >&2; exit 1; }
echo "Signing with: $IDENTITY"

# Inside out: the engine first, then the app around it. Both get the
# hardened runtime and a secure timestamp, which notarisation requires.
codesign --force --options runtime --timestamp --identifier me.pm.guybrown.dnsview.engine --sign "$IDENTITY" "$ENGINE"
codesign --force --options runtime --timestamp --sign "$IDENTITY" "$APP"
codesign --verify --deep --strict --verbose=2 "$APP"

for f in "$APP" "$ENGINE"; do
	info=$(codesign --display --verbose=2 "$f" 2>&1)
	case "$info" in
	*"(runtime)"*) ;;
	*) echo "error: $f lacks the hardened runtime" >&2; exit 1 ;;
	esac
done
echo "Signed, with the hardened runtime on the app and the engine."

if [ -z "${NOTARY_PROFILE:-}" ]; then
	echo
	echo "Not notarised: NOTARY_PROFILE is not set. See the top of this script."
	exit 0
fi

ZIP="$OUT/DNSView-upload.zip"
ditto -c -k --keepParent "$APP" "$ZIP"
xcrun notarytool submit "$ZIP" --keychain-profile "$NOTARY_PROFILE" --wait
rm -f "$ZIP"
xcrun stapler staple "$APP"
xcrun stapler validate "$APP"
spctl --assess --type execute --verbose=2 "$APP"

# The copy to hand to someone else: a disk image holding the app, a
# shortcut to the Applications folder and the licences. The image is itself
# signed, notarised and stapled, so it opens cleanly after a download.
VERSION=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$APP/Contents/Info.plist")
DMG="$OUT/DNSView-$VERSION.dmg"
ROOT=$(cd "$(dirname "$0")/.." && pwd)
STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT
ditto "$APP" "$STAGE/DNSView.app"
ln -s /Applications "$STAGE/Applications"
cp "$ROOT/LICENSE" "$STAGE/LICENSE.txt"
cp "$ROOT/THIRD-PARTY-LICENSES.txt" "$STAGE/THIRD-PARTY-LICENSES.txt"
rm -f "$DMG"
hdiutil create -volname "DNSView $VERSION" -srcfolder "$STAGE" -format UDZO -ov "$DMG"
codesign --force --timestamp --sign "$IDENTITY" "$DMG"
xcrun notarytool submit "$DMG" --keychain-profile "$NOTARY_PROFILE" --wait
xcrun stapler staple "$DMG"
xcrun stapler validate "$DMG"
spctl --assess --type open --context context:primary-signature --verbose=2 "$DMG"
echo "Notarised and stapled. Share $DMG"
