#!/usr/bin/env bash
# Build, sign and install the MailGPG fork under net.pyxzl / team 3HKD37M482.
# Run from the repo root:  ./build.sh
set -euo pipefail

TEAM_ID="3HKD37M482"
LAUNCH_LABEL="net.pyxzl.mailgpg"
APP_PATH="/Applications/MailGPG.app"
DERIVED="$(mktemp -d)"
trap 'rm -rf "$DERIVED"' EXIT
REPO="$(cd "$(dirname "$0")" && pwd)"
# The log lands in the repo rather than a temp dir so it can be read from
# anywhere with access to this folder — including a session that has no Xcode.
LOG="$REPO/build-last.log"
RUN_TESTS=0
[ "${1:-}" = "--test" ] && RUN_TESTS=1

say() { printf '\n\033[1m==> %s\033[0m\n' "$1"; }

say "Checking prerequisites"
command -v xcodebuild >/dev/null || { echo "Xcode not installed"; exit 1; }
command -v gpg        >/dev/null || { echo "Run: brew install gnupg pinentry-mac"; exit 1; }
xcodebuild -version
gpg --version | head -1

say "Available signing identities"
security find-identity -v -p codesigning || true

# Prefer a Developer ID cert if you have one (needed only if you ever want to
# hand the build to another machine); otherwise Apple Development is fine for
# a Mac you build on yourself. Developer ID signing is manual and needs the
# MailGPG_DeveloperID and MailGPGExtension_DeveloperID provisioning profiles;
# with the certificate alone the build fails with "No profile ... matching",
# so it is used only when both are installed.
has_profile() {
  grep -qs "<string>$1</string>" \
    "$HOME/Library/Developer/Xcode/UserData/Provisioning Profiles/"* \
    "$HOME/Library/MobileDevice/Provisioning Profiles/"*
}
if security find-identity -v -p codesigning | grep -q "Developer ID Application" \
   && has_profile MailGPG_DeveloperID && has_profile MailGPGExtension_DeveloperID; then
  SIGN_ARGS=(-configuration Release CODE_SIGN_STYLE=Manual \
             CODE_SIGN_IDENTITY="Developer ID Application")
  echo "Using: Developer ID Application"
else
  # The Release config pins Developer ID provisioning profiles, which conflict
  # with automatic signing. Clear them explicitly — an empty specifier is what
  # tells Xcode "let automatic signing choose".
  SIGN_ARGS=(-configuration Release CODE_SIGN_STYLE=Automatic \
             PROVISIONING_PROFILE_SPECIFIER="" \
             PROVISIONING_PROFILE="" \
             CODE_SIGN_IDENTITY="Apple Development")
  echo "Using: automatic signing (Apple Development)"
fi

say "Building"
BUILD_LOG="$LOG"
set +e
xcodebuild \
  -project MailGPG.xcodeproj \
  -scheme MailGPG \
  -derivedDataPath "$DERIVED" \
  -destination 'platform=macOS' \
  DEVELOPMENT_TEAM="$TEAM_ID" \
  "${SIGN_ARGS[@]}" \
  -allowProvisioningUpdates \
  build > "$BUILD_LOG" 2>&1
BUILD_STATUS=$?
set -e

if [ $BUILD_STATUS -ne 0 ]; then
  echo
  echo "Build failed. Diagnostics:"
  echo "------------------------------------------------------------"
  # xcodebuild prints the useful lines as path:line:col: error: message,
  # then repeats a wall of command lines at the end. Show only the former.
  grep -E "^/.*:[0-9]+:[0-9]+: (error|warning):" "$BUILD_LOG" | sort -u | head -60
  echo "------------------------------------------------------------"
  echo "Full log: $BUILD_LOG"
  exit 1
fi

BUILT="$DERIVED/Build/Products/Release/MailGPG.app"
[ -d "$BUILT" ] || { echo "Build produced no app at $BUILT"; exit 1; }

say "Verifying signature and entitlements"
codesign -dv --verbose=4 "$BUILT" 2>&1 | grep -E "Identifier|TeamIdentifier|Authority" || true

# The XPC gate in GPGServiceListener.swift pins the caller's team ID. If the
# certificate that actually signed this build belongs to a different team, the
# extension will be refused by the host app and every GPG operation fails with
# a confusing "host app not running". Catch that here rather than in Mail.
ACTUAL_TEAM=$(codesign -dv --verbose=4 "$BUILT" 2>&1 | awk -F= '/^TeamIdentifier/{print $2}')
PINNED_TEAM=$(grep -o 'subject.OU\] = "[A-Z0-9]*"' MailGPG/GPGServiceListener.swift | grep -o '"[A-Z0-9]*"' | tr -d '"')
if [ -n "$ACTUAL_TEAM" ] && [ "$ACTUAL_TEAM" != "$PINNED_TEAM" ]; then
  echo
  echo "ERROR: signed by team '$ACTUAL_TEAM' but GPGServiceListener.swift pins '$PINNED_TEAM'."
  echo "The extension would be refused by the host app. Fix it with:"
  echo
  echo "  sed -i '' 's/$PINNED_TEAM/$ACTUAL_TEAM/' MailGPG/GPGServiceListener.swift"
  echo "  ./build.sh"
  echo
  exit 1
fi
echo "Team ID check: signed by $ACTUAL_TEAM, pinned $PINNED_TEAM — match"
codesign -d --entitlements - "$BUILT" 2>/dev/null | head -20 || true

if [ "$RUN_TESTS" = "1" ]; then
  say "Running tests"
  set +e
  xcodebuild test \
    -project MailGPG.xcodeproj \
    -scheme MailGPG \
    -destination 'platform=macOS' \
    -derivedDataPath "$DERIVED" \
    CODE_SIGNING_ALLOWED=NO \
    > "$REPO/test-last.log" 2>&1
  TEST_STATUS=$?
  set -e
  grep -E "^Test Suite .* (passed|failed)|error:|XCTAssert.* failed" "$REPO/test-last.log" \
    | sort -u | head -40 || true
  if [ $TEST_STATUS -ne 0 ]; then
    echo "Tests FAILED, nothing installed — full log: $REPO/test-last.log"
    exit 1
  fi
  echo "Tests passed — full log: $REPO/test-last.log"
fi

say "Installing to $APP_PATH"
launchctl bootout "gui/$UID/$LAUNCH_LABEL" 2>/dev/null || true
# A status window from an earlier run would otherwise take the `open` below
# and keep showing that run's result. Matched by path: asking the app to quit by
# bundle ID can reach the helper or a test run's copy instead.
pkill -f "^$APP_PATH/Contents/MacOS/" || true
# `open` fails with error -600 while the old app or helper is still exiting.
for _ in {1..50}; do
  OLD_APPS=$(lsappinfo find bundlepath="$APP_PATH")
  [ -z "$OLD_APPS" ] && break
  sleep 0.2
done
[ -z "$OLD_APPS" ] || echo "The old app is still running after 10 s, replacing it anyway: $OLD_APPS"
rm -rf "$APP_PATH"
cp -R "$BUILT" "$APP_PATH"

# Opening the app registers its bundled launch agent with SMAppService and
# shows whether that worked; launchd then starts the helper. It also removes
# the ~/Library/LaunchAgents plist older builds wrote.
say "Registering the helper"
open "$APP_PATH" || {
  echo "MailGPG did not open. Open $APP_PATH by hand: signing and decrypting fail in Mail until then."
  exit 1
}
sleep 3
launchctl print "gui/$UID/$LAUNCH_LABEL" | grep -E "state|pid" \
  || echo "Helper not running yet: see the MailGPG window."

say "Done"
cat <<'NEXT'
Now, in this order:

  1. Quit Mail completely:            osascript -e 'quit app "Mail"'
  2. Open Mail, then Mail > Settings > Extensions and tick MailGPG.
  3. Open a new compose window and check the MailGPG panel appears.

If MailGPG does not show up in the Extensions list, see SETUP.md, step 7.
NEXT
