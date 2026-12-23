#!/bin/bash
# Only run in a fresh GitHub-hosted Mac. Use a unique Preview identity,
# never touch an existing app, user's VPN, login item or Keychain.
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted ]]
[[ "${GITHUB_EVENT_NAME:-}" == push && "${GITHUB_REPOSITORY:-}" == bubbleofmoon/rdp-broker ]]
[[ "${GITHUB_REF:-}" == refs/heads/codex/mac-client ]]
cd "$(dirname "$0")/.."
out="$PWD/build/mac"
app="/Applications/RDP Broker Preview.app"
folder="$HOME/Library/Application Support/io.github.bubbleofmoon.rdpbroker.mac.preview"
pkg="$out/RDP-Broker-Preview.pkg"
receipt=io.github.bubbleofmoon.rdpbroker.mac.preview.pkg
test ! -e "$app" && test ! -L "$app" || exit 2
test ! -e "$folder" && test ! -L "$folder" || exit 2
if pkgutil --pkg-info "$receipt" >/dev/null 2>&1; then exit 2; fi
function check_install {
    expanded="$(mktemp -d)"
    pkgutil --expand-full "$1" "$expanded/pkg"
    sudo -n /usr/sbin/installer -pkg "$1" -target /
    diff -qr "$expanded/pkg/Payload/RDP Broker Preview.app" "$app"
    rm -rf "$expanded"
    python3 -I scripts/mac-package.py "$app"
    pkgutil --pkg-info "$receipt"
}
check_install "$pkg"
check_install "$pkg"
# Launch precisely the package payload. No entitlements or system prompts.
"$app/Contents/MacOS/RDP Broker Preview" -AppleLanguages '(zh-Hans)' -AppleLocale zh_CN &
pid=$!
sleep 5
kill -0 "$pid"
kill -TERM "$pid"
wait "$pid" || true
echo "PASS repeated installation and launch of delivered preview"
# Use a separate build for in-process checks and window capture. This
# build is never uploaded. A marker would catch recursive data deletion.
bash scripts/mac.sh smoke
check_install "$out/smoke.pkg"
mkdir -p "$folder/RuleStorage" "$out/evidence"
chmod 700 "$folder" "$folder/RuleStorage"
printf 'keep' > "$folder/RuleStorage/my-notes"
export MAC_TEST_OUTPUT="$out/evidence"
python3 -I - "$app/Contents/MacOS/RDP Broker Preview" <<'PY'
import subprocess, sys
subprocess.run([sys.argv[1], "-AppleLanguages", "(zh-Hans)", "-AppleLocale", "zh_CN"],
               check=True, timeout=65)
PY
test -s "$out/evidence/mac-first-use.png"
test -s "$out/evidence/mac-dark.png"
test ! -e "$app"
test ! -e "$folder/RuleStorage/routes.json"
test ! -e "$folder/RuleStorage/policy.lock"
test "$(cat "$folder/RuleStorage/my-notes")" = keep
sudo -n /usr/sbin/pkgutil --forget "$receipt"
echo "PASS confirmed Mac uninstallation and retention of unrelated user data"
