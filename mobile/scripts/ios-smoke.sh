#!/bin/bash
# The CI simulator has no personal iCloud profile, VPN or signing identity.
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted ]]
cd "$(dirname "$0")/.."
app="$PWD/build/Derived/Build/Products/Debug-iphonesimulator/Broker.app"
device=$(xcrun simctl list devices available -j | python3 -I -c '
import json,sys
devices=json.load(sys.stdin)["devices"]
for runtime in reversed(sorted(devices)):
    if "iOS-" not in runtime: continue
    for phone in devices[runtime]:
        if phone["name"].startswith("iPhone") and phone.get("isAvailable"):
            print(phone["udid"])
            sys.exit()
raise SystemExit("no simulator")')
test -n "$device"
xcrun simctl boot "$device"
trap 'xcrun simctl shutdown "$device" >/dev/null || true' EXIT
xcrun simctl bootstatus "$device" -b
xcrun simctl install "$device" "$app"
id=io.github.bubbleofmoon.rdpbroker
xcrun simctl launch "$device" "$id" -AppleLanguages '(zh-Hans)' -AppleLocale zh_CN
sleep 5
xcrun simctl spawn "$device" launchctl list | grep -F "$id" | grep -E '^[0-9]+[[:space:]]'
xcrun simctl io "$device" screenshot build/ios-first-use.png
