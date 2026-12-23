#!/bin/bash
# A preview uses its own bundle IDs and no Apple distribution credentials.
set -euo pipefail
cd "$(dirname "$0")/.."
test "$(uname -s)" = Darwin
test -f build/mac/Bridge.xcframework/Info.plist || sh scripts/bind.sh mac
bash scripts/apple-project.sh mac
for plist in mac/Plists/*; do plutil -lint "$plist"; done
out="$PWD/build/mac"
xcodebuild -version
xcrun --sdk macosx swiftc ios/Shared/TunnelStart.swift mac/Tests/StartRequest.swift -o "$out/request-check"
"$out/request-check"
xcodebuild -quiet -project mac/BrokerMac.xcodeproj -scheme BrokerMac -configuration Release \
    -sdk macosx -destination 'generic/platform=macOS' -derivedDataPath "$out/Derived" \
    CODE_SIGNING_ALLOWED=NO ONLY_ACTIVE_ARCH=NO 'ARCHS=arm64 x86_64' build
app="$out/Derived/Build/Products/Release/RDP Broker Preview.app"
tunnel=io.github.bubbleofmoon.rdpbroker.mac.preview.tunnel
provider="$app/Contents/Library/SystemExtensions/$tunnel.systemextension"
for file in "$app/Contents/MacOS/RDP Broker Preview" "$provider/Contents/MacOS/$tunnel"; do
    test -x "$file"
    lipo -info "$file"
    lipo "$file" -verify_arch arm64 x86_64
done
# Local ad hoc signatures are required to launch on Apple silicon.
# These do not grant Network Extension access or pass distribution checks.
codesign --force --sign - --timestamp=none "$provider"
codesign --force --sign - --timestamp=none "$app"
codesign --verify --strict --deep "$app"
pkgbuild --component "$app" --install-location /Applications \
    --identifier io.github.bubbleofmoon.rdpbroker.mac.preview.pkg --version 0.1.0 \
    "$out/RDP-Broker-Preview.pkg"
pkgutil --payload-files "$out/RDP-Broker-Preview.pkg" | grep 'Contents/MacOS/'
