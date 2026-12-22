#!/bin/bash
# Build an unsigned simulator app. Device signing belongs to the owner.
set -euo pipefail
cd "$(dirname "$0")/.."
test -f build/Bridge.xcframework/Info.plist || sh scripts/bind.sh ios
url=https://github.com/yonaskolb/XcodeGen/releases/download/2.49.1/xcodegen.zip
sha=85a9fc411a8d0c1679093b9cd56f6cc4d6b360758eb8a0819cc730e10730f63b
if [ ! -x build/xcodegen/bin/xcodegen ]; then
    curl --proto '=https' --retry 3 -fsSL "$url" -o build/generator.zip
    printf '%s  %s\n' "$sha" build/generator.zip | shasum -a 256 -c -
    unzip -qo build/generator.zip -d build
fi
build/xcodegen/bin/xcodegen generate --spec ios/project.yml
if [[ ${1:-} == project ]]; then exit 0; fi
for plist in ios/Plists/*; do plutil -lint "$plist"; done
xcodebuild -version
xcrun --sdk macosx swiftc ios/Shared/ConnectionState.swift ios/Tests/ControlState.swift -o build/control-check
build/control-check
# Validate device-only code, including shared Keychain and App Group paths,
# without accessing a development identity or exporting an installable IPA.
xcodebuild -quiet -project ios/Broker.xcodeproj -scheme Broker -configuration Release \
    -sdk iphoneos -destination 'generic/platform=iOS' -derivedDataPath "$PWD/build/Device" \
    CODE_SIGNING_ALLOWED=NO ONLY_ACTIVE_ARCH=NO build
test -x build/Device/Build/Products/Release-iphoneos/Broker.app/PlugIns/BrokerTunnel.appex/BrokerTunnel
xcodebuild -quiet -project ios/Broker.xcodeproj -scheme Broker -configuration Debug \
    -sdk iphonesimulator -destination 'generic/platform=iOS Simulator' \
    -derivedDataPath "$PWD/build/Derived" CODE_SIGNING_ALLOWED=NO ONLY_ACTIVE_ARCH=NO build
app="$PWD/build/Derived/Build/Products/Debug-iphonesimulator/Broker.app"
for f in "$app/Broker" "$app/PlugIns/BrokerTunnel.appex/BrokerTunnel" "$app/PlugIns/BrokerControl.appex/BrokerControl"; do
    test -x "$f"
    lipo -info "$f"
done
ditto -c -k --keepParent "$app" build/rdp-broker-ios-simulator.zip
test -s build/rdp-broker-ios-simulator.zip
