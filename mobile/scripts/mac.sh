#!/bin/bash
# Preview, smoke tests and a dry distribution build never touch an Apple
# identity. Only the explicit "distribute" entry can sign or submit a pkg.
set -euo pipefail
cd "$(dirname "$0")/.."
test "$(uname -s)" = Darwin
python3 -I scripts/test-mac-package.py
umask 077
mode="${1:-preview}"
id=io.github.bubbleofmoon.rdpbroker.mac
name="RDP Broker"
team=UNSIGNED00
version=0.1.0
build=1
swift=""
out="$PWD/build/mac"
sign=()
case "$mode" in
    preview|smoke)
        id="$id.preview"
        name="$name Preview"
        pkg="$out/RDP-Broker-Preview.pkg"
        if [[ "$mode" == smoke ]]; then
            [[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted ]]
            swift=BROKER_SMOKE
            pkg="$out/smoke.pkg"
        fi
        ;;
    check-distribution|distribute)
        pkg="$out/layout-only.pkg"
        if [[ "$mode" == distribute ]]; then
            [[ $# == 2 && "$2" == --sign-and-notarize && -z ${CI:-} ]] || exit 2
            team="${MAC_TEAM_ID:?missing team}"
            version="${MAC_VERSION:?missing stable version}"
            build="${MAC_BUILD_NUMBER:?missing build number}"
            : "${APP_PROFILE:?missing application profile}" "${EXTENSION_PROFILE:?missing extension profile}"
            : "${APP_IDENTITY:?missing Developer ID Application identity}"
            : "${INSTALLER_IDENTITY:?missing Developer ID Installer identity}"
            : "${NOTARY_PROFILE:?missing local notarytool Keychain profile}"
            [[ "$APP_IDENTITY" == "Developer ID Application: "*" ($team)" ]]
            [[ "$INSTALLER_IDENTITY" == "Developer ID Installer: "*" ($team)" ]]
            [[ "$team" =~ ^[A-Z0-9]{10}$ && "$team" != UNSIGNED00 ]]
            pkg="$out/RDP-Broker-macOS-universal.pkg"
            test ! -e "$pkg" || { echo "Move the existing signed package first" >&2; exit 2; }
        fi
        ;;
    *) echo "Usage: bash scripts/mac.sh [preview|check-distribution|distribute --sign-and-notarize]" >&2; exit 2 ;;
esac
test -f build/mac/Bridge.xcframework/Info.plist || sh scripts/bind.sh mac
mkdir -p "$out/Broker.iconset"
scratch="$(mktemp -d "$out/.package.XXXXXX")"
trap 'rm -rf "$scratch"' EXIT
verify=(python3 -I scripts/mac-package.py)
options=(--team "$team" --version "$version" --build "$build")
if [[ "$id" != *.preview ]]; then options+=(--distribution); fi
if [[ "$mode" == distribute ]]; then
    "${verify[@]}" "$scratch/$name.app" "${options[@]}" --prepare "$scratch" --profiles "$APP_PROFILE" "$EXTENSION_PROFILE"
    options+=(--signed)
fi
xcrun --sdk macosx swift scripts/mac-icon.swift "$out/Broker.iconset"
iconutil -c icns "$out/Broker.iconset" -o "$out/Broker.icns"
MAC_BUNDLE_ID="$id" MAC_PRODUCT="$name" bash scripts/apple-project.sh mac
for plist in mac/Plists/*; do plutil -lint "$plist"; done
xcodebuild -version
xcrun --sdk macosx swiftc ios/Shared/TunnelStart.swift mac/Tests/StartRequest.swift -o "$out/request-check"
"$out/request-check"
# Check the static Go framework itself as well as both linked executables.
bridge="$(find "$out/Bridge.xcframework" -type f -name Bridge -print -quit)"
test -n "$bridge"
lipo "$bridge" -verify_arch arm64 x86_64
derived="$out/Derived-$mode"
xcodebuild -quiet -project mac/BrokerMac.xcodeproj -scheme BrokerMac -configuration Release \
    -sdk macosx -destination 'generic/platform=macOS' -derivedDataPath "$derived" \
    CODE_SIGNING_ALLOWED=NO ONLY_ACTIVE_ARCH=NO 'ARCHS=arm64 x86_64' \
    "BROKER_TEAM=$team" "BROKER_BASE=$id" "BROKER_NAME=$name" \
    "CURRENT_PROJECT_VERSION=$build" "MARKETING_VERSION=$version" \
    "SWIFT_ACTIVE_COMPILATION_CONDITIONS=$swift" build
mkdir "$scratch/payload"
chmod 755 "$scratch/payload"
app="$scratch/payload/$name.app"
ditto "$derived/Build/Products/Release/$name.app" "$app"
test -z "$(find "$app" -type l -print -quit)"
# The scratch directory stays private. The installed payload is owned by
# root and must be readable by a different user, including CodeResources
# created by codesign *after* copying the unsigned bundle.
umask 022
chmod -R u=rwX,go=rX "$app"
provider="$app/Contents/Library/SystemExtensions/$id.tunnel.systemextension"
if [[ "$mode" == distribute ]]; then
    install -m 644 "$EXTENSION_PROFILE" "$provider/Contents/embedded.provisionprofile"
    install -m 644 "$APP_PROFILE" "$app/Contents/embedded.provisionprofile"
    codesign --force --timestamp --options runtime --sign "$APP_IDENTITY" \
        --entitlements "$scratch/SystemExtension.entitlements" "$provider"
    codesign --force --timestamp --options runtime --sign "$APP_IDENTITY" \
        --entitlements "$scratch/App.entitlements" "$app"
    sign=(--sign "$INSTALLER_IDENTITY" --timestamp)
else
    # Local ad hoc signatures are required to launch on Apple silicon.
    # They grant no VPN entitlements or distribution privileges.
    codesign --force --sign - --timestamp=none "$provider"
    codesign --force --sign - --timestamp=none "$app"
fi
chmod -R u=rwX,go=rX "$app"
"${verify[@]}" "$app" "${options[@]}" --components "$scratch/components.plist"
pkgbuild --root "$scratch/payload" --component-plist "$scratch/components.plist" \
    --install-location /Applications --identifier "$id.pkg" --version "$version" \
    ${sign[@]+"${sign[@]}"} "$scratch/checked.pkg"
component="$scratch/expanded"
if [[ "$id" == *.preview ]]; then
    # The preview never activates a system extension. Keep it owned by
    # the installing user, with no scripts or administrator prompt.
    mv "$scratch/checked.pkg" "$scratch/Preview.pkg"
    productbuild --distribution mac/PreviewDistribution.xml --package-path "$scratch" "$scratch/checked.pkg"
    component="$scratch/expanded/Preview.pkg"
fi
pkgutil --expand-full "$scratch/checked.pkg" "$scratch/expanded"
test ! -e "$component/Scripts"
"${verify[@]}" "$component/Payload/$name.app" "${options[@]}"
umask 077
if [[ "$mode" == distribute ]]; then
    pkgutil --check-signature "$scratch/checked.pkg" | grep -F "1. $INSTALLER_IDENTITY"
    xcrun notarytool submit "$scratch/checked.pkg" --keychain-profile "$NOTARY_PROFILE" --wait \
        --output-format json > "$scratch/result.json"
    test "$(plutil -extract status raw "$scratch/result.json")" = Accepted
    xcrun stapler staple "$scratch/checked.pkg"
    xcrun stapler validate "$scratch/checked.pkg"
    spctl --assess --type install --verbose "$scratch/checked.pkg"
fi
mv "$scratch/checked.pkg" "$pkg"
shasum -a 256 "$pkg"
