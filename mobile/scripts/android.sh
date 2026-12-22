#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
if [ ! -f build/bridge.aar ]; then sh scripts/bind.sh android; fi
dist=gradle-8.11.1
sha=f397b287023acdba1e9f6fc5ea72d22dd63669d59ed4a289a29b1a76eee151c6
if [ ! -x "build/$dist/bin/gradle" ]; then
    curl -fsSL --retry 3 --proto '=https' "https://services.gradle.org/distributions/$dist-bin.zip" -o build/gradle.zip
    printf '%s  %s\n' "$sha" build/gradle.zip | shasum -a 256 -c -
    unzip -qo build/gradle.zip -d build
fi
if ! "build/$dist/bin/gradle" -p android --no-daemon --console=plain :app:assembleDebug :app:assembleDebugAndroidTest :app:lintDebug; then
    find android/app/build -name lint-results-debug.txt -exec cat {} \;
    exit 1
fi
cp android/app/build/outputs/apk/debug/app-debug.apk build/rdp-broker-android-debug.apk
test -s build/rdp-broker-android-debug.apk
if [ -n "${ANDROID_HOME:-}" ]; then
    tools="$(find "$ANDROID_HOME/build-tools" -maxdepth 1 -type d -name '3[5-9].*' | sort | tail -1)"
    "$tools/apksigner" verify --verbose build/rdp-broker-android-debug.apk
    "$tools/zipalign" -c -P 16 4 build/rdp-broker-android-debug.apk
fi
for abi in arm64-v8a x86_64; do
    unzip -p build/rdp-broker-android-debug.apk "lib/$abi/libgojni.so" >"build/$abi.so"
    readelf -lW "build/$abi.so" | python3 -I -c '
import sys
align = [int(line.split()[-1], 0) for line in sys.stdin if line.strip().startswith("LOAD ")]
print("ELF segment alignment", align)
if not align or min(align) < 16384:
    raise SystemExit("Android ELF alignment below 16 KiB")'
done
