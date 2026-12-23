#!/bin/sh
# Build both packages in a dedicated, unpacked OpenWrt SDK.
set -eu
if [ "$#" -ne 2 ]; then
    echo "Usage: sh scripts/build_openwrt.sh SDK_DIRECTORY OUTPUT_DIRECTORY" >&2
    exit 2
fi
src="$(CDPATH='' cd "$(dirname "$0")/.." && pwd -P)"
sdk="$(CDPATH='' cd "$1" && pwd -P)"
mkdir -p "$2"
out="$(CDPATH='' cd "$2" && pwd -P)"
release="${BROKER_RELEASE:-1}"
case "$release" in ''|*[!0-9]*) echo "Invalid package revision" >&2; exit 2 ;; esac
version="${BROKER_VERSION:-$(sed -n 's/^BROKER_VERSION?=//p' "$src/contrib/openwrt/rdp-broker/Makefile")}"
case "$version" in ''|*[!0-9.]*) echo "Invalid package version" >&2; exit 2 ;; esac
printf '%s\n' "$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' || exit 2
if [ -n "$(ls -A "$out")" ]; then
    echo 'Use an empty output directory for each package set.' >&2
    exit 2
fi
test -x "$sdk/staging_dir/host/bin/mkhash" || { echo "A matching OpenWrt SDK is required" >&2; exit 1; }
cd "$sdk"
# Refuse to overwrite a user's feed or its build scripts.
target="$sdk/package/rdp-broker"
if [ -L "$target" ] || { [ -e "$target" ] && [ ! -f "$target/.broker-staging" ]; }; then
    echo "Use a dedicated SDK without an existing rdp-broker recipe" >&2
    exit 1
fi
mkdir -p "$target/files"
touch "$target/.broker-staging"
cp -R "$src/contrib/openwrt/rdp-broker/." "$target/"
(
    cd "$src"
    commit="$(git rev-parse --short=12 HEAD 2>/dev/null || printf unknown)"
    case "$commit" in *[!a-f0-9]*) commit=unknown ;; esac
    built="$(git log -1 --format=%ct 2>/dev/null || true)"
    case "$built" in ''|*[!0-9]*) built=unknown ;; *) built="$(date -u -d "@$built" '+%Y-%m-%dT%H:%M:%SZ')" ;; esac
    pkg=github.com/bubbleofmoon/rdp-broker/internal/version
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOAMD64=v1 go build -mod=readonly -trimpath -buildvcs=false \
        -ldflags="-s -w -X $pkg.Version=v$version -X $pkg.Commit=$commit -X $pkg.BuildDate=$built" \
        -o "$target/files/rdp-broker-core" ./cmd/rdp-broker-openwrt
)
export BROKER_RELEASE="$release" BROKER_VERSION="$version"
touch .config
sed -i '/^\(# \)\?CONFIG_PACKAGE_\(luci-app-rdp-broker\|rdp-broker-core\)\(=.*\| is not set\)$/d' .config
echo 'CONFIG_PACKAGE_rdp-broker-core=m' >> .config
if [ -d "$target/files/luci" ]; then echo 'CONFIG_PACKAGE_luci-app-rdp-broker=m' >>.config; fi
make defconfig
grep -qx 'CONFIG_TARGET_x86_64=y' .config || { echo "Expected x86_64 SDK" >&2; exit 1; }
make package/rdp-broker/clean
make -j2 package/rdp-broker/compile
host="$sdk/staging_dir/host/bin"
if grep -qx 'CONFIG_USE_APK=y' .config; then
    ext=apk
else
    ext=ipk
fi
set --
for name in rdp-broker-core luci-app-rdp-broker; do
    case "$ext" in
        apk) pattern="$name-$version-r$release.apk" ;;
        ipk) pattern="${name}_${version}-r${release}_*.ipk" ;;
    esac
    file="$(find "$sdk/bin" -type f -name "$pattern")"
    [ -n "$file" ] && [ -f "$file" ] || { echo "Missing unique result for $name" >&2; exit 1; }
    cp "$file" "$out/"
    set -- "$@" "${file##*/}"
    printf 'Built %s\n' "$out/${file##*/}"
done
cp "$src/contrib/openwrt/install.sh" "$out/install.sh"
cd "$out"
if [ "$ext" = apk ]; then
    # Sign the local index with the SDK's own identity. Keep the private
    # key inside the SDK. Only include files for this build revision.
    test -s "$sdk/private-key.pem" && test -s "$sdk/public-key.pem"
    cp "$sdk/public-key.pem" "$out/rdp-broker-dev.pem"
    keys="$(mktemp -d)"
    trap 'rm -f "$keys/rdp-broker-dev.pem"; rmdir "$keys"' EXIT
    cp "$sdk/public-key.pem" "$keys/rdp-broker-dev.pem"
    "$host/apk" --keys-dir "$keys" verify "$@"
    "$host/apk" --keys-dir "$keys" mkndx --sign-key "$sdk/private-key.pem" -o packages.adb "$@"
    "$host/apk" --keys-dir "$keys" verify packages.adb
fi
if [ "$ext" = apk ]; then set -- "$@" packages.adb rdp-broker-dev.pem; fi
sha256sum install.sh "$@" > SHA256SUMS
