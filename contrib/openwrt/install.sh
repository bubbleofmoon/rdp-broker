#!/bin/sh
# Install the two local packages as one operation. Verify the archive's
# externally supplied digest before trusting the included transaction key.
set -eu
die() { echo "rdp-broker: $*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || die 'Run on your OpenWrt router as administrator.'
[ -f /etc/openwrt_release ] || die 'OpenWrt required.'
# shellcheck disable=SC1091
. /etc/openwrt_release
[ "${DISTRIB_TARGET:-}" = 'x86/64' ] || die 'These packages are for OpenWrt x86/64.'
[ -d /usr/share/luci ] && [ -x /sbin/rpcd ] || die 'Install LuCI and rpcd first.'
cd "$(dirname "$0")"
# Compare the complete inventory, including the exact pair about to be
# installed. A valid checksum for a subset is insufficient.
verify_set() {
    for f in SHA256SUMS install.sh "$@"; do
        [ -f "$f" ] && [ ! -L "$f" ] || die 'Incomplete or damaged package set.'
    done
    sums="$(sha256sum install.sh "$@")" || die 'Cannot verify packages.'
    [ "$sums" = "$(cat SHA256SUMS)" ] || die 'Incomplete or damaged package set.'
}
manager=
if command -v opkg >/dev/null; then manager=opkg; fi
if command -v apk >/dev/null; then
    [ -z "$manager" ] || die 'Both opkg and apk are present. Confirm the firmware package manager first.'
    manager=apk
fi
case "${DISTRIB_ID:-}:${DISTRIB_RELEASE:-}:$manager" in
    *:24.10.*:opkg|Kwrt:25.12-SNAPSHOT:opkg)
        set -- rdp-broker-core_*_x86_64.ipk luci-app-rdp-broker_*_all.ipk
        [ "$#" = 2 ] || die 'Use a single IPK package set.'
        v="${1#rdp-broker-core_}"
        [ "$2" = "luci-app-rdp-broker_${v%_x86_64.ipk}_all.ipk" ] || die 'Use matching IPK versions.'
        verify_set "$@"
        opkg install "./$1" "./$2"
        ;;
    *:25.12.*:apk)
        set -- rdp-broker-core-*.apk luci-app-rdp-broker-*.apk
        [ "$#" = 2 ] || die 'Use a single APK package set.'
        [ "$2" = "luci-app-rdp-broker-${1#rdp-broker-core-}" ] || die 'Use matching APK versions.'
        verify_set "$@" packages.adb rdp-broker-dev.pem
        # Add the package public key only to a temporary directory used for
        # this transaction. Never alter system-wide trust or repository lists.
        keys="$(mktemp -d)"
        trap 'rm -f "$keys/rdp-broker-dev.pem"; rmdir "$keys"' EXIT
        cp rdp-broker-dev.pem "$keys/rdp-broker-dev.pem"
        apk --no-network --keys-dir "$keys" --repositories-file /dev/null add "./$1" "./$2"
        ;;
    *) die 'Expected OpenWrt 24.10 with opkg, 25.12 with apk, or Kwrt 25.12-SNAPSHOT with opkg.' ;;
esac
for _ in $(seq 1 20); do
    if ubus list rdp-broker 2>/dev/null | grep -qx rdp-broker; then
        echo 'Open LuCI, then Services → RDP Broker.'
        exit 0
    fi
    sleep 1
done
die 'Packages installed, but the LuCI service is unavailable. Check the rpcd log.'
