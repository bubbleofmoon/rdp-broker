#!/bin/sh
# Install the two local packages as one operation. Verify the archive's
# externally supplied digest before trusting the included development key.
set -eu
die() { echo "rdp-broker: $*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || die 'Run on your OpenWrt router as administrator.'
[ -f /etc/openwrt_release ] || die 'OpenWrt required.'
# shellcheck disable=SC1091
. /etc/openwrt_release
[ "${DISTRIB_TARGET:-}" = 'x86/64' ] || die 'These packages are for OpenWrt x86/64.'
[ -d /usr/share/luci ] && [ -x /sbin/rpcd ] || die 'Install LuCI and rpcd first.'
cd "$(dirname "$0")"
if [ ! -f SHA256SUMS ] || ! sha256sum -c SHA256SUMS; then
    die 'Incomplete or damaged package set.'
fi
case "${DISTRIB_RELEASE:-}" in
    24.10.*)
        set -- ./rdp-broker-core_*_x86_64.ipk ./luci-app-rdp-broker_*_all.ipk
        [ "$#" = 2 ] && [ -f "$1" ] && [ -f "$2" ] || die 'Use a single 24.10 IPK package set.'
        opkg install "$@"
        ;;
    25.12.*)
        set -- ./rdp-broker-core-*.apk ./luci-app-rdp-broker-*.apk
        [ "$#" = 2 ] && [ -f "$1" ] && [ -f "$2" ] || die 'Use a single 25.12 APK package set.'
        # Add the public test key only to a temporary directory used for
        # this transaction. Never alter system-wide trust or repository lists.
        keys="$(mktemp -d)"
        trap 'rm -f "$keys/rdp-broker-dev.pem"; rmdir "$keys"' EXIT
        cp rdp-broker-dev.pem "$keys/rdp-broker-dev.pem"
        apk --no-network --keys-dir "$keys" --repositories-file /dev/null add "$@"
        ;;
    *) die 'This package set targets OpenWrt 24.10 or 25.12.' ;;
esac
for _ in $(seq 1 20); do
    if ubus list rdp-broker 2>/dev/null | grep -qx rdp-broker; then
        echo 'Open LuCI, then Services → RDP Broker.'
        exit 0
    fi
    sleep 1
done
die 'Packages installed, but the LuCI service is unavailable. Check the rpcd log.'
