#!/bin/sh
# Runs offline on Linux without accessing a router or the host package manager.
set -eu
files=contrib/openwrt/rdp-broker/files
version="$(sed -n 's/^BROKER_VERSION?=//p' contrib/openwrt/rdp-broker/Makefile)"
if ! printf '%s\n' "$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' ||
    ! grep -Fxq "tag=v$version" contrib/openwrt/README.md; then
    echo "Align the OpenWrt recipe and download example before release." >&2
    exit 1
fi
if [ "$#" -gt 0 ] && [ "$1" != "v$version" ]; then
    echo "OpenWrt package default v$version does not match release $1." >&2
    exit 1
fi
for script in scripts/build_openwrt.sh scripts/release_openwrt.sh contrib/openwrt/install.sh \
    "$files/rdp-broker.init" "$files/luci/rpcd"; do
    sh -n "$script"
done
node --check "$files/luci/rdp-broker.js"
python3 -I -m json.tool "$files/luci/menu.json" >/dev/null
python3 -I -m json.tool "$files/luci/acl.json" >/dev/null
python3 -I scripts/test_openwrt_install.py
sh scripts/test_openwrt_sdk.sh
