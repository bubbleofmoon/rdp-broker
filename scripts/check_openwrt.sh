#!/bin/sh
# Runs offline on Linux without accessing a router or the host package manager.
set -eu
files=contrib/openwrt/rdp-broker/files
for script in scripts/build_openwrt.sh scripts/release_openwrt.sh contrib/openwrt/install.sh \
    "$files/rdp-broker.init" "$files/luci/rpcd"; do
    sh -n "$script"
done
node --check "$files/luci/rdp-broker.js"
python3 -I -m json.tool "$files/luci/menu.json" >/dev/null
python3 -I -m json.tool "$files/luci/acl.json" >/dev/null
python3 -I scripts/test_openwrt_install.py
