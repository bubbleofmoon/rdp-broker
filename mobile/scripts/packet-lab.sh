#!/bin/sh
# Run only inside a new network namespace with a private loopback interface.
set -eu
cd "$(dirname "$0")/.."
work="$(mktemp -d /tmp/broker-packets.XXXXXXXX)"
trap 'rm -f "$work/lab.test"; rmdir "$work"' EXIT
go test -race -c -o "$work/lab.test" ./bridge
lab='
ip link set lo up
ip addr add 198.18.0.88/32 dev lo
ip -6 addr add 2001:db8:5::88/128 dev lo
export MOBILE_PACKET_LAB=isolated
if [ "$#" = 3 ]; then
    exec setpriv --reuid="$2" --regid="$3" --clear-groups "$1" -test.v -test.timeout=90s -test.run "^TestMobileRawPacketTransfers$"
fi
exec "$1" -test.v -test.timeout=90s -test.run "^TestMobileRawPacketTransfers$"
'
if unshare -Urn true 2>/dev/null; then
    unshare -Urn sh -ec "$lab" sh "$work/lab.test"
elif [ "${GITHUB_ACTIONS:-}" = true ] && command -v setpriv >/dev/null; then
    # Hosted Ubuntu may restrict unprivileged user namespaces. Only set up
    # loopback as root, then run the binary under the original runner ID.
    sudo -n unshare --net sh -ec "$lab" sh "$work/lab.test" "$(id -u)" "$(id -g)"
else
    echo 'This test needs permission to create an isolated Linux user and network namespace.' >&2
    exit 1
fi
