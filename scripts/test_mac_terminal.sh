#!/bin/bash
# Builds a portable development archive. Only the release workflow may stamp
# and distribute the network installer.
set -euo pipefail
cd "$(dirname "$0")/.."
test "$(uname -s)" = Darwin
test ! -e "$HOME/Library/LaunchAgents/com.bubbleofmoon.rdp-broker-client.plist"
test ! -e /usr/local/bin/.rdp-broker.install
python3 -I scripts/test_mac_install.py -v

umask 077
work="$(mktemp -d)"
work="$(cd "$work" && pwd -P)"
trap 'rm -rf "$work"' EXIT
package="$work/RDP Broker Terminal"
mkdir -p "$package" bin/mac
version_pkg=github.com/bubbleofmoon/rdp-broker/internal/version
# "dev" is always eligible for an update, including a downgrade to the
# last pre-verifier release. Keep preview metadata on this branch's base.
revision="$(git rev-parse --short=12 HEAD)"
build_date="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
flags="-s -w -X $version_pkg.Version=v0.7.1+mac.preview -X $version_pkg.Commit=$revision -X $version_pkg.BuildDate=$build_date"
for arch in arm64 amd64; do
    CGO_ENABLED=0 GOOS=darwin GOARCH=$arch go build -trimpath -ldflags="$flags" \
        -o "$work/rdp-broker-darwin-$arch" ./cmd/rdp-broker
done
lipo -create "$work"/rdp-broker-darwin-* -output "$package/rdp-broker"
lipo "$package/rdp-broker" -verify_arch x86_64 arm64
chmod 755 "$package/rdp-broker"
cp contrib/install/install-client.sh "$package/install.sh"
cat > "$package/Install.command" <<'EOF'
#!/bin/bash
set -eu
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
cd "$(dirname "$0")"
echo "RDP Broker Terminal • Development build"
shasum -a 256 -c SHA256SUMS.txt
exec /bin/bash ./install.sh --binary "$PWD/rdp-broker"
EOF
chmod 755 "$package/Install.command"
(cd "$package" && shasum -a 256 rdp-broker install.sh > SHA256SUMS.txt)
ditto -c -k --keepParent "$package" bin/mac/rdp-broker-terminal-mac.zip
if [[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted ]]; then
    archive="$work/archive"
    mkdir "$archive"
    arch=arm64
    if [ "$(uname -m)" = x86_64 ]; then arch=amd64; fi
    for asset in install.sh SHA256SUMS.txt SHA256SUMS.txt.sigstore.json "rdp-broker-darwin-$arch"; do
        curl --proto '=https' --proto-redir '=https' --max-filesize 134217728 --max-time 100 --retry 3 -fsSL \
            "https://github.com/bubbleofmoon/rdp-broker/releases/download/v0.7.1/$asset" -o "$archive/$asset"
    done
    python3 -I scripts/test_mac_install.py --archived "$work" "$archive"
    RDP_BROKER_MAC_RELEASE_FIXTURE="$archive" go test -count=1 -v -run '^TestMacAuthenticatedUpgrade$' ./internal/updater
fi
bash scripts/check_mac_terminal.sh
