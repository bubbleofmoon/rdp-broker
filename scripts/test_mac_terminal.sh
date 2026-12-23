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
mkdir "$work/unpacked"
ditto -x -k bin/mac/rdp-broker-terminal-mac.zip "$work/unpacked"
package="$work/unpacked/RDP Broker Terminal"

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
    mkdir "$work/launch"
    bash "$package/install.sh" --install-dir "$work/launch/bin" --binary "$package/rdp-broker"
    python3 -I scripts/test_dashboard.py "$work/launch/bin/rdp-broker" "$work/launch"
fi

(
    cd internal/releaseverify/testdata/v0.6.2
    "$package/rdp-broker" -verify-release bubbleofmoon/rdp-broker v0.6.2
    if "$package/rdp-broker" -verify-release bubbleofmoon/rdp-broker v0.6.1; then
        echo "Wrong tag accepted" >&2
        exit 1
    fi
)
# Check an actual terminal installation only under private, temporary homes.
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
if command -v gh; then exit 1; fi
export TMPDIR="$work/"
for shell in zsh bash; do
    export HOME="$work/New $shell user" SHELL="/bin/$shell"
    mkdir "$HOME"
    profile=$HOME/.zshrc
    if [ "$shell" = bash ]; then profile=$HOME/.profile; fi
    echo '# personal settings' > "$profile"
    "$package/Install.command"
    "$package/Install.command"
    test "$(grep -c '# rdp-broker install' "$profile")" = 1
    program="$HOME/.local/bin/rdp-broker"
    test -x "$program"
    "$SHELL" -lic 'test "$(command -v rdp-broker)" = "$HOME/.local/bin/rdp-broker" && rdp-broker version' </dev/null |
        grep -F 'v0.7.1+mac.preview'
    "$program" -autostart=status | grep -i disabled
    personal="$HOME/.config/rdp-broker"
    mkdir -p "$personal/server" "$HOME/Library/Logs" "$HOME/Library/Caches/rdp-broker"
    printf "local fixture" > "$personal/client.link"
    printf "unrelated" > "$personal/my-notes"
    printf "unrelated" > "$personal/server/my-cert"
    touch "$personal/server/psk" "$personal/settings.json" "$personal/diagnostic-history.json"
    touch "$HOME/Library/Logs/rdp-broker-client.err.log" "$HOME/Library/Caches/rdp-broker/update-check.json"
    ln -s "$personal/my-notes" "$HOME/Library/Logs/rdp-broker-client.out.log"
    printf 'n\n' | "$program" uninstall
    test -x "$program"
    test -f "$personal/client.link"
    if [ "$shell" = bash ]; then
        /bin/bash "$package/install.sh" --uninstall
    else
        printf 'y\n' | "$program" uninstall
    fi
    test ! -f "$program"
    test ! -e "$personal/client.link"
    test ! -e "$personal/server/psk"
    test ! -e "$personal/diagnostic-history.json"
    test ! -e "$personal/settings.json"
    test ! -e "$HOME/Library/Caches/rdp-broker/update-check.json"
    test ! -e "$HOME/Library/Logs/rdp-broker-client.err.log"
    test -L "$HOME/Library/Logs/rdp-broker-client.out.log"
    grep -q unrelated "$personal/my-notes"
    grep -q unrelated "$personal/server/my-cert"
    grep -q '# personal settings' "$profile"
    if grep -q '# rdp-broker install' "$profile"; then exit 1; fi
done
echo "PASS Mac terminal archive, release verifier, repeat installs, login shells and uninstall"
