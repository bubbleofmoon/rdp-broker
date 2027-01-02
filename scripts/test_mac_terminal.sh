#!/bin/bash
# Build and exercise the terminal command in disposable homes.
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
version_pkg=github.com/bubbleofmoon/rdp-broker/internal/version
revision="$(git rev-parse --short=12 HEAD)"
build_date="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
version="v0.0.0+terminal.$revision"
flags="-s -w -X $version_pkg.Version=$version -X $version_pkg.Commit=$revision -X $version_pkg.BuildDate=$build_date"
pids=()
arches=(arm64 amd64)
for arch in "${arches[@]}"; do
    (CGO_ENABLED=0 GOOS=darwin GOARCH="$arch" go build -trimpath -ldflags="$flags" \
        -o "$work/rdp-broker-darwin-$arch" ./cmd/rdp-broker) &
    pids+=("$!")
done
build_rc=0
for i in "${!pids[@]}"; do
    if ! wait "${pids[$i]}"; then
        echo "darwin/${arches[$i]} build failed" >&2
        build_rc=1
    fi
done
if [ "$build_rc" -ne 0 ]; then exit "$build_rc"; fi
lipo "$work/rdp-broker-darwin-amd64" -verify_arch x86_64
lipo "$work/rdp-broker-darwin-arm64" -verify_arch arm64
arch=arm64
if [ "$(uname -m)" = x86_64 ]; then arch=amd64; fi
binary="$work/rdp-broker-darwin-$arch"
installer="$PWD/contrib/install/install-client.sh"
if [[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted ]]; then
    archive="$work/archive"
    mkdir "$archive"
    cache_dir="${RDP_BROKER_MAC_ARCHIVE_CACHE_DIR:-}"
    if [ -n "$cache_dir" ]; then
        mkdir -p "$cache_dir"
    fi
    fetch_mac_asset() {
        local asset="$1" digest="$2"
        local dest="$archive/$asset"
        if [ -n "$cache_dir" ]; then
            local cached="$cache_dir/$asset"
            if [ -f "$cached" ] && [ ! -L "$cached" ]; then
                local csize
                csize="$(wc -c < "$cached" | tr -d '[:space:]')"
                if [ "$csize" -gt 0 ] && [ "$csize" -le 134217728 ] && cp -- "$cached" "$dest"; then
                    if echo "$digest  $dest" | shasum -a 256 -c - >/dev/null 2>&1; then
                        return 0
                    fi
                    echo "Warning: ignoring corrupt cached $asset" >&2
                    rm -f -- "$dest"
                fi
            fi
        fi
        curl -q --proto '=https' --proto-redir '=https' --max-filesize 134217728 --max-time 100 --retry 3 -fsSL \
            "https://github.com/bubbleofmoon/rdp-broker/releases/download/v0.7.1/$asset" -o "$dest"
        echo "$digest  $dest" | shasum -a 256 -c -
        if [ -n "$cache_dir" ]; then
            if [ -d "$cache_dir/$asset" ] && [ ! -L "$cache_dir/$asset" ]; then
                echo "Error: cache target is a directory: $cache_dir/$asset" >&2
                return 1
            fi
            local tmp_asset
            tmp_asset="$(mktemp "$cache_dir/.mac.tmp.XXXXXXXX")"
            cp -- "$dest" "$tmp_asset"
            rm -f -- "$cache_dir/$asset"
            mv -fh "$tmp_asset" "$cache_dir/$asset"
        fi
    }
    fetch_mac_asset install.sh c2c77ac175ac78b0f0a2f534810a65aa80c9be194894724041faa9a5720faec6
    fetch_mac_asset SHA256SUMS.txt c2287b60fcb503719e12c581aee6981f8656b785ef4a9c1bbfecb6355f1ac9fa
    fetch_mac_asset SHA256SUMS.txt.sigstore.json baac5032c18deefc8e6f611e71530484bc3fa444f6689c41e016a4e29b3a92e0
    if [ "$arch" = arm64 ]; then
        fetch_mac_asset rdp-broker-darwin-arm64 fd09bbd6cc36f8a720ef59b784303561845d88e183994a6dd14bc9474c43c2cc
    else
        fetch_mac_asset rdp-broker-darwin-amd64 535c3382f0f09a005ff363706d072741da3e493bc37c189925396f04422d39b5
    fi
    python3 -I scripts/test_mac_install.py --archived "$work" "$archive"
    RDP_BROKER_MAC_RELEASE_FIXTURE="$archive" go test -count=1 -v -run '^TestMacAuthenticatedUpgrade$' ./internal/updater
    mkdir "$work/launch"
    bash "$installer" --install-dir "$work/launch/bin" --binary "$binary"
    python3 -I scripts/test_dashboard.py "$work/launch/bin/rdp-broker" "$work/launch"
fi

(
    cd internal/releaseverify/testdata/v0.6.2
    "$binary" -verify-release bubbleofmoon/rdp-broker v0.6.2
    if "$binary" -verify-release bubbleofmoon/rdp-broker v0.6.1; then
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
    /bin/bash "$installer" --binary "$binary"
    /bin/bash "$installer" --binary "$binary"
    test "$(grep -c '# rdp-broker install' "$profile")" = 1
    program="$HOME/.local/bin/rdp-broker"
    test -x "$program"
    "$SHELL" -lic 'test "$(command -v rdp-broker)" = "$HOME/.local/bin/rdp-broker" && rdp-broker version' </dev/null |
        grep -F "rdp-broker $version "
    "$program" -autostart=status | grep -i disabled
    personal="$HOME/.config/rdp-broker"
    mkdir -p "$personal/server" "$HOME/Library/Logs" "$HOME/Library/Caches/rdp-broker"
    printf "local fixture" > "$personal/client.link"
    printf "unrelated" > "$personal/my-notes"
    printf "unrelated" > "$personal/server/my-cert"
    touch "$personal/servers.json" "$personal/server/psk" "$personal/settings.json" "$personal/diagnostic-history.json"
    touch "$personal/server/replay.log.traffic.json" "$personal/server/replay.log.traffic.json.lock"
    touch "$HOME/Library/Logs/rdp-broker-client.err.log" "$HOME/Library/Caches/rdp-broker/update-check.json"
    ln -s "$personal/my-notes" "$HOME/Library/Logs/rdp-broker-client.out.log"
    printf 'n\n' | "$program" uninstall
    test -x "$program"
    test -f "$personal/client.link"
    if [ "$shell" = bash ]; then
        /bin/bash "$installer" --uninstall
    else
        printf 'y\n' | "$program" uninstall
    fi
    test ! -f "$program"
    test ! -e "$personal/client.link"
    test ! -e "$personal/servers.json"
    test ! -e "$personal/server/psk"
    test ! -e "$personal/server/replay.log.traffic.json"
    test ! -e "$personal/server/replay.log.traffic.json.lock"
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
echo "PASS Mac terminal installation, release verifier, repeat installs, login shells and uninstall"
