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
for arch in arm64 amd64; do
    CGO_ENABLED=0 GOOS=darwin GOARCH=$arch go build -trimpath -ldflags="-s -w" \
        -o "$work/rdp-broker-darwin-$arch" ./cmd/rdp-broker
done
lipo -create "$work"/rdp-broker-darwin-* -output "$package/rdp-broker"
lipo -verify_arch x86_64 arm64 "$package/rdp-broker"
chmod 755 "$package/rdp-broker"
cp contrib/install/install-client.sh "$package/install.sh"
cat > "$package/Install.command" <<'EOF'
#!/bin/bash
set -eu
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
# Never change a login job in this shell-only test.
mkdir "$work/tools"
printf '#!/bin/sh\nexit 0\n' > "$work/tools/launchctl"
chmod 700 "$work/tools/launchctl"
export PATH="$work/tools:$PATH"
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
    "$SHELL" -lic 'test "$(command -v rdp-broker)" = "$HOME/.local/bin/rdp-broker" && rdp-broker version' </dev/null
    "$program" -autostart=status | grep -i disabled
    printf 'n\n' | "$program" uninstall
    test -x "$program"
    printf 'y\n' | "$program" uninstall
    test ! -f "$program"
    grep -q '# personal settings' "$profile"
    if grep -q '# rdp-broker install' "$profile"; then exit 1; fi
done
echo "PASS Mac terminal archive, release verifier, repeat installs, login shells and uninstall"
