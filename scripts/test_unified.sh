#!/bin/sh
# Exercise the published entry point under a private HOME and a real PTY.
set -eu
work="$(mktemp -d /tmp/rdp-broker-ui.XXXXXXXX)"
trap 'rm -rf "$work"' EXIT
mkdir -m 0700 "$work/src" "$work/home" "$work/config" "$work/shim"
# The real build label and startup badges have to leave room for both
# endpoints. A three-letter dev build masked a clipped local port.
test_version=v0.0.0+dashboard.smoke
go build -trimpath -ldflags="-X github.com/bubbleofmoon/rdp-broker/internal/version.Version=$test_version" \
  -o "$work/src/rdp-broker" ./cmd/rdp-broker
export HOME="$work/home" XDG_CONFIG_HOME="$work/config" SHELL=/bin/bash
unset XDG_CACHE_HOME
export PATH="$work/shim:/usr/bin:/bin"
unset RDP_BROKER_LINK RDP_BROKER_ADMIN_TOKEN RDP_BROKER_PSK INVOCATION_ID
# Allow the installer to observe systemd while keeping the real user manager isolated.
printf '#!/bin/sh\n[ "$1" = "--user" ] || exit 1\nexit 0\n' > "$work/shim/systemctl"
chmod 0700 "$work/shim/systemctl"
printf '# keep me\n' > "$HOME/.bashrc"

# A truncated installer must not make changes before the closing brace.
if sed '/^log "Installed /,$d' contrib/install/install-client.sh | bash -s -- --install-dir "$work/bin" --binary "$work/src/rdp-broker" 2>/dev/null; then
  echo "truncated script exited successfully" >&2
  exit 1
fi
test ! -e "$work/bin"
for attempt in 1 2; do
  bash -s -- --install-dir "$work/bin" --binary "$work/src/rdp-broker" < contrib/install/install-client.sh
done
exe="$work/bin/rdp-broker"
test -x "$exe"
"$exe" version | grep -Fq "rdp-broker $test_version "
"$exe" client -help 2>&1 | grep -q -- '-link-file'
"$exe" server -help 2>&1 | grep -q -- '-print-link'
if "$exe" </dev/null > "$work/headless" 2>&1; then
  echo "unconfigured headless run started a listener" >&2
  exit 1
fi
test ! -e "$XDG_CONFIG_HOME/rdp-broker"
python3 -I scripts/test_dashboard.py "$exe" "$work"
mkdir -m 0700 -p "$HOME/.cache/rdp-broker"
printf '{}\n' > "$HOME/.cache/rdp-broker/update-check.json"
"$exe" uninstall --yes
test ! -e "$HOME/.cache/rdp-broker"
test ! -e "$exe"
test ! -e "$work/bin/.rdp-broker.install"
test ! -e "$XDG_CONFIG_HOME/rdp-broker"
test "$(cat "$HOME/.bashrc")" = '# keep me'
test -s "$work/external.psk"
sh contrib/install/install-client.sh --uninstall --install-dir "$work/bin"
# After a global installation has been removed by the privileged process,
# only the invoking user's settings and update cache should be removed.
mkdir -p "$HOME/.cache/rdp-broker" "$XDG_CONFIG_HOME/rdp-broker"
printf '{}' > "$HOME/.cache/rdp-broker/update-check.json"
printf keep > "$HOME/.cache/rdp-broker/sibling"
printf '{}' > "$XDG_CONFIG_HOME/rdp-broker/settings.json"
# The user-data pass must never inspect a different installation.
mkdir -p "$HOME/.rdp-broker" "$HOME/.local" "$work/unrelated"
printf "rdp-broker-v1" > "$work/unrelated/.rdp-broker.install"
ln -s "$work/unrelated" "$HOME/.rdp-broker/bin"
ln -s "$work/unrelated" "$HOME/.local/bin"
sh contrib/install/install-client.sh --uninstall-user-data
test -f "$work/unrelated/.rdp-broker.install"
test ! -e "$HOME/.cache/rdp-broker/update-check.json"
printf '{}' > "$HOME/.cache/rdp-broker/update-check.json"
bash contrib/install/install-client.sh --uninstall-user-data
test ! -e "$HOME/.cache/rdp-broker/update-check.json"
test "$(cat "$HOME/.cache/rdp-broker/sibling")" = keep
test ! -e "$XDG_CONFIG_HOME/rdp-broker"
test -s "$work/external.psk"
echo "Unified command, settings, end-to-end connection and removal passed"
