#!/bin/sh
# Exercise the published entry point under a private HOME and a real PTY.
set -eu
work="$(mktemp -d /tmp/rdp-broker-ui.XXXXXXXX)"
trap 'rm -rf "$work"' EXIT
mkdir -m 0700 "$work/src" "$work/home" "$work/config" "$work/shim"
go build -trimpath -o "$work/src/rdp-broker" ./cmd/rdp-broker
export HOME="$work/home" XDG_CONFIG_HOME="$work/config" SHELL=/bin/bash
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
"$exe" version | grep -q '^rdp-broker dev '
"$exe" client -help 2>&1 | grep -q -- '-link-file'
"$exe" server -help 2>&1 | grep -q -- '-print-link'
if "$exe" </dev/null > "$work/headless" 2>&1; then
  echo "unconfigured headless run started a listener" >&2
  exit 1
fi
test ! -e "$XDG_CONFIG_HOME/rdp-broker"
python3 -I scripts/test_dashboard.py "$exe" "$work"
"$exe" uninstall --yes
test ! -e "$exe"
test ! -e "$work/bin/.rdp-broker.install"
test ! -e "$XDG_CONFIG_HOME/rdp-broker"
test "$(cat "$HOME/.bashrc")" = '# keep me'
test -s "$work/external.psk"
sh contrib/install/install-client.sh --uninstall --install-dir "$work/bin"
echo "Unified command, settings, end-to-end connection and removal passed"
