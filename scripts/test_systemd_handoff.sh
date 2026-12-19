#!/bin/sh
# Use a transient user unit and loopback-only sockets. No system install,
# user account changes, external downloads or persistent service changes.
set -eu
work="$(mktemp -d /tmp/rdp-broker-handoff.XXXXXXXX)"
unit="rdp-broker-fixture-${work##*.}.service"
cleanup() {
  systemctl --user stop "$unit" >/dev/null 2>&1 || :
  rm -rf "$work"
}
trap cleanup EXIT
exe="$work/rdp-broker"
for version in v0.6.0 v0.6.1; do
  go build -trimpath -ldflags "-X github.com/bubbleofmoon/rdp-broker/internal/version.Version=$version" -o "$work/$version" ./cmd/rdp-broker
done
cp "$work/v0.6.0" "$exe"
umask 077
printf 'local-handoff-test-value\n' > "$work/psk"
state="$work/server-daemon.json"
systemd-run --user --quiet --collect --unit "$unit" -p Type=notify -p NotifyAccess=main \
  -p "RuntimeDirectory=${unit%.service}" -p RuntimeDirectoryMode=0700 \
  -p "WorkingDirectory=$work" -p "ExecReload=$exe -systemd-reload" -- \
  "$exe" -systemd -listen 127.0.0.1:0 -admin 127.0.0.1:0 -state-file "$state" -fallback= -psk-file "$work/psk"
main_pid() {
  systemctl --user show --property MainPID --value "$unit"
}
first="$(main_pid)"
[ "$first" = "$(jq .pid "$state")" ]
pin="$(jq -r .cert_pin "$state")"
# Make the next process fail to start, leaving the current server with
# its in-memory configuration. Test a subsequent successful retry.
mv "$work/psk" "$work/saved"
if systemctl --user reload "$unit" 2>/dev/null; then
  echo 'reload erroneously succeeded without credentials' >&2
  exit 1
fi
[ "$(main_pid)" = "$first" ]
[ "$(jq .pid "$state")" = "$first" ]
systemctl --user is-active --quiet "$unit"
mv "$work/saved" "$work/psk"
mv "$work/v0.6.1" "$exe"
systemctl --user reload "$unit"
second="$(main_pid)"
[ "$second" != "$first" ]
[ "$(jq .pid "$state")" = "$second" ]
[ "$(jq -r .cert_pin "$state")" = "$pin" ]
[ "/proc/$second/exe" -ef "$exe" ]
"/proc/$second/exe" version | grep -q '^rdp-broker v0.6.1 '
systemctl --user stop "$unit"
[ ! -e "$state" ]
printf 'systemd failure recovery and live version change passed\n'
