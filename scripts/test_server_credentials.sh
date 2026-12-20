#!/bin/sh
# Exercise installer decisions against a local fixture, without root or system services.
set -eu
installer="${1:?install-server.sh path required}"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
# Import definitions only. Redirect the single fixed xrdp path into the fixture.
sed '/^# Begin installer entry point/,$d' "$installer" |
  sed "s@/etc/xrdp@$work/xrdp@g;s@/etc/systemd/system@$work/units@g" > "$work/helpers"
. "$work/helpers"
(
  printf '%s\n' 'reno cubic' > "$work/plain"
  printf '%s\n' 'reno bbr cubic' > "$work/with-bbr"
  BBR=1
  report_bbr_availability "$work/plain" "$work/plain" 2>&1 | grep -q tcp_bbr
  report_bbr_availability "$work/with-bbr" "$work/plain" 2>&1 | grep -q restricted
  report_bbr_availability "$work/no-proc" "$work/plain" 2>&1 | grep -q 'Cannot check'
  [ -z "$(report_bbr_availability "$work/with-bbr" "$work/with-bbr" 2>&1)" ]
  BBR=0
  [ -z "$(report_bbr_availability "$work/plain" "$work/plain" 2>&1)" ]
)
# Exercise the packaged defaults and the installer's per-host bind policy.
unit="$(dirname "$installer")/../services/rdp-broker-server.service"
for key in AmbientCapabilities CapabilityBoundingSet; do
  [ "$(grep "^$key=" "$unit")" = "$key=" ]
done
[ -z "$(bind_capability 1024 "$LISTEN" "$ADMIN_ADDR")" ]
[ -z "$(bind_capability 1024 :1024 '')" ]
[ -z "$(bind_capability 1024 '[::]:0' 127.0.0.1:00000)" ]
[ -z "$(bind_capability 0 :443 127.0.0.1:80)" ]
[ "$(bind_capability 1024 '[::]:00443' '')" = CAP_NET_BIND_SERVICE ]
[ "$(bind_capability 1024 :3389 '[::1]:80')" = CAP_NET_BIND_SERVICE ]
[ "$(bind_capability 4096 :3389 '')" = CAP_NET_BIND_SERVICE ]
for bad in : :65536 :https 443 :1234567890123456789012; do
  if (bind_capability 1024 :80 "$bad") 2>/dev/null; then
    echo "invalid listener port accepted: $bad" >&2; exit 1
  fi
done
(
  CREDENTIAL_PAIR="/etc/rdp-broker/xrdp-credentials/pair.manual"
  FALLBACK_VAL="$FALLBACK"
  BIND_CAPABILITY="$(bind_capability 1024 "$LISTEN" "$ADMIN_ADDR")"
  render_service_unit > "$work/default.service"
  # The packaged template uses the equivalent space-separated flag syntax.
  sed 's/ -fallback / -fallback=/' "$unit" > "$work/template.service"
  cmp "$work/template.service" "$work/default.service"
  grep -qx 'Type=notify' "$work/default.service"
  grep -qx 'RuntimeDirectoryMode=0700' "$work/default.service"
  grep -Fqx 'ExecReload=/usr/local/bin/rdp-broker -systemd-reload' "$work/default.service"
  for addr in :443 :8443; do
    LISTEN="$addr"
    BIND_CAPABILITY="$(bind_capability 1024 "$LISTEN" "$ADMIN_ADDR")"
    render_service_unit > "$work/custom.service"
    expected=""
    if [ "$addr" = :443 ]; then expected=CAP_NET_BIND_SERVICE; fi
    for key in AmbientCapabilities CapabilityBoundingSet; do
      [ "$(grep "^$key=" "$work/custom.service")" = "$key=$expected" ]
    done
    grep -qx 'NoNewPrivileges=true' "$work/custom.service"
    grep -qx 'UMask=0077' "$work/custom.service"
  done
  NO_DECOY=1
  FALLBACK_VAL=""
  PUBLIC_HOST=example.org
  ADMIN_ADDR=""
  BBR=1
  STREAM_IDLE=2h
  render_service_unit > "$work/minimal.service"
  grep -q '^  -bbr ' "$work/minimal.service"
  grep -q '^  -stream-idle 2h ' "$work/minimal.service"
  grep -q '^  -public-host example.org ' "$work/minimal.service"
  if grep -Eq 'LoadCredential|xrdp| -admin | -state-file ' "$work/minimal.service"; then
    echo "disabled services leaked into the generated unit" >&2; exit 1
  fi
)
# Exercise the settings editor's failure path without using a real unit.
(
  mkdir "$work/units"
  cp "$work/default.service" "$SERVICE_PATH"
  check_safe_root_dir() { :; }
  check_service_identity() { :; }
  systemctl() { :; }
  PORT_FLOOR=1024
  # An existing unit can advertise its host automatically. Exercise a
  # network-only edit with a non-default bind address and port.
  sed 's/  -listen :3389 /  -listen 127.0.0.1:8443 /' "$work/default.service" > "$SERVICE_PATH"
  LISTEN=:8443
  BBR=1
  STREAM_IDLE=2h
  PUBLIC_HOST=""
  reconfigure_service
  grep -Fq ' -listen 127.0.0.1:8443 ' "$SERVICE_PATH"
  grep -q '^  -bbr ' "$SERVICE_PATH"
  if grep -q ' -public-host' "$SERVICE_PATH"; then exit 1; fi
  # A trailing boolean flag has no continuation token. Toggling it must
  # keep ExecReload independent of ExecStart.
  awk '$1=="-state-file" {print $0 " \\"; print "  -bbr"; next} {print}' "$work/default.service" > "$SERVICE_PATH"
  BBR=0
  reconfigure_service
  grep -Fxq '  -bbr=false' "$SERVICE_PATH"
  BBR=1
  reconfigure_service
  grep -Fxq '  -bbr' "$SERVICE_PATH"
  [ "$(grep -c '^  -bbr' "$SERVICE_PATH")" = 1 ]
  cp "$work/default.service" "$SERVICE_PATH"
  LISTEN=:443
  PUBLIC_HOST=example.net
  STREAM_IDLE=2h
  BBR=1
  reconfigure_service
  reconfigure_service
  [ "$(grep -c '^  -bbr ' "$SERVICE_PATH")" = 1 ]
  [ "$(grep -c '^  -stream-idle 2h ' "$SERVICE_PATH")" = 1 ]
  BBR=0
  STREAM_IDLE=0
  reconfigure_service
  grep -q '^  -stream-idle 0 ' "$SERVICE_PATH"
  if grep -q '^  -bbr ' "$SERVICE_PATH"; then exit 1; fi
  grep -Fq ' -public-host example.net ' "$SERVICE_PATH"
  PUBLIC_HOST=""
  reconfigure_service
  grep -Fq ' -public-host example.net ' "$SERVICE_PATH"
  PUBLIC_HOST=example.net
  grep -Fq ' -listen :443 ' "$SERVICE_PATH"
  grep -qx 'AmbientCapabilities=CAP_NET_BIND_SERVICE' "$SERVICE_PATH"
  grep -Fq 'LoadCredential=xrdp-key:' "$SERVICE_PATH"
  cp "$SERVICE_PATH" "$work/before-failure.service"
  LISTEN=:10443
  if (
    systemctl() {
      if [ "$1" = restart ] && [ ! -e "$work/failed" ]; then
        touch "$work/failed"
        return 1
      fi
      return 0
    }
    reconfigure_service
  ) 2>/dev/null; then
    echo 'reconfigure unexpectedly succeeded after a failed start' >&2
    exit 1
  fi
  cmp "$SERVICE_PATH" "$work/before-failure.service"
)
SERVICE_PATH="$work/service"
CONF_DIR="$work/conf"
mkdir "$work/xrdp" "$CONF_DIR"
touch "$work/xrdp/key.pem" "$SERVICE_PATH"
check_safe_root_dir() { :; }
systemctl() { printf '%s\n' "$*" >> "$work/events"; }
groupadd() { :; }
usermod() { printf '%s\n' "$*" >> "$work/events"; }
id() {
  case "$1:$2" in
    -u:rdp-broker) printf '991\n' ;;
    -Gn:rdp-broker) printf 'rdp-broker ssl-cert\n' ;;
    -u:rdp-broker-svc) printf '1007\n' ;;
    -Gn:rdp-broker-svc) printf 'rdp-broker\n' ;;
    *) return 1 ;;
  esac
}
getent() {
  case "$1:$2" in
    passwd:rdp-broker) printf 'rdp-broker:x:991:991::/nonexistent:/usr/sbin/nologin\n' ;;
    passwd:rdp-broker-svc) printf 'rdp-broker-svc:x:1007:991::/nonexistent:/usr/sbin/nologin\n' ;;
    *) return 1 ;;
  esac
}
ls() { printf '%s\n' '-rw-r-----+ fixture'; }
getfacl() { printf '%s\n' 'user:991:r--' 'user:992:r--'; }
setfacl() { printf '%s\n' "$*" >> "$work/events"; }
retire_legacy_account
grep -qx 'stop rdp-broker-server.service' "$work/events"
grep -q -- '--lock --expiredate 1 .*--gid rdp-broker-retired --groups  rdp-broker' "$work/events"
grep -Fqx -- "-n -x u:991 -- $work/xrdp/key.pem" "$work/events"
if grep -q 'u:992' "$work/events"; then exit 1; fi
if (setfacl() { return 1; }; retire_legacy_account) 2>/dev/null; then
  echo 'installer continued after a failed legacy ACL revocation' >&2; exit 1
fi
# Existing account adoption requires a matching root-owned marker.
if (check_service_identity) 2>/dev/null; then exit 1; fi
printf '1007\n' > "$CONF_DIR/service.uid"
stat() { printf '0:600\n'; }
check_service_identity
printf '1008\n' > "$CONF_DIR/service.uid"
if (check_service_identity) 2>/dev/null; then exit 1; fi

# Publish two generations. A successful update keeps the selected pair and
# removes the previous pair. An interrupted attempt is cleared on retry.
CREDENTIAL_ROOT="$CONF_DIR/xrdp-credentials"
XRDP_CERT_SOURCE="$work/cert"
XRDP_KEY_SOURCE="$work/key"
printf 'fixture-certificate\n' > "$XRDP_CERT_SOURCE"
printf 'fixture-key\n' > "$XRDP_KEY_SOURCE"
BIN_PATH=true
stat() { printf '0:700\n'; }
stage_xrdp_credentials
first_pair="$CREDENTIAL_PAIR"
if (BIN_PATH=false; stage_xrdp_credentials) 2>/dev/null; then exit 1; fi
[ -f "$first_pair/key.pem" ]
stage_xrdp_credentials
cleanup_xrdp_credentials
[ ! -e "$first_pair" ] && cmp "$XRDP_KEY_SOURCE" "$CREDENTIAL_PAIR/key.pem"
CREDENTIAL_PAIR=""
cleanup_xrdp_credentials
[ ! -e "$CREDENTIAL_ROOT" ]
