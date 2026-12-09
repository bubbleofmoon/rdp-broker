#!/bin/sh
set -eu

REPO="bubbleofmoon/rdp-broker"
VERSION="latest"
LISTEN=":3389"
PUBLIC_HOST=""
PSK_ARG=""
PSK_ARG_SET=0
PSK_FILE_SRC=""
NO_DECOY=0
FALLBACK="127.0.0.1:33890"
ADMIN_ADDR="127.0.0.1:9090"
LOCAL_BIN=""
UNINSTALL=0
PURGE=0
TMP_DIR=""
TMP_PSK=""

BIN_PATH="/usr/local/bin/rdp-broker-server"
SERVICE_PATH="/etc/systemd/system/rdp-broker-server.service"
CONF_DIR="/etc/rdp-broker"
STATE_DIR="/var/lib/rdp-broker"
PSK_DEST="$CONF_DIR/psk"
REPLAY_PATH="$STATE_DIR/rdp-broker-replay.log"
STATE_FILE="$STATE_DIR/server-daemon.json"

usage() {
  cat <<'EOF'
Install or uninstall rdp-broker-server on Linux (systemd).

Usage:
  install-server.sh [options]

Options:
  --version <tag>       Release tag to install (default: latest)
  --listen <addr>       Control channel listen address (default: :3389)
  --public-host <host>  Public host[:port] advertised in connection links
  --psk <value>         Pre-shared key (discouraged in argv; prefer --psk-file or RDP_BROKER_PSK; auto-generated if omitted)
  --psk-file <path>     Copy pre-shared key from existing file
  --no-decoy            Skip xrdp decoy setup (uses -fallback "")
  --fallback <addr>     Decoy xrdp endpoint (default: 127.0.0.1:33890)
  --admin <addr>        Loopback Admin API listen address (default: 127.0.0.1:9090)
  --binary <path>       Install from a local rdp-broker-server binary instead of downloading
  --repo <owner/name>   GitHub repository (default: bubbleofmoon/rdp-broker)
  --uninstall           Stop/disable service and remove binary
  --purge               With --uninstall, also remove /etc/rdp-broker and /var/lib/rdp-broker
  -h, --help            Show this help message
EOF
}

log() {
  printf '[install-server] %s\n' "$*"
}

die() {
  printf '[install-server] ERROR: %s\n' "$*" >&2
  exit 1
}

need_root() {
  if [ "$(id -u)" -ne 0 ]; then
    die "please run as root (for example: sudo sh $0 ...)"
  fi
}

has_cmd() {
  command -v "$1" >/dev/null 2>&1
}

check_https_download_url() {
  url="$1"
  cleaned="$(printf '%s' "$url" | tr -d '[:cntrl:]')"
  [ "$cleaned" = "$url" ] || die "URL contains invalid control characters"
  case "$url" in
    https://*) ;;
    *) die "refusing non-HTTPS download URL: $url" ;;
  esac
  rest="${url#https://}"
  authority="${rest%%[/?#]*}"
  case "$authority" in
    ''|*@*) die "refusing unsafe URL authority: $url" ;;
  esac
  case "$authority" in
    *:443) host="${authority%:443}" ;;
    *:*)   die "refusing URL with non-443 port: $url" ;;
    *)     host="$authority" ;;
  esac
  host_lower="$(printf '%s' "$host" | LC_ALL=C tr '[:upper:]' '[:lower:]')"
  case "$host_lower" in
    github.com|api.github.com|objects.githubusercontent.com|release-assets.githubusercontent.com|github-releases.githubusercontent.com)
      ;;
    *)
      die "refusing unexpected download host: $url" ;;
  esac
}

validate_repo() {
  repo="$1"
  cleaned="$(printf '%s' "$repo" | tr -d '[:cntrl:]')"
  [ "$cleaned" = "$repo" ] || die "--repo contains invalid control characters"
  printf '%s\n' "$repo" | LC_ALL=C grep -Eq '^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$' || \
    die "--repo must match owner/name (got: $repo)"
  owner="${repo%%/*}"
  name="${repo#*/}"
  if [ "$owner" = "." ] || [ "$owner" = ".." ] || [ "$name" = "." ] || [ "$name" = ".." ]; then
    die "--repo must not use '.' or '..' path segments (got: $repo)"
  fi
}

validate_tag() {
  label="$1"
  val="$2"
  cleaned="$(printf '%s' "$val" | tr -d '[:cntrl:]')"
  [ "$cleaned" = "$val" ] || die "$label contains invalid control characters"
  printf '%s\n' "$val" | LC_ALL=C grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+$' || \
    die "$label must match v<major>.<minor>.<patch> (got: $val)"
}

normalize_url_path() {
  LC_ALL=C awk -v path="$1" '
    BEGIN {
      if (path == "") { print "/"; exit }
      trailing = (substr(path, length(path), 1) == "/") ? 1 : 0
      n = split(path, parts, "/")
      depth = 0
      for (i = 1; i <= n; i++) {
        seg = parts[i]
        if (seg == "" || seg == ".") {
          if (i == n && seg == ".") trailing = 1
          continue
        }
        if (seg == "..") {
          if (depth > 0) depth--
          if (i == n) trailing = 1
          continue
        }
        depth++
        stack[depth] = seg
      }
      out = ""
      for (i = 1; i <= depth; i++) {
        out = out "/" stack[i]
      }
      if (out == "") {
        out = "/"
      } else if (trailing) {
        out = out "/"
      }
      print out
    }
  '
}

resolve_redirect_url() {
  base_url="$1"
  loc="$2"
  rest="${base_url#https://}"
  authority="${rest%%[/?#]*}"
  origin="https://${authority}"

  case "$loc" in
    //*)
      printf 'https:%s' "$loc"
      return 0
      ;;
    /*)
      raw_target="${origin}${loc}"
      ;;
    \?*)
      base_no_qf="${base_url%%[?#]*}"
      printf '%s%s' "$base_no_qf" "$loc"
      return 0
      ;;
    \#*)
      base_no_f="${base_url%%#*}"
      printf '%s%s' "$base_no_f" "$loc"
      return 0
      ;;
    *)
      first_seg="${loc%%[/?#]*}"
      case "$first_seg" in
        *:*)
          printf '%s' "$loc"
          return 0
          ;;
      esac
      base_no_qf="${base_url%%[?#]*}"
      base_path="${base_no_qf#"$origin"}"
      case "$base_path" in
        */*) base_dir="${base_path%/*}/" ;;
        *)   base_dir="/" ;;
      esac
      raw_target="${origin}${base_dir}${loc}"
      ;;
  esac

  target_no_qf="${raw_target%%[?#]*}"
  target_suffix="${raw_target#"$target_no_qf"}"
  target_path="${target_no_qf#"$origin"}"
  norm_path="$(normalize_url_path "$target_path")"
  printf '%s%s%s' "$origin" "$norm_path" "$target_suffix"
}

parse_http_status() {
  LC_ALL=C awk '
    {
      sub(/\r$/, "")
      sub(/^[[:space:]]+/, "")
    }
    /^HTTP\/[0-9]+(\.[0-9]+)?[[:space:]]+[0-9][0-9][0-9]([[:space:]]|$)/ {
      status = $2
    }
    END { print status }
  ' "$1"
}

parse_http_location() {
  LC_ALL=C awk '
    {
      sub(/\r$/, "")
      sub(/^[[:space:]]+/, "")
    }
    /^HTTP\/[0-9]+(\.[0-9]+)?[[:space:]]+[0-9][0-9][0-9]([[:space:]]|$)/ {
      loc = ""
      next
    }
    /^[Ll][Oo][Cc][Aa][Tt][Ii][Oo][Nn]:/ {
      val = $0
      sub(/^[Ll][Oo][Cc][Aa][Tt][Ii][Oo][Nn]:[[:space:]]*/, "", val)
      sub(/[[:space:]]+$/, "", val)
      loc = val
    }
    END { print loc }
  ' "$1"
}

run_http_hop() {
  method="$1"
  url="$2"
  dest="$3"
  hdr_file="$4"
  HOP_RC=0
  if has_cmd curl; then
    if [ "$method" = "HEAD" ]; then
      curl -q --proto =https -fsSI --retry 3 --connect-timeout 15 -D "$hdr_file" -o /dev/null "$url" || HOP_RC=$?
    else
      curl -q --proto =https -fsS --retry 3 --connect-timeout 15 -D "$hdr_file" -o "$dest" "$url" || HOP_RC=$?
    fi
    if [ "$HOP_RC" -ne 0 ]; then
      status="$(parse_http_status "$hdr_file")"
      rm -f "$hdr_file"
      die "HTTP request failed for $url (curl exit $HOP_RC${status:+, HTTP $status})"
    fi
  elif has_cmd wget; then
    if ! wget --help 2>&1 | grep -q -- '--https-only'; then
      rm -f "$hdr_file"
      die "wget does not support --https-only; install curl or GNU wget"
    fi
    if [ "$method" = "HEAD" ]; then
      wget -q --https-only --max-redirect=0 --server-response --spider "$url" 2>"$hdr_file" || HOP_RC=$?
    else
      wget -q --https-only --max-redirect=0 --server-response -O "$dest" "$url" 2>"$hdr_file" || HOP_RC=$?
    fi
  else
    rm -f "$hdr_file"
    die "neither curl nor wget is installed"
  fi
}

fetch_url() {
  cur_url="$1"
  dest="$2"
  max_hops=10
  hop=0
  while :; do
    check_https_download_url "$cur_url"
    hdr_file="$(mktemp "${TMP_DIR:-${TMPDIR:-/tmp}}/rdp-broker-hdr.XXXXXX")"
    run_http_hop "GET" "$cur_url" "$dest" "$hdr_file"
    status="$(parse_http_status "$hdr_file")"
    loc="$(parse_http_location "$hdr_file")"
    rm -f "$hdr_file"

    case "$status" in
      2[0-9][0-9])
        if [ "$HOP_RC" -ne 0 ]; then
          rm -f "$dest"
          die "download failed for $cur_url (HTTP $status, exit $HOP_RC)"
        fi
        return 0
        ;;
      301|302|303|307|308)
        rm -f "$dest"
        [ -n "$loc" ] || die "HTTP $status redirect missing Location header for $cur_url"
        if [ "$hop" -ge "$max_hops" ]; then
          die "too many redirects (max $max_hops) while fetching $cur_url"
        fi
        cur_url="$(resolve_redirect_url "$cur_url" "$loc")"
        hop=$((hop + 1))
        ;;
      *)
        rm -f "$dest"
        die "unexpected HTTP response for $cur_url (status: ${status:-none}, exit $HOP_RC)"
        ;;
    esac
  done
}

resolve_latest_tag() {
  cur_url="https://github.com/$REPO/releases/latest"
  expected_prefix="https://github.com/$REPO/releases/tag/"
  max_hops=10
  hop=0
  while :; do
    check_https_download_url "$cur_url"
    hdr_file="$(mktemp "${TMP_DIR:-${TMPDIR:-/tmp}}/rdp-broker-hdr.XXXXXX")"
    run_http_hop "HEAD" "$cur_url" "" "$hdr_file"
    status="$(parse_http_status "$hdr_file")"
    loc="$(parse_http_location "$hdr_file")"
    rm -f "$hdr_file"

    case "$status" in
      301|302|303|307|308)
        [ -n "$loc" ] || die "HTTP $status redirect missing Location header for $cur_url"
        next_url="$(resolve_redirect_url "$cur_url" "$loc")"
        check_https_download_url "$next_url"
        case "$next_url" in
          "$expected_prefix"*)
            tag="${next_url#"$expected_prefix"}"
            validate_tag "resolved release tag" "$tag"
            printf '%s' "$tag"
            return 0
            ;;
        esac
        if [ "$hop" -ge "$max_hops" ]; then
          die "too many redirects (max $max_hops) resolving latest release from $cur_url"
        fi
        cur_url="$next_url"
        hop=$((hop + 1))
        ;;
      *)
        die "unexpected HTTP response resolving latest release (url: $cur_url, status: ${status:-none}, exit $HOP_RC)"
        ;;
    esac
  done
}

sha256_file() {
  file="$1"
  if has_cmd sha256sum; then
    sha256sum "$file" | awk '{print $1}'
  elif has_cmd shasum; then
    shasum -a 256 "$file" | awk '{print $1}'
  else
    die "neither sha256sum nor shasum is installed"
  fi
}

verify_checksum() {
  sums_file="$1"
  asset_name="$2"
  target_file="$3"
  expected="$(awk -v name="$asset_name" '{
    f=$2; sub(/^\.\//, "", f);
    if (f == name) { print tolower($1); exit }
  }' "$sums_file")"
  if [ -z "$expected" ]; then
    die "checksum entry for $asset_name not found in SHA256SUMS.txt"
  fi
  actual="$(sha256_file "$target_file" | tr '[:upper:]' '[:lower:]')"
  if [ "$actual" != "$expected" ]; then
    die "SHA-256 mismatch for $asset_name (got $actual, want $expected)"
  fi
}

detect_arch() {
  os="$(uname -s)"
  if [ "$os" != "Linux" ]; then
    die "install-server.sh only supports Linux (detected: $os)"
  fi
  arch="$(uname -m)"
  case "$arch" in
    x86_64|amd64) printf 'amd64' ;;
    aarch64|arm64) printf 'arm64' ;;
    *) die "unsupported Linux architecture: $arch (supported: amd64, arm64)" ;;
  esac
}

configure_xrdp_ini() {
  ini="/etc/xrdp/xrdp.ini"
  [ -f "$ini" ] || die "$ini not found after installing xrdp"
  tmp_ini="${ini}.rdp-broker.tmp"
  awk '
    BEGIN { in_globals=0; found_globals=0; set_port=0; set_sec=0 }
    { sub(/\r$/, "") }
    /^[[:space:]]*\[/ {
      if (in_globals) {
        if (!set_port) print "port=tcp://127.0.0.1:33890"
        if (!set_sec)  print "security_layer=tls"
      }
      if ($0 ~ /^[[:space:]]*\[Globals\][[:space:]]*$/) {
        in_globals = 1
        found_globals = 1
      } else {
        in_globals = 0
      }
      print
      next
    }
    in_globals && /^[[:space:]]*port[[:space:]]*=/ {
      if (!set_port) { print "port=tcp://127.0.0.1:33890"; set_port=1 }
      next
    }
    in_globals && /^[[:space:]]*security_layer[[:space:]]*=/ {
      if (!set_sec) { print "security_layer=tls"; set_sec=1 }
      next
    }
    { print }
    END {
      if (!found_globals) {
        exit 2
      }
      if (in_globals) {
        if (!set_port) print "port=tcp://127.0.0.1:33890"
        if (!set_sec)  print "security_layer=tls"
      }
    }
  ' "$ini" > "$tmp_ini" || {
    rm -f "$tmp_ini"
    die "failed to update [Globals] section in $ini"
  }
  mv "$tmp_ini" "$ini"
}

setup_xrdp_decoy() {
  if has_cmd apt-get; then
    if ! dpkg -s xrdp >/dev/null 2>&1; then
      log "Installing xrdp for decoy parity..."
      DEBIAN_FRONTEND=noninteractive apt-get update -qq
      DEBIAN_FRONTEND=noninteractive apt-get install -y -qq xrdp
    fi
    configure_xrdp_ini
    if getent group ssl-cert >/dev/null 2>&1; then
      usermod -a -G ssl-cert xrdp
    fi
    cat > /etc/xrdp/openssl.cnf <<'EOF'
openssl_conf = openssl_init

[openssl_init]
ssl_conf = ssl_sect

[ssl_sect]
system_default = system_default_sect

[system_default_sect]
Ciphersuites = TLS_AES_128_GCM_SHA256
EOF
    mkdir -p /etc/systemd/system/xrdp.service.d
    cat > /etc/systemd/system/xrdp.service.d/openssl.conf <<'EOF'
[Service]
Environment=OPENSSL_CONF=/etc/xrdp/openssl.cnf
EOF
    systemctl daemon-reload
    systemctl enable xrdp >/dev/null 2>&1 || true
    systemctl restart xrdp
  else
    if [ ! -r /etc/xrdp/cert.pem ] || [ ! -r /etc/xrdp/key.pem ]; then
      die "xrdp certs (/etc/xrdp/cert.pem, /etc/xrdp/key.pem) not found on non-apt host; configure xrdp on $FALLBACK first or re-run with --no-decoy"
    fi
    log "Using existing xrdp certificates under /etc/xrdp/"
  fi
}

generate_psk() {
  if has_cmd openssl; then
    openssl rand -base64 32 | tr -d '\r\n'
  else
    head -c 32 /dev/urandom | base64 | tr -d '\r\n'
  fi
}

require_non_whitespace_psk() {
  label="$1"
  val="$2"
  trimmed="$(printf '%s' "$val" | tr -d '[:space:]')"
  [ -n "$trimmed" ] || die "$label must not be empty or whitespace-only"
}

validate_unit_arg() {
  label="$1"
  val="$2"
  allow_empty="${3:-0}"
  if [ -z "$val" ]; then
    [ "$allow_empty" -eq 1 ] && return 0
    die "$label must not be empty"
  fi
  case "$val" in
    -*)
      die "$label must not start with '-' (got: $val)" ;;
    *[[:space:]]*)
      die "$label must not contain whitespace or newlines" ;;
    *\\*|*\"*|*\'*)
      die "$label must not contain quotes or backslashes" ;;
    *%*|*\$*)
      die "$label must not contain '%' or '$'" ;;
  esac
  cleaned="$(printf '%s' "$val" | tr -d '[:cntrl:]')"
  [ "$cleaned" = "$val" ] || die "$label contains invalid control characters"
}

write_psk_atomically() {
  src_file="$1"
  val="$2"
  [ ! -L "$PSK_DEST" ] || die "refusing to write PSK through symlink: $PSK_DEST"
  if [ -e "$PSK_DEST" ] && [ ! -f "$PSK_DEST" ]; then
    die "PSK destination is not a regular file: $PSK_DEST"
  fi
  TMP_PSK="$(umask 077 && mktemp "$CONF_DIR/.psk.tmp.XXXXXX")"
  chown root:rdp-broker "$TMP_PSK"
  chmod 0640 "$TMP_PSK"
  if [ -n "$src_file" ]; then
    cat "$src_file" > "$TMP_PSK"
  else
    printf '%s\n' "$val" > "$TMP_PSK"
  fi
  [ ! -L "$PSK_DEST" ] || die "refusing to write PSK through symlink: $PSK_DEST"
  mv -f "$TMP_PSK" "$PSK_DEST"
  TMP_PSK=""
  chown root:rdp-broker "$PSK_DEST"
  chmod 0640 "$PSK_DEST"
}

do_uninstall() {
  need_root
  if has_cmd systemctl; then
    systemctl disable --now rdp-broker-server.service >/dev/null 2>&1 || true
    rm -f "$SERVICE_PATH"
    systemctl daemon-reload >/dev/null 2>&1 || true
  else
    rm -f "$SERVICE_PATH"
  fi
  rm -f "$BIN_PATH"
  log "Removed $BIN_PATH and $SERVICE_PATH"
  if [ "$PURGE" -eq 1 ]; then
    rm -rf "$CONF_DIR" "$STATE_DIR"
    if id rdp-broker >/dev/null 2>&1; then
      userdel rdp-broker >/dev/null 2>&1 || true
    fi
    log "Purged $CONF_DIR, $STATE_DIR, and rdp-broker user"
  fi
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --version)
      [ "$#" -ge 2 ] || die "--version requires a value"
      VERSION="$2"; shift 2 ;;
    --listen)
      [ "$#" -ge 2 ] || die "--listen requires a value"
      LISTEN="$2"; shift 2 ;;
    --public-host)
      [ "$#" -ge 2 ] || die "--public-host requires a value"
      PUBLIC_HOST="$2"; shift 2 ;;
    --psk)
      [ "$#" -ge 2 ] || die "--psk requires a value"
      PSK_ARG="$2"; PSK_ARG_SET=1; shift 2 ;;
    --psk-file)
      [ "$#" -ge 2 ] || die "--psk-file requires a value"
      PSK_FILE_SRC="$2"; shift 2 ;;
    --no-decoy)
      NO_DECOY=1; shift ;;
    --fallback)
      [ "$#" -ge 2 ] || die "--fallback requires a value"
      FALLBACK="$2"; shift 2 ;;
    --admin)
      [ "$#" -ge 2 ] || die "--admin requires a value"
      ADMIN_ADDR="$2"; shift 2 ;;
    --binary)
      [ "$#" -ge 2 ] || die "--binary requires a value"
      LOCAL_BIN="$2"; shift 2 ;;
    --repo)
      [ "$#" -ge 2 ] || die "--repo requires a value"
      REPO="$2"; shift 2 ;;
    --uninstall)
      UNINSTALL=1; shift ;;
    --purge)
      PURGE=1; shift ;;
    -h|--help)
      usage; exit 0 ;;
    *)
      die "unknown option: $1 (see --help)" ;;
  esac
done

if [ "$UNINSTALL" -eq 1 ]; then
  do_uninstall
  exit 0
fi

need_root
has_cmd systemctl || die "systemd (systemctl) is required by install-server.sh"
ARCH="$(detect_arch)"
validate_repo "$REPO"
if [ "$VERSION" != "latest" ]; then
  validate_tag "--version" "$VERSION"
fi

FALLBACK_VAL="$FALLBACK"
if [ "$NO_DECOY" -eq 1 ]; then
  FALLBACK_VAL=""
fi
validate_unit_arg "--listen" "$LISTEN" 0
validate_unit_arg "--public-host" "$PUBLIC_HOST" 1
validate_unit_arg "--fallback" "$FALLBACK_VAL" "$NO_DECOY"
validate_unit_arg "--admin" "$ADMIN_ADDR" 1

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR" "$TMP_PSK"' EXIT INT TERM

if [ -n "$LOCAL_BIN" ]; then
  [ -f "$LOCAL_BIN" ] || die "local binary not found: $LOCAL_BIN"
  cp "$LOCAL_BIN" "$TMP_DIR/rdp-broker-server"
else
  TAG="$VERSION"
  if [ "$TAG" = "latest" ]; then
    log "Resolving latest release from github.com/$REPO..."
    TAG="$(resolve_latest_tag)"
  fi
  ASSET="rdp-broker-server-linux-$ARCH"
  BASE_URL="https://github.com/$REPO/releases/download/$TAG"
  log "Downloading $ASSET ($TAG)..."
  fetch_url "$BASE_URL/$ASSET" "$TMP_DIR/rdp-broker-server"
  fetch_url "$BASE_URL/SHA256SUMS.txt" "$TMP_DIR/SHA256SUMS.txt"
  verify_checksum "$TMP_DIR/SHA256SUMS.txt" "$ASSET" "$TMP_DIR/rdp-broker-server"
fi

chmod 0755 "$TMP_DIR/rdp-broker-server"
ver_out="$("$TMP_DIR/rdp-broker-server" -version)" || die "rdp-broker-server -version failed"
if [ -n "$LOCAL_BIN" ]; then
  case "$ver_out" in
    "rdp-broker-server "*) ;;
    *) die "unexpected -version output from $LOCAL_BIN: $ver_out" ;;
  esac
else
  case "$ver_out" in
    "rdp-broker-server $TAG "*) ;;
    *) die "binary version mismatch: expected prefix 'rdp-broker-server $TAG ', got: $ver_out" ;;
  esac
fi
install -m 0755 "$TMP_DIR/rdp-broker-server" "$BIN_PATH"
log "Installed $BIN_PATH ($("$BIN_PATH" -version))"

if [ "$NO_DECOY" -eq 0 ]; then
  setup_xrdp_decoy
fi

if ! id rdp-broker >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin rdp-broker
fi
if [ "$NO_DECOY" -eq 0 ] && getent group ssl-cert >/dev/null 2>&1; then
  usermod -a -G ssl-cert rdp-broker
fi

mkdir -p "$CONF_DIR" "$STATE_DIR"
chown root:rdp-broker "$CONF_DIR"
chmod 0750 "$CONF_DIR"
chown rdp-broker:rdp-broker "$STATE_DIR"
chmod 0750 "$STATE_DIR"

if [ -n "$PSK_FILE_SRC" ]; then
  [ ! -L "$PSK_FILE_SRC" ] || die "refusing symlink for --psk-file: $PSK_FILE_SRC"
  [ -f "$PSK_FILE_SRC" ] && [ -s "$PSK_FILE_SRC" ] || die "PSK file is missing or empty: $PSK_FILE_SRC"
  psk_file_trimmed="$(tr -d '[:space:]' < "$PSK_FILE_SRC")"
  [ -n "$psk_file_trimmed" ] || die "PSK file is empty or whitespace-only: $PSK_FILE_SRC"
  write_psk_atomically "$PSK_FILE_SRC" ""
elif [ "$PSK_ARG_SET" -eq 1 ]; then
  log "WARNING: --psk on the command line exposes secrets in process listings; prefer --psk-file or RDP_BROKER_PSK"
  require_non_whitespace_psk "--psk" "$PSK_ARG"
  write_psk_atomically "" "$PSK_ARG"
elif [ -n "${RDP_BROKER_PSK:-}" ]; then
  require_non_whitespace_psk "RDP_BROKER_PSK" "$RDP_BROKER_PSK"
  write_psk_atomically "" "$RDP_BROKER_PSK"
elif [ ! -s "$PSK_DEST" ]; then
  log "Generating new random PSK at $PSK_DEST"
  write_psk_atomically "" "$(generate_psk)"
else
  [ ! -L "$PSK_DEST" ] || die "refusing symlink at existing PSK path: $PSK_DEST"
  existing_trimmed="$(tr -d '[:space:]' < "$PSK_DEST")"
  [ -n "$existing_trimmed" ] || die "existing PSK file is whitespace-only: $PSK_DEST"
  chown root:rdp-broker "$PSK_DEST"
  chmod 0640 "$PSK_DEST"
  log "Preserving existing PSK at $PSK_DEST"
fi

SUPP_GROUP_LINE=""
AFTER_LINE="After=network-online.target"
CERT_ARGS=""
if [ "$NO_DECOY" -eq 0 ]; then
  AFTER_LINE="After=network-online.target xrdp.service"
  CERT_ARGS="  -cert /etc/xrdp/cert.pem \\
  -key /etc/xrdp/key.pem \\"
  if getent group ssl-cert >/dev/null 2>&1; then
    SUPP_GROUP_LINE="SupplementaryGroups=ssl-cert"
  fi
fi

PUBLIC_HOST_ARG=""
if [ -n "$PUBLIC_HOST" ]; then
  PUBLIC_HOST_ARG="  -public-host $PUBLIC_HOST \\"
fi

{
  printf '[Unit]\n'
  printf 'Description=rdp-broker server\n'
  printf '%s\n' "$AFTER_LINE"
  printf 'Wants=network-online.target\n\n'
  printf '[Service]\n'
  printf 'Type=simple\n'
  printf 'User=rdp-broker\n'
  printf 'Group=rdp-broker\n'
  if [ -n "$SUPP_GROUP_LINE" ]; then
    printf '%s\n' "$SUPP_GROUP_LINE"
  fi
  printf 'WorkingDirectory=%s\n' "$STATE_DIR"
  printf 'StateDirectory=rdp-broker\n'
  printf 'StateDirectoryMode=0750\n'
  printf 'UMask=0077\n'
  printf 'EnvironmentFile=-%s/server.env\n' "$CONF_DIR"
  printf 'ExecStart=%s \\\n' "$BIN_PATH"
  printf '  -listen %s \\\n' "$LISTEN"
  if [ -n "$PUBLIC_HOST_ARG" ]; then
    printf '%s\n' "$PUBLIC_HOST_ARG"
  fi
  printf '  -fallback=%s \\\n' "$FALLBACK_VAL"
  if [ -n "$CERT_ARGS" ]; then
    printf '%s\n' "$CERT_ARGS"
  fi
  printf '  -psk-file %s \\\n' "$PSK_DEST"
  if [ -n "$ADMIN_ADDR" ]; then
    printf '  -replay-file %s \\\n' "$REPLAY_PATH"
    printf '  -admin %s \\\n' "$ADMIN_ADDR"
    printf '  -state-file %s\n' "$STATE_FILE"
  else
    printf '  -replay-file %s\n' "$REPLAY_PATH"
  fi
  printf 'Restart=on-failure\n'
  printf 'RestartSec=5s\n'
  printf 'AmbientCapabilities=CAP_NET_BIND_SERVICE\n'
  printf 'CapabilityBoundingSet=CAP_NET_BIND_SERVICE\n'
  printf 'NoNewPrivileges=true\n'
  printf 'ProtectSystem=strict\n'
  printf 'ProtectHome=true\n'
  printf 'PrivateTmp=true\n'
  printf 'PrivateDevices=true\n'
  printf 'ProtectKernelTunables=true\n'
  printf 'ProtectKernelModules=true\n'
  printf 'ProtectControlGroups=true\n'
  printf 'RestrictNamespaces=true\n'
  printf 'RestrictSUIDSGID=true\n'
  printf 'LockPersonality=true\n'
  printf 'MemoryDenyWriteExecute=true\n'
  printf 'RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK\n\n'
  printf '[Install]\n'
  printf 'WantedBy=multi-user.target\n'
} > "$SERVICE_PATH"

systemctl daemon-reload
systemctl enable rdp-broker-server.service >/dev/null
systemctl restart rdp-broker-server.service
log "rdp-broker-server.service is running (listen=$LISTEN)"

PRINT_HOST="$PUBLIC_HOST"
if [ -z "$PRINT_HOST" ] && has_cmd ip; then
  PRINT_HOST="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i=1;i<=NF;i++) if ($i=="src") {print $(i+1); exit}}' || true)"
fi

if [ -n "$PRINT_HOST" ]; then
  if [ "$NO_DECOY" -eq 0 ]; then
    LINK="$(su -s /bin/sh rdp-broker -c 'exec "$1" -listen "$2" -cert "$3" -key "$4" -psk-file "$5" -print-link "$6"' -- _ "$BIN_PATH" "$LISTEN" /etc/xrdp/cert.pem /etc/xrdp/key.pem "$PSK_DEST" "$PRINT_HOST" 2>/dev/null || true)"
  else
    i=0
    while [ "$i" -lt 20 ] && { [ ! -s "$STATE_DIR/rdp-broker-cert.pem" ] || [ ! -s "$STATE_DIR/rdp-broker-key.pem" ]; }; do
      sleep 0.2
      i=$((i + 1))
    done
    if [ -s "$STATE_DIR/rdp-broker-cert.pem" ] && [ -s "$STATE_DIR/rdp-broker-key.pem" ]; then
      LINK="$(su -s /bin/sh rdp-broker -c 'exec "$1" -listen "$2" -cert "$3" -key "$4" -psk-file "$5" -print-link "$6"' -- _ "$BIN_PATH" "$LISTEN" "$STATE_DIR/rdp-broker-cert.pem" "$STATE_DIR/rdp-broker-key.pem" "$PSK_DEST" "$PRINT_HOST" 2>/dev/null || true)"
    else
      LINK=""
    fi
  fi
  if [ -n "$LINK" ]; then
    printf '\nClient connection link (keep secret):\n  %s\n\n' "$LINK"
  fi
fi

printf 'Useful commands:\n'
printf '  sudo systemctl status rdp-broker-server\n'
if [ -n "$ADMIN_ADDR" ]; then
  printf '  sudo -u rdp-broker rdp-broker-server -attach -state-file %s\n' "$STATE_FILE"
fi
