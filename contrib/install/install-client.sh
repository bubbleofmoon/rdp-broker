#!/bin/sh
set -eu

REPO="bubbleofmoon/rdp-broker"
VERSION="latest"
INSTALL_DIR=""
LINK_FILE=""
EXPLICIT_LINK_FILE=0
LINK_STDIN=0
SOCKS_ADDR="127.0.0.1:1080"
ENABLE_AUTOSTART=0
START_NOW=0
LOCAL_BIN=""
UNINSTALL=0
PURGE=0
TMP_DIR=""
STAGE_BIN=""
TMP_LINK=""

usage() {
  cat <<'EOF'
Install or uninstall rdp-broker-client on macOS or Linux.

Usage:
  install-client.sh [options]

Options:
  --version <tag>       Release tag to install (default: latest)
  --install-dir <dir>   Target bin directory (macOS: /usr/local/bin if writable else ~/.local/bin; Linux: ~/.local/bin)
  --link-file <path>    Existing or target 0600 link file path (default: ~/.config/rdp-broker/client.link)
  --link-stdin          Read single-line rdpbroker:// connection link from stdin
  --socks <addr>        Local SOCKS5 listen address for autostart/service (default: 127.0.0.1:1080)
  --autostart           Enable start on boot/login (macOS launchd / Linux systemd --user)
  --start               Enable autostart and start the background client daemon now
  --binary <path>       Install from a local rdp-broker-client binary instead of downloading
  --repo <owner/name>   GitHub repository (default: bubbleofmoon/rdp-broker)
  --uninstall           Stop daemon, disable autostart, and remove binary
  --purge               With --uninstall, also remove ~/.config/rdp-broker
  -h, --help            Show this help message

Supplying the connection link (never passed via CLI arguments):
  1. Environment variable: RDP_BROKER_LINK='rdpbroker://...'
  2. Standard input:       --link-stdin (for pipes or redirected input)
  3. Existing link file:   --link-file <path> (default: ~/.config/rdp-broker/client.link)
  4. Interactive prompt:   when --autostart/--start runs on a TTY without a link above
EOF
}

log() {
  printf '[install-client] %s\n' "$*"
}

die() {
  printf '[install-client] ERROR: %s\n' "$*" >&2
  exit 1
}

has_cmd() {
  command -v "$1" >/dev/null 2>&1
}

validate_repo_slug() {
  slug="$1"
  case "$slug" in
    */*/*|/*|*/) die "invalid --repo slug (expected owner/name): $slug" ;;
    */*) ;;
    *) die "invalid --repo slug (expected owner/name): $slug" ;;
  esac
  owner="${slug%%/*}"
  name="${slug#*/}"
  case "$owner" in
    ''|.|..|*[!A-Za-z0-9_.-]*) die "invalid --repo owner: $slug" ;;
  esac
  case "$name" in
    ''|.|..|*[!A-Za-z0-9_.-]*) die "invalid --repo name: $slug" ;;
  esac
}

validate_release_tag() {
  tag_val="$1"
  case "$tag_val" in
    v*.*.*.*) die "invalid release tag (expected vMAJOR.MINOR.PATCH): $tag_val" ;;
    v[0-9]*.[0-9]*.[0-9]*)
      v_rest="${tag_val#v}"
      v_maj="${v_rest%%.*}"
      v_mid_min="${v_rest#*.}"
      v_min="${v_mid_min%%.*}"
      v_pat="${v_mid_min#*.}"
      case "$v_maj" in ''|*[!0-9]*) die "invalid release tag (expected vMAJOR.MINOR.PATCH): $tag_val" ;; esac
      case "$v_min" in ''|*[!0-9]*) die "invalid release tag (expected vMAJOR.MINOR.PATCH): $tag_val" ;; esac
      case "$v_pat" in ''|*[!0-9]*) die "invalid release tag (expected vMAJOR.MINOR.PATCH): $tag_val" ;; esac
      ;;
    *) die "invalid release tag (expected vMAJOR.MINOR.PATCH): $tag_val" ;;
  esac
}

check_allowlisted_github_url() {
  cagu_u="$1"
  case "$cagu_u" in
    ""|*[[:space:]]*) die "refusing empty or whitespace URL: $cagu_u" ;;
  esac
  cagu_cleaned="$(printf '%s' "$cagu_u" | tr -d '[:cntrl:]')"
  [ "$cagu_cleaned" = "$cagu_u" ] || die "refusing URL with control characters"
  case "$cagu_u" in
    https://*) ;;
    *) die "refusing non-HTTPS URL: $cagu_u" ;;
  esac
  cagu_rest="${cagu_u#https://}"
  cagu_auth="${cagu_rest%%/*}"
  cagu_auth="${cagu_auth%%\?*}"
  cagu_auth="${cagu_auth%%#*}"
  case "$cagu_auth" in
    ""|*@*|*\\*) die "refusing URL with invalid authority: $cagu_u" ;;
  esac
  case "$cagu_auth" in
    *:*)
      cagu_host="${cagu_auth%%:*}"
      cagu_port="${cagu_auth#*:}"
      case "$cagu_port" in
        443) ;;
        *) die "refusing non-443 port in URL: $cagu_u" ;;
      esac
      ;;
    *)
      cagu_host="$cagu_auth"
      ;;
  esac
  cagu_lower="$(printf '%s' "$cagu_host" | LC_ALL=C tr '[:upper:]' '[:lower:]')"
  case "$cagu_lower" in
    github.com|api.github.com|objects.githubusercontent.com|release-assets.githubusercontent.com|github-releases.githubusercontent.com)
      ;;
    *)
      die "refusing redirect to non-allowlisted host ($cagu_lower): $cagu_u"
      ;;
  esac
}

extract_http_locations() {
  LC_ALL=C awk '{
    line=$0; sub(/\r$/, "", line);
    if (line ~ /^[[:space:]]*[Ll][Oo][Cc][Aa][Tt][Ii][Oo][Nn]:/) {
      sub(/^[[:space:]]*[Ll][Oo][Cc][Aa][Tt][Ii][Oo][Nn]:[[:space:]]*/, "", line);
      sub(/[[:space:]]*$/, "", line);
      if (line != "") print line
    }
  }' "$@"
}

extract_http_status() {
  LC_ALL=C awk '{
    line=$0; sub(/\r$/, "", line);
    if (line ~ /^[[:space:]]*HTTP\/[0-9.]*[[:space:]]+[0-9][0-9][0-9]([[:space:]]|$)/) {
      sub(/^[[:space:]]*HTTP\/[0-9.]*[[:space:]]+/, "", line);
      sub(/[[:space:]].*$/, "", line);
      code=line
    }
  } END { if (code != "") print code }' "$@"
}

extract_single_location() {
  esl_hdr="$1"
  esl_url="$2"
  esl_locs="$(extract_http_locations "$esl_hdr")"
  [ -n "$esl_locs" ] || die "redirect missing Location header from $esl_url"
  case "$esl_locs" in
    *'
'*) die "refusing ambiguous multiple Location headers from $esl_url" ;;
  esac
  case "$esl_locs" in
    *[[:space:]]*) die "refusing redirect Location with whitespace from $esl_url" ;;
  esac
  esl_cleaned="$(printf '%s' "$esl_locs" | tr -d '[:cntrl:]')"
  [ "$esl_cleaned" = "$esl_locs" ] || die "refusing redirect Location with control characters from $esl_url"
  printf '%s' "$esl_locs"
}

resolve_redirect_url() {
  rru_base_url="$1"
  rru_loc="$2"
  case "$rru_loc" in
    //*)
      printf 'https:%s' "$rru_loc"
      ;;
    /*)
      rru_rest="${rru_base_url#https://}"
      rru_auth="${rru_rest%%/*}"
      rru_auth="${rru_auth%%\?*}"
      rru_auth="${rru_auth%%#*}"
      printf 'https://%s%s' "$rru_auth" "$rru_loc"
      ;;
    \?*)
      rru_base="${rru_base_url%%#*}"
      rru_base="${rru_base%%\?*}"
      printf '%s%s' "$rru_base" "$rru_loc"
      ;;
    \#*)
      rru_base="${rru_base_url%%#*}"
      printf '%s%s' "$rru_base" "$rru_loc"
      ;;
    [A-Za-z]*:*)
      rru_scheme="${rru_loc%%:*}"
      case "$rru_scheme" in
        *[!A-Za-z0-9+.-]*)
          rru_base="${rru_base_url%%#*}"
          rru_base="${rru_base%%\?*}"
          rru_rest="${rru_base#https://}"
          case "$rru_rest" in
            */*) printf 'https://%s/%s' "${rru_rest%/*}" "$rru_loc" ;;
            *) printf 'https://%s/%s' "$rru_rest" "$rru_loc" ;;
          esac
          ;;
        *)
          printf '%s' "$rru_loc"
          ;;
      esac
      ;;
    *)
      rru_base="${rru_base_url%%#*}"
      rru_base="${rru_base%%\?*}"
      rru_rest="${rru_base#https://}"
      case "$rru_rest" in
        */*) printf 'https://%s/%s' "${rru_rest%/*}" "$rru_loc" ;;
        *) printf 'https://%s/%s' "$rru_rest" "$rru_loc" ;;
      esac
      ;;
  esac
}

verify_wget_support() {
  vws_help="$(wget --help 2>&1 || true)"
  case "$vws_help" in *--https-only*) ;; *) die "wget does not support --https-only; please install curl or GNU wget" ;; esac
  case "$vws_help" in *--max-redirect*) ;; *) die "wget does not support --max-redirect; please install curl or GNU wget" ;; esac
  case "$vws_help" in *--server-response*) ;; *) die "wget does not support --server-response; please install curl or GNU wget" ;; esac
}

http_hop_request() {
  hhr_mode="$1"
  hhr_url="$2"
  hhr_dest="$3"
  hhr_hdr="$4"
  HTTP_HOP_STATUS=""
  rm -f "$hhr_hdr"
  if has_cmd curl; then
    hhr_rc=0
    if [ "$hhr_mode" = "head" ]; then
      HTTP_HOP_STATUS="$(curl -q --proto =https -fsSI --retry 3 --connect-timeout 15 -D "$hhr_hdr" -o /dev/null -w '%{http_code}' "$hhr_url")" || hhr_rc=$?
    else
      HTTP_HOP_STATUS="$(curl -q --proto =https -fsS --retry 3 --connect-timeout 15 -D "$hhr_hdr" -o "$hhr_dest" -w '%{http_code}' "$hhr_url")" || hhr_rc=$?
    fi
    if [ -z "$HTTP_HOP_STATUS" ] || [ "$HTTP_HOP_STATUS" = "000" ]; then
      HTTP_HOP_STATUS="$(extract_http_status "$hhr_hdr")"
    fi
    if [ "$hhr_rc" -ne 0 ]; then
      [ "$hhr_mode" = "get" ] && rm -f "$hhr_dest"
      return 1
    fi
    [ -n "$HTTP_HOP_STATUS" ] || return 1
    return 0
  elif has_cmd wget; then
    verify_wget_support
    hhr_rc=0
    if [ "$hhr_mode" = "head" ]; then
      wget -q --https-only --max-redirect=0 --server-response --spider "$hhr_url" 2>"$hhr_hdr" || hhr_rc=$?
    else
      wget -q --https-only --max-redirect=0 --server-response -O "$hhr_dest" "$hhr_url" 2>"$hhr_hdr" || hhr_rc=$?
    fi
    HTTP_HOP_STATUS="$(extract_http_status "$hhr_hdr")"
    case "$HTTP_HOP_STATUS" in
      200|201|202|203|204|206)
        if [ "$hhr_rc" -ne 0 ]; then
          [ "$hhr_mode" = "get" ] && rm -f "$hhr_dest"
          return 1
        fi
        return 0
        ;;
      301|302|303|307|308)
        if [ "$hhr_rc" -ne 0 ] && [ "$hhr_rc" -ne 8 ]; then
          [ "$hhr_mode" = "get" ] && rm -f "$hhr_dest"
          return 1
        fi
        return 0
        ;;
      *)
        [ "$hhr_mode" = "get" ] && rm -f "$hhr_dest"
        return 1
        ;;
    esac
  else
    die "neither curl nor wget is installed"
  fi
}

fetch_url() {
  url="$1"
  dest="$2"
  hdr_file="$(mktemp "${TMP_DIR:-/tmp}/.http.hdr.XXXXXX")"
  hop=0
  max_hops=10
  cur_url="$url"
  while :; do
    if ! (check_allowlisted_github_url "$cur_url"); then
      rm -f "$dest" "$hdr_file"
      exit 1
    fi
    if ! http_hop_request "get" "$cur_url" "$dest" "$hdr_file"; then
      rm -f "$dest" "$hdr_file"
      die "failed to download $cur_url"
    fi
    case "$HTTP_HOP_STATUS" in
      200|201|202|203|204|206)
        rm -f "$hdr_file"
        return 0
        ;;
      301|302|303|307|308)
        rm -f "$dest"
        if ! loc="$(extract_single_location "$hdr_file" "$cur_url")"; then
          rm -f "$hdr_file"
          exit 1
        fi
        cur_url="$(resolve_redirect_url "$cur_url" "$loc")"
        hop=$((hop + 1))
        if [ "$hop" -gt "$max_hops" ]; then
          rm -f "$hdr_file"
          die "too many redirects (>$max_hops) while downloading $url"
        fi
        ;;
      *)
        rm -f "$dest" "$hdr_file"
        die "unexpected HTTP status $HTTP_HOP_STATUS downloading $cur_url"
        ;;
    esac
  done
}

resolve_latest_tag() {
  latest_url="https://github.com/$REPO/releases/latest"
  expected_prefix="https://github.com/$REPO/releases/tag/"
  hdr_file="$(mktemp "${TMP_DIR:-/tmp}/.http.hdr.XXXXXX")"
  hop=0
  max_hops=10
  cur_url="$latest_url"
  effective=""
  while :; do
    if ! (check_allowlisted_github_url "$cur_url"); then
      rm -f "$hdr_file"
      exit 1
    fi
    if ! http_hop_request "head" "$cur_url" "" "$hdr_file"; then
      rm -f "$hdr_file"
      die "failed to resolve latest release tag from $latest_url"
    fi
    case "$HTTP_HOP_STATUS" in
      301|302|303|307|308)
        if ! loc="$(extract_single_location "$hdr_file" "$cur_url")"; then
          rm -f "$hdr_file"
          exit 1
        fi
        next_url="$(resolve_redirect_url "$cur_url" "$loc")"
        if ! (check_allowlisted_github_url "$next_url"); then
          rm -f "$hdr_file"
          exit 1
        fi
        case "$next_url" in
          "$expected_prefix"*)
            effective="$next_url"
            break
            ;;
        esac
        hop=$((hop + 1))
        if [ "$hop" -gt "$max_hops" ]; then
          rm -f "$hdr_file"
          die "too many redirects (>$max_hops) resolving $latest_url"
        fi
        cur_url="$next_url"
        ;;
      *)
        rm -f "$hdr_file"
        die "failed to resolve latest release tag from $latest_url (HTTP $HTTP_HOP_STATUS from $cur_url)"
        ;;
    esac
  done
  rm -f "$hdr_file"
  tag="${effective#"$expected_prefix"}"
  if [ -z "$tag" ] || [ "$tag" = "latest" ]; then
    die "failed to resolve latest release tag from $latest_url"
  fi
  validate_release_tag "$tag"
  printf '%s' "$tag"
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

validate_repo_slug "$REPO"
if [ "$VERSION" != "latest" ]; then
  validate_release_tag "$VERSION"
fi

detect_platform() {
  raw_os="$(uname -s)"
  raw_arch="$(uname -m)"
  case "$raw_os" in
    Darwin) GOOS="darwin" ;;
    Linux) GOOS="linux" ;;
    *) die "unsupported OS: $raw_os (supported: Darwin, Linux)" ;;
  esac
  case "$raw_arch" in
    x86_64|amd64) GOARCH="amd64" ;;
    arm64|aarch64) GOARCH="arm64" ;;
    *) die "unsupported architecture: $raw_arch (supported: amd64, arm64)" ;;
  esac
}

default_install_dir() {
  if [ "$GOOS" = "darwin" ]; then
    if check_unix_dir_safety / 0 0 &&
      check_unix_dir_safety /usr 0 0 &&
      check_unix_dir_safety /usr/local 0 0 &&
      check_unix_dir_safety /usr/local/bin 1 1 &&
      [ -w /usr/local/bin ]; then
      printf '/usr/local/bin'
      return
    fi
  fi
  printf '%s/.local/bin' "$HOME"
}

default_config_dir() {
  if [ "$GOOS" = "linux" ] && [ -n "${XDG_CONFIG_HOME:-}" ]; then
    printf '%s/rdp-broker' "$XDG_CONFIG_HOME"
  else
    printf '%s/.config/rdp-broker' "$HOME"
  fi
}

cleanup() {
  rm -rf "$TMP_DIR" "$STAGE_BIN" "$TMP_LINK"
}

find_installed_client_bin() {
  if [ ! -L "$BIN_PATH" ] && [ -f "$BIN_PATH" ] && [ -x "$BIN_PATH" ]; then
    printf '%s' "$BIN_PATH"
  elif [ -n "$LOCAL_BIN" ] && [ -f "$LOCAL_BIN" ] && [ -x "$LOCAL_BIN" ]; then
    case "$LOCAL_BIN" in
      */*) printf '%s' "$LOCAL_BIN" ;;
      *) printf './%s' "$LOCAL_BIN" ;;
    esac
  fi
}

trim_link_value() {
  printf '%s' "$1" | tr -d '\r' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//'
}

validate_link_syntax() {
  val="$1"
  [ -n "$val" ] || die "connection link is empty"
  case "$val" in
    *[[:space:]]*)
      die "connection link must be a single line without whitespace" ;;
  esac
  cleaned="$(printf '%s' "$val" | tr -d '[:cntrl:]')"
  [ "$cleaned" = "$val" ] || die "connection link contains invalid control characters"
  lower_prefix="$(printf '%.12s' "$val" | tr '[:upper:]' '[:lower:]')"
  case "$lower_prefix" in
    rdpbroker://) ;;
    *) die "connection link must start with rdpbroker://" ;;
  esac
  rest="${val#????????????}"
  before_frag="${rest%%#*}"
  authority="${before_frag%%\?*}"
  case "$authority" in
    */*)
      path_part="${authority#*/}"
      [ -z "$path_part" ] || die "connection link must not contain a path"
      authority="${authority%%/*}"
      ;;
  esac
  case "$authority" in
    ?*@?*:?*) ;;
    *) die "connection link must have <psk>@<host>:<port> authority" ;;
  esac
  hostport="${authority##*@}"
  case "$hostport" in
    \[*)
      case "$hostport" in
        \[?*\]:?*)
          rest_after_close="${hostport#*\]}"
          case "$rest_after_close" in
            :?*) port="${rest_after_close#:}" ;;
            *) die "connection link bracketed IPv6 server must be [<host>]:<port>" ;;
          esac
          host="${hostport%]:*}]"
          host_inner="${host#\[}"
          host_inner="${host_inner%\]}"
          case "$host_inner" in
            *\[*|*\]*) die "connection link has malformed bracketed host" ;;
          esac
          ;;
        *) die "connection link bracketed IPv6 server must be [<host>]:<port>" ;;
      esac
      ;;
    *)
      port="${hostport##*:}"
      host="${hostport%:*}"
      case "$host" in
        *:*|*\[*|*\]*) die "connection link IPv6 host must be enclosed in brackets: [$host]:$port" ;;
      esac
      ;;
  esac
  [ -n "$host" ] || die "connection link missing server host"
  case "$port" in
    ''|*[!0-9]*) die "connection link port must be numeric" ;;
  esac
  [ "$port" -ge 1 ] && [ "$port" -le 65535 ] || die "connection link port out of range: $port"
  case "$before_frag" in
    *\?*) query="${before_frag#*\?}" ;;
    *) die "connection link must include a non-empty pin= query parameter" ;;
  esac
  pin_val=""
  seen_pin=0
  seen_sni=0
  had_noglob=0
  case $- in *f*) had_noglob=1 ;; esac
  set -f
  old_ifs="$IFS"
  IFS='&'
  for kv in $query; do
    case "$kv" in
      pin=*)
        [ "$seen_pin" -eq 0 ] || { IFS="$old_ifs"; [ "$had_noglob" -eq 1 ] || set +f; die "connection link contains duplicate pin= query parameter"; }
        seen_pin=1
        pin_val="${kv#pin=}"
        [ -n "$pin_val" ] || { IFS="$old_ifs"; [ "$had_noglob" -eq 1 ] || set +f; die "connection link pin= parameter cannot be empty"; }
        ;;
      sni=*)
        [ "$seen_sni" -eq 0 ] || { IFS="$old_ifs"; [ "$had_noglob" -eq 1 ] || set +f; die "connection link contains duplicate sni= query parameter"; }
        seen_sni=1
        sni_val="${kv#sni=}"
        if [ -n "$sni_val" ]; then
          case "$sni_val" in
            *[[:space:]]*)
              IFS="$old_ifs"
              [ "$had_noglob" -eq 1 ] || set +f
              die "connection link sni= parameter cannot contain whitespace"
              ;;
          esac
          sni_cleaned="$(printf '%s' "$sni_val" | tr -d '[:cntrl:]')"
          [ "$sni_cleaned" = "$sni_val" ] || { IFS="$old_ifs"; [ "$had_noglob" -eq 1 ] || set +f; die "connection link sni= parameter contains invalid control characters"; }
        fi
        ;;
      *=*)
        IFS="$old_ifs"
        [ "$had_noglob" -eq 1 ] || set +f
        die "connection link contains unsupported query parameter: ${kv%%=*}"
        ;;
      *)
        IFS="$old_ifs"
        [ "$had_noglob" -eq 1 ] || set +f
        die "connection link contains malformed query parameter"
        ;;
    esac
  done
  IFS="$old_ifs"
  if [ "$had_noglob" -eq 0 ]; then
    set +f
  fi
  [ -n "$pin_val" ] || die "connection link must include a non-empty pin= query parameter"
  had_noglob=0
  case $- in *f*) had_noglob=1 ;; esac
  set -f
  old_ifs="$IFS"
  IFS=','
  for p in $pin_val; do
    p_norm="$(printf '%s' "$p" | tr '[:upper:]' '[:lower:]')"
    p_norm="${p_norm#sha256:}"
    if [ "${#p_norm}" -ne 64 ]; then
      IFS="$old_ifs"
      [ "$had_noglob" -eq 1 ] || set +f
      die "connection link pin must be 64 hex chars"
    fi
    case "$p_norm" in
      *[!0-9a-f]*)
        IFS="$old_ifs"
        [ "$had_noglob" -eq 1 ] || set +f
        die "connection link pin must be hexadecimal"
        ;;
    esac
  done
  IFS="$old_ifs"
  if [ "$had_noglob" -eq 0 ]; then
    set +f
  fi
}

read_link_from_stdin() {
  if ! IFS= read -r raw_link; then
    [ -n "${raw_link:-}" ] || die "failed to read connection link from stdin"
  fi
  trim_link_value "$raw_link"
}

prompt_link_tty() {
  tty_dev=""
  if [ -t 0 ]; then
    tty_dev="/dev/stdin"
  elif [ -t 1 ] && ( : </dev/tty ) 2>/dev/null; then
    tty_dev="/dev/tty"
  else
    return 0
  fi

  printf 'Paste rdpbroker:// connection link (input hidden, Enter to skip): ' >&2
  old_stty=""
  if has_cmd stty; then
    old_stty="$(stty -g < "$tty_dev" 2>/dev/null || true)"
    if [ -n "$old_stty" ]; then
      stty -echo < "$tty_dev" 2>/dev/null || true
    fi
  fi
  raw_link=""
  if ! IFS= read -r raw_link < "$tty_dev"; then
    raw_link="${raw_link:-}"
  fi
  if [ -n "$old_stty" ]; then
    stty "$old_stty" < "$tty_dev" 2>/dev/null || true
  fi
  printf '\n' >&2
  trim_link_value "$raw_link"
}

is_allowed_system_symlink() {
  sym="$1"
  sym_uid="$(stat -c '%u' "$sym" 2>/dev/null || stat -f '%u' "$sym" 2>/dev/null || true)"
  [ "$sym_uid" = "0" ] || return 1
  parent="$(dirname "$sym")"
  case "$sym" in
    /var/run|/var/lock|/private/var/run|/private/var/lock) return 0 ;;
  esac
  [ "$parent" = "/" ]
}

check_unix_dir_safety() {
  cuds_dir="$1"
  cuds_is_leaf="${2:-0}"
  cuds_allow_root="${3:-0}"
  SAFE_DIR_ERR=""
  if [ -L "$cuds_dir" ]; then
    SAFE_DIR_ERR="directory must not be a symlink: $cuds_dir"
    return 1
  fi
  if [ ! -d "$cuds_dir" ]; then
    SAFE_DIR_ERR="path is not a directory: $cuds_dir"
    return 1
  fi
  cuds_uid="$(stat -c '%u' "$cuds_dir" 2>/dev/null || stat -f '%u' "$cuds_dir" 2>/dev/null || true)"
  if [ -z "$cuds_uid" ]; then
    SAFE_DIR_ERR="failed to inspect ownership of $cuds_dir"
    return 1
  fi
  cuds_my_uid="$(id -u)"
  if [ "$cuds_is_leaf" -eq 1 ] && [ "$cuds_allow_root" -eq 0 ]; then
    if [ "$cuds_uid" != "$cuds_my_uid" ]; then
      SAFE_DIR_ERR="unsafe owner (uid=$cuds_uid) on directory: $cuds_dir"
      return 1
    fi
  elif [ "$cuds_uid" != "0" ] && [ "$cuds_uid" != "$cuds_my_uid" ]; then
    SAFE_DIR_ERR="unsafe owner (uid=$cuds_uid) on directory: $cuds_dir"
    return 1
  fi
  cuds_perm="$(ls -ld "$cuds_dir" | awk '{print $1}')"
  cuds_perm10="$(printf '%.10s' "$cuds_perm")"
  if [ "${#cuds_perm10}" -ne 10 ]; then
    SAFE_DIR_ERR="failed to inspect permissions of directory: $cuds_dir ($cuds_perm)"
    return 1
  fi
  case "$cuds_perm10" in
    ?????w????|????????w?)
      if [ "$cuds_is_leaf" -eq 1 ]; then
        SAFE_DIR_ERR="unsafe group/world-writable directory: $cuds_dir ($cuds_perm)"
        return 1
      fi
      case "$cuds_perm10" in
        ?????????[tT]) ;;
        *)
          SAFE_DIR_ERR="unsafe group/world-writable directory without sticky bit: $cuds_dir ($cuds_perm)"
          return 1
          ;;
      esac
      ;;
  esac
  return 0
}

check_safe_unix_dir() {
  check_unix_dir_safety "$1" "${2:-0}" "${3:-0}" || die "$SAFE_DIR_ERR"
}

fsync_path() {
  p="$1"
  if has_cmd python3; then
    python3 -c 'import os,sys; fd=os.open(sys.argv[1], os.O_RDONLY); os.fsync(fd); os.close(fd)' "$p" >/dev/null 2>&1 || true
  elif has_cmd perl; then
    perl -MPOSIX -e 'open my $fh, "<", $ARGV[0] or exit 0; POSIX::fsync(fileno($fh)); close $fh' "$p" >/dev/null 2>&1 || true
  elif has_cmd sync; then
    sync >/dev/null 2>&1 || true
  fi
}

ensure_safe_unix_dir_walk() {
  walk_raw_dir="$1"
  walk_mode="$2"
  case "$walk_raw_dir" in
    /*) ;;
    .) walk_raw_dir="$(pwd -P)" ;;
    *) walk_raw_dir="$(pwd -P)/$walk_raw_dir" ;;
  esac
  while [ "$walk_raw_dir" != "/" ]; do
    case "$walk_raw_dir" in
      */) walk_raw_dir="${walk_raw_dir%/}" ;;
      *) break ;;
    esac
  done
  if [ "$walk_mode" = "link" ]; then
    for shared_root in "/" "/tmp" "/var" "/etc" "${HOME:-}" "${XDG_CONFIG_HOME:-}"; do
      [ -n "$shared_root" ] || continue
      if [ "$walk_raw_dir" = "$shared_root" ]; then
        die "refusing to place link file directly inside shared root directory: $walk_raw_dir"
      fi
    done
    walk_allow_root=0
    walk_umask=077
    walk_mode_bits=0700
  else
    walk_allow_root=1
    walk_umask=022
    walk_mode_bits=0755
  fi
  check_safe_unix_dir "/" 0 0
  walk_cur="/"
  walk_last_eff=0
  walk_idx=0
  walk_rem="${walk_raw_dir#/}"
  while [ -n "$walk_rem" ]; do
    walk_seg="${walk_rem%%/*}"
    if [ "$walk_seg" = "$walk_rem" ]; then
      walk_rem=""
    else
      walk_rem="${walk_rem#*/}"
    fi
    walk_idx=$((walk_idx + 1))
    [ "$walk_seg" != ".." ] || die "refusing '..' in directory path: $walk_raw_dir"
    if [ -n "$walk_seg" ] && [ "$walk_seg" != "." ]; then
      walk_last_eff="$walk_idx"
    fi
  done
  [ "$walk_last_eff" -gt 0 ] || die "refusing root directory: $walk_raw_dir"
  walk_idx=0
  walk_created_leaf=0
  walk_rem="${walk_raw_dir#/}"
  while [ -n "$walk_rem" ]; do
    walk_seg="${walk_rem%%/*}"
    if [ "$walk_seg" = "$walk_rem" ]; then
      walk_rem=""
    else
      walk_rem="${walk_rem#*/}"
    fi
    walk_idx=$((walk_idx + 1))
    [ -n "$walk_seg" ] || continue
    [ "$walk_seg" != "." ] || continue
    if [ "$walk_cur" = "/" ]; then
      walk_next="/$walk_seg"
    else
      walk_next="$walk_cur/$walk_seg"
    fi
    walk_is_leaf=0
    if [ "$walk_idx" -eq "$walk_last_eff" ]; then
      walk_is_leaf=1
    fi
    if [ ! -L "$walk_next" ] && [ ! -e "$walk_next" ]; then
      if (umask "$walk_umask" && mkdir "$walk_next" 2>/dev/null); then
        chmod "$walk_mode_bits" "$walk_next" || die "failed to chmod directory: $walk_next"
        if [ "$walk_is_leaf" -eq 1 ]; then
          walk_created_leaf=1
        fi
        walk_cur="$walk_next"
        continue
      fi
    fi
    if [ -L "$walk_next" ]; then
      if [ "$walk_is_leaf" -eq 1 ]; then
        die "refusing symlink leaf directory: $walk_next"
      fi
      is_allowed_system_symlink "$walk_next" || die "refusing symlink in ancestor path: $walk_next"
      walk_cur="$(cd "$walk_next" && pwd -P)"
      check_safe_unix_dir "$walk_cur" 0 0
    elif [ -e "$walk_next" ]; then
      if [ "$walk_is_leaf" -eq 1 ]; then
        check_safe_unix_dir "$walk_next" 1 "$walk_allow_root"
      else
        check_safe_unix_dir "$walk_next" 0 0
      fi
      walk_cur="$walk_next"
    else
      die "failed to create directory: $walk_next"
    fi
  done
  [ ! -L "$walk_cur" ] && [ -d "$walk_cur" ] || die "refusing non-directory or symlink: $walk_cur"
  check_safe_unix_dir "$walk_cur" 1 "$walk_allow_root"
  if [ "$walk_mode" = "link" ] && [ "$walk_created_leaf" -eq 1 ]; then
    leaf_perm10="$(printf '%.10s' "$(ls -ld "$walk_cur" | awk '{print $1}')")"
    [ "$leaf_perm10" = "drwx------" ] || die "failed to enforce 0700 permissions on link directory: $walk_cur ($leaf_perm10)"
  fi
  printf '%s' "$walk_cur"
}

ensure_private_link_dir() {
  ensure_safe_unix_dir_walk "$1" "link"
}

ensure_safe_install_dir() {
  ensure_safe_unix_dir_walk "$1" "install"
}

save_owner_only_link_file() {
  target="$1"
  raw_val="$2"
  trimmed="$(trim_link_value "$raw_val")"
  validate_link_syntax "$trimmed"

  [ ! -L "$target" ] || die "refusing to write link file through symlink: $target"
  if [ -e "$target" ] && [ ! -f "$target" ]; then
    die "link file path is not a regular file: $target"
  fi

  link_dir="$(dirname "$target")"
  safe_dir="$(ensure_private_link_dir "$link_dir")"
  safe_target="$safe_dir/$(basename "$target")"

  [ ! -L "$safe_target" ] || die "refusing to write link file through symlink: $safe_target"
  TMP_LINK="$(umask 077 && mktemp "$safe_dir/.client.link.tmp.XXXXXX")"
  chmod 0600 "$TMP_LINK"
  printf '%s\n' "$trimmed" > "$TMP_LINK"
  fsync_path "$TMP_LINK"
  [ ! -L "$safe_target" ] || die "refusing to write link file through symlink: $safe_target"
  mv -f "$TMP_LINK" "$safe_target"
  TMP_LINK=""
  [ ! -L "$safe_target" ] && [ -f "$safe_target" ] || die "link target replaced by non-regular file: $safe_target"
  fsync_path "$safe_dir"
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --version)
      [ "$#" -ge 2 ] || die "--version requires a value"
      VERSION="$2"; shift 2 ;;
    --install-dir)
      [ "$#" -ge 2 ] || die "--install-dir requires a value"
      INSTALL_DIR="$2"; shift 2 ;;
    --link|--link=*)
      die "--link is not supported because CLI arguments expose the PSK in process lists and shell history; use RDP_BROKER_LINK, --link-stdin, --link-file, or the interactive prompt" ;;
    --link-file)
      [ "$#" -ge 2 ] || die "--link-file requires a value"
      LINK_FILE="$2"; EXPLICIT_LINK_FILE=1; shift 2 ;;
    --link-stdin)
      LINK_STDIN=1; shift ;;
    --socks)
      [ "$#" -ge 2 ] || die "--socks requires a value"
      SOCKS_ADDR="$2"; shift 2 ;;
    --autostart)
      ENABLE_AUTOSTART=1; shift ;;
    --start)
      START_NOW=1; ENABLE_AUTOSTART=1; shift ;;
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

validate_repo_slug "$REPO"
if [ "$VERSION" != "latest" ]; then
  validate_release_tag "$VERSION"
fi

detect_platform
if [ -z "$INSTALL_DIR" ]; then
  INSTALL_DIR="$(default_install_dir)"
fi
BIN_PATH="$INSTALL_DIR/rdp-broker-client"
CONF_DIR="$(default_config_dir)"
if [ -z "$LINK_FILE" ]; then
  LINK_FILE="$CONF_DIR/client.link"
fi

if [ "$UNINSTALL" -eq 1 ]; then
  UNINST_BIN="$(find_installed_client_bin || true)"
  if [ -n "$UNINST_BIN" ]; then
    "$UNINST_BIN" -stop >/dev/null 2>&1 || true
    "$UNINST_BIN" -autostart=off
  else
    log "rdp-broker-client binary not found; skipping daemon stop and autostart removal"
  fi
  if [ -e "$BIN_PATH" ] || [ -L "$BIN_PATH" ]; then
    rm -f "$BIN_PATH"
    log "Removed $BIN_PATH"
  fi
  if [ "$PURGE" -eq 1 ]; then
    rm -rf "$CONF_DIR"
    log "Purged $CONF_DIR"
  fi
  exit 0
fi

TMP_DIR="$(mktemp -d)"
trap cleanup EXIT INT TERM

if [ -n "$LOCAL_BIN" ]; then
  [ -f "$LOCAL_BIN" ] || die "local binary not found: $LOCAL_BIN"
  cp "$LOCAL_BIN" "$TMP_DIR/rdp-broker-client"
else
  TAG="$VERSION"
  if [ "$TAG" = "latest" ]; then
    log "Resolving latest release from github.com/$REPO..."
    TAG="$(resolve_latest_tag)"
  fi
  validate_release_tag "$TAG"
  ASSET="rdp-broker-client-${GOOS}-${GOARCH}"
  BASE_URL="https://github.com/$REPO/releases/download/$TAG"
  log "Downloading $ASSET ($TAG)..."
  fetch_url "$BASE_URL/$ASSET" "$TMP_DIR/rdp-broker-client"
  fetch_url "$BASE_URL/SHA256SUMS.txt" "$TMP_DIR/SHA256SUMS.txt"
  verify_checksum "$TMP_DIR/SHA256SUMS.txt" "$ASSET" "$TMP_DIR/rdp-broker-client"
fi

chmod 0755 "$TMP_DIR/rdp-broker-client"
if [ "$GOOS" = "darwin" ] && has_cmd xattr; then
  xattr -d com.apple.quarantine "$TMP_DIR/rdp-broker-client" >/dev/null 2>&1 || true
fi
ver_out="$("$TMP_DIR/rdp-broker-client" -version)"
ver_cleaned="$(printf '%s' "$ver_out" | tr -d '\r\n')"
[ "$ver_cleaned" = "$ver_out" ] || die "unexpected multi-line -version output"
if [ -n "$LOCAL_BIN" ]; then
  case "$ver_out" in
    "rdp-broker-client "*) ;;
    *) die "unexpected -version output from $LOCAL_BIN: $ver_out" ;;
  esac
else
  case "$ver_out" in
    "rdp-broker-client $TAG "*) ;;
    *) die "unexpected -version output (expected prefix 'rdp-broker-client $TAG '): $ver_out" ;;
  esac
fi

INSTALL_DIR="$(ensure_safe_install_dir "$INSTALL_DIR")"
BIN_PATH="$INSTALL_DIR/rdp-broker-client"
[ ! -L "$INSTALL_DIR" ] && [ -d "$INSTALL_DIR" ] || die "unsafe install directory: $INSTALL_DIR"
[ ! -L "$BIN_PATH" ] || die "refusing to overwrite symlink binary path: $BIN_PATH"
if [ -e "$BIN_PATH" ] && [ ! -f "$BIN_PATH" ]; then
  die "binary target path is not a regular file: $BIN_PATH"
fi
STAGE_BIN="$(mktemp "$INSTALL_DIR/.rdp-broker-client.tmp.XXXXXX")"
cp "$TMP_DIR/rdp-broker-client" "$STAGE_BIN"
chmod 0755 "$STAGE_BIN"
[ ! -L "$BIN_PATH" ] || die "refusing to overwrite symlink binary path: $BIN_PATH"
mv -f "$STAGE_BIN" "$BIN_PATH"
STAGE_BIN=""
[ ! -L "$BIN_PATH" ] && [ -f "$BIN_PATH" ] || die "installed binary replaced by non-regular file: $BIN_PATH"
log "Installed $BIN_PATH ($("$BIN_PATH" -version))"

LINK_VALUE=""
if [ "$LINK_STDIN" -eq 1 ]; then
  LINK_VALUE="$(read_link_from_stdin)"
elif [ "$ENABLE_AUTOSTART" -eq 1 ] && [ -n "${RDP_BROKER_LINK:-}" ]; then
  LINK_VALUE="$(trim_link_value "$RDP_BROKER_LINK")"
elif [ "$ENABLE_AUTOSTART" -eq 1 ] && [ ! -s "$LINK_FILE" ]; then
  LINK_VALUE="$(prompt_link_tty)"
fi

if [ "$ENABLE_AUTOSTART" -eq 1 ] && [ "$EXPLICIT_LINK_FILE" -eq 0 ]; then
  # Delegate default client.link validation and creation to rdp-broker-client -autostart=on
  # via RDP_BROKER_LINK env (never argv) so securefile + proto.ParseConnectionLink own persistence.
  if [ -n "$LINK_VALUE" ]; then
    validate_link_syntax "$LINK_VALUE"
    RDP_BROKER_LINK="$LINK_VALUE" "$BIN_PATH" -autostart=on -socks "$SOCKS_ADDR"
  else
    "$BIN_PATH" -autostart=on -socks "$SOCKS_ADDR"
  fi
else
  if [ -n "$LINK_VALUE" ]; then
    save_owner_only_link_file "$LINK_FILE" "$LINK_VALUE"
    log "Saved connection link to $LINK_FILE (0600)"
  fi
  if [ "$ENABLE_AUTOSTART" -eq 1 ]; then
    "$BIN_PATH" -autostart=on -link-file "$LINK_FILE" -socks "$SOCKS_ADDR"
  fi
fi

if [ "$START_NOW" -eq 1 ]; then
  AUTOSTART_STATUS="$("$BIN_PATH" -autostart=status)"
  SERVICE_CONFIG="$(printf '%s\n' "$AUTOSTART_STATUS" | sed -n 's/^autostart: enabled (.*, config=\(.*\))$/\1/p')"
  [ -n "$SERVICE_CONFIG" ] || die "failed to determine autostart service config from: $AUTOSTART_STATUS"
  if [ "$GOOS" = "darwin" ]; then
    SERVICE_LABEL="$(basename "$SERVICE_CONFIG" .plist)"
    GUI_DOMAIN="gui/$(id -u)"
    launchctl bootout "$GUI_DOMAIN/$SERVICE_LABEL" >/dev/null 2>&1 || true
    launchctl bootstrap "$GUI_DOMAIN" "$SERVICE_CONFIG"
    log "Started launchd service ($SERVICE_CONFIG)"
  else
    UNIT_NAME="$(basename "$SERVICE_CONFIG")"
    systemctl --user restart "$UNIT_NAME"
    log "Started systemd --user service ($UNIT_NAME)"
  fi
fi

case ":${PATH:-}:" in
  *":$INSTALL_DIR:"*) ;;
  *)
    printf '\nNote: add %s to your PATH:\n  export PATH="%s:$PATH"\n' "$INSTALL_DIR" "$INSTALL_DIR"
    ;;
esac

printf '\nNext steps:\n'
if [ ! -s "$LINK_FILE" ]; then
  printf '  1. Supply your share link via RDP_BROKER_LINK (avoids argv/history), then press b in TUI to toggle autostart:\n'
  printf '     IFS= read -r RDP_BROKER_LINK; export RDP_BROKER_LINK\n'
  printf '     %s -socks %s\n' "$BIN_PATH" "$SOCKS_ADDR"
else
  printf '  Run interactive TUI (press b anytime to toggle start on boot):\n'
  printf '     %s -link-file %s -socks %s\n' "$BIN_PATH" "$LINK_FILE" "$SOCKS_ADDR"
fi
if [ "$START_NOW" -eq 1 ]; then
  printf '  Attach to running daemon:\n'
  printf '     %s -attach\n' "$BIN_PATH"
fi
