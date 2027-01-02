#!/bin/sh
set -eu

REPO="bubbleofmoon/rdp-broker"
VERSION="latest"
MIRROR_ONLY=0
PREFER_MIRROR=0
README_BOOTSTRAP=0
SERVER_RELEASE_TAG='@@SERVER_RELEASE_TAG@@'
BOOTSTRAP_GH=""
LISTEN=":3389"
PUBLIC_HOST=""
BBR=""
STREAM_IDLE=""
PSK_ARG=""
PSK_ARG_SET=0
PSK_FILE_SRC=""
NO_DECOY=0
FALLBACK="127.0.0.1:33890"
ADMIN_ADDR="127.0.0.1:9090"
LOCAL_BIN=""
UNINSTALL=0
PURGE=1
RECONFIGURE=0
MIGRATE=0
PRINT_LINK=0
TMP_DIR=""
TMP_PSK=""

BIN_PATH="/usr/local/bin/rdp-broker"
SERVICE_PATH="/etc/systemd/system/rdp-broker-server.service"
CONF_DIR="/etc/rdp-broker"
CREDENTIAL_ROOT="$CONF_DIR/xrdp-credentials"
CREDENTIAL_PAIR=""
STATE_DIR="/var/lib/rdp-broker"
PSK_DEST="$CONF_DIR/psk"
REPLAY_PATH="$STATE_DIR/rdp-broker-replay.log"
STATE_FILE="$STATE_DIR/server-daemon.json"

usage() {
  cat <<'EOF'
Manage the rdp-broker system service on Linux.

Usage:
  install-server.sh [options]

Options:
  --mirror-only         Download all supported public files through gh-proxy.com only
  --bootstrap           Use the README pins with the source installer
  --version <tag>       Release tag to install (default: latest, verified GitHub release)
  --listen <addr>       Control channel address with numeric port (default: :3389)
  --public-host <host>  Public host[:port] advertised in connection links
  --bbr / --no-bbr      Request BBR for new server connections or keep system defaults
  --stream-idle <time>  Inactivity limit for each application stream (default 30m, 0 disables)
  --psk <value>         Pre-shared key (discouraged in argv; prefer --psk-file or RDP_BROKER_PSK; auto-generated if omitted)
  --psk-file <path>     Copy pre-shared key from existing file
  --no-decoy            Skip xrdp decoy setup (uses -fallback "")
  --fallback <addr>     Decoy xrdp endpoint (default: 127.0.0.1:33890)
  --admin <addr>        Loopback Admin API address with numeric port (default: 127.0.0.1:9090)
  --binary <path>       Install from a local unified rdp-broker executable instead of downloading
  --migrate             Keep the existing v0.5 public listener, fallback and credentials
  --repo <owner/name>   GitHub repository (default: bubbleofmoon/rdp-broker)
  --print-link          Print connection link to stdout even in non-interactive sessions
  --uninstall           Stop/disable service and remove installation, keys and settings
  --purge               Accepted for compatibility (--uninstall already removes data)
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

# BEGIN shared release downloads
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

verify_wget_support() {
  vws_help="$(wget --help 2>&1 || true)"
  case "$vws_help" in *--https-only*) ;; *) die "wget does not support --https-only; please install curl or GNU wget" ;; esac
  case "$vws_help" in *--max-redirect*) ;; *) die "wget does not support --max-redirect; please install curl or GNU wget" ;; esac
  case "$vws_help" in *--server-response*) ;; *) die "wget does not support --server-response; please install curl or GNU wget" ;; esac
}

run_wget_with_deadline() {
  (
    rwd_seconds="$1"
    shift
    rwd_child=""
    rwd_watchdog=""
    trap '
      if [ -n "$rwd_watchdog" ]; then
        kill "$rwd_watchdog" 2>/dev/null || true
        wait "$rwd_watchdog" 2>/dev/null || true
      fi
      if [ -n "$rwd_child" ]; then
        kill -KILL "$rwd_child" 2>/dev/null || true
        wait "$rwd_child" 2>/dev/null || true
      fi
    ' EXIT
    trap 'exit 1' HUP INT TERM

    wget --no-config --no-netrc --no-hsts -q --https-only --max-redirect=0 --timeout=5 --tries=1 --server-response "$@" &
    rwd_child=$!
    (
      rwd_sleep=""
      trap '
        if [ -n "$rwd_sleep" ]; then
          kill "$rwd_sleep" 2>/dev/null || true
          wait "$rwd_sleep" 2>/dev/null || true
        fi
        exit 0
      ' HUP INT TERM
      sleep "$rwd_seconds" &
      rwd_sleep=$!
      if wait "$rwd_sleep"; then
        kill -KILL "$rwd_child" 2>/dev/null || true
      fi
    ) </dev/null >/dev/null 2>&1 &
    rwd_watchdog=$!
    rwd_rc=0
    wait "$rwd_child" || rwd_rc=$?
    rwd_child=""
    exit "$rwd_rc"
  )
}

# Only original, fixed public asset URLs may leave GitHub. Never pass a
# redirect (which may contain a signed query), a custom repo or a script.
release_mirror() {
  [ "${RDP_BROKER_NO_MIRROR:-0}" = 0 ] || return 0
  case "$1" in *[!A-Za-z0-9_./:-]*) return 0 ;; esac
  if printf '%s\n' "$1" | LC_ALL=C grep -Eq '^https://github\.com/(bubbleofmoon/rdp-broker/releases/download/v[0-9]+\.[0-9]+\.[0-9]+/(rdp-broker-(darwin|linux)-(amd64|arm64)(\.gz)?|SHA256SUMS\.txt(\.sigstore\.json)?)|cli/cli/releases/download/v2\.108\.0/gh_2\.108\.0_linux_(amd64|arm64)\.tar\.gz)$'; then
    printf 'https://gh-proxy.com/%s' "$1"
  fi
}

retryable_download() {
  case "$1:$2" in
    6:*|7:*|18:*|28:*|52:*|55:*|56:*|92:*|22:408|22:429|22:5??) return 0 ;;
    *) return 1 ;;
  esac
}

# Decompress only authenticated archives, and limit both output and disk
# usage. Keep the decompressor's exit status even on a non-pipefail shell.
expand_release_image() {
  release_step "Expanding verified archive..."
  eri_result="$(mktemp "$TMP_DIR/gzip-status.XXXXXX")"
  {
    eri_code=0
    gzip -dc < "$1" || eri_code=$?
    printf '%s\n' "$eri_code" > "$eri_result"
  } | head -c 134217729 > "$2"
  eri_size="$(wc -c < "$2" | tr -d '[:space:]')"
  if [ "$(cat "$eri_result")" != 0 ] || [ "$eri_size" -le 0 ] || [ "$eri_size" -gt 134217728 ]; then
    rm -f "$2"
    die "invalid or oversized compressed release"
  fi
  rm -f "$eri_result"
}

fetch_signed_image() {
  if has_cmd gzip && awk -v name="$ASSET.gz" '{f=$2;sub(/^\*/, "", f);sub(/^\.\//, "", f);if(f==name) found=1} END{exit !found}' "$TMP_DIR/SHA256SUMS.txt"; then
    fetch_url "$BASE_URL/$ASSET.gz" "$TMP_DIR/image.gz" 134217728 120
    verify_checksum "$TMP_DIR/SHA256SUMS.txt" "$ASSET.gz" "$TMP_DIR/image.gz"
    expand_release_image "$TMP_DIR/image.gz" "$1"
  else
    fetch_url "$BASE_URL/$ASSET" "$1" 134217728 120
  fi
  verify_checksum "$TMP_DIR/SHA256SUMS.txt" "$ASSET" "$1"
}

# Progress belongs on stderr. stdout can carry a tag, a checksum or a link.
release_step() {
  printf '[rdp-broker] %s\n' "$*" >&2
}

report_bytes() {
  # Sum redirect and payload times so the final reading never jumps back.
  LC_ALL=C awk -v source="$dl_route" -v name="$dl_name" -v n="$1" -v elapsed="$2" -v status="$3" '
    tolower($1) ~ /^http\// { length_seen=0 }
    tolower($1) == "content-length:" && $2 ~ /^[0-9]+\r?$/ { length_seen=$2+0 }
    END {
      percent=""
      if (status == "Done") percent=" 100%"
      else if (length_seen > 0 && n > 0 && n <= length_seen) percent=sprintf(" %d%%", 100*n/length_seen)
      printf "[rdp-broker] %s %s | %s%s | %.0f B | %s%.1f KiB/s | %.1fs\n", source, name, status, percent, n, (elapsed > 0 ? "" : ">="), n / 1024 / (elapsed > 0 ? elapsed : 1), elapsed
    }' "$dl_hdr" >&2
}

# Supervise a single GET. The watchdog covers DNS, headers and stalled reads
# even when the transport has already buffered a burst of fast data.
release_transfer() {
  (
    dl_pid="" dl_timer=""
    trap '
      ( : > "$dl_rcfile.done" ) 2>/dev/null || :
      if [ -n "$dl_timer" ]; then
        kill "$dl_timer" 2>/dev/null || :
        wait "$dl_timer" 2>/dev/null || :
      fi
      if [ -n "$dl_pid" ]; then
        kill -KILL "$dl_pid" 2>/dev/null || :
        wait "$dl_pid" 2>/dev/null || :
      fi
    ' EXIT
    trap 'exit 1' HUP INT TERM
    if [ "$dl_tool" = curl ]; then
      curl -q --proto =https -fsS --connect-timeout "$dl_idle" --speed-time "$dl_idle" --speed-limit 1 \
        --max-time "$dl_rem" --max-filesize "$dl_cap" -D "$dl_hdr" -o - \
        -w '%{stderr}%{time_total}\n' "$dl_url" 2>"$dl_rcfile.timing" &
    else
      wget --no-config --no-netrc --no-hsts -q --https-only --max-redirect=0 --timeout="$dl_idle" \
        --tries=1 --server-response -O - "$dl_url" 2>"$dl_hdr" &
    fi
    dl_pid=$!
    (
      dl_sleep=""
      trap 'if [ -n "$dl_sleep" ]; then kill "$dl_sleep" 2>/dev/null || :; wait "$dl_sleep" 2>/dev/null || :; fi; exit 0' HUP INT TERM
      dl_prev=0 dl_tick=0
      # Four samples per second keep a partially received response within
      # one sample of the idle deadline. Limit user feedback to once a second.
      [ ! -f "$dl_rcfile.done" ] || exit 0
      dl_silent="$(LC_ALL=C awk -v old="$dl_elapsed" 'BEGIN {print int(old*4)}')"
      while [ ! -f "$dl_rcfile.done" ]; do
        LC_ALL=C sleep 0.25 &
        dl_sleep=$!
        wait "$dl_sleep" || exit 0
        dl_sleep=""
        [ ! -f "$dl_rcfile.done" ] || exit 0
        dl_tick=$((dl_tick + 1))
        dl_size="$(wc -c < "$dl_dest")"
        if [ "$dl_size" -gt "$dl_prev" ]; then
          dl_silent=0
          dl_prev=$dl_size
        else
          dl_silent=$((dl_silent + 1))
        fi
        if [ $((dl_tick % 4)) -eq 0 ]; then
          if [ "$dl_size" -gt 0 ]; then dl_phase=Downloading; else dl_phase=Waiting; fi
          dl_live="$(LC_ALL=C awk -v old="$dl_elapsed" -v tick="$dl_tick" 'BEGIN {print old+tick/4}')"
          report_bytes "$dl_size" "$dl_live" "$dl_phase"
        fi
        if [ "$dl_silent" -ge $((dl_idle * 4)) ] || [ "$dl_tick" -ge $((dl_rem * 4)) ]; then
          [ ! -f "$dl_rcfile.done" ] || exit 0
          : > "$dl_rcfile.timeout"
          kill -KILL "$dl_pid" 2>/dev/null || :
          exit 0
        fi
      done
    ) </dev/null >/dev/null &
    dl_timer=$!
    dl_exit=0
    wait "$dl_pid" 2>/dev/null || dl_exit=$?
    dl_pid=""
    case "$dl_exit" in
      137|265) dl_exit=137 ;;
    esac
    printf '%s\n' "$dl_exit" > "$dl_rcfile"
    : > "$dl_rcfile.done"
  ) | if has_cmd stdbuf; then stdbuf -o0 head -c "$((dl_cap + 1))"; else head -c "$((dl_cap + 1))"; fi > "$dl_dest"
}

# Restart from the original public URL after a retryable transport error.
# Do not forward a Location header, query, credentials or arbitrary files.
fetch_url() {
  dl_original="$1" dl_dest="$2" dl_cap="${3:-134217728}"
  dl_mirror="$(release_mirror "$dl_original")"
  dl_name="${dl_original##*/}"
  case "$dl_name" in ''|*[!A-Za-z0-9_.-]*) dl_name="release file" ;; esac
  dl_url=$dl_original dl_route=GitHub dl_idle=5
  if [ "$MIRROR_ONLY" = 1 ] || { [ "$PREFER_MIRROR" = 1 ] && [ -n "$dl_mirror" ]; }; then
    [ -n "$dl_mirror" ] || die "mirror-only mode requires an approved public file and an enabled mirror"
    dl_url=$dl_mirror dl_route=Mirror dl_idle=12
  fi
  if has_cmd curl; then dl_tool=curl
  elif has_cmd wget; then verify_wget_support; dl_tool=wget
  else die "install curl or GNU wget"; fi
  dl_start="$(date +%s)"
  dl_deadline=$((dl_start + ${4:-120}))
  dl_hdr="$(mktemp "${TMP_DIR:-/tmp}/.http.hdr.XXXXXX")"
  dl_rcfile="$(mktemp "${TMP_DIR:-/tmp}/.http.rc.XXXXXX")"
  dl_hops=0 dl_elapsed=0
  release_step "$dl_route $dl_name | Waiting for data (idle limit $dl_idle s)"
  while :; do
    if [ "$dl_route" = GitHub ]; then
      (check_allowlisted_github_url "$dl_url") 2>/dev/null || die "refusing unexpected download URL"
    fi
    dl_now="$(date +%s)"
    dl_rem=$((dl_deadline - dl_now))
    [ "$dl_rem" -gt 0 ] || die "download deadline exceeded for $dl_name"
    : > "$dl_hdr"
    : > "$dl_rcfile"
    rm -f "$dl_rcfile.timeout" "$dl_rcfile.done"
    : > "$dl_dest"
    if [ "${dl_elapsed%%.*}" -ge "$dl_idle" ]; then
      dl_rc=28 dl_status=""
    else
      release_transfer || die "could not write $dl_name"
      rm -f "$dl_rcfile.done"
      dl_rc="$(cat "$dl_rcfile")"
      case "$dl_rc" in
        0|[123456789]|[123456789][0123456789]|1[0123456789][0123456789]|2[01234][0123456789]|25[012345]) ;;
        *)
          rm -f "$dl_dest" "$dl_hdr" "$dl_rcfile" "$dl_rcfile.timeout" "$dl_rcfile.done"
          die "$dl_route download failed for $dl_name (invalid exit status)" ;;
      esac
      dl_status="$(extract_http_status "$dl_hdr")"
      if [ -f "$dl_rcfile.timeout" ] && [ "$dl_rc" = 137 ]; then
        dl_rc=28
      elif [ "$dl_tool" = wget ]; then
        case "$dl_rc:$dl_status" in
          4:*) dl_rc=56 ;;
          8:301|8:302|8:303|8:307|8:308) dl_rc=0 ;;
          8:*) dl_rc=22 ;;
        esac
      fi
      rm -f "$dl_rcfile.timeout"
    fi
    dl_prior=$dl_elapsed
    dl_elapsed=$(( $(date +%s) - dl_start ))
    if [ -f "$dl_rcfile.timing" ]; then
      dl_time="$(LC_ALL=C awk '/^[0-9]+[.][0-9]+$/ {print;exit}' "$dl_rcfile.timing")"
      if [ -n "$dl_time" ]; then
        dl_elapsed="$(LC_ALL=C awk -v old="$dl_prior" -v hop="$dl_time" 'BEGIN {printf "%.6f", old+hop}')"
      fi
      rm -f "$dl_rcfile.timing"
    fi
    dl_bytes="$(wc -c < "$dl_dest" | tr -d '[:space:]')"
    if [ "$dl_bytes" -gt "$dl_cap" ]; then
      rm -f "$dl_dest" "$dl_hdr" "$dl_rcfile" "$dl_rcfile.done"
      die "downloaded file exceeds size limit for $dl_name"
    fi
    case "$dl_rc:$dl_status" in
      0:200)
        [ "$dl_bytes" -gt 0 ] || die "empty response for $dl_name"
        if [ "$dl_route" = Mirror ]; then PREFER_MIRROR=1; fi
        report_bytes "$dl_bytes" "$dl_elapsed" Done
        rm -f "$dl_hdr" "$dl_rcfile" "$dl_rcfile.done"
        return 0 ;;
      0:301|0:302|0:303|0:307|0:308)
        [ "$dl_route" = GitHub ] || die "release mirror redirects are not allowed"
        dl_hops=$((dl_hops + 1))
        [ "$dl_hops" -le 10 ] || die "too many redirects for $dl_name"
        dl_loc="$(extract_single_location "$dl_hdr" "$dl_name")"
        dl_url="$(resolve_redirect_url "$dl_url" "$dl_loc")"
        continue ;;
    esac
    rm -f "$dl_dest"
    if [ "$dl_route" = GitHub ] && [ -n "$dl_mirror" ] && retryable_download "$dl_rc" "$dl_status"; then
      dl_url=$dl_mirror dl_route=Mirror dl_idle=12
      dl_start="$(date +%s)" dl_elapsed=0
      release_step "GitHub interrupted. Trying gh-proxy.com for $dl_name (idle limit 12 s)"
      continue
    fi
    rm -f "$dl_hdr" "$dl_rcfile" "$dl_rcfile.done"
    die "$dl_route download failed for $dl_name (HTTP ${dl_status:-none}, exit ${dl_rc:-unknown})"
  done
}
# Same public verification material as the native verifiers. gh expects JSONL.
# The installer tests compare this line to internal/releaseverify/trusted_root.json.
write_release_root() {
  cat > "$TMP_DIR/root.jsonl" <<'TRUSTED_ROOT'
{"mediaType":"application/vnd.dev.sigstore.trustedroot+json;version=0.1","tlogs":[{"baseUrl":"https://rekor.sigstore.dev","hashAlgorithm":"SHA2_256","publicKey":{"rawBytes":"MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE2G2Y+2tabdTV5BcGiBIx0a9fAFwrkBbmLSGtks4L3qX6yYY0zufBnhC8Ur/iy55GhWP/9A/bY2LhC30M9+RYtw==","keyDetails":"PKIX_ECDSA_P256_SHA_256","validFor":{"start":"2021-01-12T11:53:27Z"}},"logId":{"keyId":"wNI9atQGlz+VWfO6LRygH4QUfY/8W4RFwiT5i5WRgB0="}},{"baseUrl":"https://log2025-1.rekor.sigstore.dev","hashAlgorithm":"SHA2_256","publicKey":{"rawBytes":"MCowBQYDK2VwAyEAt8rlp1knGwjfbcXAYPYAkn0XiLz1x8O4t0YkEhie244=","keyDetails":"PKIX_ED25519","validFor":{"start":"2025-09-23T00:00:00Z"}},"logId":{"keyId":"zxGZFVvd0FEmjR8WrFwMdcAJ9vtaY/QXf44Y1wUeP6A="}}],"certificateAuthorities":[{"subject":{"organization":"sigstore.dev","commonName":"sigstore"},"uri":"https://fulcio.sigstore.dev","certChain":{"certificates":[{"rawBytes":"MIIB+DCCAX6gAwIBAgITNVkDZoCiofPDsy7dfm6geLbuhzAKBggqhkjOPQQDAzAqMRUwEwYDVQQKEwxzaWdzdG9yZS5kZXYxETAPBgNVBAMTCHNpZ3N0b3JlMB4XDTIxMDMwNzAzMjAyOVoXDTMxMDIyMzAzMjAyOVowKjEVMBMGA1UEChMMc2lnc3RvcmUuZGV2MREwDwYDVQQDEwhzaWdzdG9yZTB2MBAGByqGSM49AgEGBSuBBAAiA2IABLSyA7Ii5k+pNO8ZEWY0ylemWDowOkNa3kL+GZE5Z5GWehL9/A9bRNA3RbrsZ5i0JcastaRL7Sp5fp/jD5dxqc/UdTVnlvS16an+2Yfswe/QuLolRUCrcOE2+2iA5+tzd6NmMGQwDgYDVR0PAQH/BAQDAgEGMBIGA1UdEwEB/wQIMAYBAf8CAQEwHQYDVR0OBBYEFMjFHQBBmiQpMlEk6w2uSu1KBtPsMB8GA1UdIwQYMBaAFMjFHQBBmiQpMlEk6w2uSu1KBtPsMAoGCCqGSM49BAMDA2gAMGUCMH8liWJfMui6vXXBhjDgY4MwslmN/TJxVe/83WrFomwmNf056y1X48F9c4m3a3ozXAIxAKjRay5/aj/jsKKGIkmQatjI8uupHr/+CxFvaJWmpYqNkLDGRU+9orzh5hI2RrcuaQ=="}]},"validFor":{"start":"2021-03-07T03:20:29Z","end":"2022-12-31T23:59:59.999Z"}},{"subject":{"organization":"sigstore.dev","commonName":"sigstore"},"uri":"https://fulcio.sigstore.dev","certChain":{"certificates":[{"rawBytes":"MIICGjCCAaGgAwIBAgIUALnViVfnU0brJasmRkHrn/UnfaQwCgYIKoZIzj0EAwMwKjEVMBMGA1UEChMMc2lnc3RvcmUuZGV2MREwDwYDVQQDEwhzaWdzdG9yZTAeFw0yMjA0MTMyMDA2MTVaFw0zMTEwMDUxMzU2NThaMDcxFTATBgNVBAoTDHNpZ3N0b3JlLmRldjEeMBwGA1UEAxMVc2lnc3RvcmUtaW50ZXJtZWRpYXRlMHYwEAYHKoZIzj0CAQYFK4EEACIDYgAE8RVS/ysH+NOvuDZyPIZtilgUF9NlarYpAd9HP1vBBH1U5CV77LSS7s0ZiH4nE7Hv7ptS6LvvR/STk798LVgMzLlJ4HeIfF3tHSaexLcYpSASr1kS0N/RgBJz/9jWCiXno3sweTAOBgNVHQ8BAf8EBAMCAQYwEwYDVR0lBAwwCgYIKwYBBQUHAwMwEgYDVR0TAQH/BAgwBgEB/wIBADAdBgNVHQ4EFgQU39Ppz1YkEZb5qNjpKFWixi4YZD8wHwYDVR0jBBgwFoAUWMAeX5FFpWapesyQoZMi0CrFxfowCgYIKoZIzj0EAwMDZwAwZAIwPCsQK4DYiZYDPIaDi5HFKnfxXx6ASSVmERfsynYBiX2X6SJRnZU84/9DZdnFvvxmAjBOt6QpBlc4J/0DxvkTCqpclvziL6BCCPnjdlIB3Pu3BxsPmygUY7Ii2zbdCdliiow="},{"rawBytes":"MIIB9zCCAXygAwIBAgIUALZNAPFdxHPwjeDloDwyYChAO/4wCgYIKoZIzj0EAwMwKjEVMBMGA1UEChMMc2lnc3RvcmUuZGV2MREwDwYDVQQDEwhzaWdzdG9yZTAeFw0yMTEwMDcxMzU2NTlaFw0zMTEwMDUxMzU2NThaMCoxFTATBgNVBAoTDHNpZ3N0b3JlLmRldjERMA8GA1UEAxMIc2lnc3RvcmUwdjAQBgcqhkjOPQIBBgUrgQQAIgNiAAT7XeFT4rb3PQGwS4IajtLk3/OlnpgangaBclYpsYBr5i+4ynB07ceb3LP0OIOZdxexX69c5iVuyJRQ+Hz05yi+UF3uBWAlHpiS5sh0+H2GHE7SXrk1EC5m1Tr19L9gg92jYzBhMA4GA1UdDwEB/wQEAwIBBjAPBgNVHRMBAf8EBTADAQH/MB0GA1UdDgQWBBRYwB5fkUWlZql6zJChkyLQKsXF+jAfBgNVHSMEGDAWgBRYwB5fkUWlZql6zJChkyLQKsXF+jAKBggqhkjOPQQDAwNpADBmAjEAj1nHeXZp+13NWBNa+EDsDP8G1WWg1tCMWP/WHPqpaVo0jhsweNFZgSs0eE7wYI4qAjEA2WB9ot98sIkoF3vZYdd3/VtWB5b9TNMea7Ix/stJ5TfcLLeABLE4BNJOsQ4vnBHJ"}]},"validFor":{"start":"2022-04-13T20:06:15Z"}}],"ctlogs":[{"baseUrl":"https://ctfe.sigstore.dev/test","hashAlgorithm":"SHA2_256","publicKey":{"rawBytes":"MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEbfwR+RJudXscgRBRpKX1XFDy3PyudDxz/SfnRi1fT8ekpfBd2O1uoz7jr3Z8nKzxA69EUQ+eFCFI3zeubPWU7w==","keyDetails":"PKIX_ECDSA_P256_SHA_256","validFor":{"start":"2021-03-14T00:00:00Z","end":"2022-10-31T23:59:59.999Z"}},"logId":{"keyId":"CGCS8ChS/2hF0dFrJ4ScRWcYrBY9wzjSbea8IgY2b3I="}},{"baseUrl":"https://ctfe.sigstore.dev/2022","hashAlgorithm":"SHA2_256","publicKey":{"rawBytes":"MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEiPSlFi0CmFTfEjCUqF9HuCEcYXNKAaYalIJmBZ8yyezPjTqhxrKBpMnaocVtLJBI1eM3uXnQzQGAJdJ4gs9Fyw==","keyDetails":"PKIX_ECDSA_P256_SHA_256","validFor":{"start":"2022-10-20T00:00:00Z"}},"logId":{"keyId":"3T0wasbHETJjGR4cmWc3AqJKXrjePK3/h4pygC8p7o4="}}],"timestampAuthorities":[{"subject":{"organization":"sigstore.dev","commonName":"sigstore-tsa-selfsigned"},"uri":"https://timestamp.sigstore.dev/api/v1/timestamp","certChain":{"certificates":[{"rawBytes":"MIICEDCCAZagAwIBAgIUOhNULwyQYe68wUMvy4qOiyojiwwwCgYIKoZIzj0EAwMwOTEVMBMGA1UEChMMc2lnc3RvcmUuZGV2MSAwHgYDVQQDExdzaWdzdG9yZS10c2Etc2VsZnNpZ25lZDAeFw0yNTA0MDgwNjU5NDNaFw0zNTA0MDYwNjU5NDNaMC4xFTATBgNVBAoTDHNpZ3N0b3JlLmRldjEVMBMGA1UEAxMMc2lnc3RvcmUtdHNhMHYwEAYHKoZIzj0CAQYFK4EEACIDYgAE4ra2Z8hKNig2T9kFjCAToGG30jky+WQv3BzL+mKvh1SKNR/UwuwsfNCg4sryoYAd8E6isovVA3M4aoNdm9QDi50Z8nTEyvqgfDPtTIwXItfiW/AFf1V7uwkbkAoj0xxco2owaDAOBgNVHQ8BAf8EBAMCB4AwHQYDVR0OBBYEFIn9eUOHz9BlRsMCRscsc1t9tOsDMB8GA1UdIwQYMBaAFJjsAe9/u1H/1JUeb4qImFMHic6/MBYGA1UdJQEB/wQMMAoGCCsGAQUFBwMIMAoGCCqGSM49BAMDA2gAMGUCMDtpsV/6KaO0qyF/UMsX2aSUXKQFdoGTptQGc0ftq1csulHPGG6dsmyMNd3JB+G3EQIxAOajvBcjpJmKb4Nv+2Taoj8Uc5+b6ih6FXCCKraSqupe07zqswMcXJTe1cExvHvvlw=="},{"rawBytes":"MIIB9zCCAXygAwIBAgIUV7f0GLDOoEzIh8LXSW80OJiUp14wCgYIKoZIzj0EAwMwOTEVMBMGA1UEChMMc2lnc3RvcmUuZGV2MSAwHgYDVQQDExdzaWdzdG9yZS10c2Etc2VsZnNpZ25lZDAeFw0yNTA0MDgwNjU5NDNaFw0zNTA0MDYwNjU5NDNaMDkxFTATBgNVBAoTDHNpZ3N0b3JlLmRldjEgMB4GA1UEAxMXc2lnc3RvcmUtdHNhLXNlbGZzaWduZWQwdjAQBgcqhkjOPQIBBgUrgQQAIgNiAAQUQNtfRT/ou3YATa6wB/kKTe70cfJwyRIBovMnt8RcJph/COE82uyS6FmppLLL1VBPGcPfpQPYJNXzWwi8icwhKQ6W/Qe2h3oebBb2FHpwNJDqo+TMaC/tdfkv/ElJB72jRTBDMA4GA1UdDwEB/wQEAwIBBjASBgNVHRMBAf8ECDAGAQH/AgEAMB0GA1UdDgQWBBSY7AHvf7tR/9SVHm+KiJhTB4nOvzAKBggqhkjOPQQDAwNpADBmAjEAwGEGrfGZR1cen1R8/DTVMI943LssZmJRtDp/i7SfGHmGRP6gRbuj9vOK3b67Z0QQAjEAuT2H673LQEaHTcyQSZrkp4mX7WwkmF+sVbkYY5mXN+RMH13KUEHHOqASaemYWK/E"}]},"validFor":{"start":"2025-07-04T00:00:00Z"}}]}
TRUSTED_ROOT
}

validate_download_mode() {
  [ "$MIRROR_ONLY" = 1 ] || return 0
  [ "${RDP_BROKER_NO_MIRROR:-0}" = 0 ] || die "--mirror-only conflicts with RDP_BROKER_NO_MIRROR"
  [ "$REPO" = bubbleofmoon/rdp-broker ] || die "--mirror-only requires the official repository"
}
# END shared release downloads

resolve_latest_tag() {
  [ "$MIRROR_ONLY" = 0 ] || die "mirror-only mode requires a fixed release"
  latest_url="https://github.com/$REPO/releases/latest"
  fetch_deadline=$(( $(date +%s) + 5 ))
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
    rem=$(( fetch_deadline - $(date +%s) ))
    if [ "$rem" -le 0 ]; then
      rm -f "$hdr_file"
      die "release tag resolution deadline exceeded for $latest_url"
    fi
    if has_cmd curl; then
      curl -q --proto =https -fsSI --connect-timeout 5 --max-time "$rem" -D "$hdr_file" -o /dev/null "$cur_url" || die "cannot resolve latest release"
    else
      verify_wget_support
      r=0
      run_wget_with_deadline "$rem" --spider "$cur_url" 2>"$hdr_file" || r=$?
      [ "$r" -eq 0 ] || [ "$r" -eq 8 ] || die "cannot resolve latest release"
    fi
    HTTP_HOP_STATUS="$(extract_http_status "$hdr_file")"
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
  validate_tag "resolved release tag" "$tag"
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

# Use the installed verifier when available. A clean Linux host can bootstrap
# a private copy from the exact upstream archives pinned by this installer.
# Pins match cli/cli v2.108.0, gh_2.108.0_checksums.txt.
bootstrap_verifier() {
  if has_cmd gh; then
    local_gh="$(command -v gh)"
    case "$local_gh" in /*) ;; *) die "GitHub CLI path must be absolute" ;; esac
    if [ -L "$local_gh" ]; then local_gh="$(realpath "$local_gh")"; fi
    validate_root_install_binary "$local_gh"
    if (unset RDP_BROKER_LINK RDP_BROKER_PSK RDP_BROKER_ADMIN_TOKEN
        GH_PROMPT_DISABLED=1 GH_NO_UPDATE_NOTIFIER=1 "$local_gh" attestation verify --help </dev/null 2>/dev/null) |
        grep -q -- '--deny-self-hosted-runners'; then
      return
    fi
  fi
  [ "${GOOS:-linux}" = linux ] || die "install GitHub CLI with attestation support on macOS"
  case "${GOARCH:-${ARCH:-}}" in
    amd64) verifier_arch=amd64; verifier_hash=09e70fd99387e52be0194131aafbac111d3404970ccc0a936f77654bba5f691e ;;
    arm64) verifier_arch=arm64; verifier_hash=46bb1b078dc84ce817b6a14dc1eeb3e1d7c7e6c16f61a84b73ed8a2f4466df02 ;;
    *) die "unsupported verifier architecture" ;;
  esac
  verifier_name="gh_2.108.0_linux_$verifier_arch"
  log "Preparing the pinned GitHub release verifier..."
  fetch_url "https://github.com/cli/cli/releases/download/v2.108.0/$verifier_name.tar.gz" "$TMP_DIR/gh.tar.gz" 33554432 120
  [ "$(sha256_file "$TMP_DIR/gh.tar.gz")" = "$verifier_hash" ] || die "GitHub CLI digest mismatch"
  BOOTSTRAP_GH="$TMP_DIR/gh"
  release_step "Unpacking the verified release tool..."
  tar -xOzf "$TMP_DIR/gh.tar.gz" "$verifier_name/bin/gh" > "$BOOTSTRAP_GH"
  chmod 0700 "$BOOTSTRAP_GH"
}

install_verifier() {
  [ -n "${BOOTSTRAP_GH:-}" ] || return 0
  tools_dir="$1/.rdp-broker-tools"
  [ -e "$tools_dir" ] || mkdir -m 0755 "$tools_dir"
  check_safe_root_dir "$tools_dir"
  [ ! -L "$tools_dir/gh" ] && [ ! -d "$tools_dir/gh" ] || die "unsafe verifier target"
  tmp_gh="$(mktemp "$tools_dir/.gh.XXXXXX")"
  cp "$BOOTSTRAP_GH" "$tmp_gh"
  chmod 0755 "$tmp_gh"
  mv -f "$tmp_gh" "$tools_dir/gh"
}

record_installation() {
  marker="$1/.rdp-broker.install"
  [ ! -L "$marker" ] && [ ! -d "$marker" ] || die "unsafe installation marker"
  tmp_record="$(mktemp "$1/.rdp-broker.install.XXXXXX")"
  printf '%s\n' rdp-broker-v1 > "$tmp_record"
  chmod 0644 "$tmp_record"
  mv -f "$tmp_record" "$marker"
}

remove_verifier() {
  marker="$1/.rdp-broker.install"
  [ ! -L "$marker" ] && [ -f "$marker" ] && [ "$(cat "$marker")" = rdp-broker-v1 ] || return 0
  tools_dir="$1/.rdp-broker-tools"
  if [ -e "$tools_dir" ] || [ -L "$tools_dir" ]; then
    check_safe_root_dir "$tools_dir"
    rm -f "$tools_dir/gh"
    rmdir "$tools_dir" 2>/dev/null || :
  fi
  rm -f "$marker"
}

fetch_verified_release() {
  if [ -n "${BOOTSTRAP_GH:-}" ]; then
    gh_bin="$BOOTSTRAP_GH"
  else
    gh_bin="$(command -v gh)" || die "install GitHub CLI (gh) with attestation support to download releases"
    case "$gh_bin" in
      /*) ;;
      *) die "GitHub CLI must be installed on an absolute PATH entry" ;;
    esac
    if [ -L "$gh_bin" ]; then
      gh_bin="$(realpath "$gh_bin")" || die "cannot resolve GitHub CLI path"
    fi
    validate_root_install_binary "$gh_bin"
  fi
  fetch_url "$BASE_URL/SHA256SUMS.txt" "$TMP_DIR/SHA256SUMS.txt" 1048576 20
  fetch_url "$BASE_URL/SHA256SUMS.txt.sigstore.json" "$TMP_DIR/SHA256SUMS.txt.sigstore.json" 1048576 20
  (
    unset RDP_BROKER_LINK RDP_BROKER_PSK RDP_BROKER_ADMIN_TOKEN
    release_step "Verifying the signed release offline..."
    write_release_root
    GH_HOST=github.com GH_PROMPT_DISABLED=1 GH_NO_UPDATE_NOTIFIER=1 \
      "$gh_bin" attestation verify "$TMP_DIR/SHA256SUMS.txt" \
      --bundle "$TMP_DIR/SHA256SUMS.txt.sigstore.json" --repo "$REPO" \
      --signer-workflow "$REPO/.github/workflows/release.yml" \
      --source-ref "refs/tags/$TAG" --deny-self-hosted-runners \
      --custom-trusted-root "$TMP_DIR/root.jsonl" </dev/null
  ) || die "release attestation verification failed for $REPO $TAG (check the signature and gh version)"
  fetch_signed_image "$1"
}

verify_checksum() {
  release_step "Checking SHA-256 for $2..."
  sums_file="$1"
  asset_name="$2"
  target_file="$3"
  expected="$(awk -v name="$asset_name" '{
    f=$2; sub(/^\*/, "", f); sub(/^\.\//, "", f)
    if (f == name) {
      if (++seen > 1 || NF != 2 || length($1) != 64 || $1 ~ /[^0-9a-fA-F]/) exit 1
      print tolower($1)
    }
  }' "$sums_file")" || die "invalid or duplicate checksum for $asset_name"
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

check_safe_root_component() {
  csrc_dir="$1"
  [ ! -L "$csrc_dir" ] || die "refusing symlink directory: $csrc_dir"
  [ -d "$csrc_dir" ] || die "expected directory does not exist: $csrc_dir"
  csrc_uid="$(stat -c '%u' "$csrc_dir" 2>/dev/null || true)"
  [ "$csrc_uid" = "0" ] || die "unsafe non-root owner (uid=${csrc_uid:-unknown}) on directory: $csrc_dir"
  csrc_perm="$(ls -ld "$csrc_dir" | awk '{print $1}')"
  case "$(printf '%.10s' "$csrc_perm")" in
    ?????w????|????????w?)
      die "unsafe group/world-writable system directory: $csrc_dir ($csrc_perm)" ;;
  esac
}

check_safe_root_dir() {
  csrd_dir="$1"
  case "$csrd_dir" in
    /*) ;;
    *) die "system directory path must be absolute: $csrd_dir" ;;
  esac
  while [ "$csrd_dir" != "/" ]; do
    case "$csrd_dir" in
      */) csrd_dir="${csrd_dir%/}" ;;
      *) break ;;
    esac
  done
  check_safe_root_component "/"
  [ "$csrd_dir" != "/" ] || return 0
  csrd_cur=""
  csrd_rem="${csrd_dir#/}"
  while [ -n "$csrd_rem" ]; do
    csrd_seg="${csrd_rem%%/*}"
    if [ "$csrd_seg" = "$csrd_rem" ]; then
      csrd_rem=""
    else
      csrd_rem="${csrd_rem#*/}"
    fi
    [ -n "$csrd_seg" ] && [ "$csrd_seg" != "." ] || continue
    [ "$csrd_seg" != ".." ] || die "refusing '..' in system directory path: $csrd_dir"
    csrd_cur="${csrd_cur}/${csrd_seg}"
    check_safe_root_component "$csrd_cur"
  done
}

validate_root_install_binary() {
  vrib_path="$1"
  check_safe_root_dir "$(dirname "$vrib_path")"
  [ ! -L "$vrib_path" ] && [ -f "$vrib_path" ] && [ -x "$vrib_path" ] ||
    die "refusing non-regular, symlink, or non-executable local server binary: $vrib_path"
  [ "$(stat -c '%u' "$vrib_path")" = "0" ] ||
    die "local server binary must be owned by root: $vrib_path"
  vrib_mode="$(stat -c '%a' "$vrib_path")"
  case "$vrib_mode" in
    ''|*[!0-7]*) die "cannot read local server binary mode: $vrib_path" ;;
  esac
  [ "$(( 0$vrib_mode & 06022 ))" -eq 0 ] ||
    die "refusing setuid/setgid or group/world-writable local server binary: $vrib_path"
  # Linux folds the ACL mask into the group mode bits. Also reject masked
  # write grants to named principals when getfacl can inspect the ACL.
  if has_cmd getfacl; then
    vrib_acl="$(getfacl -cpn -- "$vrib_path")" || die "cannot read local server binary ACL: $vrib_path"
    if printf '%s\n' "$vrib_acl" | grep -Eq '^(user:([1-9][0-9]*)|group:[0-9]+):.w'; then
      die "refusing non-root writable ACL on local server binary: $vrib_path"
    fi
  fi
}

create_safe_root_tmpdir() {
  for cand in /tmp /var/tmp /run; do
    [ ! -L "$cand" ] && [ -d "$cand" ] || continue
    c_uid="$(stat -c '%u' "$cand" 2>/dev/null || true)"
    [ "$c_uid" = "0" ] || continue
    c_perm="$(printf '%.10s' "$(ls -ld "$cand" | awk '{print $1}')")"
    case "$c_perm" in
      ?????w????|????????w?)
        case "$c_perm" in
          ?????????[tT]) ;;
          *) continue ;;
        esac
        ;;
    esac
    safe_tmp="$(umask 077 && TMPDIR="$cand" mktemp -d "$cand/rdp-broker-install.XXXXXX")"
    [ ! -L "$safe_tmp" ] && [ -d "$safe_tmp" ] || die "unsafe temporary staging dir: $safe_tmp"
    [ "$(stat -c '%u' "$safe_tmp" 2>/dev/null || true)" = "0" ] || die "temporary staging dir not owned by root: $safe_tmp"
    TMP_DIR="$safe_tmp"
    return 0
  done
  die "no safe root-owned temporary directory found (/tmp, /var/tmp, /run)"
}

stage_psk_file_safely() {
  sps_src="$1"
  sps_dst="$2"
  sps_allow_broker_gid="${3:-0}"
  sps_parent="$(dirname "$sps_src")"
  case "$sps_parent" in
    /*) ;;
    .) sps_parent="$(pwd -P)" ;;
    *) sps_parent="$(pwd -P)/$sps_parent" ;;
  esac
  check_safe_root_dir "$sps_parent"
  [ ! -L "$sps_src" ] || die "refusing symlink PSK file: $sps_src"
  [ -f "$sps_src" ] || die "PSK file is missing or not a regular file: $sps_src"

  if has_cmd python3; then
    if ! python3 -I - "$sps_src" "$sps_dst" "$sps_allow_broker_gid" <<'PY'
import errno, grp, os, stat, struct, sys

def verify_psk_acl(fd, file_gid, allowed_gids, broker_gid):
    try:
        acl = os.getxattr(fd, "system.posix_acl_access")
    except OSError as exc:
        if exc.errno in (errno.ENODATA, errno.EOPNOTSUPP, errno.ENOSYS):
            return
        raise
    if len(acl) < 12 or (len(acl) - 4) % 8 or struct.unpack_from("<I", acl)[0] != 2:
        raise ValueError("invalid PSK POSIX access ACL")
    for tag, perm, ident in struct.iter_unpack("<HHI", acl[4:]):
        if perm > 7 or tag not in (0x01, 0x02, 0x04, 0x08, 0x10, 0x20):
            raise ValueError("invalid PSK POSIX access ACL entry")
        if perm == 0 or tag == 0x01:  # ACL_USER_OBJ
            continue
        if tag == 0x04 and file_gid in allowed_gids and perm == 4:  # ACL_GROUP_OBJ
            continue
        if tag == 0x08 and ident == broker_gid and perm == 4:  # ACL_GROUP
            continue
        if tag == 0x10 and perm == 4:  # ACL_MASK
            continue
        raise PermissionError("PSK access ACL grants permissions to a disallowed principal")

src, dst, allow_broker = sys.argv[1], sys.argv[2], sys.argv[3] == "1"
fd = os.open(src, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0))
try:
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        sys.stderr.write(f"PSK file is not a regular file: {src}\n")
        sys.exit(2)
    if st.st_uid != 0:
        sys.stderr.write(f"PSK file must be owned by root (uid={st.st_uid}): {src}\n")
        sys.exit(2)
    mode = stat.S_IMODE(st.st_mode)
    allowed_gid = {0}
    broker_gid = None
    if allow_broker:
        try:
            broker_gid = grp.getgrnam("rdp-broker").gr_gid
            allowed_gid.add(broker_gid)
        except KeyError:
            pass
    if st.st_mode & (stat.S_ISUID | stat.S_ISGID | stat.S_ISVTX):
        sys.stderr.write(f"PSK file has forbidden special mode bits: {src}\n")
        sys.exit(2)
    if (mode & 0o037) != 0 or ((mode & 0o040) != 0 and st.st_gid not in allowed_gid):
        sys.stderr.write(f"PSK file has unsafe permissions {oct(mode)}: {src}\n")
        sys.exit(2)
    verify_psk_acl(fd, st.st_gid, allowed_gid, broker_gid)
    data = b""
    while len(data) < 4097:
        chunk = os.read(fd, 4097 - len(data))
        if not chunk:
            break
        data += chunk
finally:
    os.close(fd)
if len(data) == 0 or len(data) > 4096 or len(data.strip()) == 0:
    sys.stderr.write(f"PSK file empty, whitespace-only, or exceeds 4096 bytes: {src}\n")
    sys.exit(2)
out_fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
try:
    os.write(out_fd, data)
finally:
    os.close(out_fd)
PY
    then
      die "refusing unsafe or invalid PSK file: $sps_src"
    fi
    return 0
  fi

  sps_uid="$(stat -c '%u' "$sps_src" 2>/dev/null || true)"
  sps_gid="$(stat -c '%g' "$sps_src" 2>/dev/null || true)"
  [ "$sps_uid" = "0" ] || die "PSK file must be owned by root (uid=${sps_uid:-unknown}): $sps_src"
  sps_perm="$(stat -c '%a' "$sps_src")"
  case "$sps_perm" in
    ''|*[!0-7]*) die "cannot read PSK file mode: $sps_src" ;;
  esac
  sps_mode=$(( 0$sps_perm ))
  [ "$(( sps_mode & 07000 ))" -eq 0 ] || die "PSK file has forbidden special mode bits: $sps_src ($sps_perm)"
  [ "$(( sps_mode & 0037 ))" -eq 0 ] || die "PSK file has unsafe permissions: $sps_src ($sps_perm)"
  sps_broker_gid=""
  if [ "$sps_allow_broker_gid" -eq 1 ]; then
    sps_broker_gid="$(getent group rdp-broker 2>/dev/null | cut -d: -f3 || true)"
  fi
  if [ "$(( sps_mode & 0040 ))" -ne 0 ] && [ "$sps_gid" != "0" ]; then
    [ -n "$sps_broker_gid" ] && [ "$sps_gid" = "$sps_broker_gid" ] ||
      die "PSK file group-read must belong to an allowed group: $sps_src"
  fi
  sps_acl_mode="$(LC_ALL=C ls -ld "$sps_src" | awk '{ print $1 }')"
  case "$sps_acl_mode" in
    *+*)
      has_cmd getfacl || die "getfacl is required to verify PSK access ACL: $sps_src"
      sps_acl="$(LC_ALL=C getfacl -cpn -- "$sps_src")" || die "cannot read PSK access ACL: $sps_src"
      if ! printf '%s\n' "$sps_acl" | awk -F: -v gid="$sps_gid" -v broker="$sps_broker_gid" '
        /^[[:blank:]]*$/ || /^#/ { next }
        {
          perm = $3
          sub(/[[:blank:]].*$/, "", perm)
          if (perm !~ /^[r-][w-][x-]$/) exit 1
          entries++
          if (perm == "---") next
          if ($1 == "user" && ($2 == "" || $2 == "0")) next
          if ($1 == "mask" && perm == "r--") next
          if ($1 == "group" && perm == "r--") {
            group = $2 == "" ? gid : $2
            if (group == "0" || (broker != "" && group == broker)) next
          }
          exit 1
        }
        END { if (!entries) exit 1 }
      '; then
        die "PSK access ACL grants permissions to a disallowed principal: $sps_src"
      fi
      ;;
  esac
  exec 3<"$sps_src"
  head -c 4097 <&3 > "$sps_dst"
  exec 3<&-
  chmod 0600 "$sps_dst"
  sps_bytes="$(wc -c < "$sps_dst" | tr -d '[:space:]')"
  [ "$sps_bytes" -gt 0 ] || die "PSK file is empty: $sps_src"
  [ "$sps_bytes" -le 4096 ] || die "PSK file exceeds 4096 bytes: $sps_src"
  sps_trimmed="$(tr -d '[:space:]' < "$sps_dst")"
  [ -n "$sps_trimmed" ] || die "PSK file is empty or whitespace-only: $sps_src"
}

configure_xrdp_ini() {
  check_safe_root_dir /etc
  check_safe_root_dir /etc/xrdp
  ini="/etc/xrdp/xrdp.ini"
  [ ! -L "$ini" ] || die "refusing symlink xrdp config: $ini"
  [ -f "$ini" ] || die "$ini not found after installing xrdp"
  tmp_ini="$(umask 022 && mktemp "${ini}.rdp-broker.tmp.XXXXXX")" # check:allow-bare-mktemp ($ini is an absolute /etc/xrdp path)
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
  [ ! -L "$ini" ] || { rm -f "$tmp_ini"; die "refusing symlink xrdp config: $ini"; }
  chmod 0644 "$tmp_ini"
  mv -f "$tmp_ini" "$ini"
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
    check_safe_root_dir /etc/xrdp
    [ ! -L /etc/xrdp/openssl.cnf ] || die "refusing symlink: /etc/xrdp/openssl.cnf"
    tmp_ossl="$(umask 022 && mktemp "/etc/xrdp/.openssl.cnf.tmp.XXXXXX")"
    cat > "$tmp_ossl" <<'EOF'
openssl_conf = openssl_init

[openssl_init]
ssl_conf = ssl_sect

[ssl_sect]
system_default = system_default_sect

[system_default_sect]
Ciphersuites = TLS_AES_128_GCM_SHA256
EOF
    chmod 0644 "$tmp_ossl"
    [ ! -L /etc/xrdp/openssl.cnf ] || { rm -f "$tmp_ossl"; die "refusing symlink: /etc/xrdp/openssl.cnf"; }
    mv -f "$tmp_ossl" /etc/xrdp/openssl.cnf
    check_safe_root_dir /etc/systemd/system
    if [ -e /etc/systemd/system/xrdp.service.d ] || [ -L /etc/systemd/system/xrdp.service.d ]; then
      check_safe_root_dir /etc/systemd/system/xrdp.service.d
    else
      mkdir -m 0755 /etc/systemd/system/xrdp.service.d
    fi
    [ ! -L /etc/systemd/system/xrdp.service.d/openssl.conf ] || die "refusing symlink: /etc/systemd/system/xrdp.service.d/openssl.conf"
    tmp_dropin="$(umask 022 && mktemp "/etc/systemd/system/xrdp.service.d/.openssl.conf.tmp.XXXXXX")"
    cat > "$tmp_dropin" <<'EOF'
[Service]
Environment=OPENSSL_CONF=/etc/xrdp/openssl.cnf
EOF
    chmod 0644 "$tmp_dropin"
    [ ! -L /etc/systemd/system/xrdp.service.d/openssl.conf ] || { rm -f "$tmp_dropin"; die "refusing symlink dropin"; }
    mv -f "$tmp_dropin" /etc/systemd/system/xrdp.service.d/openssl.conf
    systemctl daemon-reload
    systemctl enable xrdp >/dev/null 2>&1 || true
    systemctl restart xrdp
  else
    check_safe_root_dir /etc/xrdp
    if [ ! -L /etc/xrdp/cert.pem ] && [ -r /etc/xrdp/cert.pem ] && [ ! -L /etc/xrdp/key.pem ] && [ -r /etc/xrdp/key.pem ]; then
      :
    else
      die "xrdp certs (/etc/xrdp/cert.pem, /etc/xrdp/key.pem) missing or symlinks on non-apt host; configure xrdp on $FALLBACK first or re-run with --no-decoy"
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

# Only the two local listeners can need low-port privileges. Port zero asks
# the kernel for an ephemeral port. The fallback is an outbound connection.
bind_capability() {
  first_unprivileged="$1"
  shift
  case "$first_unprivileged" in
    ''|*[!0-9]*|??????*) die "invalid ip_unprivileged_port_start" ;;
  esac
  [ "$first_unprivileged" -le 65535 ] || die "invalid ip_unprivileged_port_start"
  capability=""
  for address do
    [ -n "$address" ] || continue
    case "$address" in
      *:*) port="${address##*:}" ;;
      *) die "listener address must include a numeric port" ;;
    esac
    case "$port" in
      ''|*[!0-9]*) die "listener port must be numeric" ;;
    esac
    while [ "${port#0}" != "$port" ]; do port="${port#0}"; done
    [ -n "$port" ] || continue
    [ "${#port}" -le 5 ] && [ "$port" -le 65535 ] || die "listener port out of range"
    if [ "$port" -lt "$first_unprivileged" ]; then
      capability="CAP_NET_BIND_SERVICE"
    fi
  done
  printf '%s' "$capability"
}

render_service_unit() {
  printf '[Unit]\n'
  printf 'Description=rdp-broker server\n'
  if [ "$NO_DECOY" -eq 0 ]; then
    printf 'After=network-online.target xrdp.service\n'
  else
    printf 'After=network-online.target\n'
  fi
  printf 'Wants=network-online.target\n\n'
  printf '[Service]\n'
  printf 'Type=notify\n'
  printf 'NotifyAccess=main\n'
  printf 'RuntimeDirectory=rdp-broker\n'
  printf 'RuntimeDirectoryMode=0700\n'
  printf 'User=rdp-broker-svc\n'
  printf 'Group=rdp-broker\n'
  if [ "$NO_DECOY" -eq 0 ]; then
    printf 'LoadCredential=xrdp-cert:%s/cert.pem\n' "$CREDENTIAL_PAIR"
    printf 'LoadCredential=xrdp-key:%s/key.pem\n' "$CREDENTIAL_PAIR"
  fi
  printf 'WorkingDirectory=%s\n' "$STATE_DIR"
  printf 'StateDirectory=rdp-broker\n'
  printf 'StateDirectoryMode=0750\n'
  printf 'UMask=0077\n'
  printf 'EnvironmentFile=-%s/server.env\n' "$CONF_DIR"
  printf 'ExecStart=%s -systemd \\\n' "$BIN_PATH"
  printf '  -listen %s \\\n' "$LISTEN"
  if [ -n "$PUBLIC_HOST" ]; then
    printf '  -public-host %s \\\n' "$PUBLIC_HOST"
  fi
  if [ "$BBR" = 1 ]; then
  printf '  -bbr \\\n'
  fi
  if [ -n "$STREAM_IDLE" ]; then
  printf '  -stream-idle %s \\\n' "$STREAM_IDLE"
  fi
  printf '  -fallback=%s \\\n' "$FALLBACK_VAL"
  if [ "$NO_DECOY" -eq 0 ]; then
    printf '  -cert %%d/xrdp-cert \\\n'
    printf '  -key %%d/xrdp-key \\\n'
  fi
  printf '  -psk-file %s \\\n' "$PSK_DEST"
  if [ -n "$ADMIN_ADDR" ]; then
    printf '  -replay-file %s \\\n' "$REPLAY_PATH"
    printf '  -admin %s \\\n' "$ADMIN_ADDR"
    printf '  -state-file %s\n' "$STATE_FILE"
  else
    printf '  -replay-file %s\n' "$REPLAY_PATH"
  fi
  printf 'ExecReload=%s -systemd-reload\n' "$BIN_PATH"
  printf 'Restart=on-failure\n'
  printf 'RestartSec=5s\n'
  printf 'AmbientCapabilities=%s\n' "$BIND_CAPABILITY"
  printf 'CapabilityBoundingSet=%s\n' "$BIND_CAPABILITY"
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
  if has_cmd setfacl; then
    setfacl -b "$TMP_PSK" || die "cannot clear inherited ACL on staged PSK"
  else
    psk_acl_mode="$(ls -ld "$TMP_PSK" | awk '{print $1}')"
    case "$psk_acl_mode" in
      *+) die "setfacl is required to clear inherited ACL on staged PSK" ;;
    esac
  fi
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

# A credential is opened by PID 1. Pin its installed source to a regular
# root-controlled path, including when xrdp uses a symlink to a rotated key.
credential_source() {
  cred_source="$(readlink -e -- "$1")" || die "missing credential source: $1"
  check_safe_root_dir "$(dirname "$cred_source")"
  validate_unit_arg "credential source" "$cred_source" 0
  [ -f "$cred_source" ] && [ "$(stat -c %u -- "$cred_source")" = 0 ] ||
    die "credential source must be a root-owned regular file: $cred_source"
  source_mode="$(stat -c %a -- "$cred_source")"
  if [ "$2" = key ]; then
    [ "$((0$source_mode & 07027))" -eq 0 ] || die "unsafe TLS private key permissions: $cred_source"
  else
    [ "$((0$source_mode & 07022))" -eq 0 ] || die "unsafe TLS certificate permissions: $cred_source"
  fi
  printf '%s\n' "$cred_source"
}

# Publish the unit only after a complete, matching pair has been staged.
# Each unit references an immutable generation so a restart sees one pair.
stage_xrdp_credentials() {
  if [ ! -e "$CREDENTIAL_ROOT" ]; then
    mkdir -m 0700 -- "$CREDENTIAL_ROOT"
  fi
  check_safe_root_dir "$CREDENTIAL_ROOT"
  [ "$(stat -c '%u:%a' -- "$CREDENTIAL_ROOT")" = 0:700 ] || die "unsafe credential directory"
  CREDENTIAL_PAIR="$(umask 077 && mktemp -d "$CREDENTIAL_ROOT/pair.XXXXXX")" # check:allow-bare-mktemp (verified root-only credential directory)
  install -m 0400 -- "$XRDP_CERT_SOURCE" "$CREDENTIAL_PAIR/cert.pem"
  install -m 0400 -- "$XRDP_KEY_SOURCE" "$CREDENTIAL_PAIR/key.pem"
  "$BIN_PATH" server -cert "$CREDENTIAL_PAIR/cert.pem" -key "$CREDENTIAL_PAIR/key.pem" \
    -psk credential-pair-check -print-link 127.0.0.1 >/dev/null ||
    die "staged xrdp certificate and key do not form a usable pair"
}

cleanup_xrdp_credentials() {
  [ -e "$CREDENTIAL_ROOT" ] || return 0
  check_safe_root_dir "$CREDENTIAL_ROOT"
  for pair in "$CREDENTIAL_ROOT"/pair.*; do
    [ -e "$pair" ] || continue
    [ "$pair" != "$CREDENTIAL_PAIR" ] || continue
    check_safe_root_dir "$pair"
    rm -f -- "$pair/cert.pem" "$pair/key.pem"
    rmdir -- "$pair"
  done
  if [ -z "$CREDENTIAL_PAIR" ]; then
    rmdir -- "$CREDENTIAL_ROOT"
  fi
}

# Earlier releases granted ACLs on paths outside the installation. Remove
# only grants for the retired UID and preserve all other effective masks.
remove_legacy_grant() {
  grant_path="$1"
  [ -e "$grant_path" ] || return 0
  grant_mode="$(LC_ALL=C ls -ld -- "$grant_path")" || die "cannot inspect $grant_path"
  case "${grant_mode%% *}" in
    *+) ;;
    *) return 0 ;;
  esac
  grant_acl="$(getfacl -cpn -- "$grant_path")" || die "cannot inspect legacy ACL on $grant_path"
  if printf '%s\n' "$grant_acl" | grep -q "^user:$legacy_uid:"; then
    setfacl -n -x "u:$legacy_uid" -- "$grant_path" || die "cannot revoke legacy ACL on $grant_path"
  fi
}

retire_legacy_account() {
  legacy_uid="$(id -u rdp-broker 2>/dev/null)" || return 0
  [ "$legacy_uid" != 0 ] || die "refusing to retire UID 0"
  legacy_record="$(getent passwd rdp-broker)" || die "cannot inspect legacy account"
  case "${legacy_record##*:}" in
    */nologin|*/false) ;;
    *) die "rdp-broker is an interactive account; migrate the old service account first" ;;
  esac

  if [ "$(id -Gn rdp-broker)" != rdp-broker-retired ]; then
    if [ -f "$SERVICE_PATH" ]; then
      systemctl stop rdp-broker-server.service || die "cannot stop old service for identity migration"
    fi
    if ! getent group rdp-broker-retired >/dev/null; then
      groupadd --system rdp-broker-retired
    fi
    # Keep the old UID reserved. Moved keys may retain grants that older
    # releases never recorded and can no longer locate by name.
    usermod --lock --expiredate 1 --shell /usr/sbin/nologin --gid rdp-broker-retired --groups '' rdp-broker ||
      die "cannot retire legacy service identity"
  fi
  if [ -d /etc/xrdp ]; then
    check_safe_root_dir /etc/xrdp
    legacy_key="$(readlink -f /etc/xrdp/key.pem)" || legacy_key=""
    if [ -n "$legacy_key" ] && [ -f "$legacy_key" ]; then
      legacy_parent="$(dirname "$legacy_key")"
      check_safe_root_dir "$legacy_parent"
      remove_legacy_grant "$legacy_key"
      remove_legacy_grant "$legacy_parent"
    fi
    remove_legacy_grant /etc/xrdp
  fi
}

# Bind this installation to the UID it created. Refuse to adopt an existing
# account merely because its name matches the service unit.
check_service_identity() {
  check_safe_root_dir "$CONF_DIR"
  service_marker="$CONF_DIR/service.uid"
  [ ! -L "$service_marker" ] && [ -f "$service_marker" ] &&
    [ "$(stat -c '%u:%a' "$service_marker")" = 0:600 ] &&
    [ "$(cat "$service_marker")" = "$(id -u rdp-broker-svc)" ] ||
    die "rdp-broker-svc does not match the UID recorded by this installer"
  [ "$(id -u rdp-broker-svc)" != 0 ] &&
    [ "$(id -Gn rdp-broker-svc)" = rdp-broker ] ||
    die "unexpected service account privileges"
  account_record="$(getent passwd rdp-broker-svc)" || die "cannot inspect service account"
  case "${account_record##*:}" in
    */nologin|*/false) ;;
    *) die "service account must have a non-login shell" ;;
  esac
}

do_uninstall() {
  need_root
  check_safe_root_dir "$(dirname "$SERVICE_PATH")"
  check_safe_root_dir "$(dirname "$BIN_PATH")"
  [ ! -L "$SERVICE_PATH" ] || die "refusing symlink service path: $SERVICE_PATH"
  [ ! -L "$BIN_PATH" ] || die "refusing symlink binary path: $BIN_PATH"
  retire_legacy_account
  if [ "$PURGE" -eq 1 ]; then
    check_safe_root_dir "$(dirname "$CONF_DIR")"
    check_safe_root_dir "$(dirname "$STATE_DIR")"
    [ ! -L "$CONF_DIR" ] || die "refusing symlink config directory: $CONF_DIR"
    [ ! -L "$STATE_DIR" ] || die "refusing symlink state directory: $STATE_DIR"
  fi
  if [ -f "$SERVICE_PATH" ]; then
    systemctl disable --now rdp-broker-server.service || die "cannot stop and disable service"
    rm -f "$SERVICE_PATH"
    systemctl daemon-reload
  fi
  rm -f "$BIN_PATH"
  if [ "$(readlink /usr/local/bin/rdp-broker-server 2>/dev/null || :)" = rdp-broker ]; then
    rm -f /usr/local/bin/rdp-broker-server
  fi
  remove_verifier "$(dirname "$BIN_PATH")"
  cleanup_xrdp_credentials
  log "Removed $BIN_PATH and $SERVICE_PATH"
  if [ "$PURGE" -eq 1 ]; then
    if id rdp-broker-svc >/dev/null 2>&1; then
      check_service_identity
      userdel rdp-broker-svc || die "cannot remove service account"
    fi
    rm -rf "$CONF_DIR" "$STATE_DIR"
    log "Purged $CONF_DIR and $STATE_DIR. Any retired legacy UID remains reserved."
  fi
}

# Edit only the public endpoint of a known installation. Preserve the
# bind interface, credential generation, admin address and all other flags.
reconfigure_service() {
  check_service_identity
  check_safe_root_dir /etc/systemd/system
  [ ! -L "$SERVICE_PATH" ] && [ -f "$SERVICE_PATH" ] &&
    grep -Fq "ExecStart=$BIN_PATH -systemd " "$SERVICE_PATH" &&
    grep -Fxq 'User=rdp-broker-svc' "$SERVICE_PATH" || die "not a managed service unit"
  validate_unit_arg "--public-host" "$PUBLIC_HOST" 1
  old_listen="$(awk '$1=="-listen"{print $2}' "$SERVICE_PATH")"
  old_admin="$(awk '$1=="-admin"{print $2}' "$SERVICE_PATH")"
  [ -n "$old_listen" ] || die "missing service listener"
  listen="${old_listen%:*}:${LISTEN##*:}"
  capability="$(bind_capability "$PORT_FLOOR" "$listen" "$old_admin")"
  tmp_unit="$(mktemp "/etc/systemd/system/.rdp-broker-edit.XXXXXX")"
  backup_unit="$(mktemp "/etc/systemd/system/.rdp-broker-old.XXXXXX")"
  trap 'rm -f "$tmp_unit" "$backup_unit"' EXIT
  cp -p "$SERVICE_PATH" "$backup_unit"
  # Preserve a terminal boolean argument so the preceding continuation
  # cannot consume the next systemd directive when BBR is turned off.
  terminal_bbr="$(awk 'NF==1 && $1 ~ /^-bbr(=(true|false))?$/ {print 1; exit}' "$SERVICE_PATH")"
  awk -v addr="$listen" -v host="$PUBLIC_HOST" -v caps="$capability" -v bbr="$BBR" -v terminal_bbr="$terminal_bbr" -v idle="$STREAM_IDLE" '
    function emit(line) {
      if (have_prev) print prev
      prev = line
      have_prev = 1
    }
    $1=="-listen" {
      emit("  -listen " addr " \\")
      if (host!="") emit("  -public-host " host " \\")
      if (bbr=="1" && !terminal_bbr) emit("  -bbr \\")
      if (idle!="") emit("  -stream-idle " idle " \\")
      next
    }
    $1 ~ /^-bbr(=(true|false))?$/ && bbr!="" {
      if (NF==1) emit(bbr=="1" ? "  -bbr" : "  -bbr=false")
      next
    }
    $1=="-stream-idle" && idle!="" {next}
    $1=="-public-host" && host!="" {next}
    /^[[:space:]]*$/ || /^[A-Za-z][A-Za-z0-9-]*=/ {
      if (have_prev && prev ~ / \\$/) sub(/ \\$/, "", prev)
      if (/^(AmbientCapabilities|CapabilityBoundingSet)=/) sub(/=.*/, "=" caps)
      emit($0)
      next
    }
    {emit($0)}
    END {if (have_prev) print prev}
  ' "$SERVICE_PATH" > "$tmp_unit"
  chmod 0644 "$tmp_unit"
  was_enabled=0
  if systemctl is-enabled --quiet rdp-broker-server.service >/dev/null 2>&1; then
    was_enabled=1
  fi
  mv -f "$tmp_unit" "$SERVICE_PATH"
  if systemctl daemon-reload && systemctl enable rdp-broker-server.service &&
      systemctl restart rdp-broker-server.service; then
    return 0
  fi
  mv -f "$backup_unit" "$SERVICE_PATH"
  systemctl daemon-reload
  if [ "$was_enabled" = 0 ]; then
    systemctl disable rdp-broker-server.service >/dev/null 2>&1 || true
  fi
  systemctl restart rdp-broker-server.service
  die "could not apply settings, restored the previous service"
}

# The service still tests a socket under its own account at startup.
report_bbr_availability() {
  [ "$BBR" = 1 ] || return 0
  if [ ! -r "$1" ]; then
    log "Cannot check BBR here. See the running server dashboard for the result."
  elif ! grep -qw bbr "$1"; then
    log "BBR requested but unavailable. Check the tcp_bbr module with your host administrator. Keeping system TCP settings."
  elif [ -r "$2" ] && ! grep -qw bbr "$2"; then
    log "BBR is registered but restricted. Check service permissions and the dashboard after startup."
  fi
}

# Begin installer entry point. Parse the entire body before making changes,
# including when the script is piped from curl.
main() {
while [ "$#" -gt 0 ]; do
  case "$1" in
    --mirror-only) MIRROR_ONLY=1; README_BOOTSTRAP=1; shift ;;
    --bootstrap) README_BOOTSTRAP=1; shift ;;
    --version)
      [ "$#" -ge 2 ] || die "--version requires a value"
      VERSION="$2"; shift 2 ;;
    --bbr)
      BBR=1; shift ;;
    --no-bbr)
      BBR=0; shift ;;
    --stream-idle)
      [ "$#" -ge 2 ] && [ -n "$2" ] || die "--stream-idle requires a value"
      STREAM_IDLE="$2"; shift 2 ;;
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
    --print-link)
      PRINT_LINK=1; shift ;;
    --reconfigure)
      RECONFIGURE=1; shift ;;
    --migrate)
      MIGRATE=1; shift ;;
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
validate_download_mode
if [ "$README_BOOTSTRAP" = 1 ]; then
  case "$SERVER_RELEASE_TAG" in @@*) SERVER_RELEASE_TAG=v0.7.5 ;; esac
fi

need_root
check_safe_root_dir /run
[ ! -L /run/rdp-broker-install.lock ] || die "unsafe installation lock"
old_mask="$(umask)"
umask 077
exec 9>>/run/rdp-broker-install.lock
umask "$old_mask"
chmod 0600 /run/rdp-broker-install.lock
flock -x 9 || die "cannot acquire installation lock"
if [ "$UNINSTALL" -eq 1 ]; then
  do_uninstall
  exit 0
fi

has_cmd systemctl || die "systemd (systemctl) is required by install-server.sh"
report_bbr_availability /proc/sys/net/ipv4/tcp_available_congestion_control /proc/sys/net/ipv4/tcp_allowed_congestion_control
if [ "$MIGRATE" -eq 1 ]; then
  check_safe_root_dir /etc/systemd/system
  check_safe_root_dir "$CONF_DIR"
  [ ! -L "$SERVICE_PATH" ] && [ -f "$SERVICE_PATH" ] &&
    [ "$(stat -c %u "$SERVICE_PATH")" = 0 ] &&
    grep -Fq 'ExecStart=/usr/local/bin/rdp-broker-server ' "$SERVICE_PATH" &&
    grep -Fxq 'User=rdp-broker' "$SERVICE_PATH" &&
    grep -Fq ' -psk-file /etc/rdp-broker/psk ' "$SERVICE_PATH" ||
    die "cannot migrate an unrecognized service unit"
  [ -s "$PSK_DEST" ] && [ ! -L "$PSK_DEST" ] || die "missing legacy PSK"
  [ "$PSK_ARG_SET" = 0 ] && [ -z "$PSK_FILE_SRC" ] && [ -z "${RDP_BROKER_PSK:-}" ] ||
    die "do not replace the PSK during migration"
  LISTEN="$(awk '$1=="-listen" {print $2}' "$SERVICE_PATH")"
  legacy_host="$(awk '$1=="-public-host" {print $2}' "$SERVICE_PATH")"
  [ -z "$legacy_host" ] || PUBLIC_HOST="$legacy_host"
  legacy_admin="$(awk '$1=="-admin" {print $2}' "$SERVICE_PATH")"
  [ -z "$legacy_admin" ] || ADMIN_ADDR="$legacy_admin"
  FALLBACK="$(awk '$1~/^-fallback=/ {print substr($1,11)}' "$SERVICE_PATH")"
  if [ -z "$FALLBACK" ]; then
    NO_DECOY=1
    [ -s "$STATE_DIR/rdp-broker-cert.pem" ] && [ -s "$STATE_DIR/rdp-broker-key.pem" ] ||
      die "missing legacy server certificate or key"
  else
    grep -Fq ' -cert /etc/xrdp/cert.pem ' "$SERVICE_PATH" &&
      grep -Fq ' -key /etc/xrdp/key.pem ' "$SERVICE_PATH" || die "custom TLS files require manual migration"
    XRDP_CERT_SOURCE="$(credential_source /etc/xrdp/cert.pem cert)"
    XRDP_KEY_SOURCE="$(credential_source /etc/xrdp/key.pem key)"
  fi
fi
if [ "$NO_DECOY" -eq 0 ] && [ "$RECONFIGURE" -eq 0 ]; then
  systemd_version="$(systemctl --version | awk 'NR == 1 { print $2 }')"
  case "$systemd_version" in
    ''|*[!0-9]*) die "cannot determine systemd version for scoped xrdp credentials" ;;
  esac
  [ "$systemd_version" -ge 247 ] || die "decoy mode requires systemd 247+ for LoadCredential"
fi
ARCH="$(detect_arch)"
validate_repo "$REPO"
if [ "$VERSION" != "latest" ]; then
  validate_tag "--version" "$VERSION"
fi

FALLBACK_VAL="$FALLBACK"
if [ "$NO_DECOY" -eq 1 ]; then
  FALLBACK_VAL=""
fi
if [ -n "$STREAM_IDLE" ]; then
  validate_unit_arg "--stream-idle" "$STREAM_IDLE" 0
  printf '%s\n' "$STREAM_IDLE" | grep -Eq '^(0|[0-9]{1,7}(ms|s|m|h))$' || die "use a duration such as 30m, 2h or 0 for --stream-idle"
fi
validate_unit_arg "--listen" "$LISTEN" 0
validate_unit_arg "--public-host" "$PUBLIC_HOST" 1
validate_unit_arg "--fallback" "$FALLBACK_VAL" "$NO_DECOY"
validate_unit_arg "--admin" "$ADMIN_ADDR" 1
PORT_FLOOR=1024
if [ -r /proc/sys/net/ipv4/ip_unprivileged_port_start ]; then
  # Some shells use single-byte reads. procfs sysctl entries must be
  # consumed in one read or only the leading digit may be returned.
  PORT_FLOOR="$(cat /proc/sys/net/ipv4/ip_unprivileged_port_start)"
fi
BIND_CAPABILITY="$(bind_capability "$PORT_FLOOR" "$LISTEN" "$ADMIN_ADDR")"

if [ "$RECONFIGURE" -eq 1 ]; then
  reconfigure_service
  exit 0
fi

create_safe_root_tmpdir
trap 'rm -rf "$TMP_DIR" "$TMP_PSK"' EXIT INT TERM

if [ -n "$LOCAL_BIN" ]; then
  case "$LOCAL_BIN" in
    /*) ;;
    *) LOCAL_BIN="$(pwd -P)/$LOCAL_BIN" ;;
  esac
  validate_root_install_binary "$LOCAL_BIN"
  cp "$LOCAL_BIN" "$TMP_DIR/rdp-broker"
else
  TAG="$VERSION"
  if [ "$TAG" = latest ] && [ "$REPO" = bubbleofmoon/rdp-broker ]; then
    case "$SERVER_RELEASE_TAG" in v[0-9]*) TAG="$SERVER_RELEASE_TAG" ;; esac
  fi
  if [ "$TAG" = "latest" ]; then
    log "Resolving latest release from github.com/$REPO..."
    TAG="$(resolve_latest_tag)"
  fi
  ASSET="rdp-broker-linux-$ARCH"
  BASE_URL="https://github.com/$REPO/releases/download/$TAG"
  log "Downloading $ASSET ($TAG)..."
  bootstrap_verifier
  fetch_verified_release "$TMP_DIR/rdp-broker"
fi

chmod 0755 "$TMP_DIR/rdp-broker"
release_step "Checking program version..."
ver_out="$("$TMP_DIR/rdp-broker" -version)" || die "rdp-broker -version failed"
if [ -n "$LOCAL_BIN" ]; then
  case "$ver_out" in
    "rdp-broker "*) ;;
    *) die "unexpected -version output from $LOCAL_BIN: $ver_out" ;;
  esac
else
  case "$ver_out" in
    "rdp-broker $TAG "*) ;;
    *) die "binary version mismatch: expected prefix 'rdp-broker $TAG ', got: $ver_out" ;;
  esac
fi
release_step "Installing the verified program..."
BIN_DIR="$(dirname "$BIN_PATH")"
check_safe_root_dir "$BIN_DIR"
[ ! -L "$BIN_PATH" ] || die "refusing to overwrite symlink binary path: $BIN_PATH"
if [ -e "$BIN_PATH" ] && [ ! -f "$BIN_PATH" ]; then
  die "binary destination is not a regular file: $BIN_PATH"
fi
TMP_BIN="$(umask 022 && mktemp "$BIN_DIR/.rdp-broker-server.tmp.XXXXXX")"
cp "$TMP_DIR/rdp-broker" "$TMP_BIN"
chmod 0755 "$TMP_BIN"
[ ! -L "$BIN_PATH" ] || { rm -f "$TMP_BIN"; die "refusing symlink binary destination: $BIN_PATH"; }
mv -f "$TMP_BIN" "$BIN_PATH"
install_verifier "$BIN_DIR"
record_installation "$BIN_DIR"
log "Installed $BIN_PATH ($("$BIN_PATH" -version))"

# A separate UID prevents older, unrecorded xrdp key ACLs (including on
# rotated or moved keys) from granting authority to the current service.
retire_legacy_account
if [ "$NO_DECOY" -eq 0 ] && [ "$MIGRATE" -eq 0 ]; then
  setup_xrdp_decoy
  XRDP_CERT_SOURCE="$(credential_source /etc/xrdp/cert.pem cert)"
  XRDP_KEY_SOURCE="$(credential_source /etc/xrdp/key.pem key)"
fi
if ! getent group rdp-broker >/dev/null; then
  groupadd --system rdp-broker
fi
if ! id rdp-broker-svc >/dev/null 2>&1; then
  check_safe_root_dir /etc
  [ -e "$CONF_DIR" ] || mkdir -m 0750 "$CONF_DIR"
  check_safe_root_dir "$CONF_DIR"
  [ ! -e "$CONF_DIR/service.uid" ] && [ ! -L "$CONF_DIR/service.uid" ] || die "stale service UID marker"
  # Use the regular UID allocator, outside the system UID range used by
  # the former service, even after a previous installer purged its account.
  useradd --gid rdp-broker --no-create-home --shell /usr/sbin/nologin rdp-broker-svc
  (umask 077 && set -C && id -u rdp-broker-svc > "$CONF_DIR/service.uid") || die "cannot record new service UID"
fi
check_service_identity
if id rdp-broker >/dev/null 2>&1; then
  [ "$(id -u rdp-broker-svc)" != "$(id -u rdp-broker)" ] || die "service UID aliases the retired UID"
fi

check_safe_root_dir /etc
check_safe_root_dir /var/lib
for d in "$CONF_DIR" "$STATE_DIR"; do
  [ ! -L "$d" ] || die "refusing symlink directory: $d"
  if [ -e "$d" ]; then
    [ -d "$d" ] || die "expected directory at $d"
  else
    mkdir -m 0750 "$d"
  fi
done
[ ! -L "$CONF_DIR" ] && [ ! -L "$STATE_DIR" ] || die "refusing symlink state/config directory"
chown root:rdp-broker "$CONF_DIR"
chmod 0750 "$CONF_DIR"
# systemd transfers StateDirectory and its existing replay/certificate files
# to the unit user on start. Leave the old top-level owner intact until then.
chmod 0750 "$STATE_DIR"

if [ -n "$PSK_FILE_SRC" ]; then
  STAGED_PSK_SRC="$TMP_DIR/.psk.src"
  stage_psk_file_safely "$PSK_FILE_SRC" "$STAGED_PSK_SRC" 0
  write_psk_atomically "$STAGED_PSK_SRC" ""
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
  EXISTING_PSK_COPY="$TMP_DIR/.psk.existing"
  stage_psk_file_safely "$PSK_DEST" "$EXISTING_PSK_COPY" 1
  write_psk_atomically "$EXISTING_PSK_COPY" ""
  log "Preserving existing PSK at $PSK_DEST"
fi

if [ "$NO_DECOY" -eq 0 ]; then
  stage_xrdp_credentials
fi

check_safe_root_dir /etc/systemd/system
[ ! -L "$SERVICE_PATH" ] || die "refusing symlink service file: $SERVICE_PATH"
TMP_SVC="$(umask 022 && mktemp "${SERVICE_PATH}.tmp.XXXXXX")" # check:allow-bare-mktemp ($SERVICE_PATH is rooted under /etc/systemd/system)
render_service_unit > "$TMP_SVC"
chmod 0644 "$TMP_SVC"
[ ! -L "$SERVICE_PATH" ] || { rm -f "$TMP_SVC"; die "refusing symlink service file: $SERVICE_PATH"; }
mv -f "$TMP_SVC" "$SERVICE_PATH"

systemctl daemon-reload
systemctl enable rdp-broker-server.service >/dev/null
systemctl restart rdp-broker-server.service
cleanup_xrdp_credentials
if [ "$MIGRATE" -eq 1 ]; then
  legacy_bin="/usr/local/bin/rdp-broker-server"
  if [ -e "$legacy_bin" ] && [ ! -L "$legacy_bin" ]; then
    validate_root_install_binary "$legacy_bin"
    mv -f "$legacy_bin" "$TMP_DIR/previous-server"
    ln -s rdp-broker "$legacy_bin"
  fi
fi
log "rdp-broker-server.service is running (listen=$LISTEN)"

PRINT_HOST="$PUBLIC_HOST"
if [ -z "$PRINT_HOST" ] && has_cmd ip; then
  PRINT_HOST="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i=1;i<=NF;i++) if ($i=="src") {print $(i+1); exit}}' || true)"
fi

if [ "$PRINT_LINK" -eq 1 ]; then
  if [ -n "$PRINT_HOST" ]; then
    if [ "$NO_DECOY" -eq 0 ]; then
      LINK="$(su -g rdp-broker -s /bin/sh root -c 'exec "$1" -listen "$2" -cert "$3" -key "$4" -psk-file "$5" -print-link "$6"' -- _ "$BIN_PATH" "$LISTEN" "$CREDENTIAL_PAIR/cert.pem" "$CREDENTIAL_PAIR/key.pem" "$PSK_DEST" "$PRINT_HOST" 2>/dev/null || true)"
    else
      i=0
      while [ "$i" -lt 20 ] && { [ ! -s "$STATE_DIR/rdp-broker-cert.pem" ] || [ ! -s "$STATE_DIR/rdp-broker-key.pem" ]; }; do
        sleep 0.2
        i=$((i + 1))
      done
      if [ -s "$STATE_DIR/rdp-broker-cert.pem" ] && [ -s "$STATE_DIR/rdp-broker-key.pem" ]; then
        LINK="$(su -s /bin/sh rdp-broker-svc -c 'exec "$1" -listen "$2" -cert "$3" -key "$4" -psk-file "$5" -print-link "$6"' -- _ "$BIN_PATH" "$LISTEN" "$STATE_DIR/rdp-broker-cert.pem" "$STATE_DIR/rdp-broker-key.pem" "$PSK_DEST" "$PRINT_HOST" 2>/dev/null || true)"
      else
        LINK=""
      fi
    fi
    if [ -n "$LINK" ]; then
      printf '\nClient connection link (keep secret):\n  %s\n\n' "$LINK"
    fi
  fi
else
  log "Connection link suppressed. Use the dashboard to copy it."
fi

if [ -n "$ADMIN_ADDR" ]; then
  printf '\nOpen the dashboard: rdp-broker\n'
  printf 'Press c to copy the link, u to update, or q to detach.\n'
fi
}

main "$@" </dev/null
