#!/bin/sh
set -eu

REPO="bubbleofmoon/rdp-broker"
VERSION="latest"
MIRROR_ONLY=0
PREFER_MIRROR=0
README_BOOTSTRAP=0
BOOTSTRAP_GH=""
MAC_REPOSITORY='@@DARWIN_REPOSITORY@@'
MAC_TAG='@@DARWIN_TAG@@'
MAC_ARM64='@@DARWIN_ARM64@@'
MAC_AMD64='@@DARWIN_AMD64@@'
MAC_ARM64_GZIP='@@DARWIN_ARM64_GZIP@@'
MAC_AMD64_GZIP='@@DARWIN_AMD64_GZIP@@'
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
SAVED_STTY=""
SAVED_TTY=""
PROMPTED_LINK=""
UNINST_BIN=""

usage() {
  cat <<'EOF'
Install or uninstall rdp-broker on macOS or Linux.

Usage:
  install-client.sh [options]

Options:
  --mirror-only         Download all supported public files through gh-proxy.com only
  --bootstrap           Use the README pins with the source installer
  --version <tag>       Release tag to install (default: latest, verified GitHub release)
  --install-dir <dir>   Target bin directory (normally ~/.local/bin, or /usr/local/bin as root)
  --link-file <path>    Existing or target 0600 link file path (default: ~/.config/rdp-broker/client.link)
  --link-stdin          Read single-line rdpbroker:// connection link from stdin
  --socks <addr>        Local SOCKS5 listen address for autostart/service (default: 127.0.0.1:1080)
  --autostart           Enable start on boot/login (macOS launchd / Linux systemd --user)
  --start               Enable autostart and start the background client daemon now
  --binary <path>       Install from a local rdp-broker binary instead of downloading
  --repo <owner/name>   GitHub repository (default: bubbleofmoon/rdp-broker)
  --uninstall           Remove the app, background startup and personal settings
  --purge               Accepted for compatibility (--uninstall already removes settings)
  -h, --help            Show this help message

Supplying the connection link (never passed via CLI arguments):
  1. Environment variable: RDP_BROKER_LINK='rdpbroker://...'
  2. Standard input:       --link-stdin (for pipes or redirected input)
  3. Existing link file:   --link-file <path> (default: ~/.config/rdp-broker/client.link)
  4. Interactive prompt:   when --autostart/--start runs on a TTY without a link above
EOF
}

log() {
  printf '[rdp-broker] %s\n' "$*"
}

die() {
  printf '[rdp-broker] ERROR: %s\n' "$*" >&2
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
  validate_release_tag "$tag"
  printf '%s' "$tag"
}

sha256_file() {
  file="$1"
  if [ "${GOOS:-}" = darwin ]; then
    # The bootstrap pin protects the very first executable we run.
    # Use the system tools even when Homebrew is ahead of them on PATH.
    /usr/bin/shasum -a 256 "$file" | /usr/bin/awk '{print $1}'
  elif has_cmd sha256sum; then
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
    validate_existing_safe_dir "$(dirname "$local_gh")" >/dev/null
    validate_safe_unix_executable "$local_gh" "GitHub CLI"
    if (unset RDP_BROKER_LINK RDP_BROKER_PSK RDP_BROKER_ADMIN_TOKEN
        GH_PROMPT_DISABLED=1 GH_NO_UPDATE_NOTIFIER=1 "$local_gh" attestation verify --help </dev/null 2>/dev/null) |
        grep -q -- '--deny-self-hosted-runners'; then
      return
    fi
  fi
  [ "${GOOS:-linux}" = linux ] || die "unsupported verifier platform"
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
  validate_existing_safe_dir "$tools_dir" >/dev/null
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
    validate_existing_safe_dir "$tools_dir" >/dev/null
    rm -f "$tools_dir/gh"
    rmdir "$tools_dir" 2>/dev/null || :
  fi
  rm -f "$marker"
}

# Trust the release installer first. Never execute a candidate based on
# its own manifest alone. For an explicit different version, authenticate
# its manifest with the pinned version before downloading that candidate.
fetch_mac_release() {
  mac_output="$1"
  [ "$REPO" = "$MAC_REPOSITORY" ] || die "use the published installer for this repository or --binary with a verified file"
  validate_release_tag "$MAC_TAG"
  case "$GOARCH" in
    arm64) mac_pin="$MAC_ARM64"; mac_packed="$MAC_ARM64_GZIP" ;;
    amd64) mac_pin="$MAC_AMD64"; mac_packed="$MAC_AMD64_GZIP" ;;
    *) die "unsupported Mac architecture" ;;
  esac
  case "$mac_pin" in *[!a-f0-9]*|'') die "missing Mac installer pin" ;; esac
  [ "${#mac_pin}" = 64 ] || die "invalid Mac installer pin"
  mac_verifier="$TMP_DIR/mac-verifier"
  mac_url="https://github.com/$MAC_REPOSITORY/releases/download/$MAC_TAG/$ASSET"
  if [ -n "$mac_packed" ] && has_cmd gzip; then
    fetch_url "$mac_url.gz" "$TMP_DIR/verifier.gz" 134217728 120
    [ "$(sha256_file "$TMP_DIR/verifier.gz")" = "$mac_packed" ] || die "Mac archive digest mismatch"
    expand_release_image "$TMP_DIR/verifier.gz" "$mac_verifier"
  else
    fetch_url "$mac_url" "$mac_verifier" 134217728 120
  fi
  [ "$(sha256_file "$mac_verifier")" = "$mac_pin" ] || die "Mac bootstrap digest mismatch"
  chmod 0700 "$mac_verifier"
  fetch_url "$BASE_URL/SHA256SUMS.txt" "$TMP_DIR/SHA256SUMS.txt" 1048576 20
  fetch_url "$BASE_URL/SHA256SUMS.txt.sigstore.json" "$TMP_DIR/SHA256SUMS.txt.sigstore.json" 1048576 20
  (
    unset RDP_BROKER_LINK RDP_BROKER_PSK RDP_BROKER_ADMIN_TOKEN
    cd -P "$TMP_DIR" || exit 1
    release_step "Verifying the signed release offline..."
    "$mac_verifier" -verify-release "$REPO" "$TAG" </dev/null
  ) || die "Mac release verification failed for $TAG"
  if [ "$TAG" = "$MAC_TAG" ]; then
    if [ -f "$TMP_DIR/verifier.gz" ]; then
      verify_checksum "$TMP_DIR/SHA256SUMS.txt" "$ASSET.gz" "$TMP_DIR/verifier.gz"
    fi
    mv "$mac_verifier" "$mac_output"
    verify_checksum "$TMP_DIR/SHA256SUMS.txt" "$ASSET" "$mac_output"
  else
    fetch_signed_image "$mac_output"
  fi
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
    validate_existing_safe_dir "$(dirname "$gh_bin")" >/dev/null
    validate_safe_unix_executable "$gh_bin" "GitHub CLI"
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
  if [ "$GOOS" = darwin ] && [ "$GOARCH" = amd64 ] &&
      [ "$(sysctl -in sysctl.proc_translated 2>/dev/null || :)" = 1 ]; then
    GOARCH=arm64
  fi
}

default_install_dir() {
  if [ "$GOOS" = linux ] && [ "$(id -u)" = 0 ]; then
    printf /usr/local/bin
    return
  fi
  # Reuse a previous marked installation, but keep new Macs per-user.
  if [ "$GOOS" = "darwin" ] && [ -f /usr/local/bin/.rdp-broker.install ] &&
      [ ! -L /usr/local/bin/.rdp-broker.install ] &&
      [ "$(cat /usr/local/bin/.rdp-broker.install)" = rdp-broker-v1 ]; then
    if check_unix_dir_safety / 0 0 &&
      check_unix_dir_safety /usr 0 0 &&
      check_unix_dir_safety /usr/local 0 0 &&
      check_unix_dir_safety /usr/local/bin 1 1 &&
      [ -w /usr/local/bin ]; then
      printf '/usr/local/bin'
      return
    fi
  fi
  # Some distributions create ~/.local with group write access. Never
  # relax the executable policy or change permissions on existing folders.
  if [ -f "$HOME/.rdp-broker/bin/.rdp-broker.install" ] ||
      ! (validate_existing_safe_dir "$HOME/.local/bin" >/dev/null 2>&1); then
    printf '%s/.rdp-broker/bin' "$HOME"
  else
    printf '%s/.local/bin' "$HOME"
  fi
}

default_config_dir() {
  if [ "$GOOS" = "linux" ] && [ -n "${XDG_CONFIG_HOME:-}" ]; then
    printf '%s/rdp-broker' "$XDG_CONFIG_HOME"
  else
    printf '%s/.config/rdp-broker' "$HOME"
  fi
}

# Follow os.UserCacheDir, independently of the install and config paths.
# Keep the checked directory as the working directory during unlink. Only
# this user's single-link regular cache file is eligible for removal.
remove_update_cache() (
  case "$GOOS" in
    darwin) cache_base="$HOME/Library/Caches" ;;
    linux) cache_base="${XDG_CACHE_HOME:-$HOME/.cache}" ;;
    *) exit 0 ;;
  esac
  case "$cache_base" in /*) ;; *) exit 0 ;; esac
  cache_dir="$cache_base/rdp-broker"
  [ ! -L "$cache_dir" ] && [ -d "$cache_dir" ] || exit 0
  cache_dir="$(validate_existing_safe_dir "$cache_dir")" || exit 1
  check_safe_unix_dir "$cache_dir" 1 0
  CDPATH=
  cd -P "$cache_dir" || exit 1
  [ "$(pwd -P)" = "$cache_dir" ] || die "update cache directory changed"
  cache_file=./update-check.json
  [ ! -L "$cache_file" ] && [ -f "$cache_file" ] || exit 0
  identity="$(file_owner_links "$cache_file")"
  [ "$identity" = "$(id -u):1" ] || exit 0
  rm -f "$cache_file"
  # Other files belong to the user. rmdir succeeds only for an empty folder.
  rmdir "$cache_dir" 2>/dev/null || :
)

file_owner_links() {
  stat -c '%u:%h' "$1" 2>/dev/null || stat -f '%u:%l' "$1" 2>/dev/null
}

# Use the same narrow file inventory for a confirmed uninstall and an
# explicit --purge after the program has already been removed. Hold the
# checked directory as cwd, unlink only regular single-link user files.
remove_mac_files() (
  mac_dir="$1"
  keep_dir="$2"
  shift 2
  [ ! -L "$mac_dir" ] && [ -d "$mac_dir" ] || exit 0
  mac_dir="$(validate_existing_safe_dir "$mac_dir")" || exit 1
  check_safe_unix_dir "$mac_dir" 1 0
  CDPATH=
  cd -P "$mac_dir" || exit 1
  [ "$(pwd -P)" = "$mac_dir" ] || die "personal directory changed"
  uid="$(id -u)"
  for name do
    [ ! -L "./$name" ] && [ -f "./$name" ] || continue
    [ "$(file_owner_links "./$name")" = "$uid:1" ] || continue
    rm -f "./$name"
  done
  if [ "$keep_dir" = no ]; then rmdir "$mac_dir" 2>/dev/null || :; fi
)

remove_mac_user_data() {
  support="$HOME/Library/Application Support/rdp-broker"
  for state in "$support/client-daemon.json" "$support/server-daemon.json" \
      "$HOME/Library/LaunchAgents/com.bubbleofmoon.rdp-broker-client.plist"; do
    if [ -e "$state" ] || [ -L "$state" ]; then
      die "a runtime record or login agent remains; use the owning installation to uninstall"
    fi
  done
  validate_user_data
  remove_update_cache
  remove_mac_files "$CONF_DIR/server" no psk rdp-broker-cert.pem rdp-broker-key.pem replay.log replay.log.lock replay.log.traffic.json replay.log.traffic.json.lock
  remove_mac_files "$CONF_DIR" no client.link servers.json settings.json settings.lock diagnostic-history.json diagnostic-history.json.lock
  remove_mac_files "$support" no client.link
  remove_mac_files "$HOME/Library/Logs" yes rdp-broker-client.err.log rdp-broker-client.out.log
}

validate_user_data() {
  if [ -e "$CONF_DIR" ] || [ -L "$CONF_DIR" ]; then
    CONF_DIR="$(validate_existing_safe_dir "$CONF_DIR")"
    check_safe_unix_dir "$CONF_DIR" 1 0
  fi
}

remove_user_data() {
  # A sudo handoff removes the program. The calling process handles its
  # own personal files after elevation ends.
  if [ "$(id -u)" = 0 ] && [ "${SUDO_UID:-0}" != 0 ]; then return 0; fi
  remove_update_cache
  if [ -L "$CONF_DIR" ]; then
    die "refusing to purge symlink config directory: $CONF_DIR"
  fi
  if [ -d "$CONF_DIR" ]; then
    check_safe_unix_dir "$CONF_DIR" 1 0
    remove_mac_files "$CONF_DIR/server" no psk rdp-broker-cert.pem rdp-broker-key.pem replay.log replay.log.lock replay.log.traffic.json replay.log.traffic.json.lock
    remove_mac_files "$CONF_DIR" no client.link servers.json settings.json settings.lock diagnostic-history.json diagnostic-history.json.lock update-check.json
    if [ ! -e "$CONF_DIR" ]; then
      log "Purged $CONF_DIR"
    fi
  fi
}

cleanup() {
  if [ -n "${SAVED_STTY:-}" ] && [ -n "${SAVED_TTY:-}" ]; then
    stty "$SAVED_STTY" < "$SAVED_TTY" 2>/dev/null || true
    SAVED_STTY=""
    SAVED_TTY=""
  fi
  rm -rf "$TMP_DIR" "$STAGE_BIN"
}

check_unix_acl_safety() {
  cuas_path="$1"
  cuas_uid="$(id -u)" || return 1
  if [ "$GOOS" = "darwin" ]; then
    cuas_user="$(id -un)" || return 1
    cuas_acl="$(LC_ALL=C ls -ledb "$cuas_path")" || return 1
    printf '%s\n' "$cuas_acl" | awk -v user="$cuas_user" '
      NR == 1 { next }
      {
        if ($0 !~ /^[[:blank:]]*[0-9]+:[[:blank:]]+/ || NF < 4 ||
            ($(NF-1) != "allow" && $(NF-1) != "deny") || $NF !~ /^[a-z_,]+$/) exit 1
        entries++
        if ($(NF-1) == "deny") next
        principal = $0
        sub(/^[[:blank:]]*[0-9]+:[[:blank:]]+/, "", principal)
        sub(/[[:blank:]]+(inherited[[:blank:]]+)?allow[[:blank:]]+[a-z_,]+[[:blank:]]*$/, "", principal)
        if (principal == "user:root" || principal == "user:" user) next
        count = split($NF, rights, ",")
        for (i = 1; i <= count; i++)
          if (rights[i] ~ /^(write|append|delete|add|security|chown|change)/) exit 1
      }
      END { if (!entries) exit 1 }
    '
  else
    has_cmd getfacl || return 1
    cuas_acl="$(LC_ALL=C getfacl -cpn -- "$cuas_path")" || return 1
    printf '%s\n' "$cuas_acl" | awk -F: -v uid="$cuas_uid" '
      /^[[:blank:]]*$/ || /^#/ || /^default:/ { next }
      {
        perm = $3
        sub(/[[:blank:]].*$/, "", perm)
        if ($0 ~ /#effective:/) perm = $4
        if (perm !~ /^[r-][w-][x-]$/) exit 1
        entries++
        if ($1 == "user" && ($2 == "" || $2 == "0" || $2 == uid)) next
        if ($1 != "mask" && perm ~ /w/) exit 1
      }
      END { if (!entries) exit 1 }
    '
  fi
}

validate_safe_unix_executable() {
  vsue_path="$1"
  vsue_label="${2:-executable}"
  [ ! -L "$vsue_path" ] && [ -f "$vsue_path" ] && [ -x "$vsue_path" ] || die "refusing non-regular, symlink, or non-executable $vsue_label: $vsue_path"
  vsue_uid="$(stat -c '%u' "$vsue_path" 2>/dev/null || stat -f '%u' "$vsue_path" 2>/dev/null || true)"
  vsue_euid="$(id -u)"
  if [ "$vsue_uid" != "0" ] && [ "$vsue_uid" != "$vsue_euid" ]; then
    die "unsafe owner (uid=${vsue_uid:-unknown}) on $vsue_label: $vsue_path"
  fi
  vsue_perm="$(ls -ld "$vsue_path" | awk '{print $1}')"
  case "$vsue_perm" in
    *+*) check_unix_acl_safety "$vsue_path" || die "unsafe or unverifiable ACL on $vsue_label: $vsue_path" ;;
  esac
  vsue_perm10="$(printf '%.10s' "$vsue_perm")"
  if [ "${#vsue_perm10}" -ne 10 ]; then
    die "failed to inspect permissions on $vsue_label: $vsue_path"
  fi
  case "$vsue_perm10" in
    ???[sS]*|??????[sS]*)
      die "refusing setuid/setgid $vsue_label: $vsue_path ($vsue_perm)" ;;
    ?????w????|????????w?)
      die "refusing group/world-writable $vsue_label: $vsue_path ($vsue_perm)" ;;
  esac
}

find_installed_client_bin() {
  UNINST_BIN=""
  if [ -e "$BIN_PATH" ] || [ -L "$BIN_PATH" ]; then
    validate_safe_unix_executable "$BIN_PATH" "installed client binary"
    UNINST_BIN="$BIN_PATH"
    return 0
  fi
  if [ -n "$LOCAL_BIN" ]; then
    [ ! -L "$LOCAL_BIN" ] || die "refusing symlink --binary during uninstall: $LOCAL_BIN"
    [ -f "$LOCAL_BIN" ] && [ -x "$LOCAL_BIN" ] || die "executable --binary not found: $LOCAL_BIN"
    case "$LOCAL_BIN" in
      */*) ficb_cand="$LOCAL_BIN" ;;
      *) ficb_cand="./$LOCAL_BIN" ;;
    esac
    validate_existing_safe_dir "$(dirname "$ficb_cand")" >/dev/null
    validate_safe_unix_executable "$ficb_cand" "local --binary"
    ficb_ver="$("$ficb_cand" -version 2>/dev/null || true)"
    case "$ficb_ver" in
      "rdp-broker "*) UNINST_BIN="$ficb_cand" ;;
      *) die "refusing --binary that failed -version check: $LOCAL_BIN" ;;
    esac
  fi
}

trim_link_value() {
  tlv_bom="$(printf '\357\273\277')"
  tlv_val="$(printf '%s' "$1" | tr -d '\r' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
  tlv_val="${tlv_val#"$tlv_bom"}"
  printf '%s' "$tlv_val" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//'
}

read_link_from_stdin() {
  if ! IFS= read -r raw_link; then
    [ -n "${raw_link:-}" ] || die "failed to read connection link from stdin"
  fi
  trimmed_stdin="$(trim_link_value "$raw_link")"
  [ -n "$trimmed_stdin" ] || die "connection link is empty"
  printf '%s' "$trimmed_stdin"
}

prompt_link_tty() {
  PROMPTED_LINK=""
  tty_dev=""
  if [ -t 0 ]; then
    tty_dev="/dev/stdin"
  elif [ -t 1 ] && ( : </dev/tty ) 2>/dev/null; then
    tty_dev="/dev/tty"
  else
    return 0
  fi

  has_cmd stty || die "cannot disable terminal echo (stty unavailable); supply link via RDP_BROKER_LINK or --link-stdin"
  SAVED_STTY="$(stty -g < "$tty_dev" 2>/dev/null || true)"
  [ -n "$SAVED_STTY" ] || die "cannot query terminal settings for hidden input; supply link via RDP_BROKER_LINK or --link-stdin"
  SAVED_TTY="$tty_dev"
  if ! stty -echo < "$tty_dev" 2>/dev/null; then
    die "cannot disable terminal echo; supply link via RDP_BROKER_LINK or --link-stdin"
  fi
  printf 'Paste rdpbroker:// connection link (input hidden, Enter to skip): ' >&2
  raw_link=""
  if ! IFS= read -r raw_link < "$tty_dev"; then
    raw_link="${raw_link:-}"
  fi
  stty "$SAVED_STTY" < "$SAVED_TTY" 2>/dev/null || true
  SAVED_STTY=""
  SAVED_TTY=""
  printf '\n' >&2
  PROMPTED_LINK="$(trim_link_value "$raw_link")"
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
  case "$cuds_perm" in
    *+*)
      if ! check_unix_acl_safety "$cuds_dir"; then
        SAFE_DIR_ERR="unsafe or unverifiable ACL on directory: $cuds_dir"
        return 1
      fi
      ;;
  esac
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

walk_safe_unix_dir() {
  walk_raw_dir="$1"
  walk_create="${2:-0}"
  walk_leaf_must_be_private="${3:-1}"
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
      if [ "$walk_create" -eq 1 ]; then
        if (umask 022 && mkdir "$walk_next" 2>/dev/null); then
          chmod 0755 "$walk_next" || die "failed to chmod directory: $walk_next"
          walk_cur="$walk_next"
          continue
        fi
      else
        check_safe_unix_dir "$walk_cur" 0 0
        printf '%s' "$walk_raw_dir"
        return 0
      fi
    fi
    if [ -L "$walk_next" ]; then
      if [ "$walk_is_leaf" -eq 1 ] && [ "$walk_leaf_must_be_private" -eq 1 ]; then
        die "refusing symlink leaf directory: $walk_next"
      fi
      is_allowed_system_symlink "$walk_next" || die "refusing symlink in ancestor path: $walk_next"
      walk_cur="$(cd "$walk_next" && pwd -P)"
      check_safe_unix_dir "$walk_cur" 0 0
    elif [ -e "$walk_next" ]; then
      if [ "$walk_is_leaf" -eq 1 ]; then
        check_safe_unix_dir "$walk_next" "$walk_leaf_must_be_private" 1
      else
        check_safe_unix_dir "$walk_next" 0 0
      fi
      walk_cur="$walk_next"
    else
      die "failed to create directory: $walk_next"
    fi
  done
  [ ! -L "$walk_cur" ] && [ -d "$walk_cur" ] || die "refusing non-directory or symlink: $walk_cur"
  check_safe_unix_dir "$walk_cur" "$walk_leaf_must_be_private" 1
  printf '%s' "$walk_cur"
}

ensure_safe_install_dir() {
  walk_safe_unix_dir "$1" 1
}

validate_existing_safe_dir() {
  walk_safe_unix_dir "$1" 0 "${2:-1}"
}

create_safe_temp_dir() {
  # A trusted sticky TMPDIR can contain other users' entries. mktemp creates
  # our staging directory exclusively with mode 0700.
  cstd_parent="$(validate_existing_safe_dir "${TMPDIR:-/tmp}" 0)" || exit 1
  [ ! -L "$cstd_parent" ] && [ -d "$cstd_parent" ] || die "unsafe temporary parent: $cstd_parent"
  TMP_DIR="$(umask 077 && mktemp -d "$cstd_parent/rdp-broker-install.XXXXXX")" ||
    die "failed to create private staging directory in $cstd_parent"
  check_safe_unix_dir "$TMP_DIR" 1 0
  cstd_mode="$(stat -c '%a' "$TMP_DIR" 2>/dev/null || stat -f '%Lp' "$TMP_DIR" 2>/dev/null)" ||
    die "cannot inspect temporary staging mode: $TMP_DIR"
  [ "$cstd_mode" = "700" ] || die "unsafe temporary staging mode: $TMP_DIR"
}

# Manage exactly one tagged PATH line. Never insert a custom --install-dir
# into a shell configuration file.
select_shell_path() {
  case "$INSTALL_DIR" in
    "$HOME/.local/bin") path_entry='export PATH="$HOME/.local/bin:$PATH" # rdp-broker install' ;;
    "$HOME/.rdp-broker/bin") path_entry='export PATH="$HOME/.rdp-broker/bin:$PATH" # rdp-broker install' ;;
    *) return 1 ;;
  esac
}

editable_shell_profile() {
  [ ! -L "$1" ] && [ -f "$1" ] && [ -w "$1" ] || return 1
  [ "$GOOS" = darwin ] || return 0
  profile_owner="$(file_owner_links "$1")" || return 1
  [ "$profile_owner" = "$(id -u):1" ]
}

add_shell_path() {
  select_shell_path || return 0
  case "${SHELL:-}" in
    */zsh) rc="$HOME/.zshrc" ;;
    */bash)
      rc="$HOME/.bashrc"
      if [ "$GOOS" = darwin ]; then
        # Terminal opens a login shell. Use the first existing login file
        # so creating .bash_profile cannot mask the user's .profile.
        rc="$HOME/.bash_profile"
        for login in "$rc" "$HOME/.bash_login" "$HOME/.profile"; do
          if [ -e "$login" ] || [ -L "$login" ]; then rc="$login"; break; fi
        done
      fi
      ;;
    *) rc="$HOME/.profile" ;;
  esac
  check_safe_unix_dir "$HOME" 1 0
  if [ -e "$rc" ] || [ -L "$rc" ]; then
    editable_shell_profile "$rc" || { log "Shared or unwritable shell profile left unchanged"; return 0; }
    grep -Fqx "$path_entry" "$rc" && return 0
  fi
  (umask 077 && printf '\n%s\n' "$path_entry" >> "$rc")
  log "New terminals will find rdp-broker on PATH ($rc)"
}

remove_shell_path() {
  select_shell_path || return 0
  check_safe_unix_dir "$HOME" 1 0
  set -- "$HOME/.bashrc" "$HOME/.zshrc" "$HOME/.profile"
  if [ "$GOOS" = darwin ]; then set -- "$@" "$HOME/.bash_profile" "$HOME/.bash_login"; fi
  for rc do
    editable_shell_profile "$rc" || continue
    grep -Fqx "$path_entry" "$rc" || continue
    tmp_rc="$(umask 077 && mktemp "$HOME/.rdp-broker-path.XXXXXX")"
    awk -v line="$path_entry" '$0!=line' "$rc" > "$tmp_rc"
    cat "$tmp_rc" > "$rc"
    rm -f "$tmp_rc"
  done
}

# Begin installer entry point. Parse the entire body before making changes,
# including when the script is piped from curl.
main() {
# The installed Mac program has checked its marker and stopped its agent.
# Finish without dispatching to that program recursively.
if [ "$#" -eq 2 ] && [ "$1" = --finish-mac-uninstall ]; then
  detect_platform
  [ "$GOOS" = darwin ] || die "Mac installation required"
  INSTALL_DIR="$(validate_existing_safe_dir "$2")"
  marker="$INSTALL_DIR/.rdp-broker.install"
  [ ! -L "$marker" ] && [ -f "$marker" ] && [ "$(cat "$marker")" = rdp-broker-v1 ] ||
    die "missing installation record"
  validate_safe_unix_executable "$INSTALL_DIR/rdp-broker" "installed client binary"
  CONF_DIR="$(default_config_dir)"
  remove_mac_user_data
  remove_shell_path
  rm -f "$INSTALL_DIR/rdp-broker"
  # No Mac release installs a private copy of gh.
  rm -f "$marker"
  log "Removed $INSTALL_DIR/rdp-broker and personal settings"
  return 0
fi
# A system installation was already removed. Do not discover, validate
# or stop a different per-user installation during this pass.
if [ "$#" -eq 1 ] && [ "$1" = --uninstall-user-data ]; then
  detect_platform
  [ "$GOOS" = linux ] || die "use rdp-broker uninstall on this platform"
  CONF_DIR="$(default_config_dir)"
  validate_user_data
  remove_user_data
  return 0
fi
while [ "$#" -gt 0 ]; do
  case "$1" in
    --mirror-only) MIRROR_ONLY=1; README_BOOTSTRAP=1; shift ;;
    --bootstrap) README_BOOTSTRAP=1; shift ;;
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
validate_download_mode
if [ "$README_BOOTSTRAP" = 1 ]; then
  case "$MAC_TAG" in
    @@*)
      MAC_REPOSITORY=bubbleofmoon/rdp-broker
      MAC_TAG=v0.7.5
      MAC_AMD64=5eb75251e0c048d6c55fc552f9bb9076d2637fe60287df870534c8f1bac8773b
      MAC_ARM64=8df86f1906b6144248daab5263a4967a6a6d715e8f0e5e96baf2e2d26c0355bc
      MAC_AMD64_GZIP=8422be79ae8900a767ff115bc7b680bb4e9d32ad8adc25125650015858598270
      MAC_ARM64_GZIP=2e18e8cdd90e43138437963f131e3d67230e6583a0578e5f8e78a57ea7b654d3
      ;;
  esac
fi

validate_repo_slug "$REPO"
if [ "$VERSION" != "latest" ]; then
  validate_release_tag "$VERSION"
fi

detect_platform
use_default=0
if [ -z "$INSTALL_DIR" ]; then
  use_default=1
  INSTALL_DIR="$(default_install_dir)"
fi
BIN_PATH="$INSTALL_DIR/rdp-broker"
CONF_DIR="$(default_config_dir)"
if [ -z "$LINK_FILE" ]; then
  LINK_FILE="$CONF_DIR/client.link"
fi

trap cleanup EXIT INT TERM

if [ "$UNINSTALL" -eq 1 ]; then
  if [ -e "$INSTALL_DIR" ] || [ -L "$INSTALL_DIR" ]; then
    INSTALL_DIR="$(validate_existing_safe_dir "$INSTALL_DIR")"
    BIN_PATH="$INSTALL_DIR/rdp-broker"
  fi
  if [ "$GOOS" = darwin ]; then
    if [ ! -e "$BIN_PATH" ] && [ ! -L "$BIN_PATH" ]; then
      if [ "$PURGE" -eq 1 ]; then
        for other in "$HOME/.local/bin" "$HOME/.rdp-broker/bin" /usr/local/bin; do
          if [ -f "$other/.rdp-broker.install" ] && [ -e "$other/rdp-broker" ]; then
            die "another installation remains; use rdp-broker uninstall"
          fi
        done
        remove_mac_user_data
        marker="$INSTALL_DIR/.rdp-broker.install"
        if [ ! -L "$marker" ] && [ -f "$marker" ] && [ "$(cat "$marker")" = rdp-broker-v1 ]; then
          remove_shell_path
          rm -f "$marker"
        fi
      fi
      log "No installed Mac client in $INSTALL_DIR"
      return 0
    fi
    marker="$INSTALL_DIR/.rdp-broker.install"
    [ -f "$marker" ] && [ ! -L "$marker" ] && [ "$(cat "$marker")" = rdp-broker-v1 ] ||
      die "refusing to run an unregistered program"
    validate_safe_unix_executable "$BIN_PATH" "installed client binary"
    "$BIN_PATH" uninstall --yes
    return 0
  fi
  marker="$INSTALL_DIR/.rdp-broker.install"
  has_marker=0
  if [ ! -L "$marker" ] && [ -f "$marker" ] && [ "$(cat "$marker")" = rdp-broker-v1 ]; then
    has_marker=1
  fi
  if [ "$has_marker" -eq 0 ] && { [ -e "$BIN_PATH" ] || [ -L "$BIN_PATH" ] || [ -e "$marker" ] || [ -L "$marker" ]; }; then
    die "refusing to uninstall from $INSTALL_DIR: missing or invalid .rdp-broker.install marker"
  fi
  if [ "$has_marker" -eq 1 ]; then PURGE=1; fi
  if [ "$PURGE" -eq 1 ]; then validate_user_data; fi
  if [ "$INSTALL_DIR" = /usr/local/bin ] && [ -f /etc/systemd/system/rdp-broker-server.service ] &&
      grep -q '^ExecStart=/usr/local/bin/rdp-broker -systemd ' /etc/systemd/system/rdp-broker-server.service; then
    die "use rdp-broker uninstall to remove the running system service"
  fi
  has_other_install=0
  for other in "$HOME/.local/bin" "$HOME/.rdp-broker/bin" /usr/local/bin; do
    [ "$other" = "$INSTALL_DIR" ] && continue
    if [ -f "$other/.rdp-broker.install" ] && [ ! -L "$other/.rdp-broker.install" ] &&
        [ "$(cat "$other/.rdp-broker.install")" = rdp-broker-v1 ] && [ -e "$other/rdp-broker" ]; then
      has_other_install=1
      break
    fi
  done
  if [ "$has_marker" -eq 1 ] && [ "$has_other_install" -eq 0 ]; then
    find_installed_client_bin
    if [ -n "$UNINST_BIN" ]; then
      "$UNINST_BIN" -stop >/dev/null 2>&1 || true
      "$UNINST_BIN" -autostart=off
    else
      log "rdp-broker binary not found; skipping daemon stop and autostart removal"
    fi
  fi
  if [ -L "$BIN_PATH" ]; then
    die "refusing to remove symlink binary path: $BIN_PATH"
  fi
  if [ "$has_marker" -eq 1 ]; then
    if [ -e "$BIN_PATH" ]; then
      rm -f "$BIN_PATH"
      log "Removed $BIN_PATH"
    fi
    if [ "$has_other_install" -eq 0 ]; then
      remove_shell_path
    fi
    remove_verifier "$INSTALL_DIR"
    rm -f "$marker"
  fi
  if [ "$PURGE" -eq 1 ] && [ "$has_other_install" -eq 0 ]; then
    remove_user_data
  fi
  exit 0
fi

create_safe_temp_dir

if [ -n "$LOCAL_BIN" ]; then
  case "$LOCAL_BIN" in
    /*) ;;
    *) LOCAL_BIN="./$LOCAL_BIN" ;;
  esac
  validate_existing_safe_dir "$(dirname "$LOCAL_BIN")" >/dev/null
  validate_safe_unix_executable "$LOCAL_BIN" "local client binary"
  cp "$LOCAL_BIN" "$TMP_DIR/rdp-broker"
else
  TAG="$VERSION"
  if [ "$REPO" = "$MAC_REPOSITORY" ] && [ "$TAG" = latest ]; then
    TAG="$MAC_TAG"
  fi
  if [ "$TAG" = "latest" ]; then
    log "Resolving latest release from github.com/$REPO..."
    TAG="$(resolve_latest_tag)"
  fi
  validate_release_tag "$TAG"
  ASSET="rdp-broker-${GOOS}-${GOARCH}"
  BASE_URL="https://github.com/$REPO/releases/download/$TAG"
  log "Downloading $ASSET ($TAG)..."
  if [ "$GOOS" = darwin ]; then
    fetch_mac_release "$TMP_DIR/rdp-broker"
  else
    bootstrap_verifier
    fetch_verified_release "$TMP_DIR/rdp-broker"
  fi
fi

chmod 0755 "$TMP_DIR/rdp-broker"
release_step "Checking program version..."
ver_out="$("$TMP_DIR/rdp-broker" -version)"
ver_cleaned="$(printf '%s' "$ver_out" | tr -d '\r\n')"
[ "$ver_cleaned" = "$ver_out" ] || die "unexpected multi-line -version output"
if [ -n "$LOCAL_BIN" ]; then
  case "$ver_out" in
    "rdp-broker "*) ;;
    *) die "unexpected -version output from $LOCAL_BIN: $ver_out" ;;
  esac
else
  case "$ver_out" in
    "rdp-broker $TAG "*) ;;
    *) die "unexpected -version output (expected prefix 'rdp-broker $TAG '): $ver_out" ;;
  esac
fi

release_step "Installing the verified program..."
INSTALL_DIR="$(ensure_safe_install_dir "$INSTALL_DIR")"
BIN_PATH="$INSTALL_DIR/rdp-broker"
[ ! -L "$INSTALL_DIR" ] && [ -d "$INSTALL_DIR" ] || die "unsafe install directory: $INSTALL_DIR"
[ ! -L "$BIN_PATH" ] || die "refusing to overwrite symlink binary path: $BIN_PATH"
if [ -e "$BIN_PATH" ] && [ ! -f "$BIN_PATH" ]; then
  die "binary target path is not a regular file: $BIN_PATH"
fi
STAGE_BIN="$(mktemp "$INSTALL_DIR/.rdp-broker.tmp.XXXXXX")"
cp "$TMP_DIR/rdp-broker" "$STAGE_BIN"
chmod 0755 "$STAGE_BIN"
[ ! -L "$BIN_PATH" ] || die "refusing to overwrite symlink binary path: $BIN_PATH"
mv -f "$STAGE_BIN" "$BIN_PATH"
STAGE_BIN=""
[ ! -L "$BIN_PATH" ] && [ -f "$BIN_PATH" ] || die "installed binary replaced by non-regular file: $BIN_PATH"
install_verifier "$INSTALL_DIR"
record_installation "$INSTALL_DIR"
log "Installed $BIN_PATH ($("$BIN_PATH" -version))"

LINK_VALUE=""
if [ "$LINK_STDIN" -eq 1 ]; then
  LINK_VALUE="$(read_link_from_stdin)"
elif [ "$ENABLE_AUTOSTART" -eq 1 ] && [ "$EXPLICIT_LINK_FILE" -eq 0 ] && [ -n "${RDP_BROKER_LINK:-}" ]; then
  LINK_VALUE="$(trim_link_value "$RDP_BROKER_LINK")"
  [ -n "$LINK_VALUE" ] || die "RDP_BROKER_LINK must not be whitespace-only"
elif [ "$ENABLE_AUTOSTART" -eq 1 ] && [ "$EXPLICIT_LINK_FILE" -eq 0 ] && [ ! -s "$LINK_FILE" ]; then
  prompt_link_tty
  LINK_VALUE="$PROMPTED_LINK"
fi

TARGET_MODE=""
if [ "$START_NOW" -eq 1 ]; then
  TARGET_MODE="start"
elif [ "$ENABLE_AUTOSTART" -eq 1 ]; then
  TARGET_MODE="on"
fi

if [ -n "$LINK_VALUE" ] && { [ "$EXPLICIT_LINK_FILE" -eq 1 ] || [ -z "$TARGET_MODE" ]; }; then
  if [ "$EXPLICIT_LINK_FILE" -eq 1 ]; then
    RDP_BROKER_LINK="$LINK_VALUE" "$BIN_PATH" -autostart=save-link -link-file "$LINK_FILE"
  else
    RDP_BROKER_LINK="$LINK_VALUE" "$BIN_PATH" -autostart=save-link
  fi
  log "Saved connection link to $LINK_FILE (0600)"
  LINK_VALUE=""
fi

if [ -n "$TARGET_MODE" ]; then
  if [ -n "$LINK_VALUE" ]; then
    RDP_BROKER_LINK="$LINK_VALUE" "$BIN_PATH" -autostart="$TARGET_MODE" -socks "$SOCKS_ADDR"
  elif [ "$EXPLICIT_LINK_FILE" -eq 1 ]; then
    (unset RDP_BROKER_LINK; "$BIN_PATH" -autostart="$TARGET_MODE" -link-file "$LINK_FILE" -socks "$SOCKS_ADDR")
  else
    (unset RDP_BROKER_LINK; "$BIN_PATH" -autostart="$TARGET_MODE" -socks "$SOCKS_ADDR")
  fi
  if [ "$START_NOW" -eq 1 ]; then
    log "Enabled autostart and started client service"
  fi
fi

case ":${PATH:-}:" in
  *":$INSTALL_DIR:"*) printf '\nOpen the dashboard: rdp-broker\n' ;;
  *)
    printf '\nOpen the dashboard now: %s\n' "$BIN_PATH"
    if [ "$use_default" -eq 1 ]; then
      add_shell_path
    fi
    ;;
esac
printf 'Use comma for settings, u for updates, and D in settings to uninstall.\n'
}

main "$@"
