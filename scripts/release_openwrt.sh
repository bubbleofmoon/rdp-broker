#!/bin/sh
# Assemble the two reproducible-input package sets for the signed manifest.
# SDK signing keys are per build and confined to this temporary directory.
set -eu

usage() {
    echo 'Usage: sh scripts/release_openwrt.sh [--line 24.10|25.12] [--core-digest-out PATH] [--download-only] vMAJOR.MINOR.PATCH DIST' >&2
    echo '       sh scripts/release_openwrt.sh --print-sdk-pin 24.10|25.12' >&2
    exit 2
}

validate_line() {
    case "$1" in
        24.10|25.12) ;;
        *) echo "Unsupported OpenWrt line: $1" >&2; exit 2 ;;
    esac
}

validate_digest_file() {
    [ -f "$1" ] && [ ! -L "$1" ] || { echo "Missing digest file: $1" >&2; exit 1; }
    [ "$(wc -c < "$1" | tr -d '[:space:]')" -eq 65 ] || { echo "Invalid digest size in $1" >&2; exit 1; }
    [ "$(wc -l < "$1" | tr -d '[:space:]')" -eq 1 ] || { echo "Invalid digest line count in $1" >&2; exit 1; }
    IFS= read -r val < "$1" || { echo "Could not read digest file: $1" >&2; exit 1; }
    case "$val" in
        *[!0-9a-f]*) echo "Invalid SHA-256 digest in $1" >&2; exit 1 ;;
    esac
    [ "${#val}" -eq 64 ] || { echo "Invalid SHA-256 digest length in $1" >&2; exit 1; }
}

resolve_abs_path() {
    case "$1" in
        /*) target="$1" ;;
        *) target="$(pwd -P)/$1" ;;
    esac
    while :; do
        case "$target" in
            /) break ;;
            */) target="${target%/}" ;;
            */.) target="${target%/.}" ;;
            *) break ;;
        esac
    done
    [ -n "$target" ] || target="/"
    parent="$(dirname "$target")"
    base="$(basename "$target")"
    mkdir -p "$parent"
    printf '%s/%s\n' "$(CDPATH='' cd "$parent" && pwd -P)" "$base"
}

selected_line=""
core_digest_out=""
download_only=0
print_pin_line=""

while [ "$#" -gt 0 ]; do
    case "$1" in
        --print-sdk-pin)
            [ "$#" -ge 2 ] || usage
            [ -z "$print_pin_line" ] || usage
            print_pin_line="$2"
            validate_line "$print_pin_line"
            shift 2
            ;;
        --line)
            [ "$#" -ge 2 ] || usage
            selected_line="$2"
            validate_line "$selected_line"
            shift 2
            ;;
        --core-digest-out)
            [ "$#" -ge 2 ] || usage
            [ -n "$2" ] || usage
            core_digest_out="$2"
            shift 2
            ;;
        --download-only)
            download_only=1
            shift
            ;;
        --)
            shift
            break
            ;;
        -*)
            usage
            ;;
        *)
            break
            ;;
    esac
done

cache_dir=""
if [ "${OPENWRT_SDK_CACHE:-enabled}" != "disabled" ] && [ -n "${OPENWRT_SDK_CACHE_DIR:-}" ]; then
    cache_dir="$(umask 077 && resolve_abs_path "$OPENWRT_SDK_CACHE_DIR")"
    if [ -L "$cache_dir" ]; then
        echo "Refusing symlinked OpenWrt SDK cache directory: $cache_dir" >&2
        exit 1
    fi
    if [ ! -e "$cache_dir" ]; then
        (umask 077 && mkdir -p "$cache_dir")
    fi
    if [ ! -d "$cache_dir" ] || [ -L "$cache_dir" ]; then
        echo "OpenWrt SDK cache path is not a directory: $cache_dir" >&2
        exit 1
    fi
fi

if [ -n "$print_pin_line" ]; then
    [ "$#" -eq 0 ] && [ "$download_only" -eq 0 ] && [ -z "$selected_line" ] && [ -z "$core_digest_out" ] || usage
    selected_line="$print_pin_line"
elif [ "$download_only" -eq 1 ]; then
    [ "$#" -eq 0 ] && [ -z "$core_digest_out" ] || usage
    [ -n "$cache_dir" ] || { echo 'OPENWRT_SDK_CACHE_DIR must be set (and OPENWRT_SDK_CACHE not disabled) for --download-only' >&2; exit 2; }
else
    [ "$#" -eq 2 ] || usage
    tag="$1"
    case "$tag" in v[0-9]*) ;; *) exit 2 ;; esac
    version="${tag#v}"
    case "$version" in *[!0-9.]*) exit 2 ;; esac
    printf '%s\n' "$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' || exit 2
    [ -z "$core_digest_out" ] || [ -n "$selected_line" ] || { echo '--core-digest-out requires --line' >&2; exit 2; }
    if [ -n "$core_digest_out" ]; then
        case "$core_digest_out" in
            .|..|*/|*/.|*/..) echo "Invalid --core-digest-out file path: $core_digest_out" >&2; exit 2 ;;
        esac
        core_digest_out="$(resolve_abs_path "$core_digest_out")"
    fi
    src="$(CDPATH='' cd "$(dirname "$0")/.." && pwd -P)"
    mkdir -p "$2"
    dist="$(CDPATH='' cd "$2" && pwd -P)"
    epoch="$(git -C "$src" log -1 --format=%ct)"
    commit="$(git -C "$src" rev-parse --short=12 HEAD)"
fi

work=""
if [ -z "$print_pin_line" ]; then
    umask 077
    work="$(mktemp -d "${TMPDIR:-/tmp}/broker-openwrt.XXXXXXXX")"
    trap 'rm -rf -- "$work"' EXIT
    cd "$work"
    # The SDK checks the process umask. Its enclosing directory stays private.
    umask 022
fi

build() (
    line="$1" release="$2" toolchain="$3" format="$4" digest="$5"
    [ -z "$selected_line" ] || [ "$selected_line" = "$line" ] || exit 0
    file="openwrt-sdk-$release-x86-64_gcc-${toolchain}_musl.Linux-x86_64.tar.zst"
    if [ -n "$print_pin_line" ]; then
        printf '%s %s %s %s\n' "$line" "$release" "$file" "$digest"
        exit 0
    fi
    url="https://downloads.openwrt.org/releases/$release/targets/x86/64/$file"
    hdr="$file.hdr"
    max_bytes=536870912
    cache_hit=0
    if [ -n "$cache_dir" ]; then
        cached="$cache_dir/$file"
        if [ -f "$cached" ] && [ ! -L "$cached" ]; then
            csize="$(wc -c < "$cached" | tr -d '[:space:]')"
            if printf '%s\n' "$csize" | grep -Eq '^[0-9]+$' && [ "$csize" -gt 0 ] && [ "$csize" -le "$max_bytes" ]; then
                if cp -- "$cached" "$file" 2>/dev/null && printf '%s  %s\n' "$digest" "$file" | sha256sum -c - >/dev/null 2>&1; then
                    cache_hit=1
                else
                    echo "Warning: ignoring corrupt OpenWrt $release SDK cache entry" >&2
                    rm -f -- "$file"
                fi
            else
                echo "Warning: ignoring oversized or invalid OpenWrt $release SDK cache entry" >&2
            fi
        elif [ -L "$cached" ]; then
            echo "Warning: ignoring symlinked OpenWrt $release SDK cache entry" >&2
        fi
    fi

    if [ "$cache_hit" -eq 0 ]; then
        offset=0
        if [ -f "$file" ]; then offset="$(wc -c < "$file")"; fi
        stalls=0
        resets=0
        backoff=5
        start="$(date +%s)"
        deadline=$((start + 4500))
        while :; do
            now="$(date +%s)"
            timeout=$((deadline - now))
            [ "$timeout" -gt 0 ] || exit 28
            if [ "$timeout" -gt 900 ]; then timeout=900; fi
            [ "$offset" -lt "$max_bytes" ] || exit 63
            rem=$((max_bytes - offset))
            rm -f -- "$hdr"
            if http="$(curl -q -fsSL --proto '=https' --proto-redir '=https' --http1.1 \
                --connect-timeout 20 --speed-limit 1024 --speed-time 20 --max-time "$timeout" \
                --max-filesize "$rem" --continue-at - -D "$hdr" --write-out '%{http_code}' -o "$file" "$url")"; then
                if [ -f "$file" ]; then
                    cur="$(wc -c < "$file")"
                    if [ "$cur" -gt "$max_bytes" ]; then
                        rm -f -- "$hdr"
                        exit 63
                    fi
                fi
                if [ "$http" = 206 ] && [ -f "$hdr" ]; then
                    cr_line="$(tr -d '\r' < "$hdr" | grep -i '^content-range:' | tail -n 1 || true)"
                    if [ -n "$cr_line" ]; then
                        cr_end="$(printf '%s\n' "$cr_line" | sed -nE 's/^[^:]*:[[:space:]]*bytes[[:space:]]+[0-9]+-([0-9]+)\/([0-9]+).*/\1/ip')"
                        cr_total="$(printf '%s\n' "$cr_line" | sed -nE 's/^[^:]*:[[:space:]]*bytes[[:space:]]+[0-9]+-([0-9]+)\/([0-9]+).*/\2/ip')"
                        if [ -n "$cr_end" ] && [ -n "$cr_total" ] && [ "$((cr_end + 1))" -lt "$cr_total" ]; then
                            status=18
                        else
                            rm -f -- "$hdr"
                            break
                        fi
                    else
                        rm -f -- "$hdr"
                        break
                    fi
                elif [ "$http" != 416 ]; then
                    rm -f -- "$hdr"
                    break
                else
                    status=22
                fi
            else
                status=$?
                if [ -f "$file" ]; then
                    cur="$(wc -c < "$file")"
                    if [ "$cur" -gt "$max_bytes" ]; then
                        rm -f -- "$hdr"
                        exit 63
                    fi
                fi
            fi
            rm -f -- "$hdr"
            case "$status:$http" in
                22:416)
                    if [ -f "$file" ] && printf '%s  %s\n' "$digest" "$file" | sha256sum -c - >/dev/null 2>&1; then
                        break
                    fi
                    rm -f -- "$file"
                    offset=0
                    stalls=0
                    delay=5
                    backoff=5
                    resets=$((resets + 1))
                    [ "$resets" -le 2 ] || exit "$status"
                    ;;
                22:429)
                    delay=$backoff
                    backoff=$((backoff * 2))
                    if [ "$backoff" -gt 60 ]; then backoff=60; fi
                    previous=$offset
                    offset=0
                    if [ -f "$file" ]; then offset="$(wc -c < "$file")"; fi
                    if [ "$offset" -gt "$previous" ]; then
                        stalls=0
                    else
                        stalls=$((stalls + 1))
                        [ "$stalls" -lt 5 ] || exit "$status"
                    fi
                    ;;
                5:*|6:*|7:*|16:*|18:*|28:*|52:*|55:*|56:*|92:*|22:408|22:5??)
                    delay=5
                    backoff=5
                    previous=$offset
                    offset=0
                    if [ -f "$file" ]; then offset="$(wc -c < "$file")"; fi
                    if [ "$offset" -gt "$previous" ]; then
                        stalls=0
                    else
                        stalls=$((stalls + 1))
                        [ "$stalls" -lt 5 ] || exit "$status"
                    fi
                    ;;
                *) exit "$status" ;;
            esac
            now="$(date +%s)"
            [ "$((deadline - now))" -gt "$delay" ] || exit 28
            printf 'Retrying OpenWrt %s SDK at byte %s (curl %d, http %s, sleep %ds)\n' "$release" "$offset" "$status" "$http" "$delay" >&2
            sleep "$delay"
        done
    fi
    rm -f -- "$hdr"
    printf '%s  %s\n' "$digest" "$file" | sha256sum -c -
    if [ -n "$cache_dir" ] && [ "$cache_hit" -eq 0 ]; then
        if [ -d "$cache_dir/$file" ] && [ ! -L "$cache_dir/$file" ]; then
            echo "Warning: cannot update OpenWrt $release SDK cache entry because target is a directory" >&2
        else
            tmp_cache="$(mktemp "$cache_dir/.${file}.tmp.XXXXXXXX")"
            trap 'rm -f -- "$tmp_cache"' EXIT
            chmod 0600 "$tmp_cache"
            cp -- "$file" "$tmp_cache"
            mv -fT -- "$tmp_cache" "$cache_dir/$file"
            trap - EXIT
        fi
    fi
    if [ "$download_only" -eq 1 ]; then
        [ -f "$cache_dir/$file" ] && [ ! -L "$cache_dir/$file" ] || {
            echo "Download-only did not produce a cached regular file: $cache_dir/$file" >&2
            exit 1
        }
        printf '%s  %s\n' "$digest" "$cache_dir/$file" | sha256sum -c -
        exit 0
    fi
    sdk="$work/sdk-$line"
    mkdir "$sdk"
    tar --zstd --strip-components=1 -xf "$file" -C "$sdk"
    name="rdp-broker-openwrt-$line-x86_64-$format"
    BROKER_VERSION="$version" BROKER_RELEASE=1 sh "$src/scripts/build_openwrt.sh" "$sdk" "$work/$name"
    core="$sdk/package/rdp-broker/files/rdp-broker-core"
    "$core" version | grep -F "rdp-broker-core $tag (commit $commit, built "
    # Package and archive only known filenames. Never copy anything from the
    # SDK key directory or include extra files from another build.
    (
        cd "$name"
        case "$format" in
            ipk) set -- "rdp-broker-core_${version}-r1_x86_64.ipk" "luci-app-rdp-broker_${version}-r1_all.ipk" ;;
            apk) set -- "rdp-broker-core-$version-r1.apk" "luci-app-rdp-broker-$version-r1.apk" packages.adb rdp-broker-dev.pem ;;
        esac
        sha256sum install.sh "$@" | cmp - SHA256SUMS
        sha256sum -c SHA256SUMS
        cp "$src/contrib/openwrt/README.md" README.md
        cp "$src/LICENSE" LICENSE
        chmod 0644 README.md LICENSE SHA256SUMS install.sh "$@"
        tar --mtime="@$epoch" --owner=0 --group=0 --numeric-owner \
            -czf "$dist/$name.tar.gz" README.md LICENSE SHA256SUMS install.sh "$@"
    )
    digest_line="$(sha256sum "$core")"
    core_digest="${digest_line%% *}"
    printf '%s\n' "$core_digest" | grep -Eq '^[0-9a-f]{64}$' || {
        echo "Invalid core digest computed for OpenWrt $line" >&2
        exit 1
    }
    printf '%s\n' "$core_digest" > "core-$line"
    if [ -n "$core_digest_out" ]; then
        printf '%s\n' "$core_digest" > "$core_digest_out"
    fi
)

build 24.10 24.10.8 13.3.0 ipk ac4a0405d2eea821b06f93c14ba13ffa90ad0457648903df7dde02570027ab21
build 25.12 25.12.7 14.3.0 apk 361302a2b1b006e4391155ad604f14f394f6e2d7ce6e196a959c786158e5dde7
if [ -z "$print_pin_line" ] && [ "$download_only" -eq 0 ] && [ -z "$selected_line" ]; then
    validate_digest_file core-24.10
    validate_digest_file core-25.12
    cmp core-24.10 core-25.12
fi
