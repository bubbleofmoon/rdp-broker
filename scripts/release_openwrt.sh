#!/bin/sh
# Assemble the two reproducible-input package sets for the signed manifest.
# SDK signing keys are per build and confined to this temporary directory.
set -eu
if [ "$#" != 2 ]; then
    echo 'Usage: sh scripts/release_openwrt.sh vMAJOR.MINOR.PATCH DIST' >&2
    exit 2
fi
tag="$1"
case "$tag" in v[0-9]*) ;; *) exit 2 ;; esac
version="${tag#v}"
case "$version" in *[!0-9.]*) exit 2 ;; esac
printf '%s\n' "$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' || exit 2
src="$(CDPATH='' cd "$(dirname "$0")/.." && pwd -P)"
mkdir -p "$2"
dist="$(CDPATH='' cd "$2" && pwd -P)"
epoch="$(git -C "$src" log -1 --format=%ct)"
commit="$(git -C "$src" rev-parse --short=12 HEAD)"
umask 077
work="$(mktemp -d "${TMPDIR:-/tmp}/broker-openwrt.XXXXXXXX")"
trap 'rm -rf -- "$work"' EXIT
cd "$work"
# The SDK checks the process umask. Its enclosing directory stays private.
umask 022

build() (
    line="$1" release="$2" toolchain="$3" format="$4" digest="$5"
    file="openwrt-sdk-$release-x86-64_gcc-${toolchain}_musl.Linux-x86_64.tar.zst"
    url="https://downloads.openwrt.org/releases/$release/targets/x86/64/$file"
    hdr="$file.hdr"
    max_bytes=536870912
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
    rm -f -- "$hdr"
    printf '%s  %s\n' "$digest" "$file" | sha256sum -c -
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
    sha256sum "$core" | cut -d' ' -f1 > "core-$line"
)

build 24.10 24.10.8 13.3.0 ipk ac4a0405d2eea821b06f93c14ba13ffa90ad0457648903df7dde02570027ab21
build 25.12 25.12.7 14.3.0 apk 361302a2b1b006e4391155ad604f14f394f6e2d7ce6e196a959c786158e5dde7
cmp core-24.10 core-25.12
