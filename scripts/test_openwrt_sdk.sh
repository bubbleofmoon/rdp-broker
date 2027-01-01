#!/bin/sh
set -eu
fixture="$(mktemp -d)"
trap 'rm -rf -- "$fixture"' EXIT
sed -n '/^build() (/,/^)/p' scripts/release_openwrt.sh > "$fixture/build.sh"
cat >> "$fixture/build.sh" <<'EOF'
work="$PWD"
scenario="$1"
sleep() { :; }
tar() { exit 77; }
curl() {
    printf x >> attempts
    [ "$(wc -c < attempts)" -le 5 ] || exit 65
    resume=no
    out=
    source_url=
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --continue-at|-C) shift; [ "$1" = - ] && resume=yes ;;
            -o|--output) shift; out="$1" ;;
            https://*) source_url="$1" ;;
        esac
        shift
    done
    [ "$source_url" = "https://downloads.openwrt.org/releases/25.12.7/targets/x86/64/$file" ] || exit 66
    [ "$out" = "$file" ] || exit 67
    case "$scenario" in
        notfound) printf 404; return 22 ;;
        cert) return 60 ;;
        throttled)
            if [ ! -f busy ]; then touch busy; printf 429; return 22; fi
            printf firstmiddlelast > "$out"
            printf 200
            return 0 ;;
    esac
    if [ ! -s "$out" ]; then
        printf first > "$out"
        return 28
    fi
    [ "$resume" = yes ] || exit 68
    case "$scenario" in
        resume)
            if [ "$(cat "$out")" = first ]; then printf middle >> "$out"; return 92; fi
            printf last >> "$out" ;;
        corrupt) printf wrong >> "$out" ;;
        stalled) return 92 ;;
    esac
    printf 206
}
build 25.12 25.12.7 14.3.0 apk "$2"
EOF

pin="$(printf firstmiddlelast | sha256sum | cut -d' ' -f1)"
for scenario in resume corrupt stalled cert notfound throttled; do
    mkdir "$fixture/$scenario"
    status=0
    (cd "$fixture/$scenario" && sh -eu ../build.sh "$scenario" "$pin") > "$fixture/log" 2>&1 || status=$?
    attempts="$(wc -c < "$fixture/$scenario/attempts")"
    case "$scenario:$status:$attempts" in
        resume:77:3|corrupt:1:2|stalled:92:5|cert:60:1|notfound:22:1|throttled:77:2) ;;
        *)
            cat "$fixture/log" >&2
            echo "SDK $scenario returned $status after $attempts requests" >&2
            exit 1 ;;
    esac
done
echo "PASS OpenWrt SDK resume, retry bounds, TLS and checksum checks"
