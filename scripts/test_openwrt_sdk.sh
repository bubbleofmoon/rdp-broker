#!/bin/sh
set -eu
fixture="$(mktemp -d)"
trap 'rm -rf -- "$fixture"' EXIT
mkdir "$fixture/scripts" "$fixture/bin"
pin="$(printf firstmiddlelast | sha256sum | cut -d' ' -f1)"
sed -E "/^build 24[.]10 /s/[[:xdigit:]]{64}$/$pin/" scripts/release_openwrt.sh > "$fixture/scripts/release_openwrt.sh"
grep -q "^build 24[.]10 .* $pin$" "$fixture/scripts/release_openwrt.sh"

cat > "$fixture/bin/curl" <<'EOF'
#!/bin/sh
set -eu
printf x >> "$state/attempts"
[ "$(wc -c < "$state/attempts")" -le 12 ] || exit 65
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
case "$source_url" in
    https://downloads.openwrt.org/releases/*/targets/x86/64/"$out") ;;
    *) exit 66 ;;
esac
case "$scenario" in
    deadline) printf first > "$out"; touch "$state/elapsed"; exit 28 ;;
    empty) exit 28 ;;
    notfound) printf 404; exit 22 ;;
    cert) exit 60 ;;
    throttled)
        if [ ! -f "$state/busy" ]; then touch "$state/busy"; printf 429; exit 22; fi
        printf firstmiddlelast > "$out"
        printf 200
        exit 0 ;;
esac
if [ ! -s "$out" ]; then
    printf first > "$out"
    exit 28
fi
[ "$resume" = yes ] || exit 68
case "$scenario" in
    resume)
        if [ "$(cat "$out")" = first ]; then printf middle >> "$out"; exit 92; fi
        printf last >> "$out" ;;
    repeated)
        size="$(wc -c < "$out")"
        printf firstmiddlelast | dd bs=1 count=1 skip="$size" >> "$out" 2>/dev/null
        if [ "$size" -lt 14 ]; then exit 28; fi ;;
    intermittent)
        case "$(wc -c < "$state/attempts")" in
            6) printf middle >> "$out"; exit 28 ;;
            11) printf last >> "$out" ;;
            *) exit 92 ;;
        esac ;;
    corrupt) printf wrong >> "$out" ;;
    stalled) exit 92 ;;
esac
printf 206
EOF
printf '%s\n' '#!/bin/sh' 'exit 0' > "$fixture/bin/sleep"
printf '%s\n' '#!/bin/sh' 'touch "$state/extract"' 'exit 77' > "$fixture/bin/tar"
cat > "$fixture/bin/date" <<'EOF'
#!/bin/sh
if [ -f "$state/elapsed" ]; then echo 5501; else echo 1000; fi
EOF
chmod 0700 "$fixture/bin/"*
git_dir="$(git rev-parse --absolute-git-dir)"
for scenario in resume corrupt cert notfound throttled repeated intermittent empty stalled deadline; do
    state="$fixture/$scenario"
    mkdir "$state"
    status=0
    PATH="$fixture/bin:$PATH" GIT_DIR="$git_dir" scenario="$scenario" state="$state" \
        sh "$fixture/scripts/release_openwrt.sh" v1.0.0 "$fixture/out" > "$state/log" 2>&1 || status=$?
    attempts="$(wc -c < "$state/attempts")"
    extracted=no
    if [ -f "$state/extract" ]; then extracted=yes; fi
    case "$scenario:$status:$attempts:$extracted" in
        resume:77:3:yes|repeated:77:11:yes|intermittent:77:11:yes|throttled:77:2:yes) ;;
        corrupt:1:2:no|stalled:92:6:no|empty:28:5:no|cert:60:1:no|notfound:22:1:no) ;;
        deadline:28:1:no) ;;
        *)
            cat "$state/log" >&2
            echo "SDK $scenario status=$status requests=$attempts extracted=$extracted" >&2
            exit 1 ;;
    esac
done
echo "PASS OpenWrt SDK resume, repeated progress, stalled transfers, HTTP, TLS and checksum checks"
