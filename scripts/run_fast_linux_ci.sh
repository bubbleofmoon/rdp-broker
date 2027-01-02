#!/bin/bash
set -euo pipefail

cd "$(dirname "$0")/.."

with_fuzz=0
skip_deps=0
skip_race=0
jobs="$(nproc 2>/dev/null || echo 4)"

while [ "$#" -gt 0 ]; do
    case "$1" in
        --with-fuzz) with_fuzz=1 ;;
        --skip-deps) skip_deps=1 ;;
        --skip-race) skip_race=1 ;;
        --jobs)
            shift
            if [ "$#" -eq 0 ] || ! [[ "$1" =~ ^[1-9][0-9]{0,2}$ ]]; then
                echo "usage: $0 [--with-fuzz] [--skip-deps] [--skip-race] [--jobs 1..999]" >&2
                exit 2
            fi
            jobs="$1"
            ;;
        *)
            echo "unknown flag: $1" >&2
            exit 2
            ;;
    esac
    shift
done

tmp_root="$(mktemp -d /tmp/rdp-broker-fast-ci.XXXXXX)"
trap 'rm -rf "$tmp_root"' EXIT

now_ms() {
    python3 -I -c 'import time; print(int(time.time()*1000))'
}

stage_start="$(now_ms)"
unformatted="$(gofmt -l .)"
if [ -n "$unformatted" ]; then
    echo "Unformatted files:" >&2
    echo "$unformatted" >&2
    exit 1
fi

for f in contrib/install/*.sh; do
    [ -f "$f" ] || continue
    sh -n "$f"
    if grep -En '\bchmod\b.*\|\|[[:space:]]*true' "$f" | grep -qvE '#[[:space:]]*check:allow-chmod-ignore'; then
        echo "fail-open chmod (... || true) found in $f" >&2
        exit 1
    fi
done
bash -n scripts/test_mac_terminal.sh
bash -n scripts/run_fast_linux_ci.sh

vet_names=(native linux-amd64 windows-amd64 darwin-arm64)
vet_cmds=(
    "go vet ./..."
    "CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go vet ./..."
    "CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go vet ./..."
    "CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go vet ./..."
)
pids=()
labels=()
logs=()
run_bg() {
    local label="$1"
    shift
    local log="$tmp_root/$(printf '%s' "$label" | tr -c 'A-Za-z0-9._-' '_').log"
    ("$@") >"$log" 2>&1 &
    pids+=("$!")
    labels+=("$label")
    logs+=("$log")
}

for i in "${!vet_names[@]}"; do
    run_bg "vet-${vet_names[$i]}" bash -c "${vet_cmds[$i]}"
done
run_bg "dead-internal" bash -c 'go run ./scripts/check_dead_internal.go -self-test && go run ./scripts/check_dead_internal.go .'
run_bg "installers" go run ./scripts/check_installers.go -self-test -install-dir contrib/install -release-workflow .github/workflows/release.yml
run_bg "openwrt" sh scripts/check_openwrt.sh
run_bg "receipts" python3 -I scripts/test_verify_release_receipts.py
if [ "$skip_deps" -eq 0 ]; then
    run_bg "deps" sh scripts/check_dependencies.sh
fi

rc=0
for i in "${!pids[@]}"; do
    if ! wait "${pids[$i]}"; then
        echo "FAIL [${labels[$i]}]" >&2
        cat "${logs[$i]}" >&2
        rc=1
    fi
done
if [ "$rc" -ne 0 ]; then exit "$rc"; fi
echo "PASS lint-and-vet ($(( $(now_ms) - stage_start )) ms)"

stage_start="$(now_ms)"
mkdir -p "$tmp_root/bin"
pids=(); labels=(); logs=()
for os_arch in "windows/amd64" "darwin/arm64" "darwin/amd64" "linux/amd64" "linux/arm64"; do
    goos="${os_arch%/*}"
    goarch="${os_arch#*/}"
    ext=""
    if [ "$goos" = "windows" ]; then
        ext=".exe"
    fi
    run_bg "build-${goos}-${goarch}" env CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" go build -trimpath \
        -o "$tmp_root/bin/rdp-broker-${goos}-${goarch}${ext}" ./cmd/rdp-broker
done
run_bg "build-background-windows-amd64" env CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath \
    -ldflags="-H=windowsgui" -o "$tmp_root/bin/rdp-broker-background-windows-amd64.exe" ./cmd/rdp-broker-background
for i in "${!pids[@]}"; do
    if ! wait "${pids[$i]}"; then
        echo "FAIL [${labels[$i]}]" >&2
        cat "${logs[$i]}" >&2
        rc=1
    fi
done
if [ "$rc" -ne 0 ]; then exit "$rc"; fi
echo "PASS build-cross-compile ($(( $(now_ms) - stage_start )) ms)"

stage_start="$(now_ms)"
pids=(); labels=(); logs=()
run_bg "compat-server-creds" sh scripts/test_server_credentials.sh contrib/install/install-server.sh
run_bg "compat-release-verify" sh scripts/test_release_verification.sh
run_bg "compat-unified" sh scripts/test_unified.sh
for i in "${!pids[@]}"; do
    if ! wait "${pids[$i]}"; then
        echo "FAIL [${labels[$i]}]" >&2
        cat "${logs[$i]}" >&2
        rc=1
    fi
done
if [ "$rc" -ne 0 ]; then exit "$rc"; fi
echo "PASS compat ($(( $(now_ms) - stage_start )) ms)"

stage_start="$(now_ms)"
if [ "$skip_race" -eq 1 ]; then
    go test -count=1 ./... >"$tmp_root/unit-linux.log" 2>&1 || { cat "$tmp_root/unit-linux.log" >&2; exit 1; }
    echo "PASS unit-linux ($(( $(now_ms) - stage_start )) ms)"
else
    go test -race -count=1 ./... >"$tmp_root/unit-linux-race.log" 2>&1 || { cat "$tmp_root/unit-linux-race.log" >&2; exit 1; }
    echo "PASS unit-linux-race ($(( $(now_ms) - stage_start )) ms)"
fi

if [ "$with_fuzz" -eq 1 ]; then
    stage_start="$(now_ms)"
    targets=()
    fuzz_pkgs="$(grep -rl '^func Fuzz' internal/ | xargs -r -n1 dirname | sort -u)"
    if [ -z "$fuzz_pkgs" ]; then
        echo "no fuzz packages discovered under internal/" >&2
        exit 1
    fi
    while IFS= read -r pkg; do
        [ -n "$pkg" ] || continue
        listed="$(go test -list '^Fuzz' "./$pkg")"
        while IFS= read -r fn; do
            if [[ "$fn" =~ ^Fuzz ]]; then
                targets+=("./$pkg|$fn")
            fi
        done <<< "$listed"
    done <<< "$fuzz_pkgs"
    if [ "${#targets[@]}" -eq 0 ]; then
        echo "no Fuzz targets discovered under internal/" >&2
        exit 1
    fi
    pids=(); labels=(); logs=()
    max_jobs="$jobs"
    if [ "$max_jobs" -gt 4 ]; then max_jobs=4; fi
    for item in "${targets[@]}"; do
        pkg="${item%%|*}"
        fn="${item#*|}"
        run_bg "fuzz-${pkg}-${fn}" go test -run '^$' "-fuzz=^${fn}$" -fuzztime=3s "$pkg"
        if [ "${#pids[@]}" -ge "$max_jobs" ]; then
            if ! wait "${pids[0]}"; then
                echo "FAIL [${labels[0]}]" >&2
                cat "${logs[0]}" >&2
                rc=1
            fi
            pids=("${pids[@]:1}")
            labels=("${labels[@]:1}")
            logs=("${logs[@]:1}")
        fi
    done
    for i in "${!pids[@]}"; do
        if ! wait "${pids[$i]}"; then
            echo "FAIL [${labels[$i]}]" >&2
            cat "${logs[$i]}" >&2
            rc=1
        fi
    done
    if [ "$rc" -ne 0 ]; then exit "$rc"; fi
    echo "PASS fuzz ($(( $(now_ms) - stage_start )) ms)"
fi
