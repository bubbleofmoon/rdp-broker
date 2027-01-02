#!/bin/sh
set -eu
fixture="$(mktemp -d)"
server_pid=
cleanup() {
    if [ -n "$server_pid" ]; then
        kill "$server_pid" 2>/dev/null || true
        wait "$server_pid" 2>/dev/null || true
    fi
    rm -rf -- "$fixture"
}
trap cleanup EXIT
mkdir "$fixture/scripts" "$fixture/bin" "$fixture/realbin"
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
    backoff429)
        if [ "$(wc -c < "$state/attempts")" -le 4 ]; then printf 429; exit 22; fi
        printf firstmiddlelast > "$out"
        printf 200
        exit 0 ;;
    range416_complete)
        if [ ! -s "$out" ]; then printf firstmiddlelast > "$out"; exit 28; fi
        [ "$resume" = yes ] || exit 68
        printf 416
        exit 22 ;;
    range416_corrupt)
        if [ ! -f "$state/corrupted" ]; then
            touch "$state/corrupted"
            printf wronglongpayload > "$out"
            exit 28
        fi
        if [ -s "$out" ]; then
            printf 416
            exit 22
        fi
        printf firstmiddlelast > "$out"
        printf 200
        exit 0 ;;
    range416_loop)
        if [ ! -s "$out" ]; then printf wrong > "$out"; exit 28; fi
        printf 416
        exit 22 ;;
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
cat > "$fixture/bin/sleep" <<'EOF'
#!/bin/sh
printf '%s\n' "$1" >> "$state/sleeps"
exit 0
EOF
printf '%s\n' '#!/bin/sh' 'touch "$state/extract"' 'exit 77' > "$fixture/bin/tar"
cat > "$fixture/bin/date" <<'EOF'
#!/bin/sh
if [ -f "$state/elapsed" ]; then echo 5501; else echo 1000; fi
EOF
chmod 0700 "$fixture/bin/"*
git_dir="$(git rev-parse --absolute-git-dir)"
for scenario in resume corrupt cert notfound throttled backoff429 range416_complete range416_corrupt range416_loop repeated intermittent empty stalled deadline; do
    state="$fixture/$scenario"
    mkdir "$state"
    : > "$state/attempts"
    status=0
    PATH="$fixture/bin:$PATH" GIT_DIR="$git_dir" OPENWRT_SDK_CACHE_DIR="" OPENWRT_SDK_CACHE=disabled scenario="$scenario" state="$state" \
        sh "$fixture/scripts/release_openwrt.sh" v1.0.0 "$fixture/out" > "$state/log" 2>&1 || status=$?
    attempts="$(wc -c < "$state/attempts")"
    extracted=no
    if [ -f "$state/extract" ]; then extracted=yes; fi
    case "$scenario:$status:$attempts:$extracted" in
        resume:77:3:yes|repeated:77:11:yes|intermittent:77:11:yes|throttled:77:2:yes) ;;
        backoff429:77:5:yes|range416_complete:77:2:yes|range416_corrupt:77:3:yes) ;;
        corrupt:1:2:no|stalled:92:6:no|empty:28:5:no|cert:60:1:no|notfound:22:1:no) ;;
        range416_loop:22:6:no|deadline:28:1:no) ;;
        *)
            cat "$state/log" >&2
            echo "SDK $scenario status=$status requests=$attempts extracted=$extracted" >&2
            exit 1 ;;
    esac
    if [ "$scenario" = backoff429 ]; then
        sleeps="$(tr '\n' ' ' < "$state/sleeps")"
        if [ "$sleeps" != "5 10 20 40 " ]; then
            echo "SDK backoff429 expected sleeps '5 10 20 40 ', got '$sleeps'" >&2
            exit 1
        fi
    fi
done

real_curl="$(command -v curl)"
openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout "$fixture/key.pem" -out "$fixture/ca.pem" \
    -days 1 -subj "/CN=downloads.openwrt.org" \
    -addext "subjectAltName=DNS:downloads.openwrt.org" >/dev/null 2>&1

cat > "$fixture/server.py" <<'PY'
import http.server, ssl, sys, threading

cert, key, port_file = sys.argv[1], sys.argv[2], sys.argv[3]
PAYLOAD = b"firstmiddlelast"
lock = threading.Lock()
counts = {}

def bump(mode):
    with lock:
        n = counts.get(mode, 0) + 1
        counts[mode] = n
        return n

class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, fmt, *args):
        pass
    def do_GET(self):
        mode = self.headers.get("X-Scenario", "")
        rng = self.headers.get("Range")
        n = bump(mode)
        if mode == "real_resume":
            if n == 1:
                self.send_response(200)
                self.send_header("Content-Length", str(len(PAYLOAD)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(PAYLOAD[:5])
                self.wfile.flush()
                return
            if rng == "bytes=5-":
                body = PAYLOAD[5:]
                self.send_response(206)
                self.send_header("Content-Range", f"bytes 5-{len(PAYLOAD)-1}/{len(PAYLOAD)}")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)
                return
        elif mode == "real_416_complete":
            if n == 1:
                self.send_response(200)
                self.send_header("Content-Length", str(len(PAYLOAD) + 5))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(PAYLOAD)
                self.wfile.flush()
                return
            if rng == f"bytes={len(PAYLOAD)}-":
                self.send_response(416)
                self.send_header("Content-Range", f"bytes */{len(PAYLOAD)}")
                self.send_header("Content-Length", "0")
                self.send_header("Connection", "close")
                self.end_headers()
                return
        elif mode == "real_416_corrupt":
            if n == 1:
                bad = b"wrongwrongwrong!"
                self.send_response(200)
                self.send_header("Content-Length", str(len(bad) + 10))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(bad)
                self.wfile.flush()
                return
            if n == 2 and rng == "bytes=16-":
                self.send_response(416)
                self.send_header("Content-Range", f"bytes */{len(PAYLOAD)}")
                self.send_header("Content-Length", "0")
                self.send_header("Connection", "close")
                self.end_headers()
                return
            if n == 3 and not rng:
                self.send_response(200)
                self.send_header("Content-Length", str(len(PAYLOAD)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(PAYLOAD)
                return
        elif mode == "real_ignore_range_200":
            if n == 1:
                self.send_response(200)
                self.send_header("Content-Length", str(len(PAYLOAD)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(PAYLOAD[:5])
                self.wfile.flush()
                return
            self.send_response(200)
            self.send_header("Content-Length", str(len(PAYLOAD)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(PAYLOAD)
            return
        elif mode == "real_partial_206":
            if n == 1:
                self.send_response(200)
                self.send_header("Content-Length", str(len(PAYLOAD)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(PAYLOAD[:5])
                self.wfile.flush()
                return
            if n == 2 and rng == "bytes=5-":
                body = PAYLOAD[5:11]
                self.send_response(206)
                self.send_header("Content-Range", f"bytes 5-10/{len(PAYLOAD)}")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)
                return
            if n == 3 and rng == "bytes=11-":
                body = PAYLOAD[11:]
                self.send_response(206)
                self.send_header("Content-Range", f"bytes 11-{len(PAYLOAD)-1}/{len(PAYLOAD)}")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)
                return
        elif mode == "real_cap_exceeded":
            if n == 1:
                self.send_response(200)
                self.send_header("Content-Length", "12")
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(PAYLOAD[:8])
                self.wfile.flush()
                return
            if n == 2 and rng == "bytes=8-":
                self.send_response(206)
                self.send_header("Content-Range", "bytes 8-19/20")
                self.send_header("Content-Length", "12")
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(b"123456789012")
                return
        elif mode == "real_bad_content_range":
            if n == 1:
                self.send_response(200)
                self.send_header("Content-Length", str(len(PAYLOAD)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(PAYLOAD[:5])
                self.wfile.flush()
                return
            body = b"wrongwrong"
            self.send_response(206)
            self.send_header("Content-Range", "bytes 0-9/10")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(500)
        self.send_header("Content-Length", "0")
        self.send_header("Connection", "close")
        self.end_headers()

srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(certfile=cert, keyfile=key)
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
with open(port_file, "w") as f:
    f.write(str(srv.server_address[1]))
srv.serve_forever()
PY

python3 -I "$fixture/server.py" "$fixture/ca.pem" "$fixture/key.pem" "$fixture/port" &
server_pid=$!
i=0
while [ ! -s "$fixture/port" ]; do
    i=$((i + 1))
    [ "$i" -lt 50 ] || { echo "HTTPS fixture failed to start" >&2; exit 1; }
    sleep 0.1
done
port="$(cat "$fixture/port")"

cp "$fixture/bin/sleep" "$fixture/bin/tar" "$fixture/bin/date" "$fixture/realbin/"
cat > "$fixture/realbin/curl" <<EOF
#!/bin/sh
set -eu
printf x >> "\$state/attempts"
exec "$real_curl" -q --cacert "$fixture/ca.pem" --connect-to "downloads.openwrt.org:443:127.0.0.1:$port" -H "X-Scenario: \$scenario" "\$@"
EOF
chmod 0700 "$fixture/realbin/"*

for scenario in real_resume real_416_complete real_416_corrupt real_ignore_range_200 real_bad_content_range real_partial_206; do
    state="$fixture/$scenario"
    mkdir "$state"
    : > "$state/attempts"
    status=0
    PATH="$fixture/realbin:$PATH" GIT_DIR="$git_dir" OPENWRT_SDK_CACHE_DIR="" OPENWRT_SDK_CACHE=disabled scenario="$scenario" state="$state" \
        sh "$fixture/scripts/release_openwrt.sh" v1.0.0 "$fixture/out" > "$state/log" 2>&1 || status=$?
    attempts="$(wc -c < "$state/attempts")"
    extracted=no
    if [ -f "$state/extract" ]; then extracted=yes; fi
    case "$scenario:$status:$attempts:$extracted" in
        real_resume:77:2:yes|real_416_complete:77:2:yes|real_416_corrupt:77:3:yes|real_partial_206:77:3:yes) ;;
        real_ignore_range_200:33:2:no) ;;
        real_bad_content_range:1:2:no|real_bad_content_range:33:2:no) ;;
        *)
            cat "$state/log" >&2
            echo "REAL SDK $scenario status=$status requests=$attempts extracted=$extracted" >&2
            exit 1 ;;
    esac
done

sed 's/max_bytes=536870912/max_bytes=12/' "$fixture/scripts/release_openwrt.sh" > "$fixture/scripts/release_openwrt_cap.sh"
state="$fixture/real_cap_exceeded"
mkdir "$state"
: > "$state/attempts"
cat > "$fixture/realbin/curl_cap" <<EOF
#!/bin/sh
set -eu
printf x >> "\$state/attempts"
for arg do
    case "\$arg" in
        [0-9]*) ;;
    esac
done
printf '%s\n' "\$*" >> "\$state/args"
exec "$real_curl" -q --cacert "$fixture/ca.pem" --connect-to "downloads.openwrt.org:443:127.0.0.1:$port" -H "X-Scenario: \$scenario" "\$@"
EOF
chmod 0700 "$fixture/realbin/curl_cap"
mkdir "$fixture/capbin"
cp "$fixture/bin/sleep" "$fixture/bin/tar" "$fixture/bin/date" "$fixture/capbin/"
mv "$fixture/realbin/curl_cap" "$fixture/capbin/curl"
status=0
PATH="$fixture/capbin:$PATH" GIT_DIR="$git_dir" OPENWRT_SDK_CACHE_DIR="" OPENWRT_SDK_CACHE=disabled scenario=real_cap_exceeded state="$state" \
    sh "$fixture/scripts/release_openwrt_cap.sh" v1.0.0 "$fixture/out" > "$state/log" 2>&1 || status=$?
attempts="$(wc -c < "$state/attempts")"
if [ "$status" -ne 63 ] || [ "$attempts" -ne 2 ] || [ -f "$state/extract" ]; then
    cat "$state/log" >&2
    echo "REAL SDK real_cap_exceeded status=$status requests=$attempts" >&2
    exit 1
fi
if ! grep -q -- '--max-filesize 4 ' "$state/args"; then
    cat "$state/args" >&2
    echo "REAL SDK real_cap_exceeded did not pass remaining --max-filesize 4 on resume" >&2
    exit 1
fi

pin24="$(sh scripts/release_openwrt.sh --print-sdk-pin 24.10)"
pin25="$(sh scripts/release_openwrt.sh --print-sdk-pin 25.12)"
case "$pin24" in "24.10 24.10.8 openwrt-sdk-24.10.8-x86-64_gcc-13.3.0_musl.Linux-x86_64.tar.zst "*) ;; *) echo "Unexpected pin24: $pin24" >&2; exit 1 ;; esac
case "$pin25" in "25.12 25.12.7 openwrt-sdk-25.12.7-x86-64_gcc-14.3.0_musl.Linux-x86_64.tar.zst "*) ;; *) echo "Unexpected pin25: $pin25" >&2; exit 1 ;; esac
if sh scripts/release_openwrt.sh --print-sdk-pin 99.99 >/dev/null 2>&1; then
    echo "Expected --print-sdk-pin 99.99 to fail" >&2
    exit 1
fi
if sh scripts/release_openwrt.sh --line 99.99 v1.0.0 "$fixture/out" >/dev/null 2>&1; then
    echo "Expected --line 99.99 to fail" >&2
    exit 1
fi
if sh scripts/release_openwrt.sh --core-digest-out "$fixture/bad.sha256" v1.0.0 "$fixture/out" >/dev/null 2>&1; then
    echo "Expected --core-digest-out without --line to fail" >&2
    exit 1
fi
printf 'keep\n' > "$fixture/keep-file"
status=0
sh scripts/release_openwrt.sh --line 24.10 --core-digest-out "$fixture/keep-file/." v1.0.0 "$fixture/out" >/dev/null 2>&1 || status=$?
if [ "$status" -ne 2 ] || [ "$(cat "$fixture/keep-file")" != "keep" ]; then
    echo "Expected --core-digest-out keep-file/. to exit 2 without touching file (status=$status)" >&2
    exit 1
fi

sdk24_file="$(printf '%s\n' "$pin24" | cut -d' ' -f3)"
sdk25_file="$(printf '%s\n' "$pin25" | cut -d' ' -f3)"

state="$fixture/cache_hit"
cache_hit_dir="$fixture/cache-hit-dir"
mkdir -p "$state" "$cache_hit_dir" "$fixture/nocurlbin"
: > "$state/attempts"
printf firstmiddlelast > "$cache_hit_dir/$sdk24_file"
cp "$fixture/bin/sleep" "$fixture/bin/tar" "$fixture/bin/date" "$fixture/nocurlbin/"
printf '%s\n' '#!/bin/sh' 'printf x >> "$state/attempts"' 'exit 99' > "$fixture/nocurlbin/curl"
chmod 0700 "$fixture/nocurlbin/curl"
status=0
PATH="$fixture/nocurlbin:$PATH" GIT_DIR="$git_dir" OPENWRT_SDK_CACHE=enabled OPENWRT_SDK_CACHE_DIR="$cache_hit_dir" state="$state" \
    sh "$fixture/scripts/release_openwrt.sh" --line 24.10 v1.0.0 "$fixture/out" > "$state/log" 2>&1 || status=$?
if [ "$status" -ne 77 ] || [ "$(wc -c < "$state/attempts")" -ne 0 ] || [ ! -f "$state/extract" ]; then
    cat "$state/log" >&2
    echo "SDK cache_hit status=$status attempts=$(wc -c < "$state/attempts")" >&2
    exit 1
fi

state="$fixture/cache_corrupt"
cache_corrupt_dir="$fixture/cache-corrupt-dir"
mkdir -p "$state" "$cache_corrupt_dir"
: > "$state/attempts"
printf corrupteddata!! > "$cache_corrupt_dir/$sdk24_file"
status=0
PATH="$fixture/bin:$PATH" GIT_DIR="$git_dir" OPENWRT_SDK_CACHE=enabled OPENWRT_SDK_CACHE_DIR="$cache_corrupt_dir" scenario=resume state="$state" \
    sh "$fixture/scripts/release_openwrt.sh" --line 24.10 v1.0.0 "$fixture/out" > "$state/log" 2>&1 || status=$?
if [ "$status" -ne 77 ] || [ "$(wc -c < "$state/attempts")" -ne 3 ] || [ "$(cat "$cache_corrupt_dir/$sdk24_file")" != "firstmiddlelast" ]; then
    cat "$state/log" >&2
    echo "SDK cache_corrupt status=$status attempts=$(wc -c < "$state/attempts")" >&2
    exit 1
fi

state="$fixture/cache_oversized"
cache_over_dir="$fixture/cache-over-dir"
mkdir -p "$state" "$cache_over_dir"
: > "$state/attempts"
printf 0123456789abcdef0123456789 > "$cache_over_dir/$sdk24_file"
sed 's/max_bytes=536870912/max_bytes=20/' "$fixture/scripts/release_openwrt.sh" > "$fixture/scripts/release_openwrt_cachecap.sh"
status=0
PATH="$fixture/bin:$PATH" GIT_DIR="$git_dir" OPENWRT_SDK_CACHE=enabled OPENWRT_SDK_CACHE_DIR="$cache_over_dir" scenario=resume state="$state" \
    sh "$fixture/scripts/release_openwrt_cachecap.sh" --line 24.10 v1.0.0 "$fixture/out" > "$state/log" 2>&1 || status=$?
if [ "$status" -ne 77 ] || [ "$(wc -c < "$state/attempts")" -ne 3 ] || ! grep -q 'oversized' "$state/log"; then
    cat "$state/log" >&2
    echo "SDK cache_oversized status=$status attempts=$(wc -c < "$state/attempts")" >&2
    exit 1
fi

state="$fixture/cache_symlink"
cache_sym_dir="$fixture/cache-sym-dir"
mkdir -p "$state" "$cache_sym_dir"
: > "$state/attempts"
printf firstmiddlelast > "$fixture/sym-target"
ln -s "$fixture/sym-target" "$cache_sym_dir/$sdk24_file"
status=0
PATH="$fixture/bin:$PATH" GIT_DIR="$git_dir" OPENWRT_SDK_CACHE=enabled OPENWRT_SDK_CACHE_DIR="$cache_sym_dir" scenario=resume state="$state" \
    sh "$fixture/scripts/release_openwrt.sh" --line 24.10 v1.0.0 "$fixture/out" > "$state/log" 2>&1 || status=$?
if [ "$status" -ne 77 ] || [ "$(wc -c < "$state/attempts")" -ne 3 ] || [ -L "$cache_sym_dir/$sdk24_file" ]; then
    cat "$state/log" >&2
    echo "SDK cache_symlink status=$status attempts=$(wc -c < "$state/attempts")" >&2
    exit 1
fi

state="$fixture/cache_disabled"
mkdir "$state"
: > "$state/attempts"
status=0
PATH="$fixture/bin:$PATH" GIT_DIR="$git_dir" OPENWRT_SDK_CACHE_DIR="$cache_hit_dir" OPENWRT_SDK_CACHE=disabled scenario=resume state="$state" \
    sh "$fixture/scripts/release_openwrt.sh" --line 24.10 v1.0.0 "$fixture/out" > "$state/log" 2>&1 || status=$?
if [ "$status" -ne 77 ] || [ "$(wc -c < "$state/attempts")" -ne 3 ]; then
    cat "$state/log" >&2
    echo "SDK cache_disabled status=$status attempts=$(wc -c < "$state/attempts")" >&2
    exit 1
fi

state="$fixture/download_only"
cache_dl_parent="$fixture/cache-dl-nonexistent"
cache_dl_dir="$cache_dl_parent/nested"
mkdir -p "$state"
: > "$state/attempts"
status=0
PATH="$fixture/bin:$PATH" GIT_DIR="$git_dir" OPENWRT_SDK_CACHE=enabled OPENWRT_SDK_CACHE_DIR="$cache_dl_dir" scenario=resume state="$state" \
    sh "$fixture/scripts/release_openwrt.sh" --download-only --line 24.10 > "$state/log" 2>&1 || status=$?
if [ "$status" -ne 0 ] || [ -f "$state/extract" ] || [ ! -f "$cache_dl_dir/$sdk24_file" ] || [ "$(cat "$cache_dl_dir/$sdk24_file")" != "firstmiddlelast" ]; then
    cat "$state/log" >&2
    echo "SDK download_only cold nonexistent dir status=$status" >&2
    exit 1
fi
for d in "$cache_dl_parent" "$cache_dl_dir"; do
    mode="$(stat -c '%a' "$d")"
    if [ "$mode" != "700" ]; then
        echo "Expected mode 700 on created cache dir $d, got $mode" >&2
        exit 1
    fi
done

state="$fixture/cache_dir_target"
cache_dir_target="$fixture/cache-dir-target"
mkdir -p "$state" "$cache_dir_target/$sdk24_file"
: > "$state/attempts"
status=0
PATH="$fixture/bin:$PATH" GIT_DIR="$git_dir" OPENWRT_SDK_CACHE=enabled OPENWRT_SDK_CACHE_DIR="$cache_dir_target" scenario=resume state="$state" \
    sh "$fixture/scripts/release_openwrt.sh" --download-only --line 24.10 > "$state/log" 2>&1 || status=$?
if [ "$status" -eq 0 ]; then
    cat "$state/log" >&2
    echo "SDK download_only unexpectedly succeeded when cache target was a directory" >&2
    exit 1
fi

state="$fixture/cache_symlink_dir"
mkdir -p "$state" "$fixture/real-cache-target"
ln -s "$fixture/real-cache-target" "$fixture/symlink-cache-dir"
: > "$state/attempts"
for sym_arg in "$fixture/symlink-cache-dir" "$fixture/symlink-cache-dir/."; do
    status=0
    PATH="$fixture/bin:$PATH" GIT_DIR="$git_dir" OPENWRT_SDK_CACHE=enabled OPENWRT_SDK_CACHE_DIR="$sym_arg" scenario=resume state="$state" \
        sh "$fixture/scripts/release_openwrt.sh" --download-only --line 24.10 > "$state/log" 2>&1 || status=$?
    if [ "$status" -eq 0 ]; then
        cat "$state/log" >&2
        echo "SDK download_only unexpectedly accepted symlinked cache dir $sym_arg" >&2
        exit 1
    fi
done

mock_repo="$fixture/mock-repo"
mkdir -p "$mock_repo/scripts" "$mock_repo/contrib/openwrt" "$fixture/mockbin" "$fixture/mock-cache"
sed -E "/^build 24[.]10 /s/[[:xdigit:]]{64}$/$pin/;/^build 25[.]12 /s/[[:xdigit:]]{64}$/$pin/" scripts/release_openwrt.sh > "$mock_repo/scripts/release_openwrt.sh"
printf 'mock readme\n' > "$mock_repo/contrib/openwrt/README.md"
printf 'mock license\n' > "$mock_repo/LICENSE"
cat > "$mock_repo/scripts/build_openwrt.sh" <<'EOF'
#!/bin/sh
set -eu
sdk="$1"
out="$2"
mkdir -p "$sdk/package/rdp-broker/files" "$out"
cat > "$sdk/package/rdp-broker/files/rdp-broker-core" <<'CORE'
#!/bin/sh
echo "rdp-broker-core v1.0.0 (commit 0123456789ab, built 2027-01-01T00:00:00Z)"
CORE
chmod 0755 "$sdk/package/rdp-broker/files/rdp-broker-core"
printf '#!/bin/sh\nexit 0\n' > "$out/install.sh"
case "$out" in
    *-ipk)
        printf 'ipk1\n' > "$out/rdp-broker-core_1.0.0-r1_x86_64.ipk"
        printf 'ipk2\n' > "$out/luci-app-rdp-broker_1.0.0-r1_all.ipk"
        (cd "$out" && sha256sum install.sh "rdp-broker-core_1.0.0-r1_x86_64.ipk" "luci-app-rdp-broker_1.0.0-r1_all.ipk" > SHA256SUMS)
        ;;
    *-apk)
        printf 'apk1\n' > "$out/rdp-broker-core-1.0.0-r1.apk"
        printf 'apk2\n' > "$out/luci-app-rdp-broker-1.0.0-r1.apk"
        printf 'adb\n' > "$out/packages.adb"
        printf 'pem\n' > "$out/rdp-broker-dev.pem"
        (cd "$out" && sha256sum install.sh "rdp-broker-core-1.0.0-r1.apk" "luci-app-rdp-broker-1.0.0-r1.apk" packages.adb rdp-broker-dev.pem > SHA256SUMS)
        ;;
esac
EOF
chmod 0700 "$mock_repo/scripts/build_openwrt.sh"
printf firstmiddlelast > "$fixture/mock-cache/$sdk24_file"
printf firstmiddlelast > "$fixture/mock-cache/$sdk25_file"
real_tar="$(command -v tar)"
cat > "$fixture/mockbin/tar" <<EOF
#!/bin/sh
case "\$*" in
    *--zstd*) exit 0 ;;
    *) exec "$real_tar" "\$@" ;;
esac
EOF
cat > "$fixture/mockbin/git" <<'EOF'
#!/bin/sh
case "$*" in
    *"%ct"*) echo 1700000000 ;;
    *"rev-parse"*) echo 0123456789ab ;;
    *) exit 1 ;;
esac
EOF
chmod 0700 "$fixture/mockbin/tar" "$fixture/mockbin/git"
mkdir -p "$fixture/single-cwd"
(
    cd "$fixture/single-cwd"
    PATH="$fixture/mockbin:$PATH" OPENWRT_SDK_CACHE=enabled OPENWRT_SDK_CACHE_DIR="$fixture/mock-cache" \
        sh "$mock_repo/scripts/release_openwrt.sh" --line 24.10 --core-digest-out meta24/core-24.10.sha256 v1.0.0 dist24
    PATH="$fixture/mockbin:$PATH" OPENWRT_SDK_CACHE=enabled OPENWRT_SDK_CACHE_DIR="$fixture/mock-cache" \
        sh "$mock_repo/scripts/release_openwrt.sh" --line 25.12 --core-digest-out meta25/core-25.12.sha256 v1.0.0 dist25
    [ "$(ls -1 dist24)" = "rdp-broker-openwrt-24.10-x86_64-ipk.tar.gz" ]
    [ "$(ls -1 dist25)" = "rdp-broker-openwrt-25.12-x86_64-apk.tar.gz" ]
    [ "$(wc -c < meta24/core-24.10.sha256 | tr -d '[:space:]')" -eq 65 ]
    [ "$(wc -c < meta25/core-25.12.sha256 | tr -d '[:space:]')" -eq 65 ]
    grep -Eq '^[0-9a-f]{64}$' meta24/core-24.10.sha256
    grep -Eq '^[0-9a-f]{64}$' meta25/core-25.12.sha256
    cmp meta24/core-24.10.sha256 meta25/core-25.12.sha256
)

printf '%s\nextra' "$pin" > "$fixture/malformed-70.sha256"
if sh -c "$(sed -n '/^validate_digest_file()/,/^}/p' scripts/release_openwrt.sh); validate_digest_file \"\$1\"" _ "$fixture/malformed-70.sha256" >/dev/null 2>&1; then
    echo "validate_digest_file accepted 70-byte trailing garbage" >&2
    exit 1
fi

echo "PASS OpenWrt SDK mock + real-curl HTTPS resume, 416, 429 backoff, Range-ignore, Content-Range, TLS, cache, pin and single-line checks"
