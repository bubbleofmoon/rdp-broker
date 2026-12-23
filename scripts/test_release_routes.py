"""Exercise both Unix installers with local curl and wget fixtures."""

import gzip
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
CASES = json.loads((ROOT / "scripts/testdata/release_downloads.json").read_text())
CURL = r"""#!/bin/sh
set -eu
[ "$1" = -q ] || exit 81
while [ "$#" -gt 1 ]; do
    case "$1" in
        -D) hdr=$2; shift ;;
        -H|-L|--location|--netrc|--user) exit 82 ;;
        --speed-time) bounded=$2 ;;
        --connect-timeout) connect=$2 ;;
    esac
    shift
done
printf '%s\n' "$1" >> "$HOME/requests"
response() { printf 'HTTP/1.1 %s test\r\n%s\r\n\r\n' "$1" "${2:-}" > "$hdr"; }
case "$1" in
    https://gh-proxy.com/*)
        test "$connect" = 12 || exit 91
        if [ "$FAILURE" = mirror-failed ]; then response 000; exit 28; fi
        if [ "$BAD_MIRROR" = 1 ]; then response 302 "Location: https://other.invalid/file";exit 0;fi
        response 200;printf mirror;exit 0 ;;
esac
test "$connect" = 5 || exit 92
test "$bounded" = 5 || exit 93
case "$FAILURE" in
    none) response 200; printf official ;;
    timeout) response 000; exit 28 ;;
    stall) exec sleep 11 ;;
    stalled-body) response 200; printf partial; exec sleep 11 ;;
    interrupted)
        if [ "$1" = "$ORIGINAL" ];then
            response 302 'Location: https://release-assets.githubusercontent.com/asset?temporary=signed'
        else
            test "${bounded:-}" = 5 || exit 90
            response 200; printf partial; exit 18
        fi ;;
    404|429|503) response "$FAILURE"; exit 22 ;;
    redirect) response 302 'Location: https://other.invalid/release' ;;
    certificate) response 000; exit 60 ;;
    oversize) response 200; printf 'oversized-untrusted-file' ;;
    *) exit 99 ;;
esac
"""

WGET = r"""#!/bin/sh
set -eu
if [ "$1" = --help ]; then echo "--max-redirect --https-only --server-response --no-netrc --no-config"; exit; fi
case "$*" in *--no-config*--no-netrc*--no-hsts*--https-only*--max-redirect=0*) ;; *) exit 2 ;; esac
for last do :; done
printf '%s\n' "$last" >> "$HOME/requests"
case "$last" in
    https://gh-proxy.com/*) printf '  HTTP/1.1 200 OK\r\n' >&2; printf 'mirror' ;;
    *) exit 4 ;;
esac
"""


def run(home, env, command):
    return subprocess.run(
        ["/bin/sh", "-ec", '. "$HOME/helpers"; TMP_DIR=$HOME; ' + command],
        cwd=home, env=env, capture_output=True, timeout=12,
    )


def exercise(role):
    source = (ROOT / f"contrib/install/install-{role}.sh").read_text()
    with tempfile.TemporaryDirectory() as directory:
        home = Path(directory).resolve()
        (home / "helpers").write_text(source.split("# Begin installer entry point")[0])
        root = run(home, dict(HOME=str(home), PATH="/usr/bin:/bin"), "write_release_root")
        root.check_returncode()
        material = (home / "root.jsonl").read_text()
        if len(material.splitlines()) != 1 or json.loads(material) != json.loads(
            (ROOT / "internal/releaseverify/trusted_root.json").read_text()
        ):
            raise RuntimeError((role, "public trust data differs from the native verifier"))
        tool = home / "curl"
        tool.write_text(CURL)
        tool.chmod(0o700)
        env = dict(HOME=str(home), PATH=f"{home}:/usr/bin:/bin", LC_ALL="C")
        for case in CASES:
            repo = case.get("repo", "bubbleofmoon/rdp-broker")
            name = case.get("asset", "rdp-broker-linux-amd64.gz")
            link = f"https://github.com/{repo}/releases/download/{case.get('tag','v0.7.3')}/{name}"
            (home / "requests").write_text("")
            e = dict(env, ORIGINAL=link, FAILURE=case["failure"],
                     TEST_ONLY="1" if case.get("mirrorOnly") else "0",
                     RDP_BROKER_NO_MIRROR="1" if case.get("disabled") else "0",
                     BAD_MIRROR="1" if case.get("badMirror") else "0")
            p = run(home, e, 'MIRROR_ONLY=$TEST_ONLY; fetch_url "$ORIGINAL" "$HOME/result" 12 20')
            calls = (home / "requests").read_text().splitlines()
            expected = [] if case.get("mirrorOnly") else [link]
            if case["failure"] == "interrupted":
                expected.append("https://release-assets.githubusercontent.com/asset?temporary=signed")
            route = case["route"]
            if route in ("mirror", "stop-after-mirror"):
                expected.append("https://gh-proxy.com/" + link)
            if calls != expected or (p.returncode == 0) != (route in ("official", "mirror")):
                raise RuntimeError((role, case["name"], calls, p.returncode, p.stderr[-280:]))
            if p.returncode == 0 and (home / "result").read_text() != route:
                raise RuntimeError((role, case["name"], "incomplete output"))
            if p.returncode == 0 and (b"/s" not in p.stderr or name.encode() not in p.stderr):
                raise RuntimeError((role, case["name"], "missing progress"))
            if b"temporary=signed" in p.stderr or b"temporary=signed" in p.stdout:
                raise RuntimeError((role, case["name"], "logged redirect query"))
        # Exercise the actual timer for a hang before and during the body.
        (home / "requests").write_text("")
        url = "https://github.com/bubbleofmoon/rdp-broker/releases/download/v0.7.4/SHA256SUMS.txt"
        start = time.monotonic()
        stall = "stall" if role == "client" else "stalled-body"
        p = run(home, dict(env, FAILURE=stall, ORIGINAL=url, BAD_MIRROR="0"),
                'fetch_url "$ORIGINAL" "$HOME/result" 12 20; '
                'fetch_url "$ORIGINAL.sigstore.json" "$HOME/result" 12 20')
        elapsed = time.monotonic() - start
        mirror = "https://gh-proxy.com/" + url
        calls = (home / "requests").read_text().splitlines()
        if p.returncode or not 4.5 <= elapsed < 9 or calls != [url, mirror, mirror + ".sigstore.json"]:
            raise RuntimeError(("stall or mirror reuse", elapsed, calls, p.stderr[-340:]))
        feedback = b"Waiting | 0 B" if stall == "stall" else b"Downloading | 7 B"
        if p.stderr.count(feedback) < 2 or b"Trying gh-proxy.com" not in p.stderr:
            raise RuntimeError("no waiting feedback before mirror fallback")
        print(f"PASS {role} stalled GitHub fallback at {elapsed:.2f}s and mirror reuse")
        tool = home / "wget"
        tool.write_text(WGET)
        tool.chmod(0o700)
        for flag in ("0", "1"):
            (home / "requests").write_text("")
            p = run(home, dict(env, ORIGINAL=url, TEST_ONLY=flag),
                    'has_cmd() { [ "$1" = wget ]; }; MIRROR_ONLY=$TEST_ONLY; '
                    'fetch_url "$ORIGINAL" "$HOME/result" 12 20')
            calls = (home / "requests").read_text().splitlines()
            if p.returncode or calls != ([mirror] if flag == "1" else [url, mirror]):
                raise RuntimeError((role, "wget fallback", calls, p.stderr[-300:]))
        # Exercise the signed-representation choice after release verification.
        raw = b"fixture application"
        archive = gzip.compress(raw)
        for scenario in ("valid", "legacy", "wrong-archive", "wrong-image", "truncated", "duplicate"):
            data = archive[:-5] if scenario == "truncated" else archive
            (home / "packed").write_bytes(data)
            (home / "plain").write_bytes(raw)
            arch_hash = hashlib.sha256(data).hexdigest() if scenario != "wrong-archive" else "0"*64
            raw_hash = hashlib.sha256(raw).hexdigest() if scenario != "wrong-image" else "0"*64
            name = "rdp-broker-linux-amd64"
            lines = f"{raw_hash}  {name}\n"
            if scenario != "legacy":
                lines += f"{arch_hash}  {name}.gz\n" * (2 if scenario == "duplicate" else 1)
            (home / "SHA256SUMS.txt").write_text(lines)
            p = run(home, dict(env, ASSET=name, BASE_URL="fixture"), """
                fetch_url() {
                    case "$1" in
                        fixture/*.gz) cp "$HOME/packed" "$2"; echo packed ;;
                        fixture/*) cp "$HOME/plain" "$2"; echo raw ;;
                        *) exit 1 ;;
                    esac
                }
                fetch_signed_image "$HOME/result"
            """)
            if (p.returncode == 0) != (scenario in ("valid", "legacy")):
                raise RuntimeError((role, scenario, p.stderr[-200:]))
            if p.returncode == 0:
                expected = b"raw" if scenario == "legacy" else b"packed"
                if p.stdout.strip() != expected or (home / "result").read_bytes() != raw:
                    raise RuntimeError((role, scenario, "image mismatch"))
        print(f"PASS {role} installer, {len(CASES)} download routes and six archive checks")
        return source.split("# BEGIN shared release downloads")[1].split("# END shared release downloads")[0]


if __name__ == "__main__":
    if exercise("client") != exercise("server"):
        raise RuntimeError("standalone installer download rules diverged")
