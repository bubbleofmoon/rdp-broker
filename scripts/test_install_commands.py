#!/usr/bin/env python3
"""Check the copyable commands without trusting or executing network data."""

from hashlib import sha256
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/install_commands.py"

# The fixture is the only executable payload these tests will accept.
BODY = b"""#!/bin/bash
case "$1" in --bootstrap|--mirror-only) printf '%s\\n' "$1" > "$HOME/ran";; *) exit 99;; esac
"""
CURL = r"""#!/bin/sh
set -eu
[ "$1" = -q ] || exit 91
write_status=0
while [ "$#" -gt 1 ]; do
    case "$1" in
        -m) timeout=$2; shift ;;
        -w) test "$2" = '%{http_code}'; write_status=1; shift ;;
        -L|--location) exit 92 ;;
    esac
    shift
done
printf '%s\n' "$1" >> "$HOME/requests"
case "$1" in
    https://raw.githubusercontent.com/*)
        test "$timeout" = 5
        case "$CASE" in
           timeout) printf incomplete; exit 28 ;;
           408|429|500|503|599|401|403|404)
               if [ "$write_status" = 1 ]; then printf '%s' "$CASE"; fi
               exit 22 ;;
           tls) exit 60 ;;
           redirect) cat "$HOME/payload"; printf 302; exit ;;
           changed) printf 'touch "$HOME/wrong"'; printf 200; exit ;;
        esac ;;
    https://gh-proxy.com/https://raw.githubusercontent.com/*)
        test "$timeout" = 12 ;;
    *) exit 93 ;;
esac
case "$CASE" in
    mismatch) printf 'touch "$HOME/wrong"' ;;
    interrupted) cat "$HOME/payload"; printf 200; exit 18 ;;
    unavailable) printf 503; exit 22 ;;
    redirect) cat "$HOME/payload"; printf 302; exit ;;
    *) cat "$HOME/payload" ;;
esac
if [ "$write_status" = 1 ]; then printf 200; fi
"""


def run():
    subprocess.run([sys.executable, "-I", str(SCRIPT)], check=True)
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    digest = sha256((ROOT / "contrib/install/install-client.sh").read_bytes()).hexdigest()
    for mode in ("auto", "mirror"):
        marker = f"<!-- install:unix:{mode} -->\n```bash\n"
        command = readme.split(marker)[1].splitlines()[0]
        assert command.count(digest) == 1
        command = command.replace(digest, sha256(BODY).hexdigest())
        original = re.search(r"https://raw\.githubusercontent\.com/[\w./-]+\.sh", command)[0]
        mirror = "https://gh-proxy.com/" + original
        cases = [
            ("normal", False, [original], "--bootstrap"),
            ("timeout", False, [original, mirror], "--mirror-only"),
            ("timeout", True, [original], None),
            *[(code, False, [original, mirror], "--mirror-only") for code in ("503", "408", "429", "500", "599")],
            *[(code, False, [original], None) for code in ("401", "403", "404")],
            ("503", True, [original], None),
            ("tls", False, [original], None),
            ("redirect", False, [original], None),
            ("changed", False, [original], None),
            ("interrupted", False, [original, mirror], None),
        ] if mode == "auto" else [
            ("normal", False, [mirror], "--mirror-only"),
            ("mismatch", False, [mirror], None),
            ("redirect", False, [mirror], None),
            ("unavailable", False, [mirror], None),
            ("normal", True, [], None),
            ("interrupted", False, [mirror], None),
        ]
        for scenario, disabled, calls, expected in cases:
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / "payload").write_bytes(BODY)
                (root / "curl").write_text(CURL)
                (root / "curl").chmod(0o700)
                (root / "requests").touch()
                env = dict(HOME=tmp, PATH=tmp + os.pathsep + "/usr/bin:/bin",
                           CASE=scenario, RDP_BROKER_NO_MIRROR=str(int(disabled)))
                p = subprocess.run(["bash", "-c", command], env=env, capture_output=True, timeout=8)
                actual = (root / "requests").read_text().splitlines()
                ran = (root / "ran").read_text().strip() if (root / "ran").exists() else None
                if actual != calls or ran != expected or (root / "wrong").exists() or bool(p.returncode) != (expected is None):
                    raise RuntimeError((mode, scenario, p.returncode, actual, ran, p.stderr[-240:]))
    print("PASS Unix first script, HTTP status, idle fallback, mirror only, opt-out and content checks")


if __name__ == "__main__":
    run()
