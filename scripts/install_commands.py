#!/usr/bin/env python3
"""Refresh pinned README commands after committing both installer scripts.

Run python3 -I scripts/install_commands.py --write HEAD, then commit the docs.
Without --write this checks the examples offline, including in shallow CI.
"""

import argparse
from hashlib import sha256
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]
BASE = "https://raw.githubusercontent.com/bubbleofmoon/rdp-broker/"
README = ROOT / "README.md"


def windows(url, digest, mirror):
    get = "curl.exe -q -f --max-filesize 131072 -w '%{http_code}' -m"
    start = f"$u='{url}';"
    optout = "$env:RDP_BROKER_NO_MIRROR -and $env:RDP_BROKER_NO_MIRROR -ne '0'"
    via = f''' 'Installer | gh-proxy.com';$s={get} 12 "https://gh-proxy.com/$u"'''
    if mirror:
        route = f"if({optout}){{throw 'Mirror disabled'}};{via};"
        mode = "-MirrorOnly"
    else:
        route = (f"'Installer | GitHub';$s={get} 5 $u;"
                 "$m=($LASTEXITCODE -in 6,7,18,28,52,55,56,92 -or "
                 '($LASTEXITCODE -eq 22 -and "$s" -match "^(408|429|5[0-9]{2})$"))'
                 f" -and !({optout});"
                 f"if($m){{{via}}};")
        mode = "-Bootstrap -MirrorOnly:$m"
    # PowerShell collects native stdout as lines. The exact LF-terminated
    # string hashed below is the string passed to the parser.
    # The source always has a final LF, so the trailer is a separate line.
    verify = ('if($LASTEXITCODE -or $s[-1] -cne "200"){throw "Installer download failed"};'
              '$s=($s[0..($s.Count-2)] -join "`n")+"`n";'
              '$b=[IO.MemoryStream]::new([Text.Encoding]::UTF8.GetBytes($s));'
              f"if((Get-FileHash -InputStream $b -Algorithm SHA256).Hash -ne '{digest}')"
              "{throw 'Installer hash mismatch'};")
    return "&{" + start + route + verify + "&([scriptblock]::Create($s)) " + mode + "}"


def unix(url, digest, mirror):
    get = "curl -q -f --max-filesize 131072 -w '%{http_code}' -m"
    enabled = '[ "${RDP_BROKER_NO_MIRROR:-0}" = 0 ]'
    via = f'''echo 'Installer | gh-proxy.com'; m=--mirror-only; s=$({get} 12 "https://gh-proxy.com/$u") || exit 1'''
    if mirror:
        route = enabled + " || { echo 'Mirror disabled' >&2; exit 1; }; " + via + "; "
    else:
        route = (f'''echo 'Installer | GitHub'; m=--bootstrap; s=$({get} 5 "$u") || {{ '''
                 'case "$?:$s" in 6:*|7:*|18:*|28:*|52:*|55:*|56:*|92:*|22:408|22:429|22:5[0-9][0-9]) ;; *) exit 1;; esac; '
                 f'{enabled} || exit 1; {via}; }}; ')
    # The status trailer preserves the final newline in command substitution.
    verify = ('''case "$s" in *200) s=${s%200};; *) exit 1;; esac; '''
              '''h=$(printf '%s' "$s" | (/usr/bin/shasum -a 256 2>/dev/null || sha256sum)) && '''
              f'''[ "${{h%% *}}" = {digest} ] || {{ echo 'Installer hash mismatch' >&2; exit 1; }}; ''')
    return f'(u={url}; ' + route + verify + '''printf '%s' "$s" | bash -s -- "$m")'''


def script_info(platform, revision, check_commit=False):
    suffix = "ps1" if platform == "windows" else "sh"
    path = f"contrib/install/install-client.{suffix}"
    raw = (ROOT / path).read_bytes()
    if not raw.isascii() or b"\x00" in raw or raw.rstrip(b"\n") + b"\n" != raw or b"\r" in raw or len(raw) > 131072:
        raise ValueError(f"expected bounded ASCII source with a single trailing LF in {path}")
    if check_commit and raw != subprocess.check_output(["git", "show", f"{revision}:{path}"], cwd=ROOT):
        raise ValueError(f"commit the final {path} before generating the commands")
    return BASE + revision + "/" + path, sha256(raw).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", metavar="REVISION")
    arg = parser.parse_args()
    text = README.read_text(encoding="utf-8")
    if arg.write:
        revision = subprocess.check_output(
            ["git", "rev-parse", "--verify", "--end-of-options", arg.write + "^{commit}"],
            cwd=ROOT, text=True,
        ).strip()
    else:
        match = re.search(re.escape(BASE) + "([0-9a-f]{40})/contrib/install/", text)
        if not match:
            raise ValueError("README has no pinned installer")
        revision = match[1]
    if not re.fullmatch("[0-9a-f]{40}", revision):
        raise ValueError("expected a full commit")
    for platform, render, lang in (("windows", windows, "powershell"), ("unix", unix, "bash")):
        url, digest = script_info(platform, revision, bool(arg.write))
        for mirror in (False, True):
            marker = f"<!-- install:{platform}:{'mirror' if mirror else 'auto'} -->"
            before, found, rest = text.partition(marker + "\n```" + lang + "\n")
            if not found or text.count(marker) != 1:
                raise ValueError(f"missing or duplicate {marker}")
            actual, end, after = rest.partition("\n```")
            command = render(url, digest, mirror)
            if not end or "\n" in command:
                raise ValueError(f"invalid command for {marker}")
            if actual != command and not arg.write:
                raise ValueError(f"outdated {marker}, run scripts/install_commands.py --write HEAD")
            text = before + found + command + end + after
    if arg.write:
        README.write_bytes(text.encode("utf-8"))
    print("PASS README includes four pinned installer commands at", revision)


if __name__ == "__main__":
    main()
