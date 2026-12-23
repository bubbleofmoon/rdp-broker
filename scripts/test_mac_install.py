#!/usr/bin/env python3
"""Run the complete portable installer in a throwaway Mac-shaped home.

The standalone test serves files locally. A macOS release job also exercises
the actual application and signed bundle passed in --release-dir.
"""

import argparse
import hashlib
from pathlib import Path
import platform
import shutil
import sys
import stat
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
REPO = "bubbleofmoon/rdp-broker"
STAMP = ROOT / "scripts" / "stamp_mac_installer.py"
TEMPLATE = ROOT / "contrib" / "install" / "install-client.sh"

# The curl stub serves only the four well-defined release URLs.
CURL = r"""#!/bin/sh
set -eu
while [ "$#" -gt 1 ]; do
    case "$1" in -D) hdr=$2; shift;; esac
    shift
done
case "$1" in
    "https://github.com/$FIX_REPO/releases/download/$FIX_TAG/"*) ;;
    *) exit 90 ;;
esac
name=${1##*/}
case "$name" in
    rdp-broker-darwin-amd64|rdp-broker-darwin-arm64|SHA256SUMS.txt|SHA256SUMS.txt.sigstore.json) ;;
    *) exit 91 ;;
esac
echo "$name" >> "$FIX_REQUESTS"
printf 'HTTP/1.1 200 OK\r\n\r\n' > "$hdr"
cat "$FIX_FILES/$name"
"""

VERIFIER = r"""#!/bin/sh
set -eu
case "$1" in
 -version) echo "rdp-broker $FIX_TAG (commit fixture, built 2026-12-23)" ;;
 -verify-release)
   test -z "${RDP_BROKER_LINK:-}${RDP_BROKER_PSK:-}${RDP_BROKER_ADMIN_TOKEN:-}"
   test "$2" = "$FIX_REPO" && test "$3" = "$FIX_TAG" || exit 23
   test -f SHA256SUMS.txt.sigstore.json
   grep -Fxq synthetic-proof SHA256SUMS.txt.sigstore.json
   echo verified >> "$FIX_CALLS" ;;
 -autostart=off|-stop) exit 0 ;;
 *) exit 24 ;;
esac
"""


class Home:
    def __init__(self, tmp, tag="v2.1.0", arch="arm64", translated=False, repo=REPO):
        if Path("/usr/local/bin/.rdp-broker.install").exists():
            raise RuntimeError("use a clean test host without a system installation")
        self.home = tmp / "User Space"
        self.tools = tmp / "tools"
        self.files = tmp / "dist"
        for d in (self.home, self.tools, self.files):
            d.mkdir(mode=0o700)
        self.env = dict(
            HOME=str(self.home),
            TMPDIR=str(tmp),
            PATH=f"{self.tools}:/usr/bin:/bin:/usr/sbin:/sbin",
            SHELL="/bin/zsh",
            LC_ALL="C",
            FIX_TAG=tag,
            FIX_REPO=repo,
            FIX_FILES=str(self.files),
            FIX_REQUESTS=str(tmp / "requests"),
            FIX_CALLS=str(tmp / "calls"),
        )
        self.script = self.files / "install.sh"
        self.executable = self.home / ".local/bin/rdp-broker"
        self.tool("curl", CURL)
        self.tool(
            "uname",
            f'#!/bin/sh\ncase "$1" in -s) echo Darwin ;; -m) echo {arch} ;; *) exit 99 ;; esac\n',
        )
        self.tool("sysctl", f"#!/bin/sh\necho {int(translated)}\n")
        self.tool("launchctl", '#!/bin/sh\necho "$@" >> "$HOME/registration"\n')
        self.tool("gh", '#!/bin/sh\necho unwanted-gh >> "$FIX_CALLS";exit 2\n')

    def tool(self, name, text):
        f = self.tools / name
        f.write_text(text)
        f.chmod(0o700)

    def run(self, *args, ok=True):
        data = self.script.read_bytes()
        p = subprocess.run(
            ["/bin/bash", "-s", "--", *args],
            input=data,
            cwd=self.home,
            env=self.env,
            timeout=40,
            capture_output=True,
        )
        if ok != (p.returncode == 0):
            raise AssertionError(
                f"installer exit {p.returncode}: {p.stderr.decode(errors='replace')[-600:]}"
            )
        return p

    def stamp(self, tag=None):
        subprocess.run(
            [sys.executable, "-I", STAMP, self.files, self.env["FIX_REPO"], tag or self.env["FIX_TAG"]],
            timeout=12,
            check=True,
        )

    def fake(self):
        lines = []
        for arch in ("arm64", "amd64"):
            name = f"rdp-broker-darwin-{arch}"
            b = (VERIFIER + f"\n# {arch}\n").encode()
            (self.files / name).write_bytes(b)
            lines.append(f"{hashlib.sha256(b).hexdigest()}  {name}\n")
        (self.files / "SHA256SUMS.txt").write_text("".join(lines))
        (self.files / "SHA256SUMS.txt.sigstore.json").write_text("synthetic-proof\n")
        self.stamp()

    def calls(self):
        f = Path(self.env["FIX_CALLS"])
        return f.read_text().splitlines() if f.is_file() else []


class TerminalInstall(unittest.TestCase):
    def context(self, **kw):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        h = Home(Path(d.name).resolve(), **kw)
        h.fake()
        return h

    def test_native_and_translated(self):
        for arch, translated, expected in (
            ("arm64", False, "arm64"),
            ("x86_64", False, "amd64"),
            ("x86_64", True, "arm64"),
        ):
            with self.subTest(arch=arch, translated=translated):
                h = self.context(arch=arch, translated=translated)
                h.env.update(
                    RDP_BROKER_LINK="fixture",
                    RDP_BROKER_PSK="fixture",
                    RDP_BROKER_ADMIN_TOKEN="fixture",
                )
                h.run()
                self.assertEqual(h.calls(), ["verified"])
                name = "rdp-broker-darwin-" + expected
                self.assertEqual(h.executable.read_bytes(), (h.files / name).read_bytes())
                self.assertEqual(stat.S_IMODE(h.executable.stat().st_mode), 0o755)
                self.assertCountEqual(
                    Path(h.env["FIX_REQUESTS"]).read_text().splitlines(),
                    ["SHA256SUMS.txt", "SHA256SUMS.txt.sigstore.json", name],
                )
                self.assertFalse((h.home / "registration").exists())
                self.assertFalse((h.executable.parent / ".rdp-broker-tools").exists())

    def test_untrusted_first_executable_never_runs(self):
        h = self.context()
        (h.files / "rdp-broker-darwin-arm64").write_text('#!/bin/sh\necho unsafe >> "$FIX_CALLS"\n')
        h.run(ok=False)
        self.assertEqual(h.calls(), [])
        self.assertFalse(h.executable.exists())

    def test_reinstall_and_remove_preserve_shell_settings(self):
        for shell, profile in (("bash", ".bash_profile"), ("zsh", ".zshrc")):
            with self.subTest(shell=shell):
                h = self.context()
                h.env["SHELL"] = "/bin/" + shell
                rc = h.home / profile
                rc.write_text("# personal settings\n")
                h.run()
                h.run()
                self.assertEqual(rc.read_text().count("# rdp-broker install"), 1)
                h.run("--uninstall")
                self.assertFalse(h.executable.exists())
                self.assertNotIn("# rdp-broker install", rc.read_text())
                self.assertIn("# personal settings", rc.read_text())
                self.assertFalse((h.home / ".bashrc").exists())

    def test_malformed_versions_and_missing_targets(self):
        h = self.context()
        for bad in ("latest", "v2.1.1-rc1", "1.2", "v1.2.3\n"):
            with self.assertRaises(subprocess.CalledProcessError):
                subprocess.run(
                    [sys.executable, "-I", STAMP, h.files, REPO, bad],
                    check=True,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
        target = h.files / "rdp-broker-darwin-amd64"
        target.unlink()
        with self.assertRaises(subprocess.CalledProcessError):
            subprocess.run(
                [sys.executable, "-I", STAMP, h.files, REPO, "v2.1.1"],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )

    def test_bad_metadata_preserves_installation(self):
        for mode in ("bad-proof", "missing", "duplicate", "digest", "source", "repo"):
            with self.subTest(mode=mode):
                h = self.context()
                h.run()
                before = h.executable.read_bytes()
                proof = h.files / "SHA256SUMS.txt.sigstore.json"
                sums = h.files / "SHA256SUMS.txt"
                args = []
                if mode == "bad-proof":
                    proof.write_bytes(b"wrong")
                elif mode == "missing":
                    proof.unlink()
                elif mode == "duplicate":
                    sums.write_bytes(sums.read_bytes() * 2)
                elif mode == "digest":
                    sums.write_text("0" * 64 + "  rdp-broker-darwin-arm64\n")
                elif mode == "source":
                    h.script.write_bytes(TEMPLATE.read_bytes())
                else:
                    args = ["--repo", "other/project"]
                h.run(*args, ok=False)
                self.assertEqual(before, h.executable.read_bytes())
                self.assertNotIn("unwanted-gh", h.calls())


def real_signed_install(release, tag, repo):
    if platform.system() != "Darwin":
        raise RuntimeError("requires macOS")
    arch = "arm64" if platform.machine() == "arm64" else "amd64"
    with tempfile.TemporaryDirectory() as tmp:
        h = Home(Path(tmp).resolve(), tag, arch, repo=repo)
        for name in (
            "install.sh",
            "SHA256SUMS.txt",
            "SHA256SUMS.txt.sigstore.json",
            f"rdp-broker-darwin-{arch}",
        ):
            shutil.copyfile(release / name, h.files / name)
        (h.tools / "gh").unlink()
        if shutil.which("gh", path=h.env["PATH"]):
            raise RuntimeError("test environment must not provide GitHub CLI")
        h.run()
        if h.executable.read_bytes() != (h.files / f"rdp-broker-darwin-{arch}").read_bytes():
            raise RuntimeError("installed program differs from signed release")
        proof = h.files / "SHA256SUMS.txt.sigstore.json"
        proof.write_bytes(b"{}")
        h.run(ok=False)
        subprocess.run(
            [h.executable, "uninstall", "--yes"], cwd=h.home, env=h.env, check=True, timeout=30
        )
        if h.executable.exists():
            raise RuntimeError("remove failed")
        print("PASS authenticated release install, invalid-proof refusal and uninstall without gh")


if __name__ == "__main__":
    if "--release-dir" in sys.argv:
        args = argparse.ArgumentParser()
        args.add_argument("--release-dir", type=Path, required=True)
        args.add_argument("--tag", required=True)
        args.add_argument("--repo", default=REPO)
        opt = args.parse_args()
        real_signed_install(opt.release_dir, opt.tag, opt.repo)
    else:
        unittest.main()
