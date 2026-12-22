#!/usr/bin/env python3
"""Exercise the packaged installer against disposable firmware and package tools."""

import hashlib
from pathlib import Path
import subprocess
import tempfile
import unittest


INSTALLER = Path(__file__).resolve().parents[1] / "contrib/openwrt/install.sh"


class RouterInstall(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.tools = self.root / "bin"
        self.tools.mkdir()
        self.record = self.root / "calls"
        for name in ("cp", "cat", "dirname", "grep", "mktemp", "rm", "rmdir", "seq", "sha256sum", "sleep"):
            (self.tools / name).symlink_to("/usr/bin/" + name)
        for name, command in {
            "id": "echo 0",
            "ubus": "echo rdp-broker",
            "rpcd": "exit 0",
        }.items():
            self.tool(name, command)
        src = INSTALLER.read_text()
        for path in ("/etc/openwrt_release", "/usr/share/luci", "/sbin/rpcd"):
            self.assertIn(path, src)
            src = src.replace(path, str(self.root / ("bin/rpcd" if path.endswith("rpcd") else path.split("/")[-1])))
        (self.root / "luci").mkdir()
        self.script = self.root / "install.sh"
        self.script.write_text(src)

    def tool(self, name, body):
        path = self.tools / name
        path.write_text("#!/bin/sh\n" + body + "\n")
        path.chmod(0o700)

    def firmware(self, release, manager, distro="OpenWrt", target="x86/64"):
        (self.root / "openwrt_release").write_text(
            f"DISTRIB_ID='{distro}'\nDISTRIB_RELEASE='{release}'\nDISTRIB_TARGET='{target}'\n"
        )
        self.tool(manager, 'echo "$0 $*" >> "$RECORD"')

    def packages(self, fmt):
        if fmt == "ipk":
            names = ["rdp-broker-core_0.7.0-r1_x86_64.ipk", "luci-app-rdp-broker_0.7.0-r1_all.ipk"]
        else:
            names = ["rdp-broker-core-0.7.0-r1.apk", "luci-app-rdp-broker-0.7.0-r1.apk",
                     "packages.adb", "rdp-broker-dev.pem"]
        for name in names:
            (self.root / name).write_bytes(b"fixture")
        self.manifest(["install.sh"] + names)
        return self.root / names[0]

    def manifest(self, names):
        rows = [f"{hashlib.sha256((self.root / n).read_bytes()).hexdigest()}  {n}\n" for n in names]
        (self.root / "SHA256SUMS").write_text("".join(rows))

    def install(self, ok):
        result = subprocess.run(
            ["/bin/sh", self.script], cwd=self.root, timeout=5, capture_output=True, text=True,
            env={"PATH": str(self.tools), "RECORD": str(self.record), "TMPDIR": str(self.root)},
        )
        self.assertEqual(result.returncode == 0, ok, result.stderr)
        self.assertEqual(self.record.exists(), ok, "unexpected package manager operation")
        if ok:
            self.assertEqual(len(self.record.read_text().splitlines()), 1)
            return self.record.read_text()

    def test_stock_ipk(self):
        self.firmware("24.10.8", "opkg")
        self.packages("ipk")
        self.assertIn("/opkg install", self.install(True))

    def test_kwrt_snapshot_uses_opkg(self):
        self.firmware("25.12-SNAPSHOT", "opkg", "Kwrt")
        self.packages("ipk")
        self.assertIn("/opkg install", self.install(True))

    def test_stock_apk_uses_temporary_keys(self):
        self.firmware("25.12.7", "apk")
        self.packages("apk")
        call = self.install(True)
        self.assertIn("apk --no-network --keys-dir ", call)
        self.assertFalse(Path(call.split("--keys-dir ")[1].split()[0]).exists())

    def test_wrong_format(self):
        self.firmware("25.12.7", "apk")
        self.packages("ipk")
        self.install(False)

    def test_unsupported_firmware(self):
        self.firmware("23.05.6", "opkg")
        self.packages("ipk")
        self.install(False)

    def test_unsupported_target(self):
        self.firmware("24.10.8", "opkg", target="armsr/armv8")
        self.packages("ipk")
        self.install(False)

    def test_omitted_file_in_manifest(self):
        self.firmware("24.10.8", "opkg")
        self.packages("ipk")
        self.manifest(["install.sh"])
        self.install(False)

    def test_missing_file(self):
        self.firmware("24.10.8", "opkg")
        self.packages("ipk").unlink()
        self.install(False)

    def test_changed_package(self):
        self.firmware("25.12.7", "apk")
        self.packages("apk").write_bytes(b"changed")
        self.install(False)

    def test_ambiguous_managers(self):
        self.firmware("24.10.8", "opkg")
        self.tool("apk", "exit 1")
        self.packages("ipk")
        self.install(False)

    def test_mixed_revisions(self):
        self.firmware("24.10.8", "opkg")
        core = self.packages("ipk")
        second = self.root / "luci-app-rdp-broker_0.7.0-r2_all.ipk"
        (self.root / "luci-app-rdp-broker_0.7.0-r1_all.ipk").rename(second)
        self.manifest(["install.sh", core.name, second.name])
        self.install(False)

    def test_upgrade_before_first_setup_consumes_marker(self):
        # A machine can be upgraded before the operator pastes a link.
        # Record the native handoff on a copy without touching /etc.
        init = (INSTALLER.parent / "rdp-broker/files/rdp-broker.init").read_text()
        init = init.replace("/usr/bin/rdp-broker-core", "rdp-broker-core")
        init = init.replace("/etc/rdp-broker/connection.json", "connection.json")
        self.tool("rdp-broker-core", 'echo "$1" >> "$RECORD"; exit 1')
        result = subprocess.run(
            ["/bin/sh"], input=init + "\nstart_service\n", cwd=self.root, timeout=5, text=True,
            env={"PKG_UPGRADE": "1", "PATH": str(self.tools), "RECORD": str(self.record)},
        )
        self.assertEqual(result.returncode, 0)
        self.assertTrue(self.record.exists(), "upgrade marker left behind on an unconfigured router")
        self.assertEqual(self.record.read_text().splitlines(), ["resume-upgrade"])


class NativeUpgrade(unittest.TestCase):
    def fixture(self, distro, release, *, enabled=False, upgrade=True, intent="running", image=False):
        # Use the actual package hook, including make's dollar escaping, and
        # the native start_service function. Only the OS tools are fixtures.
        recipe = (INSTALLER.parent / "rdp-broker/Makefile").read_text()
        marker = "define Package/rdp-broker-core/postinst\n"
        hook = recipe.split(marker, 1)[1].split("\nendef", 1)[0].replace("$$", "$") if marker in recipe else ":"
        init = (INSTALLER.parent / "rdp-broker/files/rdp-broker.init").read_text()
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            for name, body in {
                "release": f"DISTRIB_ID='{distro}'\nDISTRIB_RELEASE='{release}'\n",
                "connection.json": "profile" if intent else "",
                "resume": intent or "stopped",
            }.items():
                (directory / name).write_text(body)
            tool = """#!/bin/sh
test "$1" = resume-upgrade || exit 2
state=$(cat resume) || exit 2
echo consume >> steps
rm resume
test "$state" = running
"""
            shell = """#!/bin/sh
if [ "$1" = enabled ]; then exit "$DISABLED"; fi
test "$1" = start || exit 2
echo start >> steps
procd_open_instance() { echo launch >> steps; }
procd_set_param() { :; }
procd_close_instance() { :; }
""" + init.replace("/usr/bin/rdp-broker-core", "./core").replace(
                "/etc/rdp-broker/connection.json", "connection.json"
            ) + "\nstart_service\n"
            for filename, data in {"core": tool, "init": shell}.items():
                (directory / filename).write_text(data)
                (directory / filename).chmod(0o700)
            hook = hook.replace("/etc/openwrt_release", "./release").replace("/etc/init.d/rdp-broker", "./init")
            env = {"PKG_UPGRADE": str(int(upgrade)), "IPKG_INSTROOT": "/image" if image else "",
                   "DISABLED": str(int(not enabled)), "PATH": "/bin:/usr/bin"}
            subprocess.run(["/bin/sh"], input=hook, cwd=tmp, text=True, env=env, timeout=5, check=True)
            # Stock firmware starts unconditionally. Kwrt skips disabled units.
            if upgrade and not image and (distro == "OpenWrt" or enabled):
                subprocess.run(["./init", "start"], cwd=tmp, env=env, timeout=5, check=True)
            path = directory / "steps"
            return path.read_text().splitlines() if path.exists() else []

    def test_kwrt_with_autostart_disabled(self):
        for state in ("running", "stopped", None):
            with self.subTest(state=state):
                want = ["start", "consume", "launch"] if state == "running" else ["start", "consume"]
                self.assertEqual(self.fixture("Kwrt", "25.12-SNAPSHOT", intent=state), want)

    def test_no_duplicate_resume_on_stock_or_enabled_service(self):
        for distro, version, enabled in (("OpenWrt", "24.10.8", False), ("Kwrt", "25.12-SNAPSHOT", True)):
            with self.subTest(distro=distro, enabled=enabled):
                self.assertEqual(self.fixture(distro, version, enabled=enabled), ["start", "consume", "launch"])

    def test_no_resume_for_fresh_install_or_image_creation(self):
        self.assertEqual(self.fixture("Kwrt", "25.12-SNAPSHOT", upgrade=False), [])
        self.assertEqual(self.fixture("Kwrt", "25.12-SNAPSHOT", image=True), [])


if __name__ == "__main__":
    unittest.main()
