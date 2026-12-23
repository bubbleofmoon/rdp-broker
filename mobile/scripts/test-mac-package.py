"""Check installer constraints using isolated files and synthetic metadata."""

from pathlib import Path
import plistlib
import runpy
import tempfile
import unittest
from xml.etree import ElementTree


package = runpy.run_path(str(Path(__file__).with_name("mac-package.py")))


class InstalledPayload(unittest.TestCase):
    def test_preview_is_installed_for_the_current_user_only(self):
        xml = ElementTree.parse(package["ROOT"] / "mac/PreviewDistribution.xml")
        self.assertEqual(
            xml.find("domains").attrib,
            {"enable_anywhere": "false", "enable_currentUserHome": "true", "enable_localSystem": "false"},
        )
        self.assertEqual(xml.find("options").get("require-scripts"), "false")
        components = xml.findall("./pkg-ref")
        self.assertEqual(len(components), 1)
        self.assertEqual(components[0].get("id"), package["IDENTITY"] + ".preview.pkg")
        self.assertEqual(components[0].text, "Preview.pkg")

    def test_readable_after_root_install(self):
        # Owner-only data is readable in staging, but root owns it after
        # installation. In particular codesign adds new envelope files.
        check = package["check_access"]
        with tempfile.TemporaryDirectory() as tmp:
            for name, bad, good in [
                ("_CodeSignature/CodeResources", 0o600, 0o644),
                ("MacOS/Preview", 0o744, 0o755),
                ("Info.plist", 0o664, 0o644),
            ]:
                with self.subTest(name=name):
                    path = Path(tmp) / name
                    path.parent.mkdir(exist_ok=True)
                    path.touch()
                    path.chmod(bad)
                    with self.assertRaises(ValueError):
                        check(path)
                    path.chmod(good)
                    check(path)
            directory = Path(tmp) / "_CodeSignature"
            directory.chmod(0o700)
            with self.assertRaises(ValueError):
                check(directory)
            directory.chmod(0o755)
            check(directory)
            linked = Path(tmp) / "link"
            linked.symlink_to(directory)
            with self.assertRaises(ValueError):
                check(linked)

    def test_app_and_extension_have_different_authority(self):
        base = package["IDENTITY"]
        values = package["entitlements"]
        for suffix in (".preview", ""):
            app = values("UNSIGNED00", base + suffix, False)
            ext = values("UNSIGNED00", base + suffix, True)
            self.assertTrue(app["com.apple.developer.system-extension.install"])
            self.assertNotIn("com.apple.developer.system-extension.install", ext)
            self.assertNotIn("keychain-access-groups", ext)
            self.assertEqual(
                app["com.apple.security.application-groups"], ext["com.apple.security.application-groups"]
            )
            self.assertNotEqual(
                app["com.apple.application-identifier"], ext["com.apple.application-identifier"]
            )
            self.assertNotIn(b"$(BROKER_", plistlib.dumps(ext))


if __name__ == "__main__":
    unittest.main()
