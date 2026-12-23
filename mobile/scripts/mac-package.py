"""Check the actual Mac application, installer payload and signing inputs."""

import argparse
from datetime import datetime, timezone
from pathlib import Path
import plistlib
import re
import subprocess


ROOT = Path(__file__).resolve().parents[1]
IDENTITY = "io.github.bubbleofmoon.rdpbroker.mac"
CAPABILITY = "packet-tunnel-provider-systemextension"


def require(value, reason):
    if not value:
        raise ValueError(reason)


def plist(path):
    return plistlib.loads(path.read_bytes())


def entitlements(team, base, extension):
    name = "SystemExtension" if extension else "App"
    bundle = base + (".tunnel" if extension else "")
    source = (ROOT / "mac/Plists" / (name + ".entitlements")).read_text()
    for key, value in (
        ("BROKER_TEAM", team),
        ("BROKER_GROUP", team + "." + base + ".ipc"),
        ("PRODUCT_BUNDLE_IDENTIFIER", bundle),
    ):
        source = source.replace("$(" + key + ")", value)
    require("$(" not in source, "unexpanded entitlement")
    values = plistlib.loads(source.encode())
    require(
        values["com.apple.developer.networking.networkextension"] == [CAPABILITY], "provider capability"
    )
    require(
        values.get("com.apple.developer.system-extension.install", False) == (not extension),
        "activation rights",
    )
    require(values["com.apple.application-identifier"] == team + "." + bundle, "application identifier")
    require(values["com.apple.security.application-groups"] == [team + "." + base + ".ipc"], "Mach group")
    require(not values.get("com.apple.security.get-task-allow"), "debug entitlement")
    require(("keychain-access-groups" in values) == (not extension), "Keychain scope")
    return values


def verify_profile(path, team, required):
    require(path.is_file() and not path.is_symlink() and path.stat().st_size <= 4 << 20, "profile file")
    profile = plistlib.loads(subprocess.check_output(["/usr/bin/security", "cms", "-D", "-i", path]))
    require(
        profile["ExpirationDate"].replace(tzinfo=timezone.utc) > datetime.now(timezone.utc),
        "expired profile",
    )
    require(team in profile["TeamIdentifier"], "provisioning team")
    grants = profile["Entitlements"]
    require(
        grants.get("com.apple.application-identifier") == required["com.apple.application-identifier"],
        "provisioning bundle",
    )
    require(
        CAPABILITY in grants["com.apple.developer.networking.networkextension"], "Developer ID VPN grant"
    )
    if required.get("com.apple.developer.system-extension.install"):
        require(grants.get("com.apple.developer.system-extension.install"), "system extension grant")
    require(
        not (grants.get("get-task-allow") or grants.get("com.apple.security.get-task-allow")),
        "debug profile",
    )


def check_access(item):
    require(not item.is_symlink(), "unexpected symlink")
    mode = item.stat().st_mode
    require(mode & 0o022 == 0, f"group or world writable component {item.name}")
    required = 0o005 if item.is_dir() or item.parent.name == "MacOS" else 0o004
    require(mode & required == required, f"component not readable by the installed user {item.name}")


def check(app, base, version, build, team, signed):
    ext_id = base + ".tunnel"
    folder = app / "Contents/Library/SystemExtensions"
    provider = folder / (ext_id + ".systemextension")
    require(list(folder.iterdir()) == [provider], "expected one matching provider")
    check_access(app)
    for item in app.rglob("*"):
        check_access(item)
        require(
            item.suffix.lower() not in {".pem", ".key", ".p12", ".cer", ".link", ".mobileprovision"},
            "unexpected credential or local state",
        )
        if item.name == "embedded.provisionprofile":
            require(
                signed and item.parent in (app / "Contents", provider / "Contents"), "unexpected profile"
            )
    for bundle, identifier in ((app, base), (provider, ext_id)):
        info = plist(bundle / "Contents/Info.plist")
        require(
            info["CFBundleIdentifier"] == identifier and info["BrokerID"] == base, "bundle identifier"
        )
        require(
            info["CFBundleShortVersionString"] == version and info["CFBundleVersion"] == build, "version"
        )
        name = info["CFBundleExecutable"]
        require(name == bundle.stem, "bundle executable")
        file = bundle / "Contents/MacOS" / name
        require(file.is_file() and file.stat().st_mode & 0o111, "missing executable")
        subprocess.run(["/usr/bin/lipo", file, "-verify_arch", "arm64", "x86_64"], check=True)
        dependencies = subprocess.check_output(["/usr/bin/otool", "-L", file], text=True)
        for line in dependencies.splitlines():
            if line.startswith("\t"):
                require(
                    line.strip().startswith(("/System/Library/", "/usr/lib/", "@rpath/libswift")),
                    "external library",
                )
        required = entitlements(team, base, bundle == provider)
        if bundle == provider:
            ne = info["NetworkExtension"]
            require(
                ne["NEProviderClasses"]
                == {"com.apple.networkextension.packet-tunnel": "BrokerMacTunnel.PacketTunnelProvider"},
                "provider mapping",
            )
            require(ne["NEMachServiceName"] == team + "." + base + ".ipc", "Mach service")
        else:
            require(info["NSSystemExtensionUsageDescription"], "approval message")
            require((bundle / "Contents/Resources" / info["CFBundleIconFile"]).is_file(), "app icon")
        if signed:
            verify_profile(bundle / "Contents/embedded.provisionprofile", team, required)
            actual = subprocess.check_output(
                ["/usr/bin/codesign", "-d", "--entitlements", ":-", bundle], stderr=subprocess.DEVNULL
            )
            require(plistlib.loads(actual) == required, "signed entitlements")
    subprocess.run(
        ["/usr/bin/codesign", "--verify", "--deep", "--strict", "--verbose=3", app], check=True
    )
    print(
        "PASS Universal 2 host and provider, runtime dependencies, version, identities and capabilities"
    )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("app", type=Path)
    parser.add_argument("--team", default="UNSIGNED00")
    parser.add_argument("--version", default="0.1.0")
    parser.add_argument("--build", default="1")
    parser.add_argument("--distribution", action="store_true")
    parser.add_argument("--signed", action="store_true")
    parser.add_argument("--prepare", type=Path)
    parser.add_argument("--profiles", nargs=2, type=Path)
    parser.add_argument("--components", type=Path)
    args = parser.parse_args()
    require(re.fullmatch("[A-Z0-9]{10}", args.team), "team identifier")
    require(re.fullmatch(r"[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}", args.version), "stable version")
    require(re.fullmatch("[1-9][0-9]{0,8}", args.build), "build number")
    base = IDENTITY if args.distribution else IDENTITY + ".preview"
    if args.prepare:
        require(
            args.distribution and args.profiles and args.team != "UNSIGNED00", "signing inputs missing"
        )
        for i, name in enumerate(("App", "SystemExtension")):
            required = entitlements(args.team, base, bool(i))
            verify_profile(args.profiles[i], args.team, required)
            (args.prepare / (name + ".entitlements")).write_bytes(plistlib.dumps(required))
        return
    check(args.app, base, args.version, args.build, args.team, args.signed)
    if args.components:
        # The destination is always /Applications. Never update a matching
        # bundle in a checkout or at another user-selected destination.
        args.components.write_bytes(
            plistlib.dumps(
                [
                    {
                        "RootRelativeBundlePath": args.app.name,
                        "BundleIsRelocatable": False,
                        "BundleIsVersionChecked": True,
                        "BundleHasStrictIdentifier": True,
                        "BundleOverwriteAction": "upgrade",
                    }
                ]
            )
        )


if __name__ == "__main__":
    main()
