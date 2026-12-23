"""Bundle the exact release launcher into the Windows dashboard for offline setup."""

import gzip
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def build(directory: Path, flags: str) -> None:
    root = Path(__file__).resolve().parents[1]
    directory.mkdir(parents=True, exist_ok=True)
    app = directory / "rdp-broker-windows-amd64.exe"
    launcher = directory / "rdp-broker-background-windows-amd64.exe"
    env = dict(os.environ, CGO_ENABLED="0", GOOS="windows", GOARCH="amd64")

    def compile_go(destination, package, *args):
        subprocess.run(
            ["go", "build", "-trimpath", *args, "-o", str(destination.resolve()), package],
            cwd=root, env=env, check=True,
        )

    compile_go(launcher, "./cmd/rdp-broker-background", f"-ldflags={flags} -H=windowsgui")
    # Make the embed input visible only to this build. Concurrent vet and
    # development builds never see generated files in the source tree.
    with tempfile.TemporaryDirectory() as tmp:
        overlay = Path(tmp) / "embed.json"
        resource = root / "cmd" / "rdp-broker" / "paired-launcher.gz"
        packed = Path(tmp) / "paired-launcher.gz"
        if not 0 < launcher.stat().st_size <= 8 << 20:
            raise RuntimeError("launcher too large for offline setup")
        packed.write_bytes(gzip.compress(launcher.read_bytes(), compresslevel=9, mtime=0))
        overlay.write_text(json.dumps({"Replace": {str(resource): str(packed.resolve())}}))
        compile_go(app, "./cmd/rdp-broker", "-tags=pairedlauncher", f"-overlay={overlay}", f"-ldflags={flags}")
        if packed.read_bytes() not in app.read_bytes():
            raise RuntimeError("the Windows dashboard is missing the matching launcher")


if __name__ == "__main__":
    build(Path(sys.argv[1]), sys.argv[2])
