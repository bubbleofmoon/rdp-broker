"""Bind the published PowerShell installer to this build before signing."""

import hashlib
from pathlib import Path
import re
import sys


dist, repo, tag = sys.argv[1:]
if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo) or any(
    part in (".", "..") for part in repo.split("/")
):
    raise SystemExit("Invalid repository")
if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", tag):
    raise SystemExit("Expected a stable release tag")

binary = Path(dist) / "rdp-broker-windows-amd64.exe"
if not 0 < binary.stat().st_size <= 128 << 20:
    raise SystemExit("Invalid Windows release size")
with binary.open("rb") as f:
    digest = hashlib.file_digest(f, "sha256").hexdigest()
archive = binary.with_suffix(".exe.gz")
packed = ""
if archive.exists():
    if archive.is_symlink() or not 0 < archive.stat().st_size <= 128 << 20:
        raise SystemExit("Invalid Windows archive")
    with archive.open("rb") as f:
        packed = hashlib.file_digest(f, "sha256").hexdigest()

source = Path(__file__).resolve().parents[1] / "contrib/install/install-client.ps1"
script = source.read_bytes()
for marker, value in (
    (b"@@BROKER_REPOSITORY@@", repo),
    (b"@@BROKER_TAG@@", tag),
    (b"@@BROKER_SHA256@@", digest),
    (b"@@BROKER_GZIP_SHA256@@", packed),
):
    if script.count(marker) != 1:
        raise SystemExit(f"Expected one {marker!r} placeholder")
    script = script.replace(marker, value.encode("ascii"))
(Path(dist) / "install.ps1").write_bytes(script)
