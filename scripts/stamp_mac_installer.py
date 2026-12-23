"""Bind install.sh to both trusted Mac verifier binaries before attestation."""

import hashlib
from pathlib import Path
import re
import sys


def stamp(directory: Path, repo: str, tag: str):
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo) or any(
        s in (".", "..") for s in repo.split("/")
    ):
        raise ValueError("invalid repository")
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", tag):
        raise ValueError("expected a stable release tag")
    template = Path(__file__).resolve().parents[1] / "contrib/install/install-client.sh"
    script = template.read_bytes()
    values = {"REPOSITORY": repo, "TAG": tag}
    for arch in ("arm64", "amd64"):
        path = directory / f"rdp-broker-darwin-{arch}"
        if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= 128 << 20:
            raise ValueError(f"missing or invalid Darwin binary for {arch}")
        with path.open("rb") as src:
            values[arch.upper()] = hashlib.file_digest(src, "sha256").hexdigest()
        key = arch.upper() + "_GZIP"
        values[key] = ""
        archive = directory / (path.name + ".gz")
        if archive.exists():
            if archive.is_symlink() or not 0 < archive.stat().st_size <= 128 << 20:
                raise ValueError(f"invalid archive for {arch}")
            with archive.open("rb") as src:
                values[key] = hashlib.file_digest(src, "sha256").hexdigest()
    for key, value in values.items():
        marker = f"@@DARWIN_{key}@@".encode()
        if script.count(marker) != 1:
            raise ValueError(f"expected exactly one {key} placeholder")
        script = script.replace(marker, value.encode("ascii"))
    (directory / "install.sh").write_bytes(script)


if __name__ == "__main__":
    stamp(Path(sys.argv[1]), *sys.argv[2:])
