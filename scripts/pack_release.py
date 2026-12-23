"""Stage deterministic gzip representations alongside the raw executables."""

import gzip
from pathlib import Path
import re
import shutil
import sys


def pack(dist: Path, tag: str) -> None:
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", tag):
        raise ValueError("expected a stable release tag")
    for name in ("windows-amd64.exe", "linux-amd64", "linux-arm64", "darwin-amd64", "darwin-arm64"):
        source = dist / ("rdp-broker-" + name)
        if source.is_symlink() or not source.is_file() or not 0 < source.stat().st_size <= 128 << 20:
            raise ValueError(f"invalid release image {source.name}")
        archive = dist / (source.name + ".gz")
        with source.open("rb") as original, archive.open("xb") as output:
            with gzip.GzipFile(filename="", mode="wb", fileobj=output, mtime=0, compresslevel=9) as gz:
                shutil.copyfileobj(original, gz)
        with gzip.open(archive, "rb") as compressed, source.open("rb") as original:
            while chunk := original.read(1 << 20):
                if compressed.read(len(chunk)) != chunk:
                    raise ValueError(f"gzip mismatch for {name}")
            if compressed.read(1):
                raise ValueError(f"extra data for {name}")
        print(f"{name}  {source.stat().st_size} -> {archive.stat().st_size} bytes")
    template = Path(__file__).resolve().parents[1] / "contrib/install/install-server.sh"
    data = template.read_bytes()
    marker = b"@@SERVER_RELEASE_TAG@@"
    if data.count(marker) != 1:
        raise ValueError("missing server release marker")
    (dist / "install-server.sh").write_bytes(data.replace(marker, tag.encode("ascii")))


if __name__ == "__main__":
    pack(Path(sys.argv[1]), sys.argv[2])
