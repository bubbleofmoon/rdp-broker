#!/usr/bin/env python3
"""Measure reproducible release binary size attribution without modifying the repo.

Run with: python3 -I -B scripts/measure_binary_size.py [--json] [--enforce-compact-gate]
"""

import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
VERSION = "v0.0.0-measure"
COMMIT = "000000000000"
BUILD_DATE = "2027-01-01T00:00:00Z"
LDFLAGS = (
    f"-s -w"
    f" -X github.com/bubbleofmoon/rdp-broker/internal/version.Version={VERSION}"
    f" -X github.com/bubbleofmoon/rdp-broker/internal/version.Commit={COMMIT}"
    f" -X github.com/bubbleofmoon/rdp-broker/internal/version.BuildDate={BUILD_DATE}"
)
PHASE5_GATE_BYTES = 3 * 1024 * 1024

STUB_RELEASEVERIFY = """package releaseverify

import "errors"

func VerifyFiles(repo, tag string) error {
\treturn errors.New("releaseverify stubbed for binary size attribution")
}

func Verify(repo, tag string, manifest, evidence []byte) error {
\treturn errors.New("releaseverify stubbed for binary size attribution")
}
"""


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def gzip_deterministic(src: Path, dst: Path) -> tuple[int, str]:
    with src.open("rb") as inp, dst.open("wb") as out:
        with gzip.GzipFile(filename="", mode="wb", fileobj=out, mtime=0, compresslevel=9) as gz:
            shutil.copyfileobj(inp, gz)
    return dst.stat().st_size, sha256_file(dst)


def go_env(goos: str, goarch: str) -> dict[str, str]:
    env = dict(os.environ)
    env["CGO_ENABLED"] = "0"
    env["GOOS"] = goos
    env["GOARCH"] = goarch
    return env


def run_go_build(dst: Path, pkg: str, env: dict[str, str], extra_args: list[str]) -> None:
    cmd = ["go", "build", "-mod=readonly", "-trimpath", *extra_args, "-o", str(dst), pkg]
    subprocess.run(cmd, cwd=ROOT, env=env, check=True)


def list_deps(pkg: str, env: dict[str, str], extra_args: list[str]) -> list[str]:
    cmd = ["go", "list", "-mod=readonly", *extra_args, "-deps", pkg]
    out = subprocess.check_output(cmd, cwd=ROOT, env=env, text=True)
    return [line.strip() for line in out.splitlines() if line.strip()]


def measure_variant(
    name: str,
    dst: Path,
    pkg: str,
    goos: str,
    goarch: str,
    extra_args: list[str],
    packed_launcher: bytes | None = None,
) -> dict[str, object]:
    env = go_env(goos, goarch)
    run_go_build(dst, pkg, env, extra_args)
    if packed_launcher is not None and packed_launcher not in dst.read_bytes():
        raise RuntimeError(f"{name}: missing embedded paired-launcher.gz payload")
    gz_path = dst.with_suffix(dst.suffix + ".gz")
    gz_bytes, gz_sha = gzip_deterministic(dst, gz_path)
    deps = list_deps(pkg, env, extra_args)
    sigstore_deps = [d for d in deps if d.startswith("github.com/sigstore/")]
    return {
        "name": name,
        "goos": goos,
        "goarch": goarch,
        "raw_bytes": dst.stat().st_size,
        "raw_mib": round(dst.stat().st_size / (1024 * 1024), 3),
        "raw_sha256": sha256_file(dst),
        "gz_bytes": gz_bytes,
        "gz_mib": round(gz_bytes / (1024 * 1024), 3),
        "gz_sha256": gz_sha,
        "dep_count": len(deps),
        "sigstore_dep_count": len(sigstore_deps),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="Print JSON output only")
    parser.add_argument(
        "--enforce-compact-gate",
        action="store_true",
        help="Exit non-zero if paired compactverify raw savings are below the 3 MiB gate",
    )
    args = parser.parse_args()

    go_version = subprocess.check_output(["go", "version"], cwd=ROOT, text=True).strip()
    launcher_resource = str(ROOT / "cmd" / "rdp-broker" / "paired-launcher.gz")
    verify_source = str(ROOT / "internal" / "releaseverify" / "verify.go")
    verify_sigstore_source = str(ROOT / "internal" / "releaseverify" / "verify_sigstore.go")
    verify_compact_source = str(ROOT / "internal" / "releaseverify" / "verify_compact.go")

    with tempfile.TemporaryDirectory(prefix="rdp-broker-size-") as tmp_str:
        tmp = Path(tmp_str)
        bg = measure_variant(
            "win-background",
            tmp / "rdp-broker-background.exe",
            "./cmd/rdp-broker-background",
            "windows",
            "amd64",
            [f"-ldflags={LDFLAGS} -H=windowsgui"],
        )
        packed_launcher = (tmp / "rdp-broker-background.exe.gz").read_bytes()
        if not 0 < bg["raw_bytes"] <= 8 << 20:
            raise RuntimeError("background launcher exceeds 8 MiB limit")

        full_overlay = tmp / "overlay-full.json"
        full_overlay.write_text(
            json.dumps({"Replace": {launcher_resource: str((tmp / "rdp-broker-background.exe.gz").resolve())}}),
            encoding="utf-8",
        )
        full_args = ["-tags=pairedlauncher", f"-overlay={full_overlay}", f"-ldflags={LDFLAGS}"]
        full_a = measure_variant(
            "win-full-a",
            tmp / "rdp-broker-full-a.exe",
            "./cmd/rdp-broker",
            "windows",
            "amd64",
            full_args,
            packed_launcher=packed_launcher,
        )
        full_b = measure_variant(
            "win-full-b",
            tmp / "rdp-broker-full-b.exe",
            "./cmd/rdp-broker",
            "windows",
            "amd64",
            full_args,
            packed_launcher=packed_launcher,
        )
        if full_a["raw_sha256"] != full_b["raw_sha256"] or full_a["gz_sha256"] != full_b["gz_sha256"]:
            raise RuntimeError("baseline Windows build is not deterministic across repeated runs")

        compact_args = ["-tags=pairedlauncher,compactverify", f"-overlay={full_overlay}", f"-ldflags={LDFLAGS}"]
        compact_a = measure_variant(
            "win-compact-a",
            tmp / "rdp-broker-compact-a.exe",
            "./cmd/rdp-broker",
            "windows",
            "amd64",
            compact_args,
            packed_launcher=packed_launcher,
        )
        compact_b = measure_variant(
            "win-compact-b",
            tmp / "rdp-broker-compact-b.exe",
            "./cmd/rdp-broker",
            "windows",
            "amd64",
            compact_args,
            packed_launcher=packed_launcher,
        )
        if compact_a["raw_sha256"] != compact_b["raw_sha256"] or compact_a["gz_sha256"] != compact_b["gz_sha256"]:
            raise RuntimeError("compactverify Windows build is not deterministic across repeated runs")
        if compact_a["sigstore_dep_count"] != 0:
            raise RuntimeError(f"sigstore packages remained in win-compact-a: {compact_a['sigstore_dep_count']}")

        stub_verify_path = tmp / "releaseverify_stub.go"
        stub_verify_path.write_text(STUB_RELEASEVERIFY, encoding="utf-8")
        no_rv_overlay = tmp / "overlay-no-releaseverify.json"
        no_rv_overlay.write_text(
            json.dumps({
                "Replace": {
                    launcher_resource: str((tmp / "rdp-broker-background.exe.gz").resolve()),
                    verify_source: str(stub_verify_path.resolve()),
                    verify_sigstore_source: "",
                    verify_compact_source: "",
                }
            }),
            encoding="utf-8",
        )
        no_rv_args = ["-tags=pairedlauncher", f"-overlay={no_rv_overlay}", f"-ldflags={LDFLAGS}"]
        no_rv = measure_variant(
            "win-no-releaseverify",
            tmp / "rdp-broker-no-rv.exe",
            "./cmd/rdp-broker",
            "windows",
            "amd64",
            no_rv_args,
            packed_launcher=packed_launcher,
        )
        if no_rv["sigstore_dep_count"] != 0:
            raise RuntimeError(f"sigstore packages remained in win-no-releaseverify: {no_rv['sigstore_dep_count']}")

        linux_ctrl = measure_variant(
            "linux-amd64",
            tmp / "rdp-broker-linux-amd64",
            "./cmd/rdp-broker",
            "linux",
            "amd64",
            [f"-ldflags={LDFLAGS}"],
        )

    raw_delta = int(full_a["raw_bytes"]) - int(no_rv["raw_bytes"])
    gz_delta = int(full_a["gz_bytes"]) - int(no_rv["gz_bytes"])
    compact_raw_savings = int(full_a["raw_bytes"]) - int(compact_a["raw_bytes"])
    compact_gz_savings = int(full_a["gz_bytes"]) - int(compact_a["gz_bytes"])
    compact_dep_delta = int(full_a["dep_count"]) - int(compact_a["dep_count"])
    compact_gate_pass = compact_raw_savings >= PHASE5_GATE_BYTES
    report = {
        "go_version": go_version,
        "build_inputs": {
            "version": VERSION,
            "commit": COMMIT,
            "build_date": BUILD_DATE,
            "cgo_enabled": 0,
            "ldflags": LDFLAGS,
        },
        "reproducible_baseline": True,
        "reproducible_compact": True,
        "variants": [bg, full_a, compact_a, no_rv, linux_ctrl],
        "releaseverify_attribution": {
            "raw_delta_bytes": raw_delta,
            "raw_delta_mib": round(raw_delta / (1024 * 1024), 3),
            "gz_delta_bytes": gz_delta,
            "gz_delta_mib": round(gz_delta / (1024 * 1024), 3),
            "dep_delta": int(full_a["dep_count"]) - int(no_rv["dep_count"]),
            "phase5_gate_bytes": PHASE5_GATE_BYTES,
            "phase5_gate_pass": raw_delta >= PHASE5_GATE_BYTES,
        },
        "compactverify_comparison": {
            "baseline_tags": "pairedlauncher",
            "candidate_tags": "pairedlauncher,compactverify",
            "raw_savings_bytes": compact_raw_savings,
            "raw_savings_mib": round(compact_raw_savings / (1024 * 1024), 3),
            "gz_savings_bytes": compact_gz_savings,
            "gz_savings_mib": round(compact_gz_savings / (1024 * 1024), 3),
            "dep_delta": compact_dep_delta,
            "gate_bytes": PHASE5_GATE_BYTES,
            "gate_pass": compact_gate_pass,
        },
    }

    if args.json:
        print(json.dumps(report, indent=2))
        if args.enforce_compact_gate and not compact_gate_pass:
            sys.exit(1)
        return

    print(f"Go toolchain: {go_version}")
    print(f"Reproducible Windows baseline: PASS ({full_a['raw_sha256']})")
    print(f"Reproducible Windows compactverify: PASS ({compact_a['raw_sha256']})")
    print()
    print("| Variant | Raw bytes | Raw MiB | Gzip bytes | Gzip MiB | Deps | Sigstore deps |")
    print("| --- | ---: | ---: | ---: | ---: | ---: | ---: |")
    for v in report["variants"]:
        print(
            f"| {v['name']} | {v['raw_bytes']} | {v['raw_mib']:.3f} | "
            f"{v['gz_bytes']} | {v['gz_mib']:.3f} | {v['dep_count']} | {v['sigstore_dep_count']} |"
        )
    print()
    attr = report["releaseverify_attribution"]
    verdict = "PASS" if attr["phase5_gate_pass"] else "FAIL"
    print(
        f"releaseverify delta (win-full - win-no-releaseverify): "
        f"{attr['raw_delta_bytes']} bytes ({attr['raw_delta_mib']:.3f} MiB) raw, "
        f"{attr['gz_delta_bytes']} bytes ({attr['gz_delta_mib']:.3f} MiB) gzip, "
        f"{attr['dep_delta']} packages"
    )
    print(f"Phase 5 attribution ceiling (>= {PHASE5_GATE_BYTES} bytes / 3.000 MiB raw): {verdict}")
    cmp_data = report["compactverify_comparison"]
    cmp_verdict = "PASS" if cmp_data["gate_pass"] else "FAIL"
    print(
        f"compactverify savings (win-full - win-compact): "
        f"{cmp_data['raw_savings_bytes']} bytes ({cmp_data['raw_savings_mib']:.3f} MiB) raw, "
        f"{cmp_data['gz_savings_bytes']} bytes ({cmp_data['gz_savings_mib']:.3f} MiB) gzip, "
        f"{cmp_data['dep_delta']} packages"
    )
    print(f"Phase 5 compactverify gate (>= {PHASE5_GATE_BYTES} bytes / 3.000 MiB raw): {cmp_verdict}")
    if args.enforce_compact_gate and not compact_gate_pass:
        sys.exit(1)


if __name__ == "__main__":
    main()
