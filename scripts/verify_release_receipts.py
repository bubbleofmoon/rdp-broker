from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path, PurePosixPath, PureWindowsPath
import re
import stat
import sys
import tempfile

SCHEMA_VERSION = 1
MAX_RECEIPT_BYTES = 1 << 20
READ_CHUNK_BYTES = 64 * 1024

VERSION_RE = re.compile(r"^v[0-9]+\.[0-9]+\.[0-9]+$")
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
REPO_RE = re.compile(r"^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$")
POS_INT_STR_RE = re.compile(r"^[1-9][0-9]*$")
SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9._-]+$")

RECEIPT_TOP_KEYS = frozenset(
    {
        "schema_version",
        "producer",
        "target",
        "version",
        "commit",
        "repo",
        "run_id",
        "run_attempt",
        "files",
    }
)
RECEIPT_FILE_KEYS = frozenset({"path", "size", "sha256"})


@dataclass(frozen=True)
class ProducerSpec:
    target: str
    files: tuple[str, ...]


EXPECTED_PRODUCERS: dict[str, ProducerSpec] = {
    "desktop": ProducerSpec(
        target="multi-platform",
        files=(
            "rdp-broker-background-windows-amd64.exe",
            "rdp-broker-darwin-amd64",
            "rdp-broker-darwin-arm64",
            "rdp-broker-linux-amd64",
            "rdp-broker-linux-arm64",
            "rdp-broker-windows-amd64.exe",
        ),
    ),
    "openwrt-24.10": ProducerSpec(
        target="24.10",
        files=("rdp-broker-openwrt-24.10-x86_64-ipk.tar.gz",),
    ),
    "openwrt-25.12": ProducerSpec(
        target="25.12",
        files=("rdp-broker-openwrt-25.12-x86_64-apk.tar.gz",),
    ),
}


class ReceiptError(ValueError):
    pass


def _validate_metadata(
    *,
    version: str,
    commit: str,
    repo: str,
    run_id: str,
    run_attempt: str,
) -> None:
    if not isinstance(version, str) or not VERSION_RE.fullmatch(version):
        raise ReceiptError(f"invalid version {version!r}: expected stable tag vX.Y.Z")
    if not isinstance(commit, str) or not COMMIT_RE.fullmatch(commit):
        raise ReceiptError(f"invalid commit {commit!r}: expected 40 lowercase hex characters")
    if not isinstance(repo, str) or not REPO_RE.fullmatch(repo):
        raise ReceiptError(f"invalid repo {repo!r}: expected owner/repo")
    owner, name = repo.split("/", 1)
    if owner in (".", "..") or name in (".", ".."):
        raise ReceiptError(f"invalid repo {repo!r}: dot segments are not allowed")
    if not isinstance(run_id, str) or not POS_INT_STR_RE.fullmatch(run_id):
        raise ReceiptError(f"invalid run_id {run_id!r}: expected positive integer string")
    if not isinstance(run_attempt, str) or not POS_INT_STR_RE.fullmatch(run_attempt):
        raise ReceiptError(f"invalid run_attempt {run_attempt!r}: expected positive integer string")


def _validate_safe_filename(name: str, context: str) -> None:
    if type(name) is not str or not name:
        raise ReceiptError(f"{context}: filename must be a non-empty string")
    if name in (".", ".."):
        raise ReceiptError(f"{context}: disallowed filename {name!r}")
    if "/" in name or "\\" in name or "\x00" in name:
        raise ReceiptError(f"{context}: filename must be a single relative path segment, got {name!r}")
    if os.path.isabs(name):
        raise ReceiptError(f"{context}: absolute path not allowed: {name!r}")
    posix_parts = PurePosixPath(name).parts
    win_path = PureWindowsPath(name)
    if posix_parts != (name,) or win_path.parts != (name,) or win_path.drive or win_path.root:
        raise ReceiptError(f"{context}: unsafe filename {name!r}")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in name):
        raise ReceiptError(f"{context}: control characters not allowed in filename {name!r}")


def _is_within_directory(candidate: Path, directory: Path) -> bool:
    cand_norm = os.path.normcase(os.path.realpath(candidate))
    dir_norm = os.path.normcase(os.path.realpath(directory))
    try:
        return os.path.commonpath([dir_norm, cand_norm]) == dir_norm
    except ValueError:
        return False


def _reject_symlink_ancestors(parent: Path, payload_dir: Path, label: str) -> None:
    parts = parent.parts
    if not parts:
        return
    common_norm: str | None = None
    if parent.is_absolute() and payload_dir.is_absolute():
        try:
            common_norm = os.path.normcase(
                os.path.commonpath([os.path.normcase(str(parent)), os.path.normcase(str(payload_dir))])
            )
        except ValueError:
            common_norm = None

    cur = Path(parts[0])
    for idx, part in enumerate(parts):
        cur = Path(part) if idx == 0 else cur / part
        if common_norm is not None:
            cur_norm = os.path.normcase(str(cur))
            try:
                if os.path.commonpath([common_norm, cur_norm]) == cur_norm and cur_norm != common_norm:
                    continue
            except ValueError:
                pass
        if os.path.lexists(cur) and os.path.islink(cur):
            raise ReceiptError(f"{label} receipt parent path contains symlink ancestor: {cur}")


def _validate_and_canonicalize_output_path(out_path: Path, payload_dir: Path, label: str) -> Path:
    if os.path.lexists(out_path):
        out_st = os.lstat(out_path)
        if stat.S_ISLNK(out_st.st_mode):
            raise ReceiptError(f"{label} refusing to overwrite symlink receipt path: {out_path}")
        if stat.S_ISDIR(out_st.st_mode):
            raise ReceiptError(f"{label} receipt output path is a directory: {out_path}")

    canonical_out = Path(os.path.realpath(out_path))
    if _is_within_directory(canonical_out, payload_dir):
        raise ReceiptError(f"{label} refusing to write receipt inside payload-dir: {out_path}")

    _reject_symlink_ancestors(out_path.parent, payload_dir, label)

    if os.path.lexists(canonical_out):
        canon_st = os.lstat(canonical_out)
        if stat.S_ISLNK(canon_st.st_mode):
            raise ReceiptError(f"{label} refusing to overwrite symlink receipt path: {canonical_out}")
        if stat.S_ISDIR(canon_st.st_mode):
            raise ReceiptError(f"{label} receipt output path is a directory: {canonical_out}")

    return canonical_out


def _ensure_regular_dir(path: Path, label: str) -> None:
    try:
        st = os.lstat(path)
    except FileNotFoundError as exc:
        raise ReceiptError(f"{label} does not exist: {path}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise ReceiptError(f"{label} must not be a symlink: {path}")
    if not stat.S_ISDIR(st.st_mode):
        raise ReceiptError(f"{label} must be a directory: {path}")


def _hash_regular_file(path: Path, label: str) -> tuple[int, str]:
    try:
        st = os.lstat(path)
    except FileNotFoundError as exc:
        raise ReceiptError(f"{label} does not exist: {path}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise ReceiptError(f"{label} must not be a symlink: {path}")
    if stat.S_ISDIR(st.st_mode):
        raise ReceiptError(f"{label} must not be a directory: {path}")
    if not stat.S_ISREG(st.st_mode):
        raise ReceiptError(f"{label} must be a regular file: {path}")

    open_flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, open_flags)
    try:
        fd_st = os.fstat(fd)
        if not stat.S_ISREG(fd_st.st_mode):
            raise ReceiptError(f"{label} must be a regular file: {path}")
        digest = hashlib.sha256()
        total = 0
        with os.fdopen(fd, "rb", closefd=False) as handle:
            while True:
                chunk = handle.read(READ_CHUNK_BYTES)
                if not chunk:
                    break
                total += len(chunk)
                digest.update(chunk)
        if total != fd_st.st_size:
            raise ReceiptError(
                f"{label} size changed during read ({total} != {fd_st.st_size}): {path}"
            )
        return total, digest.hexdigest()
    finally:
        os.close(fd)


def _scan_payload_dir(payload_dir: Path, label: str) -> dict[str, Path]:
    _ensure_regular_dir(payload_dir, label)
    entries: dict[str, Path] = {}
    with os.scandir(payload_dir) as it:
        for entry in sorted(it, key=lambda item: item.name):
            _validate_safe_filename(entry.name, f"{label} entry")
            entry_path = payload_dir / entry.name
            st = os.lstat(entry_path)
            if stat.S_ISLNK(st.st_mode):
                raise ReceiptError(f"{label} contains symlink {entry.name!r}")
            if stat.S_ISDIR(st.st_mode):
                raise ReceiptError(f"{label} contains subdirectory {entry.name!r}")
            if not stat.S_ISREG(st.st_mode):
                raise ReceiptError(f"{label} contains non-regular file {entry.name!r}")
            entries[entry.name] = entry_path
    return entries


def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ReceiptError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def _reject_json_constant(value: str) -> object:
    raise ReceiptError(f"disallowed JSON constant {value!r}")


def _reject_json_float(value: str) -> object:
    raise ReceiptError(f"unexpected floating-point number {value!r} in receipt")


def _load_strict_receipt_json(receipt_path: Path, label: str) -> dict[str, object]:
    try:
        st = os.lstat(receipt_path)
    except FileNotFoundError as exc:
        raise ReceiptError(f"{label} receipt does not exist: {receipt_path}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise ReceiptError(f"{label} receipt must not be a symlink: {receipt_path}")
    if not stat.S_ISREG(st.st_mode):
        raise ReceiptError(f"{label} receipt must be a regular file: {receipt_path}")
    if st.st_size > MAX_RECEIPT_BYTES:
        raise ReceiptError(
            f"{label} receipt exceeds max size ({st.st_size} > {MAX_RECEIPT_BYTES}): {receipt_path}"
        )

    open_flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(receipt_path, open_flags)
    try:
        fd_st = os.fstat(fd)
        if not stat.S_ISREG(fd_st.st_mode):
            raise ReceiptError(f"{label} receipt must be a regular file: {receipt_path}")
        with os.fdopen(fd, "rb", closefd=False) as handle:
            raw_bytes = handle.read(MAX_RECEIPT_BYTES + 1)
    finally:
        os.close(fd)

    if len(raw_bytes) > MAX_RECEIPT_BYTES:
        raise ReceiptError(f"{label} receipt exceeds max size: {receipt_path}")
    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ReceiptError(f"{label} receipt is not valid UTF-8: {exc}") from exc

    try:
        parsed = json.loads(
            raw_text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_json_constant,
            parse_float=_reject_json_float,
        )
    except ReceiptError:
        raise
    except json.JSONDecodeError as exc:
        raise ReceiptError(f"{label} receipt is not valid JSON: {exc}") from exc

    if type(parsed) is not dict:
        raise ReceiptError(f"{label} receipt top-level JSON value must be an object")
    return parsed


def emit_receipt(
    *,
    producer: str,
    target: str,
    payload_dir: Path,
    out_path: Path,
    version: str,
    commit: str,
    repo: str,
    run_id: str,
    run_attempt: str,
) -> dict[str, object]:
    if not isinstance(producer, str) or not SAFE_TOKEN_RE.fullmatch(producer):
        raise ReceiptError(f"invalid producer {producer!r}")
    if not isinstance(target, str) or not SAFE_TOKEN_RE.fullmatch(target):
        raise ReceiptError(f"invalid target {target!r}")
    _validate_metadata(
        version=version,
        commit=commit,
        repo=repo,
        run_id=run_id,
        run_attempt=run_attempt,
    )

    label = f"[{producer}]"
    entries = _scan_payload_dir(payload_dir, f"{label} payload-dir")
    if not entries:
        raise ReceiptError(f"{label} payload-dir is empty: {payload_dir}")

    canonical_out = _validate_and_canonicalize_output_path(out_path, payload_dir, label)

    files_meta: list[dict[str, object]] = []
    for name, file_path in entries.items():
        size, sha256 = _hash_regular_file(file_path, f"{label} payload {name!r}")
        files_meta.append({"path": name, "size": size, "sha256": sha256})

    receipt: dict[str, object] = {
        "schema_version": SCHEMA_VERSION,
        "producer": producer,
        "target": target,
        "version": version,
        "commit": commit,
        "repo": repo,
        "run_id": run_id,
        "run_attempt": run_attempt,
        "files": files_meta,
    }

    encoded = (json.dumps(receipt, indent=2, allow_nan=False) + "\n").encode("utf-8")
    parent_dir = canonical_out.parent
    parent_dir.mkdir(parents=True, exist_ok=True)
    if _is_within_directory(canonical_out, payload_dir):
        raise ReceiptError(f"{label} refusing to write receipt inside payload-dir: {canonical_out}")

    tmp_fd, tmp_name = tempfile.mkstemp(prefix=".receipt.", suffix=".tmp", dir=str(parent_dir))
    try:
        with os.fdopen(tmp_fd, "wb") as handle:
            handle.write(encoded)
            handle.flush()
        if os.path.lexists(canonical_out) and os.path.islink(canonical_out):
            raise ReceiptError(f"{label} refusing to overwrite symlink receipt path: {canonical_out}")
        os.replace(tmp_name, canonical_out)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise

    return receipt


def _verify_single_producer(
    *,
    expected_producer: str,
    payload_dir: Path,
    receipt_path: Path,
    version: str,
    commit: str,
    repo: str,
    run_id: str,
    run_attempt: str,
) -> int:
    spec = EXPECTED_PRODUCERS[expected_producer]
    expected_target = spec.target
    expected_files = spec.files
    label = f"[{expected_producer}]"

    _ensure_regular_dir(payload_dir, f"{label} payload-dir")
    if _is_within_directory(receipt_path, payload_dir):
        raise ReceiptError(f"{label} receipt must live outside payload-dir: {receipt_path}")

    data = _load_strict_receipt_json(receipt_path, label)
    keys = frozenset(data.keys())
    extra_keys = sorted(keys - RECEIPT_TOP_KEYS)
    missing_keys = sorted(RECEIPT_TOP_KEYS - keys)
    if extra_keys:
        raise ReceiptError(f"{label} unexpected top-level receipt field(s): {', '.join(extra_keys)}")
    if missing_keys:
        raise ReceiptError(f"{label} missing required receipt field(s): {', '.join(missing_keys)}")

    schema_version = data["schema_version"]
    if type(schema_version) is not int or schema_version != SCHEMA_VERSION:
        raise ReceiptError(
            f"{label} unsupported schema_version {schema_version!r} (expected integer {SCHEMA_VERSION})"
        )

    for str_field in ("producer", "target", "version", "commit", "repo", "run_id", "run_attempt"):
        if type(data[str_field]) is not str:
            raise ReceiptError(f"{label} field {str_field!r} must be a string")

    if data["producer"] != expected_producer:
        raise ReceiptError(
            f"{label} producer mismatch: receipt has {data['producer']!r}, expected {expected_producer!r}"
        )
    if data["target"] != expected_target:
        raise ReceiptError(
            f"{label} target mismatch: receipt has {data['target']!r}, expected {expected_target!r}"
        )
    if data["version"] != version:
        raise ReceiptError(
            f"{label} version mismatch: receipt has {data['version']!r}, expected {version!r}"
        )
    if data["commit"] != commit:
        raise ReceiptError(
            f"{label} commit mismatch: receipt has {data['commit']!r}, expected {commit!r}"
        )
    if data["repo"] != repo:
        raise ReceiptError(
            f"{label} repo mismatch: receipt has {data['repo']!r}, expected {repo!r}"
        )
    if data["run_id"] != run_id:
        raise ReceiptError(
            f"{label} run_id mismatch: receipt has {data['run_id']!r}, expected {run_id!r}"
        )
    if data["run_attempt"] != run_attempt:
        raise ReceiptError(
            f"{label} run_attempt mismatch: receipt has {data['run_attempt']!r}, "
            f"expected {run_attempt!r}; stale producer artifacts cannot be reused across attempts "
            f"— perform a full workflow rerun instead of rerunning only failed jobs"
        )

    raw_files = data["files"]
    if type(raw_files) is not list or not raw_files:
        raise ReceiptError(f"{label} receipt 'files' must be a non-empty list")

    receipt_entries: dict[str, tuple[int, str]] = {}
    for idx, item in enumerate(raw_files):
        if type(item) is not dict:
            raise ReceiptError(f"{label} receipt files[{idx}] must be an object")
        item_keys = frozenset(item.keys())
        extra_item_keys = sorted(item_keys - RECEIPT_FILE_KEYS)
        missing_item_keys = sorted(RECEIPT_FILE_KEYS - item_keys)
        if extra_item_keys:
            raise ReceiptError(
                f"{label} receipt files[{idx}] has unexpected field(s): {', '.join(extra_item_keys)}"
            )
        if missing_item_keys:
            raise ReceiptError(
                f"{label} receipt files[{idx}] is missing field(s): {', '.join(missing_item_keys)}"
            )

        rel_path = item["path"]
        _validate_safe_filename(rel_path, f"{label} receipt files[{idx}].path")
        if rel_path in receipt_entries:
            raise ReceiptError(f"{label} duplicate filename in receipt: {rel_path!r}")

        size = item["size"]
        if type(size) is not int or size < 0:
            raise ReceiptError(
                f"{label} receipt files[{idx}].size for {rel_path!r} must be a non-negative integer"
            )

        sha256 = item["sha256"]
        if type(sha256) is not str or not SHA256_RE.fullmatch(sha256):
            raise ReceiptError(
                f"{label} receipt files[{idx}].sha256 for {rel_path!r} must be 64 lowercase hex chars"
            )

        receipt_entries[rel_path] = (size, sha256)

    disk_entries = _scan_payload_dir(payload_dir, f"{label} payload-dir")

    allowlisted_set = set(expected_files)
    receipt_set = set(receipt_entries.keys())
    disk_set = set(disk_entries.keys())

    unexpected_in_receipt = sorted(receipt_set - allowlisted_set)
    if unexpected_in_receipt:
        raise ReceiptError(
            f"{label} receipt contains non-allowlisted file(s): {', '.join(unexpected_in_receipt)}"
        )
    missing_in_receipt = sorted(allowlisted_set - receipt_set)
    if missing_in_receipt:
        raise ReceiptError(
            f"{label} receipt is missing allowlisted file(s): {', '.join(missing_in_receipt)}"
        )

    unreceipted_on_disk = sorted(disk_set - allowlisted_set)
    if unreceipted_on_disk:
        raise ReceiptError(
            f"{label} payload-dir contains unexpected/unreceipted file(s): {', '.join(unreceipted_on_disk)}"
        )
    missing_on_disk = sorted(allowlisted_set - disk_set)
    if missing_on_disk:
        raise ReceiptError(
            f"{label} payload-dir is missing allowlisted file(s): {', '.join(missing_on_disk)}"
        )

    for rel_path in expected_files:
        expected_size, expected_sha256 = receipt_entries[rel_path]
        actual_size, actual_sha256 = _hash_regular_file(
            disk_entries[rel_path], f"{label} payload {rel_path!r}"
        )
        if actual_size != expected_size:
            raise ReceiptError(
                f"{label} size mismatch for {rel_path!r}: "
                f"actual {actual_size} bytes, receipt {expected_size} bytes"
            )
        if actual_sha256 != expected_sha256:
            raise ReceiptError(
                f"{label} sha256 mismatch for {rel_path!r}: "
                f"actual {actual_sha256}, receipt {expected_sha256}"
            )

    return len(expected_files)


def verify_receipts(
    *,
    desktop_dir: Path,
    desktop_receipt: Path,
    openwrt_2410_dir: Path,
    openwrt_2410_receipt: Path,
    openwrt_2512_dir: Path,
    openwrt_2512_receipt: Path,
    version: str,
    commit: str,
    repo: str,
    run_id: str,
    run_attempt: str,
) -> int:
    _validate_metadata(
        version=version,
        commit=commit,
        repo=repo,
        run_id=run_id,
        run_attempt=run_attempt,
    )
    producers = (
        ("desktop", desktop_dir, desktop_receipt),
        ("openwrt-24.10", openwrt_2410_dir, openwrt_2410_receipt),
        ("openwrt-25.12", openwrt_2512_dir, openwrt_2512_receipt),
    )
    total_files = 0
    for producer_name, payload_dir, receipt_path in producers:
        total_files += _verify_single_producer(
            expected_producer=producer_name,
            payload_dir=payload_dir,
            receipt_path=receipt_path,
            version=version,
            commit=commit,
            repo=repo,
            run_id=run_id,
            run_attempt=run_attempt,
        )
    return total_files


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Emit and verify producer build-identity receipts for rdp-broker releases."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    emit_p = sub.add_parser("emit", help="Emit a producer receipt JSON for a payload directory.")
    emit_p.add_argument("--producer", required=True)
    emit_p.add_argument("--target", required=True)
    emit_p.add_argument("--payload-dir", required=True, type=Path)
    emit_p.add_argument("--out", required=True, type=Path)
    emit_p.add_argument("--version", required=True)
    emit_p.add_argument("--commit", required=True)
    emit_p.add_argument("--repo", required=True)
    emit_p.add_argument("--run-id", required=True)
    emit_p.add_argument("--run-attempt", required=True)

    verify_p = sub.add_parser(
        "verify", help="Verify all three release producer receipts against staged payload directories."
    )
    verify_p.add_argument("--desktop-dir", required=True, type=Path)
    verify_p.add_argument("--desktop-receipt", required=True, type=Path)
    verify_p.add_argument("--openwrt-2410-dir", required=True, type=Path)
    verify_p.add_argument("--openwrt-2410-receipt", required=True, type=Path)
    verify_p.add_argument("--openwrt-2512-dir", required=True, type=Path)
    verify_p.add_argument("--openwrt-2512-receipt", required=True, type=Path)
    verify_p.add_argument("--version", required=True)
    verify_p.add_argument("--commit", required=True)
    verify_p.add_argument("--repo", required=True)
    verify_p.add_argument("--run-id", required=True)
    verify_p.add_argument("--run-attempt", required=True)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "emit":
            receipt = emit_receipt(
                producer=args.producer,
                target=args.target,
                payload_dir=args.payload_dir,
                out_path=args.out,
                version=args.version,
                commit=args.commit,
                repo=args.repo,
                run_id=args.run_id,
                run_attempt=args.run_attempt,
            )
            print(
                f"emitted receipt for {receipt['producer']} ({len(receipt['files'])} files) -> {args.out}"
            )
            return 0
        if args.command == "verify":
            count = verify_receipts(
                desktop_dir=args.desktop_dir,
                desktop_receipt=args.desktop_receipt,
                openwrt_2410_dir=args.openwrt_2410_dir,
                openwrt_2410_receipt=args.openwrt_2410_receipt,
                openwrt_2512_dir=args.openwrt_2512_dir,
                openwrt_2512_receipt=args.openwrt_2512_receipt,
                version=args.version,
                commit=args.commit,
                repo=args.repo,
                run_id=args.run_id,
                run_attempt=args.run_attempt,
            )
            print(
                f"verified 3 producer receipts ({count} payload files) for "
                f"{args.version} @ {args.commit[:12]} (run {args.run_id} attempt {args.run_attempt})"
            )
            return 0
        raise ReceiptError(f"unknown command: {args.command}")
    except ReceiptError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
