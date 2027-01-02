from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True

SCRIPT_PATH = Path(__file__).resolve().parent / "verify_release_receipts.py"
SPEC = importlib.util.spec_from_file_location("verify_release_receipts", SCRIPT_PATH)
assert SPEC is not None and SPEC.loader is not None
MOD = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MOD
SPEC.loader.exec_module(MOD)

VALID_VERSION = "v1.2.3"
VALID_COMMIT = "0123456789abcdef0123456789abcdef01234567"
VALID_REPO = "bubbleofmoon/rdp-broker"
VALID_RUN_ID = "987654321"
VALID_RUN_ATTEMPT = "1"


def _can_create_symlink(base: Path) -> bool:
    target = base / "_symlink_probe_target"
    link = base / "_symlink_probe_link"
    target.write_bytes(b"ok")
    try:
        os.symlink(target, link)
        return True
    except OSError:
        return False
    finally:
        for p in (link, target):
            try:
                p.unlink()
            except OSError:
                pass


class ReleaseReceiptTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(os.path.realpath(self._tmp.name))
        self.desktop_dir = self.root / "desktop" / "pkg"
        self.desktop_receipt = self.root / "desktop" / "meta" / "receipt-desktop.json"
        self.ow24_dir = self.root / "openwrt-24.10" / "pkg"
        self.ow24_receipt = self.root / "openwrt-24.10" / "meta" / "receipt-openwrt-24.10.json"
        self.ow25_dir = self.root / "openwrt-25.12" / "pkg"
        self.ow25_receipt = self.root / "openwrt-25.12" / "meta" / "receipt-openwrt-25.12.json"

        for d in (self.desktop_dir, self.ow24_dir, self.ow25_dir):
            d.mkdir(parents=True, exist_ok=True)

        for fname in MOD.EXPECTED_PRODUCERS["desktop"].files:
            (self.desktop_dir / fname).write_bytes(f"payload:{fname}".encode("utf-8"))
        for fname in MOD.EXPECTED_PRODUCERS["openwrt-24.10"].files:
            (self.ow24_dir / fname).write_bytes(f"payload:{fname}".encode("utf-8"))
        for fname in MOD.EXPECTED_PRODUCERS["openwrt-25.12"].files:
            (self.ow25_dir / fname).write_bytes(f"payload:{fname}".encode("utf-8"))

        self._emit_all()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _emit_all(
        self,
        *,
        version: str = VALID_VERSION,
        commit: str = VALID_COMMIT,
        repo: str = VALID_REPO,
        run_id: str = VALID_RUN_ID,
        run_attempt: str = VALID_RUN_ATTEMPT,
    ) -> None:
        MOD.emit_receipt(
            producer="desktop",
            target="multi-platform",
            payload_dir=self.desktop_dir,
            out_path=self.desktop_receipt,
            version=version,
            commit=commit,
            repo=repo,
            run_id=run_id,
            run_attempt=run_attempt,
        )
        MOD.emit_receipt(
            producer="openwrt-24.10",
            target="24.10",
            payload_dir=self.ow24_dir,
            out_path=self.ow24_receipt,
            version=version,
            commit=commit,
            repo=repo,
            run_id=run_id,
            run_attempt=run_attempt,
        )
        MOD.emit_receipt(
            producer="openwrt-25.12",
            target="25.12",
            payload_dir=self.ow25_dir,
            out_path=self.ow25_receipt,
            version=version,
            commit=commit,
            repo=repo,
            run_id=run_id,
            run_attempt=run_attempt,
        )

    def _verify(
        self,
        *,
        version: str = VALID_VERSION,
        commit: str = VALID_COMMIT,
        repo: str = VALID_REPO,
        run_id: str = VALID_RUN_ID,
        run_attempt: str = VALID_RUN_ATTEMPT,
    ) -> int:
        return MOD.verify_receipts(
            desktop_dir=self.desktop_dir,
            desktop_receipt=self.desktop_receipt,
            openwrt_2410_dir=self.ow24_dir,
            openwrt_2410_receipt=self.ow24_receipt,
            openwrt_2512_dir=self.ow25_dir,
            openwrt_2512_receipt=self.ow25_receipt,
            version=version,
            commit=commit,
            repo=repo,
            run_id=run_id,
            run_attempt=run_attempt,
        )

    def test_valid_three_producer_verification_and_cli(self) -> None:
        self.assertEqual(self._verify(), 8)
        proc = subprocess.run(
            [
                sys.executable,
                "-I",
                str(SCRIPT_PATH),
                "verify",
                "--desktop-dir",
                str(self.desktop_dir),
                "--desktop-receipt",
                str(self.desktop_receipt),
                "--openwrt-2410-dir",
                str(self.ow24_dir),
                "--openwrt-2410-receipt",
                str(self.ow24_receipt),
                "--openwrt-2512-dir",
                str(self.ow25_dir),
                "--openwrt-2512-receipt",
                str(self.ow25_receipt),
                "--version",
                VALID_VERSION,
                "--commit",
                VALID_COMMIT,
                "--repo",
                VALID_REPO,
                "--run-id",
                VALID_RUN_ID,
                "--run-attempt",
                VALID_RUN_ATTEMPT,
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("verified 3 producer receipts (8 payload files)", proc.stdout)

    def test_duplicate_json_keys_rejected(self) -> None:
        raw = self.desktop_receipt.read_text(encoding="utf-8")
        mutated = raw.rstrip()[:-1] + ',\n  "version": "v9.9.9"\n}\n'
        self.desktop_receipt.write_text(mutated, encoding="utf-8")
        with self.assertRaisesRegex(MOD.ReceiptError, "duplicate JSON key"):
            self._verify()

    def test_unexpected_extra_top_level_and_file_fields_rejected(self) -> None:
        doc = json.loads(self.desktop_receipt.read_text(encoding="utf-8"))
        doc["extra_top"] = "nope"
        self.desktop_receipt.write_text(json.dumps(doc), encoding="utf-8")
        with self.assertRaisesRegex(MOD.ReceiptError, "unexpected top-level receipt field"):
            self._verify()

        self._emit_all()
        doc = json.loads(self.ow24_receipt.read_text(encoding="utf-8"))
        doc["files"][0]["extra_file_key"] = 123
        self.ow24_receipt.write_text(json.dumps(doc), encoding="utf-8")
        with self.assertRaisesRegex(MOD.ReceiptError, "unexpected field"):
            self._verify()

    def test_tampered_file_sha256_rejected(self) -> None:
        target = self.desktop_dir / "rdp-broker-linux-amd64"
        original = target.read_bytes()
        target.write_bytes(b"X" + original[1:])
        with self.assertRaisesRegex(MOD.ReceiptError, "sha256 mismatch"):
            self._verify()

    def test_wrong_size_rejected(self) -> None:
        target = self.ow24_dir / "rdp-broker-openwrt-24.10-x86_64-ipk.tar.gz"
        target.write_bytes(target.read_bytes() + b"extra")
        with self.assertRaisesRegex(MOD.ReceiptError, "size mismatch"):
            self._verify()

    def test_extra_unreceipted_file_rejected(self) -> None:
        (self.desktop_dir / "rogue.bin").write_bytes(b"unexpected")
        with self.assertRaisesRegex(MOD.ReceiptError, "unexpected/unreceipted file"):
            self._verify()

    def test_missing_expected_file_rejected(self) -> None:
        (self.desktop_dir / "rdp-broker-darwin-arm64").unlink()
        with self.assertRaisesRegex(MOD.ReceiptError, "missing allowlisted file"):
            self._verify()

    def test_missing_allowlisted_file_in_receipt_rejected(self) -> None:
        doc = json.loads(self.desktop_receipt.read_text(encoding="utf-8"))
        doc["files"] = doc["files"][:-1]
        self.desktop_receipt.write_text(json.dumps(doc), encoding="utf-8")
        with self.assertRaisesRegex(MOD.ReceiptError, "receipt is missing allowlisted file"):
            self._verify()

    def test_duplicate_filename_in_receipt_rejected(self) -> None:
        doc = json.loads(self.ow25_receipt.read_text(encoding="utf-8"))
        doc["files"].append(dict(doc["files"][0]))
        self.ow25_receipt.write_text(json.dumps(doc), encoding="utf-8")
        with self.assertRaisesRegex(MOD.ReceiptError, "duplicate filename in receipt"):
            self._verify()

    def test_path_traversal_and_separators_rejected(self) -> None:
        for bad_path in (
            "../rdp-broker-openwrt-24.10-x86_64-ipk.tar.gz",
            "sub/rdp-broker-openwrt-24.10-x86_64-ipk.tar.gz",
            r"sub\rdp-broker-openwrt-24.10-x86_64-ipk.tar.gz",
            "/etc/passwd",
            "..",
            ".",
        ):
            self._emit_all()
            doc = json.loads(self.ow24_receipt.read_text(encoding="utf-8"))
            doc["files"][0]["path"] = bad_path
            self.ow24_receipt.write_text(json.dumps(doc), encoding="utf-8")
            with self.assertRaises(MOD.ReceiptError, msg=f"expected rejection for {bad_path!r}"):
                self._verify()

    def test_subdirectory_in_payload_dir_rejected_on_emit_and_verify(self) -> None:
        (self.ow25_dir / "nested").mkdir()
        with self.assertRaisesRegex(MOD.ReceiptError, "subdirectory"):
            self._verify()
        with self.assertRaisesRegex(MOD.ReceiptError, "subdirectory"):
            self._emit_all()

    def test_symlink_in_payload_and_receipt_rejected(self) -> None:
        if not _can_create_symlink(self.root):
            self.skipTest("symlinks unavailable without privilege on this host")

        outside = self.root / "outside.bin"
        outside.write_bytes(b"secret")

        sym_payload = self.ow24_dir / "sneaky-link"
        os.symlink(outside, sym_payload)
        try:
            with self.assertRaisesRegex(MOD.ReceiptError, "symlink"):
                self._verify()
            with self.assertRaisesRegex(MOD.ReceiptError, "symlink"):
                self._emit_all()
        finally:
            sym_payload.unlink()

        sym_receipt = self.root / "sym-receipt.json"
        os.symlink(self.ow24_receipt, sym_receipt)
        with self.assertRaisesRegex(MOD.ReceiptError, "symlink"):
            MOD.emit_receipt(
                producer="openwrt-24.10",
                target="24.10",
                payload_dir=self.ow24_dir,
                out_path=sym_receipt,
                version=VALID_VERSION,
                commit=VALID_COMMIT,
                repo=VALID_REPO,
                run_id=VALID_RUN_ID,
                run_attempt=VALID_RUN_ATTEMPT,
            )
        with self.assertRaisesRegex(MOD.ReceiptError, "symlink"):
            MOD.verify_receipts(
                desktop_dir=self.desktop_dir,
                desktop_receipt=self.desktop_receipt,
                openwrt_2410_dir=self.ow24_dir,
                openwrt_2410_receipt=sym_receipt,
                openwrt_2512_dir=self.ow25_dir,
                openwrt_2512_receipt=self.ow25_receipt,
                version=VALID_VERSION,
                commit=VALID_COMMIT,
                repo=VALID_REPO,
                run_id=VALID_RUN_ID,
                run_attempt=VALID_RUN_ATTEMPT,
            )

    def test_dotdot_in_output_path_rejected_before_canonicalization(self) -> None:
        meta_dir = self.root / "meta-dotdot"
        meta_dir.mkdir()
        for bad_out in (
            meta_dir / "missing" / ".." / "receipt.json",
            Path(r"C:..\receipt.json"),
        ):
            with self.assertRaisesRegex(MOD.ReceiptError, r"must not contain '\.\.'"):
                MOD.emit_receipt(
                    producer="desktop",
                    target="multi-platform",
                    payload_dir=self.desktop_dir,
                    out_path=bad_out,
                    version=VALID_VERSION,
                    commit=VALID_COMMIT,
                    repo=VALID_REPO,
                    run_id=VALID_RUN_ID,
                    run_attempt=VALID_RUN_ATTEMPT,
                )
        self.assertFalse((meta_dir / "receipt.json").exists())

        if _can_create_symlink(self.root):
            target_file = meta_dir / "target.json"
            target_file.write_bytes(b"untouched")
            sym_dest = meta_dir / "receipt.json"
            os.symlink(target_file, sym_dest)
            with self.assertRaisesRegex(MOD.ReceiptError, r"must not contain '\.\.'"):
                MOD.emit_receipt(
                    producer="desktop",
                    target="multi-platform",
                    payload_dir=self.desktop_dir,
                    out_path=meta_dir / "missing" / ".." / "receipt.json",
                    version=VALID_VERSION,
                    commit=VALID_COMMIT,
                    repo=VALID_REPO,
                    run_id=VALID_RUN_ID,
                    run_attempt=VALID_RUN_ATTEMPT,
                )
            self.assertTrue(os.path.islink(sym_dest))
            self.assertEqual(target_file.read_bytes(), b"untouched")

    def test_symlinked_ancestor_and_posix_dotdot_into_payload_dir_rejected(self) -> None:
        if not _can_create_symlink(self.root):
            self.skipTest("symlinks unavailable without privilege on this host")

        decoy = self.root / "decoy"
        decoy.mkdir()
        link_to_payload = decoy / "hop"
        os.symlink(self.desktop_dir, link_to_payload)
        with self.assertRaisesRegex(MOD.ReceiptError, "inside payload-dir"):
            MOD.emit_receipt(
                producer="desktop",
                target="multi-platform",
                payload_dir=self.desktop_dir,
                out_path=link_to_payload / "escaped-receipt.json",
                version=VALID_VERSION,
                commit=VALID_COMMIT,
                repo=VALID_REPO,
                run_id=VALID_RUN_ID,
                run_attempt=VALID_RUN_ATTEMPT,
            )
        self.assertFalse((self.desktop_dir / "escaped-receipt.json").exists())

        outside_meta = self.root / "real-meta"
        outside_meta.mkdir()
        link_to_meta = decoy / "meta-link"
        os.symlink(outside_meta, link_to_meta)
        with self.assertRaisesRegex(MOD.ReceiptError, "symlink ancestor"):
            MOD.emit_receipt(
                producer="desktop",
                target="multi-platform",
                payload_dir=self.desktop_dir,
                out_path=link_to_meta / "receipt.json",
                version=VALID_VERSION,
                commit=VALID_COMMIT,
                repo=VALID_REPO,
                run_id=VALID_RUN_ID,
                run_attempt=VALID_RUN_ATTEMPT,
            )

        if os.name == "posix":
            traversal_out = link_to_payload / ".." / "pkg" / "escaped-receipt.json"
            with self.assertRaisesRegex(MOD.ReceiptError, r"must not contain '\.\.'"):
                MOD.emit_receipt(
                    producer="desktop",
                    target="multi-platform",
                    payload_dir=self.desktop_dir,
                    out_path=traversal_out,
                    version=VALID_VERSION,
                    commit=VALID_COMMIT,
                    repo=VALID_REPO,
                    run_id=VALID_RUN_ID,
                    run_attempt=VALID_RUN_ATTEMPT,
                )
            self.assertFalse((self.desktop_dir / "escaped-receipt.json").exists())

            (self.desktop_dir / "escaped-receipt.json").write_text(
                self.desktop_receipt.read_text(encoding="utf-8"), encoding="utf-8"
            )
            with self.assertRaisesRegex(MOD.ReceiptError, "outside payload-dir"):
                MOD.verify_receipts(
                    desktop_dir=self.desktop_dir,
                    desktop_receipt=traversal_out,
                    openwrt_2410_dir=self.ow24_dir,
                    openwrt_2410_receipt=self.ow24_receipt,
                    openwrt_2512_dir=self.ow25_dir,
                    openwrt_2512_receipt=self.ow25_receipt,
                    version=VALID_VERSION,
                    commit=VALID_COMMIT,
                    repo=VALID_REPO,
                    run_id=VALID_RUN_ID,
                    run_attempt=VALID_RUN_ATTEMPT,
                )

    def test_run_attempt_mismatch_gives_full_rerun_diagnostic(self) -> None:
        with self.assertRaisesRegex(
            MOD.ReceiptError,
            r"run_attempt mismatch.*full workflow rerun",
        ):
            self._verify(run_attempt="2")

    def test_mismatched_identity_fields_rejected(self) -> None:
        with self.assertRaisesRegex(MOD.ReceiptError, "version mismatch"):
            self._verify(version="v1.2.4")
        with self.assertRaisesRegex(MOD.ReceiptError, "commit mismatch"):
            self._verify(commit="f" * 40)
        with self.assertRaisesRegex(MOD.ReceiptError, "repo mismatch"):
            self._verify(repo="other/rdp-broker")
        with self.assertRaisesRegex(MOD.ReceiptError, "run_id mismatch"):
            self._verify(run_id="111111")

    def test_bool_as_int_and_float_and_nan_rejected(self) -> None:
        # bool subclasses int in Python; type() check must reject True.
        doc = json.loads(self.desktop_receipt.read_text(encoding="utf-8"))
        doc["schema_version"] = True
        self.desktop_receipt.write_text(json.dumps(doc), encoding="utf-8")
        with self.assertRaisesRegex(MOD.ReceiptError, "schema_version"):
            self._verify()

        self._emit_all()
        doc = json.loads(self.desktop_receipt.read_text(encoding="utf-8"))
        doc["files"][0]["size"] = True
        self.desktop_receipt.write_text(json.dumps(doc), encoding="utf-8")
        with self.assertRaisesRegex(MOD.ReceiptError, "non-negative integer"):
            self._verify()

        self._emit_all()
        raw = self.ow24_receipt.read_text(encoding="utf-8")
        doc = json.loads(raw)
        orig_size = doc["files"][0]["size"]
        self.ow24_receipt.write_text(
            raw.replace(f'"size": {orig_size}', f'"size": {orig_size}.0', 1),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(MOD.ReceiptError, "floating-point"):
            self._verify()

        self._emit_all()
        raw = self.ow24_receipt.read_text(encoding="utf-8")
        self.ow24_receipt.write_text(
            raw.replace(f'"size": {orig_size}', '"size": NaN', 1),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(MOD.ReceiptError, "disallowed JSON constant"):
            self._verify()

    def test_receipt_inside_payload_dir_rejected(self) -> None:
        bad_out = self.desktop_dir / "receipt.json"
        with self.assertRaisesRegex(MOD.ReceiptError, "inside payload-dir"):
            MOD.emit_receipt(
                producer="desktop",
                target="multi-platform",
                payload_dir=self.desktop_dir,
                out_path=bad_out,
                version=VALID_VERSION,
                commit=VALID_COMMIT,
                repo=VALID_REPO,
                run_id=VALID_RUN_ID,
                run_attempt=VALID_RUN_ATTEMPT,
            )

        bad_out.write_text(self.desktop_receipt.read_text(encoding="utf-8"), encoding="utf-8")
        with self.assertRaisesRegex(MOD.ReceiptError, "outside payload-dir"):
            MOD.verify_receipts(
                desktop_dir=self.desktop_dir,
                desktop_receipt=bad_out,
                openwrt_2410_dir=self.ow24_dir,
                openwrt_2410_receipt=self.ow24_receipt,
                openwrt_2512_dir=self.ow25_dir,
                openwrt_2512_receipt=self.ow25_receipt,
                version=VALID_VERSION,
                commit=VALID_COMMIT,
                repo=VALID_REPO,
                run_id=VALID_RUN_ID,
                run_attempt=VALID_RUN_ATTEMPT,
            )

    def test_empty_payload_dir_and_bad_metadata_rejected_on_emit(self) -> None:
        empty_dir = self.root / "empty"
        empty_dir.mkdir()
        with self.assertRaisesRegex(MOD.ReceiptError, "empty"):
            MOD.emit_receipt(
                producer="desktop",
                target="multi-platform",
                payload_dir=empty_dir,
                out_path=self.root / "out.json",
                version=VALID_VERSION,
                commit=VALID_COMMIT,
                repo=VALID_REPO,
                run_id=VALID_RUN_ID,
                run_attempt=VALID_RUN_ATTEMPT,
            )
        with self.assertRaisesRegex(MOD.ReceiptError, "invalid commit"):
            MOD.emit_receipt(
                producer="desktop",
                target="multi-platform",
                payload_dir=self.desktop_dir,
                out_path=self.root / "out.json",
                version=VALID_VERSION,
                commit="short",
                repo=VALID_REPO,
                run_id=VALID_RUN_ID,
                run_attempt=VALID_RUN_ATTEMPT,
            )
        with self.assertRaisesRegex(MOD.ReceiptError, "invalid version"):
            MOD.emit_receipt(
                producer="desktop",
                target="multi-platform",
                payload_dir=self.desktop_dir,
                out_path=self.root / "out.json",
                version="not-a-tag",
                commit=VALID_COMMIT,
                repo=VALID_REPO,
                run_id=VALID_RUN_ID,
                run_attempt=VALID_RUN_ATTEMPT,
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
