"""Regression tests for the Phase 00 evidence-baseline workflow."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path

from tools.establish_baseline import (
    BASELINE_JSON,
    BASELINE_MD,
    EVIDENCE_COPY,
    HASHES_TXT,
    WORKING_COPY,
    BaselineError,
    establish_baseline,
    verify_baseline,
)


class Phase00BaselineTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary_directory.cleanup)
        self.root = Path(self.temporary_directory.name)
        self.source = self.root / "input.bin"
        self.payload = b"phase-00-test\x00\xff\n" * 37
        self.source.write_bytes(self.payload)
        self.source.chmod(0o644)
        self.fixed_mtime_ns = 1_700_000_000_123_456_789
        os.utime(self.source, ns=(self.fixed_mtime_ns, self.fixed_mtime_ns))
        self.expected_size = len(self.payload)
        self.expected_sha256 = hashlib.sha256(self.payload).hexdigest()
        self.expected_md5 = hashlib.md5(self.payload, usedforsecurity=False).hexdigest()

    def establish(self) -> dict:
        return establish_baseline(
            self.root,
            Path("input.bin"),
            expected_size=self.expected_size,
            expected_sha256=self.expected_sha256,
            expected_md5=self.expected_md5,
            collect_tools=False,
        )

    def test_establishes_and_verifies_complete_baseline(self) -> None:
        record = self.establish()

        evidence = self.root / EVIDENCE_COPY
        working = self.root / WORKING_COPY
        self.assertEqual(record["status"], "pass")
        self.assertTrue(record["input_unchanged"])
        self.assertEqual(record["input"]["path"], "input.bin")
        self.assertEqual(record["input_sha256"], self.expected_sha256)
        self.assertEqual(self.source.read_bytes(), self.payload)
        self.assertEqual(self.source.stat().st_mtime_ns, self.fixed_mtime_ns)
        self.assertEqual(stat.S_IMODE(self.source.stat().st_mode), 0o644)
        self.assertFalse(os.path.samefile(self.source, evidence))
        self.assertFalse(os.path.samefile(self.source, working))
        self.assertEqual(evidence.read_bytes(), self.payload)
        self.assertEqual(working.read_bytes(), self.payload)
        self.assertEqual(evidence.stat().st_size, self.expected_size)
        self.assertEqual(working.stat().st_size, self.expected_size)
        self.assertEqual(stat.S_IMODE(evidence.stat().st_mode), 0o444)
        self.assertEqual(stat.S_IMODE(working.stat().st_mode), 0o644)
        self.assertEqual(evidence.stat().st_mtime_ns, self.fixed_mtime_ns)
        self.assertEqual(working.stat().st_mtime_ns, self.fixed_mtime_ns)

        for relative_path in (BASELINE_JSON, BASELINE_MD, HASHES_TXT, Path("reports/analysis-log.md")):
            self.assertTrue((self.root / relative_path).is_file(), relative_path)

        hashes = (self.root / HASHES_TXT).read_text(encoding="utf-8")
        self.assertIn(self.expected_sha256, hashes)
        self.assertIn(self.expected_md5, hashes)
        self.assertIn("evidence/original/TroyHDPlatinum_v1_3_0.bin", hashes)
        self.assertIn("evidence/working/TroyHDPlatinum_v1_3_0.bin", hashes)

        result = verify_baseline(self.root)
        self.assertEqual(result["status"], "pass")
        self.assertEqual(result["input_sha256"], self.expected_sha256)
        self.assertEqual(result["evidence_mode"], "0444")
        self.assertEqual(result["verified_reports"], 3)

    def test_creates_expected_case_directory_layout(self) -> None:
        self.establish()
        expected_directories = (
            "evidence/original",
            "evidence/working",
            "reports",
            "segments/raw",
            "decoded",
            "analysis",
            "disassembly",
            "decompilation/auto",
            "decompilation/reviewed",
            "resources",
            "reconstruction/src",
            "reconstruction/include",
            "reconstruction/resources",
            "tests",
            "tools",
        )
        for relative_path in expected_directories:
            self.assertTrue((self.root / relative_path).is_dir(), relative_path)

    def test_repeated_run_reuses_evidence_and_refreshes_working_copy(self) -> None:
        self.establish()
        evidence = self.root / EVIDENCE_COPY
        working = self.root / WORKING_COPY
        evidence_inode = evidence.stat().st_ino
        working.write_bytes(b"disposable working-copy changes")

        self.establish()

        self.assertEqual(evidence.stat().st_ino, evidence_inode)
        self.assertEqual(evidence.read_bytes(), self.payload)
        self.assertEqual(working.read_bytes(), self.payload)
        self.assertEqual(verify_baseline(self.root)["status"], "pass")

    def test_rejects_input_hash_mismatch_without_creating_evidence(self) -> None:
        with self.assertRaisesRegex(BaselineError, "SHA-256 mismatch"):
            establish_baseline(
                self.root,
                Path("input.bin"),
                expected_size=self.expected_size,
                expected_sha256="0" * 64,
                expected_md5=self.expected_md5,
                collect_tools=False,
            )

        self.assertEqual(self.source.read_bytes(), self.payload)
        self.assertFalse((self.root / EVIDENCE_COPY).exists())
        self.assertFalse((self.root / WORKING_COPY).exists())

    def test_rejects_input_size_mismatch(self) -> None:
        with self.assertRaisesRegex(BaselineError, "size mismatch"):
            establish_baseline(
                self.root,
                Path("input.bin"),
                expected_size=self.expected_size + 1,
                expected_sha256=self.expected_sha256,
                expected_md5=self.expected_md5,
                collect_tools=False,
            )
        self.assertFalse((self.root / EVIDENCE_COPY).exists())

    def test_rejects_input_md5_mismatch(self) -> None:
        with self.assertRaisesRegex(BaselineError, "MD5 mismatch"):
            establish_baseline(
                self.root,
                Path("input.bin"),
                expected_size=self.expected_size,
                expected_sha256=self.expected_sha256,
                expected_md5="0" * 32,
                collect_tools=False,
            )
        self.assertFalse((self.root / EVIDENCE_COPY).exists())

    def test_refuses_to_overwrite_tampered_evidence(self) -> None:
        self.establish()
        evidence = self.root / EVIDENCE_COPY
        evidence.chmod(0o644)
        evidence.write_bytes(b"tampered evidence")

        with self.assertRaisesRegex(BaselineError, "existing evidence copy failed integrity check"):
            self.establish()

        self.assertEqual(evidence.read_bytes(), b"tampered evidence")
        self.assertEqual(self.source.read_bytes(), self.payload)

    def test_refuses_symbolic_link_evidence_without_changing_input(self) -> None:
        self.establish()
        evidence = self.root / EVIDENCE_COPY
        evidence.unlink()
        other_file = self.root / "other.bin"
        other_file.write_bytes(self.payload)
        other_file.chmod(0o644)
        evidence.symlink_to(other_file)

        with self.assertRaisesRegex(BaselineError, "must not be a symbolic link"):
            self.establish()

        self.assertTrue(evidence.is_symlink())
        self.assertEqual(stat.S_IMODE(other_file.stat().st_mode), 0o644)
        self.assertEqual(stat.S_IMODE(self.source.stat().st_mode), 0o644)
        self.assertEqual(self.source.read_bytes(), self.payload)

    def test_verify_detects_symbolic_link_evidence(self) -> None:
        self.establish()
        evidence = self.root / EVIDENCE_COPY
        evidence.unlink()
        evidence.symlink_to(self.source)

        with self.assertRaisesRegex(BaselineError, "evidence copy must not be a symbolic link"):
            verify_baseline(self.root)

    def test_verify_detects_working_copy_tampering(self) -> None:
        self.establish()
        (self.root / WORKING_COPY).write_bytes(b"x" * self.expected_size)

        with self.assertRaisesRegex(BaselineError, "working copy SHA-256 mismatch"):
            verify_baseline(self.root)

    def test_verify_detects_writable_evidence(self) -> None:
        self.establish()
        (self.root / EVIDENCE_COPY).chmod(0o644)

        with self.assertRaisesRegex(BaselineError, "evidence copy is writable"):
            verify_baseline(self.root)

    def test_verify_detects_report_tampering(self) -> None:
        self.establish()
        with (self.root / BASELINE_MD).open("a", encoding="utf-8") as stream:
            stream.write("\nUnauthorized change.\n")

        with self.assertRaisesRegex(BaselineError, "report hash mismatch"):
            verify_baseline(self.root)

    def test_verify_detects_baseline_script_record_tampering(self) -> None:
        self.establish()
        record_path = self.root / BASELINE_JSON
        record = json.loads(record_path.read_text(encoding="utf-8"))
        record["script"]["sha256"] = "0" * 64
        record_path.write_text(json.dumps(record), encoding="utf-8")

        with self.assertRaisesRegex(BaselineError, "baseline script hash mismatch"):
            verify_baseline(self.root)

    def test_missing_input_has_clear_error(self) -> None:
        with self.assertRaisesRegex(BaselineError, "input image not found"):
            establish_baseline(
                self.root,
                Path("missing.bin"),
                expected_size=self.expected_size,
                expected_sha256=self.expected_sha256,
                expected_md5=self.expected_md5,
                collect_tools=False,
            )


if __name__ == "__main__":
    unittest.main()
