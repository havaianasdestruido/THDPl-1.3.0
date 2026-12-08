#!/usr/bin/env python3
"""PHASE 00 tests for THDPl-1.3.0 evidence baseline.

Run with the standard library only (no pytest required)::

    python3 -m unittest discover -s tests -v

The tests verify the evidence image against the PLAN.md expected values,
the tracked ``reports/hashes.txt``, and the behaviour of
``tools/phase00_baseline.py`` (missing-file error, --check-only,
hash-mismatch failure, temp-dir generation, working copy, input immutability).
"""

from __future__ import annotations

import hashlib
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
TOOL = REPO_ROOT / "tools" / "phase00_baseline.py"
IMAGE = REPO_ROOT / "bin" / "TroyHDPlatinum_v1_3_0.bin"

EXPECTED_SIZE = 13_352_976
EXPECTED_SHA256 = "802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258"
EXPECTED_MD5 = "7f07fdeb2a83dbd7aeef00f8c96f6b6e"


def hash_file(path: Path) -> tuple[str, str]:
    h256 = hashlib.sha256()
    hmd5 = hashlib.md5()
    with path.open("rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h256.update(chunk)
            hmd5.update(chunk)
    return h256.hexdigest(), hmd5.hexdigest()


def run_tool(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(TOOL), *args],
        capture_output=True,
        text=True,
        timeout=120,
    )


class TestEvidenceImage(unittest.TestCase):
    def test_image_exists(self) -> None:
        self.assertTrue(IMAGE.is_file(), f"evidence image missing: {IMAGE}")

    def test_size_matches_plan(self) -> None:
        self.assertEqual(IMAGE.stat().st_size, EXPECTED_SIZE)

    def test_sha256_matches_plan(self) -> None:
        sha256, _ = hash_file(IMAGE)
        self.assertEqual(sha256, EXPECTED_SHA256)

    def test_md5_matches_plan(self) -> None:
        _, md5 = hash_file(IMAGE)
        self.assertEqual(md5, EXPECTED_MD5)

    def test_tracked_hashes_txt_matches(self) -> None:
        hashes_txt = REPO_ROOT / "reports" / "hashes.txt"
        self.assertTrue(hashes_txt.is_file(), "reports/hashes.txt missing (run the baseline tool)")
        text = hashes_txt.read_text(encoding="utf-8")
        sha256, md5 = hash_file(IMAGE)
        self.assertIn(f"{sha256}  bin/TroyHDPlatinum_v1_3_0.bin", text)
        self.assertIn(f"{md5}  bin/TroyHDPlatinum_v1_3_0.bin", text)
        self.assertIn(f"size_bytes: {EXPECTED_SIZE}", text)

    def test_tracked_baseline_mentions_input_hash(self) -> None:
        baseline = REPO_ROOT / "reports" / "baseline.md"
        self.assertTrue(baseline.is_file(), "reports/baseline.md missing (run the baseline tool)")
        text = baseline.read_text(encoding="utf-8")
        self.assertIn(EXPECTED_SHA256, text)
        self.assertIn("tools/phase00_baseline.py", text)


class TestBaselineTool(unittest.TestCase):
    def test_missing_image_fails_clearly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            result = run_tool(
                "--image", "bin/DOES_NOT_EXIST.bin",
                "--reports-dir", str(Path(tmp) / "reports"),
                "--evidence-dir", str(Path(tmp) / "evidence"),
            )
        self.assertEqual(result.returncode, 2)
        self.assertIn("not found", result.stderr.lower())

    def test_check_only_succeeds_and_writes_nothing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            reports = Path(tmp) / "reports"
            evidence = Path(tmp) / "evidence"
            result = run_tool("--check-only", "--reports-dir", str(reports),
                              "--evidence-dir", str(evidence))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("verified", result.stdout.lower())
            # --check-only must not create output files.
            self.assertFalse(reports.exists() and any(reports.iterdir()))
            self.assertFalse(evidence.exists() and any(evidence.iterdir()))

    def test_hash_mismatch_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            result = run_tool(
                "--expected-sha256", "0" * 64,
                "--reports-dir", str(Path(tmp) / "reports"),
                "--evidence-dir", str(Path(tmp) / "evidence"),
            )
        self.assertEqual(result.returncode, 1)
        self.assertIn("mismatch", result.stderr.lower())

    def test_baseline_generation_in_temp_dirs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            reports = Path(tmp) / "reports"
            evidence = Path(tmp) / "evidence"
            result = run_tool("--reports-dir", str(reports), "--evidence-dir", str(evidence))
            self.assertEqual(result.returncode, 0, result.stderr)
            for name in ("hashes.txt", "baseline.md"):
                self.assertTrue((reports / name).is_file(), f"missing {name}")
            for name in ("provenance.json", "tool-versions.txt", "analysis-log.md"):
                self.assertTrue((evidence / name).is_file(), f"missing {name}")
            hashes_text = (reports / "hashes.txt").read_text(encoding="utf-8")
            self.assertIn(f"{EXPECTED_SHA256}  bin/TroyHDPlatinum_v1_3_0.bin", hashes_text)
            baseline_text = (reports / "baseline.md").read_text(encoding="utf-8")
            self.assertIn(EXPECTED_SHA256, baseline_text)
            self.assertIn("PASS", baseline_text)
            provenance_text = (evidence / "provenance.json").read_text(encoding="utf-8")
            self.assertIn(EXPECTED_SHA256, provenance_text)
            self.assertIn('"overall": true', provenance_text)

    def test_input_not_modified_by_run(self) -> None:
        before_stat = IMAGE.stat()
        before_sha256, _ = hash_file(IMAGE)
        with tempfile.TemporaryDirectory() as tmp:
            result = run_tool(
                "--reports-dir", str(Path(tmp) / "reports"),
                "--evidence-dir", str(Path(tmp) / "evidence"),
            )
            self.assertEqual(result.returncode, 0, result.stderr)
        after_stat = IMAGE.stat()
        after_sha256, _ = hash_file(IMAGE)
        self.assertEqual(before_sha256, after_sha256)
        self.assertEqual(before_stat.st_mtime, after_stat.st_mtime)
        self.assertEqual(before_stat.st_size, after_stat.st_size)

    def test_working_copy_matches_input(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            wc = Path(tmp) / "working.bin"
            result = run_tool(
                "--make-working-copy",
                "--working-copy-path", str(wc),
                "--reports-dir", str(Path(tmp) / "reports"),
                "--evidence-dir", str(Path(tmp) / "evidence"),
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(wc.is_file())
            wc_sha256, _ = hash_file(wc)
            self.assertEqual(wc_sha256, EXPECTED_SHA256)

    def test_rejects_hardlink_to_input_before_writing_outputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            reports = Path(tmp) / "reports"
            reports.mkdir()
            (reports / "hashes.txt").hardlink_to(IMAGE)
            result = run_tool("--reports-dir", str(reports),
                              "--evidence-dir", str(Path(tmp) / "evidence"))
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertIn("protected evidence", result.stderr)
            self.assertEqual(hash_file(IMAGE)[0], EXPECTED_SHA256)
            self.assertFalse((reports / "baseline.md").exists())

    def test_existing_working_copy_is_not_overwritten(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            wc = Path(tmp) / "working.bin"
            wc.write_bytes(b"existing analysis")
            result = run_tool("--make-working-copy", "--working-copy-path", str(wc),
                              "--reports-dir", str(Path(tmp) / "reports"),
                              "--evidence-dir", str(Path(tmp) / "evidence"))
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertEqual(wc.read_bytes(), b"existing analysis")
            self.assertFalse((Path(tmp) / "reports").exists())

    def test_working_copy_collision_with_output_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            reports = Path(tmp) / "reports"
            result = run_tool("--make-working-copy", "--working-copy-path", str(reports / "hashes.txt"),
                              "--reports-dir", str(reports),
                              "--evidence-dir", str(Path(tmp) / "evidence"))
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertIn("collide", result.stderr)
            self.assertFalse(reports.exists())

    def test_custom_options_recorded_in_reproduction_command(self) -> None:
        import json
        with tempfile.TemporaryDirectory() as tmp:
            reports = Path(tmp) / "reports"
            evidence = Path(tmp) / "evidence"
            result = run_tool("--reports-dir", str(reports), "--evidence-dir", str(evidence))
            self.assertEqual(result.returncode, 0, result.stderr)
            provenance = json.loads((evidence / "provenance.json").read_text())
            self.assertIn(str(reports), provenance["generator"]["command"])
            self.assertIn(str(evidence), provenance["generator"]["command"])


if __name__ == "__main__":
    unittest.main()
