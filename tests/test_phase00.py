"""PHASE 00 acceptance tests: evidence preservation and baseline integrity.

Run with::

    python3 -m unittest -v tests.test_phase00

The suite is deliberately split so that *repository* checks (run against the
real artifact and the checked-in reports) always run, while *fixture* checks
that need to mutate state use throwaway temporary directories.
"""

from __future__ import annotations

import hashlib
import importlib
import json
import os
import stat
import subprocess
import sys
import unittest
from pathlib import Path

from tests.helpers import ARTIFACT, FALLBACK_ARTIFACT, REPO_ROOT, TOOLS_DIR, artifact_path

sys.path.insert(0, str(TOOLS_DIR))

from thdpl import evidence as evidence_mod  # noqa: E402
from thdpl.ledger import Ledger, verify_ledger  # noqa: E402
import seal_evidence  # noqa: E402
import verify_image  # noqa: E402


# ---------------------------------------------------------------------------
# Baseline constants
# ---------------------------------------------------------------------------
class BaselineConstantsTests(unittest.TestCase):
    def test_constants_match_plan_document(self):
        self.assertEqual(evidence_mod.BASELINE_SIZE, 13_352_976)
        self.assertEqual(
            evidence_mod.BASELINE_SHA256,
            "802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258",
        )
        self.assertEqual(evidence_mod.BASELINE_MD5, "7f07fdeb2a83dbd7aeef00f8c96f6b6e")

    def test_constants_match_plan_md_text(self):
        """The baseline must exist verbatim in PLAN.md — one source of truth."""
        plan = (REPO_ROOT / "PLAN.md").read_text(encoding="utf-8")
        self.assertIn(evidence_mod.BASELINE_SHA256, plan)
        self.assertIn(evidence_mod.BASELINE_MD5, plan)
        self.assertIn(f"{evidence_mod.BASELINE_SIZE:,}".replace(",", ","), plan)
        self.assertIn("13,352,976", plan)


# ---------------------------------------------------------------------------
# Real artifact
# ---------------------------------------------------------------------------
class ArtifactIntegrityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.path = artifact_path()
        cls.info = evidence_mod.describe_image(cls.path)

    def test_size_matches_baseline(self):
        self.assertEqual(self.info.size, evidence_mod.BASELINE_SIZE)
        self.assertEqual(self.info.size_hex, "0xCBC010")

    def test_sha256_matches_baseline(self):
        self.assertEqual(self.info.sha256, evidence_mod.BASELINE_SHA256)

    def test_md5_matches_baseline(self):
        self.assertEqual(self.info.md5, evidence_mod.BASELINE_MD5)

    def test_integrity_flag(self):
        self.assertTrue(self.info.integrity_ok)
        self.assertEqual(
            self.info.matches_baseline(), {"size": True, "sha256": True, "md5": True}
        )

    def test_hashes_agree_with_coreutils(self):
        """Cross-check the Python digests with the system sha256sum/md5sum."""
        try:
            sha = subprocess.run(
                ["sha256sum", str(self.path)], capture_output=True, text=True, check=True
            )
            md5 = subprocess.run(
                ["md5sum", str(self.path)], capture_output=True, text=True, check=True
            )
        except (OSError, subprocess.CalledProcessError):
            self.skipTest("coreutils hashing tools unavailable")
        self.assertEqual(sha.stdout.split()[0], self.info.sha256)
        self.assertEqual(md5.stdout.split()[0], self.info.md5)

    def test_head_and_tail_anchors(self):
        with open(self.path, "rb") as handle:
            self.assertEqual(handle.read(8), b"\x00" * 8)
            handle.seek(-16, os.SEEK_END)
            self.assertEqual(handle.read(16), b"\x00" * 8 + b"!BCVS\xef\x35\xdd")


# ---------------------------------------------------------------------------
# Evidence sealing behaviour
# ---------------------------------------------------------------------------
class EvidenceSealingTests(unittest.TestCase):
    def setUp(self):
        import tempfile

        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        self.source = self.tmp / "bin" / evidence_mod.ARTIFACT_NAME
        self.source.parent.mkdir(parents=True)
        # a small synthetic artifact with a *known* baseline is not possible,
        # so sealing tests patch the baseline to the fixture's real values
        self.payload = (b"\x00" * 8) + bytes(range(248)) + b"!BCVS\xef\x35\xdd"
        self.source.write_bytes(self.payload)
        self._saved = (
            evidence_mod.BASELINE_SIZE,
            evidence_mod.BASELINE_SHA256,
            evidence_mod.BASELINE_MD5,
        )
        evidence_mod.BASELINE_SIZE = len(self.payload)
        evidence_mod.BASELINE_SHA256 = hashlib.sha256(self.payload).hexdigest()
        evidence_mod.BASELINE_MD5 = hashlib.md5(self.payload).hexdigest()
        # seal_evidence uses its own module-level cwd, so run it from the tmp dir
        self._old_cwd = Path.cwd()
        os.chdir(self.tmp)
        self.addCleanup(self._restore)

    def _restore(self):
        os.chdir(self._old_cwd)
        (
            evidence_mod.BASELINE_SIZE,
            evidence_mod.BASELINE_SHA256,
            evidence_mod.BASELINE_MD5,
        ) = self._saved

    def test_seal_creates_read_only_copy(self):
        summary = seal_evidence.seal(self.source)
        sealed = self.tmp / "evidence" / evidence_mod.ARTIFACT_NAME
        self.assertTrue(summary["created"])
        self.assertTrue(sealed.is_file())
        self.assertEqual(sealed.read_bytes(), self.payload)
        self.assertFalse(sealed.stat().st_mode & 0o222, "sealed copy must be read-only")

    def test_seal_writes_hashes_and_provenance(self):
        seal_evidence.seal(self.source)
        sums = (self.tmp / "evidence" / "SHA256SUMS").read_text(encoding="utf-8")
        self.assertIn(hashlib.sha256(self.payload).hexdigest(), sums)
        provenance = (self.tmp / "evidence" / "PROVENANCE.md").read_text(encoding="utf-8")
        self.assertIn("Troy HD Platinum v1.3.0", provenance)

    def test_seal_is_idempotent(self):
        seal_evidence.seal(self.source)
        second = seal_evidence.seal(self.source)
        self.assertFalse(second["created"])
        self.assertTrue(second["already_present"])

    def test_seal_refuses_conflicting_evidence(self):
        seal_evidence.seal(self.source)
        sealed = self.tmp / "evidence" / evidence_mod.ARTIFACT_NAME
        sealed.chmod(0o644)
        sealed.write_bytes(b"\xff" * len(self.payload))
        with self.assertRaises(evidence_mod.EvidenceError):
            seal_evidence.seal(self.source)

    def test_seal_refuses_artifact_that_does_not_match_baseline(self):
        self.source.write_bytes(self.payload + b"\x00")
        with self.assertRaises(evidence_mod.EvidenceError):
            seal_evidence.seal(self.source)

    def test_check_mode_never_writes(self):
        summary = seal_evidence.seal(self.source, check_only=True)
        self.assertTrue(summary.get("missing"))
        self.assertFalse((self.tmp / "evidence" / evidence_mod.ARTIFACT_NAME).exists())

    def test_seal_never_modifies_source(self):
        before = hashlib.sha256(self.source.read_bytes()).hexdigest()
        seal_evidence.seal(self.source)
        after = hashlib.sha256(self.source.read_bytes()).hexdigest()
        self.assertEqual(before, after)
        self.assertTrue(self.source.stat().st_mode & stat.S_IWUSR, "source stays writable")


# ---------------------------------------------------------------------------
# Image resolution
# ---------------------------------------------------------------------------
class ResolveImageTests(unittest.TestCase):
    def setUp(self):
        import tempfile

        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)

    def test_missing_image_raises(self):
        with self.assertRaises(evidence_mod.EvidenceError):
            evidence_mod.resolve_image(root=self.root)

    def test_finds_bin_drop_point(self):
        path = self.root / "bin" / evidence_mod.ARTIFACT_NAME
        path.parent.mkdir(parents=True)
        path.write_bytes(b"x")
        self.assertEqual(evidence_mod.resolve_image(root=self.root), path)

    def test_prefers_evidence_over_bin(self):
        sealed = self.root / "evidence" / evidence_mod.ARTIFACT_NAME
        drop = self.root / "bin" / evidence_mod.ARTIFACT_NAME
        sealed.parent.mkdir(parents=True)
        drop.parent.mkdir(parents=True)
        sealed.write_bytes(b"sealed")
        drop.write_bytes(b"drop")
        self.assertEqual(evidence_mod.resolve_image(root=self.root), sealed)

    def test_explicit_path_wins(self):
        custom = self.root / "elsewhere" / "custom.bin"
        custom.parent.mkdir(parents=True)
        custom.write_bytes(b"custom")
        self.assertEqual(evidence_mod.resolve_image(explicit=custom, root=self.root), custom)

    def test_explicit_missing_path_raises(self):
        with self.assertRaises(evidence_mod.EvidenceError):
            evidence_mod.resolve_image(explicit=self.root / "nope.bin", root=self.root)


# ---------------------------------------------------------------------------
# Reports produced in the repository
# ---------------------------------------------------------------------------
class ReportsTests(unittest.TestCase):
    def test_hashes_txt_matches_artifact(self):
        path = REPO_ROOT / "reports" / "hashes.txt"
        if not path.is_file():
            self.skipTest("reports/hashes.txt not generated yet")
        fields = {}
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.startswith("#") or not line.strip():
                continue
            key, _, value = line.partition(" ")
            fields[key] = value.strip()
        self.assertEqual(int(fields["size"]), evidence_mod.BASELINE_SIZE)
        self.assertEqual(fields["sha256"], evidence_mod.BASELINE_SHA256)
        self.assertEqual(fields["md5"], evidence_mod.BASELINE_MD5)

    def test_baseline_json_consistent(self):
        path = REPO_ROOT / "reports" / "baseline.json"
        if not path.is_file():
            self.skipTest("reports/baseline.json not generated yet")
        data = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(data["sha256"], evidence_mod.BASELINE_SHA256)
        self.assertEqual(data["size"], evidence_mod.BASELINE_SIZE)
        self.assertTrue(data["integrity_ok"])
        self.assertTrue(all(data["baseline_match"].values()))

    def test_baseline_report_documents_verdict_and_tools(self):
        path = REPO_ROOT / "reports" / "baseline.md"
        if not path.is_file():
            self.skipTest("reports/baseline.md not generated yet")
        text = path.read_text(encoding="utf-8")
        self.assertIn("PHASE 00", text)
        self.assertIn(evidence_mod.BASELINE_SHA256, text)
        self.assertIn("Verdict", text)
        self.assertIn("Tool and environment versions", text)

    def test_case_directories_exist(self):
        for relative in (
            "evidence",
            "reports",
            "tools",
            "segments/raw",
            "decoded",
            "analysis",
            "disassembly",
            "decompilation/auto",
            "decompilation/reviewed",
            "resources",
            "reconstruction/src",
            "reconstruction/include",
            "tests",
        ):
            self.assertTrue((REPO_ROOT / relative).is_dir(), f"missing {relative}/")


# ---------------------------------------------------------------------------
# Ledger
# ---------------------------------------------------------------------------
class LedgerTests(unittest.TestCase):
    def setUp(self):
        import tempfile

        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.input = self.root / "input.bin"
        self.input.write_bytes(b"evidence")
        self.output = self.root / "out.txt"
        self.output.write_text("report", encoding="utf-8")
        self.ledger = Ledger(self.root / "reports" / "analysis-log.jsonl", base=self.root)

    def test_append_assigns_monotonic_sequences(self):
        first = self.ledger.append(
            phase="00", tool="test", observation="one", inputs=[self.input]
        )
        second = self.ledger.append(phase="00", tool="test", observation="two")
        self.assertEqual(first.seq, 0)
        self.assertEqual(second.seq, 1)
        self.assertEqual(len(self.ledger.entries()), 2)

    def test_entry_records_input_hash(self):
        entry = self.ledger.append(
            phase="00",
            tool="test",
            observation="hash",
            inputs=[self.input],
            outputs=[self.output],
        )
        self.assertEqual(entry.inputs[0]["sha256"], hashlib.sha256(b"evidence").hexdigest())
        self.assertEqual(entry.outputs[0]["size"], len("report"))

    def test_invalid_confidence_rejected(self):
        with self.assertRaises(ValueError):
            self.ledger.append(
                phase="00", tool="test", observation="bad", confidence="certain"
            )

    def test_verify_detects_input_drift(self):
        self.ledger.append(phase="00", tool="test", observation="x", inputs=[self.input])
        self.input.write_bytes(b"tampered")
        report = verify_ledger(self.ledger)
        self.assertFalse(report["ok"])
        self.assertTrue(any("hash drift" in p for p in report["problems"]))

    def test_verify_detects_sequence_gap(self):
        self.ledger.append(phase="00", tool="test", observation="a")
        path = self.ledger.path
        lines = path.read_text(encoding="utf-8").splitlines()
        record = json.loads(lines[0])
        record["seq"] = 5
        path.write_text(json.dumps(record) + "\n", encoding="utf-8")
        report = verify_ledger(self.ledger)
        self.assertFalse(report["ok"])
        self.assertTrue(any("seq gap" in p for p in report["problems"]))

    def test_verify_strict_outputs_requires_files(self):
        self.ledger.append(phase="00", tool="test", observation="o", outputs=[self.output])
        self.output.unlink()
        self.assertTrue(verify_ledger(self.ledger)["ok"])
        self.assertFalse(verify_ledger(self.ledger, strict_outputs=True)["ok"])

    def test_repository_ledger_is_intact(self):
        path = REPO_ROOT / "reports" / "analysis-log.jsonl"
        if not path.is_file():
            self.skipTest("ledger not created yet")
        report = verify_ledger(Ledger(path, base=REPO_ROOT))
        self.assertTrue(report["ok"], report["problems"])
        self.assertGreaterEqual(report["entries"], 2)


# ---------------------------------------------------------------------------
# Tool CLIs behave sanely on a pristine and on a broken image
# ---------------------------------------------------------------------------
class ToolCliTests(unittest.TestCase):
    def setUp(self):
        import tempfile

        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self._old_cwd = Path.cwd()
        os.chdir(self.root)
        self.addCleanup(os.chdir, self._old_cwd)

    def test_verify_image_fails_without_artifact(self):
        code = verify_image.main(["--root", str(self.root), "--no-ledger", "--quiet"])
        self.assertEqual(code, 2)

    def test_verify_image_fails_on_truncated_copy(self):
        fake = self.root / "bin" / evidence_mod.ARTIFACT_NAME
        fake.parent.mkdir(parents=True)
        fake.write_bytes(b"\x00" * 1024)
        code = verify_image.main(
            ["--image", str(fake), "--root", str(self.root), "--no-ledger", "--quiet"]
        )
        self.assertEqual(code, 1)
        data = json.loads((self.root / "reports" / "baseline.json").read_text())
        self.assertFalse(data["integrity_ok"])

    def test_init_case_is_idempotent(self):
        import init_case

        first = init_case.init_case(self.root)
        second = init_case.init_case(self.root)
        self.assertGreater(len(first), 0)
        self.assertEqual(second, [])

    def test_repository_verify_evidence_passes(self):
        if not ARTIFACT.is_file() and not FALLBACK_ARTIFACT.is_file():
            self.skipTest("no artifact present")
        result = subprocess.run(
            [sys.executable, str(TOOLS_DIR / "verify_evidence.py"), "--root", str(REPO_ROOT),
             "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        verdict = json.loads(result.stdout)
        self.assertTrue(verdict["ok"])


if __name__ == "__main__":  # pragma: no cover
    unittest.main(verbosity=2)
