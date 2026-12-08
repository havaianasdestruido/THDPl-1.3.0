"""PHASE 00 tests: artifact identity, evidence policy and reproducible reports.

Run with the standard library only (no third-party test runner required)::

    python3 -m unittest discover -s tests -v

The suite deliberately has two layers:

* pure unit tests over hashing/formatting/layout helpers, and
* integration checks that the real artifact on disk still matches the committed
  baseline record and the generated reports -- these are the automated form of
  the PHASE 00 exit criteria.
"""

from __future__ import annotations

import json
import os
import random
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "tools"))

from thdpl import artifact as art  # noqa: E402
from thdpl import provenance as prov  # noqa: E402
from thdpl.layout import CASE_DIRECTORIES, create_case_directories, default_layout  # noqa: E402

ARTIFACT = REPO_ROOT / "bin" / "TroyHDPlatinum_v1_3_0.bin"
BASELINE = REPO_ROOT / "tools" / "baseline.py"

# Known-answer vectors for the string "abc".
ABC = {
    "sha256": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    "md5": "900150983cd24fb0d6963f7d28e17f72",
    "sha1": "a9993e364706816aba3e25717850c26c9cd0d89d",
}


class TempDirTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()


# --------------------------------------------------------------------------- #
# Hashing
# --------------------------------------------------------------------------- #


class HashTests(TempDirTestCase):
    def test_known_vectors(self) -> None:
        self.assertEqual(art.digest_bytes(b"abc"), ABC)

    def test_streaming_file_digest_matches_in_memory(self) -> None:
        payload = random.Random(1337).randbytes(2 * art.CHUNK_SIZE + 12345)
        path = self.tmp / "blob.bin"
        path.write_bytes(payload)
        self.assertEqual(art.digests(path), art.digest_bytes(payload))

    def test_digest_algorithms_are_all_reported(self) -> None:
        path = self.tmp / "small.bin"
        path.write_bytes(b"abc")
        self.assertEqual(set(art.digests(path)), {"sha256", "md5", "sha1"})


# --------------------------------------------------------------------------- #
# Input resolution: no silent fallback
# --------------------------------------------------------------------------- #


class ResolutionTests(TempDirTestCase):
    def test_missing_input_raises_with_path(self) -> None:
        missing = self.tmp / "nope.bin"
        with self.assertRaises(art.ArtifactError) as ctx:
            art.resolve_input(missing)
        self.assertIn("nope.bin", str(ctx.exception))
        self.assertIn("not found", str(ctx.exception).lower())

    def test_explicit_path_is_used(self) -> None:
        path = self.tmp / "image.bin"
        path.write_bytes(b"x")
        self.assertEqual(art.resolve_input(path), path)

    def test_environment_variable_is_honoured(self) -> None:
        path = self.tmp / "env.bin"
        path.write_bytes(b"y")
        previous = os.environ.get(art.ENV_INPUT)
        os.environ[art.ENV_INPUT] = str(path)
        try:
            self.assertEqual(art.resolve_input(), path)
        finally:
            if previous is None:
                os.environ.pop(art.ENV_INPUT, None)
            else:
                os.environ[art.ENV_INPUT] = previous

    def test_default_path_is_repository_relative(self) -> None:
        self.assertEqual(art.DEFAULT_INPUT, Path("bin/TroyHDPlatinum_v1_3_0.bin"))
        self.assertEqual(art.REPO_ROOT, REPO_ROOT)


# --------------------------------------------------------------------------- #
# Byte sampling, hexdump and stat records
# --------------------------------------------------------------------------- #


class SamplingTests(TempDirTestCase):
    def test_sample_bytes_returns_window(self) -> None:
        path = self.tmp / "data.bin"
        path.write_bytes(bytes(range(16)))
        self.assertEqual(art.sample_bytes(path, 4, 3), b"\x04\x05\x06")

    def test_sample_bytes_out_of_range_raises(self) -> None:
        path = self.tmp / "data.bin"
        path.write_bytes(b"1234")
        with self.assertRaises(art.ArtifactError):
            art.sample_bytes(path, 2, 3)

    def test_hexdump_full_row_is_exact(self) -> None:
        rendered = art.hexdump(bytes(range(16)), base=0)
        self.assertEqual(
            rendered,
            "00000000 00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f  >................<",
        )

    def test_hexdump_partial_row_keeps_ascii_column_aligned(self) -> None:
        full = art.hexdump(bytes(range(16)), base=0)
        partial = art.hexdump(b"\x00\x01ABC\x7f", base=0x10)
        self.assertTrue(partial.startswith("00000010 00 01 41 42 43 7f"))
        self.assertTrue(partial.endswith(">..ABC.<"))
        self.assertEqual(full.index(">"), partial.index(">"))

    def test_stat_record_reports_hex_size_and_mode(self) -> None:
        path = self.tmp / "f.bin"
        path.write_bytes(b"\x00" * 4096 + b"abc")
        record = art.StatRecord.of(path)
        self.assertEqual(record.size, 4099)
        self.assertEqual(record.size_hex, "0x1003")
        self.assertEqual(len(record.mode), 4)
        self.assertFalse(record.readonly)

    def test_make_readonly_is_detected(self) -> None:
        path = self.tmp / "f.bin"
        path.write_bytes(b"immutable")
        art.make_readonly(path)
        try:
            self.assertTrue(art.is_readonly(path))
            record = art.StatRecord.of(path)
            self.assertEqual(record.mode, "0444")
            self.assertTrue(record.readonly)
        finally:
            os.chmod(path, 0o644)


# --------------------------------------------------------------------------- #
# Expectations
# --------------------------------------------------------------------------- #


class ExpectationTests(unittest.TestCase):
    def test_committed_expectations_are_valid(self) -> None:
        record = art.load_expectations()
        self.assertEqual(len(str(record["sha256"])), 64)
        self.assertEqual(len(str(record["md5"])), 32)
        self.assertEqual(len(str(record["sha1"])), 40)
        self.assertEqual(record["size_hex"], f"0x{int(record['size_bytes']):X}")

    def test_missing_expectations_raise(self) -> None:
        with self.assertRaises(art.ArtifactError):
            art.load_expectations(REPO_ROOT / "evidence" / "does-not-exist.json")

    def test_compare_reports_size_and_digest_mismatches(self) -> None:
        expected = art.load_expectations()
        actual = {
            "size_bytes": int(expected["size_bytes"]) + 1,
            "size_hex": "0x0",
            "digests": {"sha256": "0" * 64, "md5": expected["md5"], "sha1": expected["sha1"]},
        }
        problems = art.compare_with_expectations(actual, expected)
        self.assertEqual(len(problems), 2)
        self.assertTrue(any("size mismatch" in p for p in problems))
        self.assertTrue(any("sha256 mismatch" in p for p in problems))


# --------------------------------------------------------------------------- #
# hashes.txt rendering / parsing (GNU interop)
# --------------------------------------------------------------------------- #


class HashFileTests(TempDirTestCase):
    # render_hashes groups records per algorithm, so the expected round-trip
    # order is: every sha256 record, then md5, then sha1.
    RECORDS = [
        ("sha256", "d" * 64, "evidence/image.bin"),
        ("sha256", "a" * 64, "bin/image.bin"),
        ("md5", "b" * 32, "bin/image.bin"),
        ("sha1", "c" * 40, "bin/image.bin"),
    ]

    def test_roundtrip_preserves_records_and_groups_by_algorithm(self) -> None:
        text = prov.render_hashes(self.RECORDS, ["unit test"])
        parsed = prov.parse_hashes(text)
        self.assertEqual(sorted(parsed), sorted(self.RECORDS))
        self.assertEqual([algorithm for algorithm, _, _ in parsed], ["sha256", "sha256", "md5", "sha1"])
        self.assertEqual(parsed, [(algorithm, digest, path) for algorithm, digest, path in self.RECORDS])

    def test_sha256_block_is_coreutils_compatible(self) -> None:
        payload = self.tmp / "payload.bin"
        payload.write_bytes(b"unit-test-payload")
        digest = art.digests(payload)["sha256"]
        text = prov.render_hashes([("sha256", digest, "payload.bin")], ["interop"])
        hashes_file = self.tmp / "hashes.txt"
        hashes_file.write_text(text, encoding="utf-8")
        block = [line for line in text.splitlines() if not line.startswith("#") and line.strip()]
        check_file = self.tmp / "check.txt"
        check_file.write_text("\n".join(block) + "\n", encoding="utf-8")
        completed = subprocess.run(
            ["sha256sum", "-c", str(check_file)],
            cwd=self.tmp,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)

    def test_parse_rejects_digest_without_header(self) -> None:
        with self.assertRaises(ValueError):
            prov.parse_hashes("a" * 64 + "  bin/x.bin\n")

    def test_parse_rejects_wrong_digest_length(self) -> None:
        with self.assertRaises(ValueError):
            prov.parse_hashes("# --- sha256 ---\n" + "a" * 32 + "  bin/x.bin\n")


# --------------------------------------------------------------------------- #
# Case layout
# --------------------------------------------------------------------------- #


class LayoutTests(TempDirTestCase):
    def test_all_case_directories_are_created(self) -> None:
        layout = default_layout(self.tmp)
        created = create_case_directories(layout)
        self.assertEqual(len(created), len(CASE_DIRECTORIES))
        for relative in CASE_DIRECTORIES:
            self.assertTrue(layout.path(relative).is_dir(), relative)

    def test_second_call_is_idempotent(self) -> None:
        layout = default_layout(self.tmp)
        create_case_directories(layout)
        self.assertEqual(create_case_directories(layout), [])

    def test_untracked_directories_have_no_gitkeep(self) -> None:
        layout = default_layout(self.tmp)
        create_case_directories(layout)
        self.assertFalse((layout.path("work") / ".gitkeep").exists())
        self.assertFalse((layout.path("evidence") / ".gitkeep").exists())
        self.assertTrue((layout.path("decoded") / ".gitkeep").exists())


# --------------------------------------------------------------------------- #
# Provenance record and analysis log
# --------------------------------------------------------------------------- #


class ProvenanceTests(TempDirTestCase):
    def _record(self):
        expectations = art.load_expectations()
        path = self.tmp / "img.bin"
        path.write_bytes(b"payload")
        stat = art.StatRecord.of(path)
        return prov.build_provenance(
            command="unit test",
            tool_version="test",
            input_stat=stat,
            input_digests=art.digests(path),
            expectations=expectations,
            evidence_stat=None,
            evidence_digests=None,
            generated_by="tests/test_phase00.py",
        )

    def test_record_has_required_sections(self) -> None:
        record = self._record()
        for key in ("schema", "artifact", "expected", "environment", "repository", "storage_policy"):
            self.assertIn(key, record)
        self.assertFalse(record["artifact"]["expectations_match"])
        self.assertIsNone(record["evidence_copy"])

    def test_log_is_append_only_and_deduplicated(self) -> None:
        log = self.tmp / "log.jsonl"
        entry = prov.log_entry(
            phase="00",
            action="unit-test",
            command="python3 tools/baseline.py init",
            input_record={"path": "bin/x.bin", "sha256": "a" * 64, "size": 1},
            outputs=[{"path": "reports/x", "sha256": "b" * 64, "size": 2}],
        )
        self.assertTrue(prov.append_log(log, entry))
        self.assertFalse(prov.append_log(log, entry))
        self.assertEqual(len(log.read_text(encoding="utf-8").strip().splitlines()), 1)

        changed = dict(entry, action="different-action")
        self.assertTrue(prov.append_log(log, changed))
        self.assertEqual(len(log.read_text(encoding="utf-8").strip().splitlines()), 2)


# --------------------------------------------------------------------------- #
# Integration: the real artifact and the generated reports
# --------------------------------------------------------------------------- #


@unittest.skipUnless(ARTIFACT.is_file(), "supplied firmware image is not present")
class BaselineIntegrationTests(unittest.TestCase):
    def test_artifact_matches_committed_baseline(self) -> None:
        """PHASE 00 exit criterion: byte count and SHA-256 match the record."""
        expectations = art.load_expectations()
        stat = art.StatRecord.of(ARTIFACT)
        digests = art.digests(ARTIFACT)
        self.assertEqual(stat.size, int(expectations["size_bytes"]))
        self.assertEqual(digests["sha256"], expectations["sha256"])
        self.assertEqual(digests["md5"], expectations["md5"])
        self.assertEqual(digests["sha1"], expectations["sha1"])

    def test_hashes_report_matches_artifact(self) -> None:
        hashes_file = REPO_ROOT / "reports" / "hashes.txt"
        self.assertTrue(hashes_file.is_file(), "run: python3 tools/baseline.py init")
        digests = art.digests(ARTIFACT)
        parsed = {
            (algorithm, path): digest
            for algorithm, digest, path in prov.parse_hashes(hashes_file.read_text(encoding="utf-8"))
        }
        key = ("sha256", "bin/TroyHDPlatinum_v1_3_0.bin")
        self.assertEqual(parsed[key], digests["sha256"])

    def test_provenance_report_traces_to_artifact(self) -> None:
        record = json.loads((REPO_ROOT / "reports" / "provenance.json").read_text(encoding="utf-8"))
        self.assertEqual(record["artifact"]["digests"]["sha256"], art.digests(ARTIFACT)["sha256"])
        self.assertTrue(record["artifact"]["expectations_match"])
        self.assertEqual(record["artifact"]["boundary_samples"]["first"]["offset"], 0)

    def test_reports_contain_no_machine_specific_paths(self) -> None:
        """PLAN.md: reports must not depend on a machine-specific absolute path."""
        for name in ("hashes.txt", "provenance.json", "baseline.md", "tooling.md"):
            text = (REPO_ROOT / "reports" / name).read_text(encoding="utf-8")
            self.assertNotIn(str(REPO_ROOT), text, f"absolute repo path leaked into {name}")
            self.assertNotIn("/home/", text, f"host path leaked into {name}")

    def test_analysis_log_traces_every_output_to_the_input(self) -> None:
        """PHASE 00 exit criterion: every generated file traces to the input hash."""
        log = REPO_ROOT / "reports" / "analysis-log.jsonl"
        self.assertTrue(log.is_file(), "run: python3 tools/baseline.py init")
        entries = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines() if line.strip()]
        baselines = [entry for entry in entries if entry["action"] == "evidence-baseline"]
        self.assertTrue(baselines, "no evidence-baseline entry recorded")
        latest = baselines[-1]
        self.assertEqual(latest["status"], "ok")
        self.assertEqual(latest["input"]["sha256"], art.digests(ARTIFACT)["sha256"])
        self.assertTrue(latest["outputs"])
        for output in latest["outputs"]:
            path = REPO_ROOT / output["path"]
            self.assertTrue(path.is_file(), output["path"])
            self.assertEqual(art.digests(path)["sha256"], output["sha256"], output["path"])
            self.assertEqual(path.stat().st_size, output["size"], output["path"])

    def test_cli_verify_passes(self) -> None:
        completed = subprocess.run(
            [sys.executable, str(BASELINE), "verify", "--json"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        payload = json.loads(completed.stdout)
        self.assertEqual(payload["status"], "ok")
        self.assertEqual(payload["failed"], 0)
        self.assertEqual(payload["artifact"]["sha256"], art.digests(ARTIFACT)["sha256"])

    def test_cli_verify_fails_loudly_for_missing_image(self) -> None:
        completed = subprocess.run(
            [sys.executable, str(BASELINE), "verify", "--input", "bin/does-not-exist.bin"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(completed.returncode, 2)
        self.assertIn("not found", completed.stdout.lower())


if __name__ == "__main__":
    unittest.main(verbosity=2)
