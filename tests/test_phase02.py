"""PHASE 02 tests: platform / architecture identification.

Run with the standard library only (no third-party runner needed)::

    python3 -m unittest discover -s tests -v

Three layers, matching the PHASE 02 exit criteria:

* **pure unit tests** over the statistics helpers (entropy, chi-square, the
  ARM ``0xEx`` 4th-byte heuristic, the Thumb branch heuristic) using synthetic
  buffers;
* **artifact tests** that re-derive the in-image anchors (``SPHE15`` marker,
  ``demo_1500`` strings, the three descriptor records and their ``field18``
  values, the platform-header dwords) and assert the candidate table stays
  internally consistent and uses only the documented confidence vocabulary;
* **integration tests** that the CLI reproduces the report and that
  ``tools/identify_platform verify`` passes.

The suite encodes the central PHASE 02 discipline: the SoC is identified from
multiple anchors, but the ISA/OS are *candidates* with confidence levels because
the payloads are encrypted (no code is visible yet).
"""

from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "tools"))

from thdpl import platform as P  # noqa: E402

ARTIFACT = REPO_ROOT / "bin" / "TroyHDPlatinum_v1_3_0.bin"
IDENTIFIER = REPO_ROOT / "tools" / "identify_platform"
REPORTS = REPO_ROOT / "reports"

EXPECTED = {
    "size": 13352976,
    "sha256": "802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258",
    "descriptor_offsets": [0x10000, 0x26400, 0x80000],
    "payload_offsets": [0x10400, 0x26800, 0x81000],
    "field18": [0x8FF00000, 0x81600000, 0x80010000],
    "marker_offset": 0xCBA000,
    "platform_header_base": 0xCBA000,
    "region_length_field": 0x00C3A000,
}


def _artifact_bytes() -> bytes:
    return ARTIFACT.read_bytes()


# --------------------------------------------------------------------------- #
# Pure helpers
# --------------------------------------------------------------------------- #


class HelperTests(unittest.TestCase):
    def test_entropy_extremes(self) -> None:
        self.assertEqual(P.entropy(b""), 0.0)
        self.assertEqual(P.entropy(b"\x00" * 64), 0.0)
        self.assertAlmostEqual(P.entropy(bytes(range(256))), 8.0, places=6)

    def test_entropy_realistic(self) -> None:
        # A uniform 4096-byte stream should be very close to 8.0 b/byte.
        stream = bytes((i * 31 + 7) % 256 for i in range(4096))
        self.assertGreater(P.entropy(stream), 7.9)

    def test_chi_square_uniform(self) -> None:
        # Perfectly uniform 256-byte input -> chi-square ~ 0.
        self.assertLess(P.chi_square_uniform(bytes(range(256))), 1e-6)
        # A constant stream yields a huge chi-square (very non-uniform).
        self.assertGreater(P.chi_square_uniform(b"\x00" * 256), 1e3)

    def test_arm_e_prefix_random_baseline(self) -> None:
        # 4096 random-ish bytes should give an ARM 0xEx share near 6.25%.
        import os

        buf = os.urandom(4096)
        share = P.arm_e_prefix_share(buf)
        self.assertGreater(share, 0.04)
        self.assertLess(share, 0.085)

    def test_arm_e_prefix_detects_arm_code(self) -> None:
        # Little-endian ARM "MOV R0, R0" is 0xE1A00000 -> last byte 0x00, top
        # nibble 0x0, so NOT 0xE. Instead craft a clear run of 0xE? bytes in the
        # 4th position: 0x?? 0x?? 0x?? 0xE1 repeated -> 100% 0xE share.
        instr = bytes([0x00, 0x00, 0x00, 0xE1]) * 256  # 256 ARM-sized words
        self.assertAlmostEqual(P.arm_e_prefix_share(instr), 1.0, places=5)

    def test_thumb_branch_share_baseline(self) -> None:
        import os

        buf = os.urandom(2048)
        share = P.thumb_branch_share(buf)
        self.assertGreater(share, 0.04)
        self.assertLess(share, 0.085)

    def test_find_marker_and_offsets(self) -> None:
        buf = b"abc" + P.SPHE_MARKER + b"x" * 10 + P.ACCOUNT_TOKEN + b"yz"
        self.assertEqual(P.find_marker(buf, P.SPHE_MARKER), 3)
        self.assertEqual(P.find_marker(buf, b"nope"), -1)
        self.assertEqual(P.all_offsets(buf, P.ACCOUNT_TOKEN), [len(b"abc") + len(P.SPHE_MARKER) + 10])


# --------------------------------------------------------------------------- #
# Artifact-backed tests
# --------------------------------------------------------------------------- #


@unittest.skipUnless(ARTIFACT.is_file(), f"artifact missing: {ARTIFACT}")
class ArtifactTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.data = _artifact_bytes()
        cls.ev = P.extract_evidence(cls.data, sha256=EXPECTED["sha256"])
        cls.ident = P.identify(cls.data, sha256=EXPECTED["sha256"])

    def test_artifact_identity(self) -> None:
        self.assertEqual(len(self.data), EXPECTED["size"])

    def test_marker_anchor(self) -> None:
        self.assertEqual(self.ev.marker_offset, EXPECTED["marker_offset"])
        self.assertGreaterEqual(len(self.ev.account_token_offsets), 1)
        self.assertIn(0x7F04C, self.ev.account_token_offsets)
        self.assertIn(0xCBA130, self.ev.account_token_offsets)
        self.assertGreaterEqual(len(self.ev.account_identity_offsets), 1)
        self.assertGreaterEqual(len(self.ev.upgrade_url_offsets), 1)

    def test_descriptor_records_and_field18(self) -> None:
        self.assertEqual(len(self.ev.descriptors), 3)
        bases = [d.base for d in self.ev.descriptors]
        self.assertEqual(bases, EXPECTED["descriptor_offsets"])
        f18 = [d.field18 for d in self.ev.descriptors]
        self.assertEqual(f18, EXPECTED["field18"])
        # Every candidate load base must live in the 0x8xxxxxxx DRAM-like band.
        for value in f18:
            self.assertTrue(0x80000000 <= value <= 0x8FFFFFFF, f"0x{value:08X}")
        # record 2 is the main 1.5 MB payload; its field18 is the leading candidate.
        main = [d for d in self.ev.descriptors if d.base == 0x80000][0]
        self.assertEqual(main.field18, 0x80010000)

    def test_platform_header_region_length_field(self) -> None:
        dwords = self.ev.platform_header_dwords
        # +0x0C dword is the region-length field (PHASE 01).
        self.assertEqual(dwords[0x0C // 4], EXPECTED["region_length_field"])

    def test_payloads_are_uniform_random(self) -> None:
        # The core PHASE 02 finding: no readable code in the candidate regions.
        # Entropy of the largest payload must be ~8.0 and the ARM 0xEx share
        # ~6.25% (random baseline), i.e. NOT code.
        big = [row for row in self.ev.payload_entropy if row[1] - row[0] > 1_000_000]
        self.assertTrue(big, "expected a multi-MB payload row")
        start, end, ent, _ = big[0]
        self.assertAlmostEqual(ent, 8.0, places=2)
        arm = [
            sh for (as_, ae, sh) in self.ev.payload_arm_e_share if as_ == start and ae == end
        ]
        self.assertEqual(len(arm), 1)
        self.assertAlmostEqual(arm[0], 0.0625, places=2)
        # And the tool must report that code is NOT visible.
        self.assertFalse(self.ident.code_visible)

    def test_endianness_is_confirmed_little(self) -> None:
        endian = [c for c in self.ident.candidates if c.attribute == "Endianness (data/code)"]
        self.assertEqual(len(endian), 1)
        self.assertEqual(endian[0].confidence, "confirmed")
        self.assertEqual(endian[0].value, "Little-endian")

    def test_candidate_table_discipline(self) -> None:
        # Every candidate uses a valid confidence level and carries evidence.
        self.assertGreaterEqual(len(self.ident.candidates), 12)
        for c in self.ident.candidates:
            self.assertIn(c.confidence, P.CONFIDENCE_LEVELS)
            self.assertTrue(c.evidence.strip())
        # The ISA must NOT be asserted as 'confirmed' (payloads still encrypted).
        isa = [c for c in self.ident.candidates if c.attribute.startswith("CPU ISA")]
        self.assertTrue(isa)
        for c in isa:
            self.assertNotEqual(c.confidence, "confirmed")
        # SoC is identified from multiple anchors, not just SPHE15.
        soc = [c for c in self.ident.candidates if c.attribute == "SoC family"][0]
        self.assertEqual(soc.value, "Sunplus SPHE1500 (SPHE15xx family)")
        self.assertEqual(soc.confidence, "probable")

    def test_invariants_all_pass(self) -> None:
        checks = P.invariant_checks(self.ident)
        failed = [c for c in checks if not c["verified"]]
        self.assertEqual(failed, [], msg=f"failed PHASE 02 invariants: {failed}")


# --------------------------------------------------------------------------- #
# Integration: CLI reproducibility and verify
# --------------------------------------------------------------------------- #


@unittest.skipUnless(ARTIFACT.is_file(), f"artifact missing: {ARTIFACT}")
class CliTests(unittest.TestCase):
    def _run(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(IDENTIFIER), *args],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            timeout=180,
        )

    def test_verify_passes(self) -> None:
        proc = self._run("verify")
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        self.assertIn("8/8 checks passed", proc.stdout)

    def test_evidence_command(self) -> None:
        proc = self._run("evidence", "--json")
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["marker_offset"], EXPECTED["marker_offset"])
        self.assertEqual(payload["descriptors"][0]["field18"], 0x8FF00000)

    def test_report_regenerates(self) -> None:
        report = REPORTS / "platform-identification.md"
        if report.exists():
            before = report.read_bytes()
        else:
            before = b""
        proc = self._run("report")
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        self.assertTrue(report.is_file())
        after = report.read_bytes()
        self.assertEqual(before, after, "report must be byte-for-byte reproducible")


if __name__ == "__main__":
    unittest.main(verbosity=2)
