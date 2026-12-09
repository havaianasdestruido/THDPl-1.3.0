"""PHASE 02 tests: platform/ISA identification, encoding-layer evidence, reports.

Run with the standard library only (no third-party runner needed)::

    python3 -m unittest discover -s tests -v

The suite mirrors the PHASE 01 layering:

* **pure unit tests** over the platform helpers (block census, instruction-field
  histograms, decoder probes, XOR control, load-window geometry) using
  synthetic buffers;
* **artifact tests** that re-derive the PHASE 02 claims from
  ``bin/TroyHDPlatinum_v1_3_0.bin`` -- the repeated-block census, the
  instruction-distribution negatives, the LMA/unpacked-size reading, the
  plaintext cross-references and the string census -- so a re-baselined image
  cannot silently change the conclusions;
* **integration tests** that the committed ``reports/`` products regenerate
  byte-for-byte and still trace to the artifact digest.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "tools"))

from thdpl import platform as P  # noqa: E402

ARTIFACT = REPO_ROOT / "bin" / "TroyHDPlatinum_v1_3_0.bin"
SCANNER = REPO_ROOT / "tools" / "identify_platform"
REPORTS = REPO_ROOT / "reports"

#: Canonical facts PHASE 02 establishes, asserted so drift fails loudly.
EXPECTED = {
    "size": 13352976,
    "sha256": "802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258",
    "pattern_a": "556db9bb92d37f2d9464a989b6ac7902",
    "pattern_a_count": 1064,
    "pattern_b": "15cd6fdefe60ce92c0a58c2efabc9b3e",
    "pattern_b_count": 37,
    "load_addresses": [0x8FF00000, 0x81600000, 0x80010000],
    "ratios": [1.0, 2.249, 2.619],
    "build_stamp_hex": "e907031811072f3223106200",
    "build_stamp_iso": "2025-03-24 17:07:47",
}

_ANALYSIS: P.PlatformAnalysis | None = None
_DATA: bytes | None = None


def _analysis() -> P.PlatformAnalysis:
    """One shared analysis instance (the full scan takes a few seconds)."""
    global _ANALYSIS, _DATA
    if _ANALYSIS is None:
        _DATA = ARTIFACT.read_bytes()
        _ANALYSIS = P.PlatformAnalysis(
            data=_DATA, path="bin/TroyHDPlatinum_v1_3_0.bin", sha256=EXPECTED["sha256"]
        ).analyze()
    return _ANALYSIS


def _data() -> bytes:
    _analysis()
    assert _DATA is not None
    return _DATA


class _ArtifactBacked(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not ARTIFACT.is_file():
            raise unittest.SkipTest(f"artifact missing: {ARTIFACT}")
        cls.analysis = _analysis()
        cls.data = _data()


# --------------------------------------------------------------------------- #
# Pure helpers
# --------------------------------------------------------------------------- #


class HelperTests(unittest.TestCase):
    def test_repeated_block_index_finds_only_repeats(self) -> None:
        block = bytes(range(16))
        data = block + b"\x01" * 16 + block + b"\x00" * 16 + block
        index = P.repeated_block_index(data)
        self.assertEqual(index, {block: [0, 32, 64]})

    def test_repeated_block_index_skips_erased_blocks(self) -> None:
        data = b"\x00" * 32 + b"\xff" * 32 + b"\xaa" * 16 + b"\xaa" * 16
        index = P.repeated_block_index(data)
        self.assertEqual(index, {b"\xaa" * 16: [64, 80]})

    def test_block_runs_collapse_contiguous_offsets(self) -> None:
        self.assertEqual(P.block_runs([0, 16, 32, 96, 112]), [(0, 3), (96, 2)])
        self.assertEqual(P.block_runs([]), [])

    def test_gap_histogram_counts_strides(self) -> None:
        self.assertEqual(P.gap_histogram([0, 0x30, 0x60, 0xA0]), {0x30: 2, 0x40: 1})

    def test_xor_repeating_is_phased_by_absolute_offset(self) -> None:
        key = b"\x01\x02"
        # At an even base the pattern aligns with the key start.
        self.assertEqual(P.xor_repeating(key * 2, key, base=0), b"\x00" * 4)
        # At an odd base the phase flips.
        self.assertEqual(P.xor_repeating(key, key, base=1), b"\x03\x03")

    def test_arm_profile_flags_synthetic_code(self) -> None:
        # Synthetic "ARM code": every word has the 0xE condition field.
        code_le = b"\x00\x00\x00\xE0" * 256  # MSB in byte 3 (little-endian layout)
        profile = P.arm_condition_profile(code_le, "le")
        self.assertAlmostEqual(profile["e_fraction"], 1.0)
        self.assertFalse(profile["uniform_consistent"])
        # The big-endian mirror image is caught by the "be" variant.
        code_be = b"\xE0\x00\x00\x00" * 256
        self.assertAlmostEqual(P.arm_condition_profile(code_be, "be")["e_fraction"], 1.0)
        self.assertFalse(P.arm_condition_profile(code_be, "be")["uniform_consistent"])

    def test_mips_profile_flags_synthetic_code(self) -> None:
        # Synthetic "MIPS code": every word is opcode 0x23 (lw).
        code_le = b"\x00\x00\x00\x8C" * 256  # word 0x8C000000 -> opcode 0x23
        profile = P.mips_opcode_profile(code_le, "le")
        self.assertFalse(profile["uniform_consistent"])
        code_be = b"\x8C\x00\x00\x00" * 256
        self.assertFalse(P.mips_opcode_profile(code_be, "be")["uniform_consistent"])

    def test_uniform_profiles_on_random_bytes(self) -> None:
        import random

        rng = random.Random(0x02)
        noise = bytes(rng.getrandbits(8) for _ in range(65536))
        for variant in ("le", "be", "sw16"):
            self.assertTrue(P.arm_condition_profile(noise, variant)["uniform_consistent"])
            self.assertTrue(P.mips_opcode_profile(noise, variant)["uniform_consistent"])

    def test_probe_decoders_rejects_random_bytes(self) -> None:
        import random

        rng = random.Random(0x03)
        noise = bytes(rng.getrandbits(8) for _ in range(4096))
        results = P.probe_decoders(noise)
        self.assertEqual(set(results), {"lzma-alone", "xz", "zlib", "gzip", "raw-deflate", "bzip2"})
        self.assertTrue(all(value.startswith(("rejected", "no complete")) for value in results.values()))

    def test_probe_decoders_accepts_real_zlib(self) -> None:
        import zlib

        packed = zlib.compress(b"phase02" * 100)
        results = P.probe_decoders(packed)
        self.assertEqual(results["zlib"], "unexpectedly produced output")

    def test_magic_census_hits_and_misses(self) -> None:
        self.assertTrue(P.magic_census(b"\x1f\x8b\x08rest")["gzip"])
        self.assertFalse(P.magic_census(b"\x1f\x8b\x08rest")["lzma-alone"])
        self.assertTrue(P.magic_census(b"\x78\x9crest")["zlib-78xx"])

    def test_parse_build_stamp_reads_u16_year(self) -> None:
        stamp = bytes.fromhex(EXPECTED["build_stamp_hex"])
        parsed = P.parse_build_stamp(stamp)
        self.assertEqual(parsed["iso_reading"], EXPECTED["build_stamp_iso"])
        self.assertEqual(parsed["year_le_u16"], 2025)

    def test_windows_overlap(self) -> None:
        self.assertEqual(P.windows_overlap([(0, 10), (10, 20), (20, 30)]), [])
        self.assertEqual(P.windows_overlap([(0, 15), (10, 20)]), [(0, 1)])

    def test_ascii_strings_min_run(self) -> None:
        data = b"\x00\x01hello world\x00abc\x00"
        self.assertEqual(P.ascii_strings(data), [(2, "hello world")])


# --------------------------------------------------------------------------- #
# Artifact: the encoding-layer census
# --------------------------------------------------------------------------- #


class BlockPatternTests(_ArtifactBacked):
    def test_pattern_a_census_matches_reconnaissance(self) -> None:
        pattern = next(p for p in self.analysis.block_patterns if p["name"] == "PATTERN_A")
        self.assertEqual(pattern["block_hex"], EXPECTED["pattern_a"])
        self.assertEqual(pattern["occurrences"], EXPECTED["pattern_a_count"])
        self.assertTrue(pattern["all_16_aligned"])
        long_runs = sorted(run["blocks"] for run in pattern["runs"] if run["blocks"] >= 100)
        self.assertEqual(long_runs, [105, 122, 155, 571])

    def test_pattern_b_is_a_48_byte_record_table(self) -> None:
        pattern = next(p for p in self.analysis.block_patterns if p["name"] == "PATTERN_B")
        self.assertEqual(pattern["occurrences"], EXPECTED["pattern_b_count"])
        self.assertTrue(pattern["all_16_aligned"])
        self.assertEqual(pattern["gap_histogram"].get("0x0000030"), 32)
        # Confined to head-block-2.
        self.assertGreaterEqual(int(pattern["first_offset"], 16), 0x1000)
        self.assertLess(int(pattern["last_offset"], 16), 0x5CD0)

    def test_block_structure_split_between_payloads(self) -> None:
        stats = {s["region"]: s for s in self.analysis.region_block_stats}
        p1 = next(b for b in stats["payload-1"]["repeated_blocks"]
                  if b["block_hex"] == EXPECTED["pattern_a"])
        self.assertGreaterEqual(p1["count"], 20)
        for quiet in ("payload-2", "payload-3", "bulk-tail"):
            blocks = stats[quiet]["repeated_blocks"]
            self.assertTrue(
                not blocks or max(b["count"] for b in blocks) <= 2,
                f"{quiet} unexpectedly carries repeated blocks: {blocks}",
            )

    def test_xor_experiment_is_trivial_outside_the_runs(self) -> None:
        for probe in self.analysis.xor_probes:
            self.assertFalse(probe["decoded_anything"], probe["region"])
            # The control: non-run entropy must not drop.
            self.assertLess(
                abs(probe["non_run_entropy_before"] - probe["non_run_entropy_after"]), 0.1
            )


class IsaProfileTests(_ArtifactBacked):
    def test_payloads_are_uniform_in_every_variant(self) -> None:
        profiles = [
            p for p in self.analysis.isa_profiles
            if p["region"] in ("payload-1", "payload-2", "payload-3", "bulk-tail")
        ]
        self.assertEqual(len(profiles), 12)  # 4 regions x 3 byte-order variants
        for profile in profiles:
            self.assertTrue(profile["arm32"]["uniform_consistent"], profile)
            self.assertTrue(profile["mips32"]["uniform_consistent"], profile)
            self.assertFalse(profile["raw_code_consistent"], profile)

    def test_config_area_is_structured_under_the_same_test(self) -> None:
        profile = next(
            p for p in self.analysis.isa_profiles
            if p["region"] == "config-area" and p["variant"] == "le"
        )
        self.assertTrue(profile["raw_code_consistent"])
        self.assertGreater(profile["arm32"]["chi2_15dof"], 1000)

    def test_profiles_cover_three_byte_orders(self) -> None:
        variants = {p["variant"] for p in self.analysis.isa_profiles}
        self.assertEqual(variants, {"le", "be", "sw16"})


class DecoderProbeTests(_ArtifactBacked):
    def test_every_probe_failed(self) -> None:
        self.assertEqual(len(self.analysis.decoder_probes), 6)
        for probe in self.analysis.decoder_probes:
            self.assertFalse(probe["any_success"], probe["region"])
            self.assertFalse(any(probe["magics"].values()), probe["region"])

    def test_probe_points_are_the_payload_starts_and_heads(self) -> None:
        offsets = {probe["offset"] for probe in self.analysis.decoder_probes}
        self.assertEqual(
            offsets,
            {"0x0010400", "0x0026800", "0x0081000", "0x0000000", "0x0001000", "0x01FE000"},
        )


# --------------------------------------------------------------------------- #
# Artifact: load model, cross-references, build stamp
# --------------------------------------------------------------------------- #


class LoadModelTests(_ArtifactBacked):
    def test_load_addresses_and_ratios(self) -> None:
        model = self.analysis.load_model
        self.assertEqual(
            [int(entry["load_address"], 16) for entry in model],
            EXPECTED["load_addresses"],
        )
        self.assertEqual(
            [entry["ratio_unpacked_over_stored"] for entry in model],
            EXPECTED["ratios"],
        )

    def test_windows_are_consistent(self) -> None:
        summary = self.analysis.load_model_summary
        self.assertTrue(summary["windows_non_overlapping"])
        self.assertTrue(summary["all_in_kseg0_range"])
        self.assertTrue(summary["all_windows_fit_256mb_dram"])

    def test_payload_1_has_identity_ratio(self) -> None:
        first = self.analysis.load_model[0]
        self.assertTrue(first["stored_equals_unpacked"])
        self.assertEqual(first["load_address"], "0x8FF00000")

    def test_loader_record_references_the_descriptor_table(self) -> None:
        refs = [r for r in self.analysis.cross_references if r["window"] == "loader-record"]
        by_value = {}
        for ref in refs:
            by_value.setdefault(ref["value_le"], []).append(ref["relative"])
        self.assertIn("+0x08", by_value.get("0x00010000", []))
        self.assertGreaterEqual(len(by_value.get("0x00080000", [])), 2)

    def test_sphe_header_region_length_field_is_seen(self) -> None:
        refs = [r for r in self.analysis.cross_references if r["window"] == "sphe15-header"]
        self.assertTrue(
            any(ref["value_le"] == "0x00C3A000" for ref in refs),
            "the PHASE 01 region-length field should show up as a self-consistent dword",
        )


class BuildStampTests(_ArtifactBacked):
    def test_copies_are_identical(self) -> None:
        self.assertTrue(self.analysis.build_stamp["copies_identical"])
        self.assertEqual(self.analysis.build_stamp["raw_hex"], EXPECTED["build_stamp_hex"])
        self.assertEqual(self.analysis.build_stamp["iso_reading"], EXPECTED["build_stamp_iso"])

    def test_shared_fragment_occurs_exactly_twice(self) -> None:
        fragment = self.analysis.shared_fragments[0]
        self.assertEqual(fragment["fragment_hex"], "ff04ff05")
        self.assertTrue(fragment["exactly_the_two_structures"])


class StringSweepTests(_ArtifactBacked):
    def test_census_tracks_the_random_model(self) -> None:
        census = self.analysis.string_sweep["census"]
        ge5 = census["5"]
        self.assertAlmostEqual(
            ge5["observed"] / ge5["expected_random"], 1.0, delta=0.1
        )

    def test_only_known_strings_pass_the_chance_ceiling(self) -> None:
        long_strings = self.analysis.string_sweep["long_strings_ge12"]
        over_ceiling = {
            entry["text"] for entry in long_strings if entry["length"] >= 18
        }
        self.assertEqual(
            over_ceiling,
            {"tftp://cdtftp01/user name/rom_net_upgrade.bin", "demo_1500@sunmedia"},
        )

    def test_meaningful_strings_occur_twice(self) -> None:
        meaningful = self.analysis.string_sweep["meaningful_strings"]
        self.assertEqual(
            meaningful,
            {
                "tftp://cdtftp01/user name/rom_net_upgrade.bin": 2,
                "demo_1500@sunmedia": 2,
            },
        )

    def test_no_os_identifier_strings(self) -> None:
        text = self.data.lower()
        for needle in (b"linux", b"ecos", b"threadx", b"u-boot", b"vxworks", b"copyright"):
            self.assertNotIn(needle, text)


# --------------------------------------------------------------------------- #
# Artifact: candidates, evidence, checks
# --------------------------------------------------------------------------- #


class CandidateTableTests(_ArtifactBacked):
    def test_required_dimensions_are_present(self) -> None:
        dimensions = " | ".join(candidate.dimension for candidate in self.analysis.candidates)
        for needle in ("CPU ISA", "endianness", "instruction width", "load address",
                       "entry point", "OS / RTOS"):
            self.assertIn(needle, dimensions)

    def test_no_exact_soc_is_asserted(self) -> None:
        soc = next(c for c in self.analysis.candidates if c.dimension == "exact SoC")
        self.assertEqual(soc.confidence, "unresolved")

    def test_every_candidate_carries_evidence_and_a_documented_level(self) -> None:
        from thdpl.container import CONFIDENCE_LEVELS

        for candidate in self.analysis.candidates:
            self.assertIn(candidate.confidence, CONFIDENCE_LEVELS)
            self.assertTrue(candidate.evidence.strip())
            self.assertTrue(candidate.verdict.strip())

    def test_evidence_ledger_entries_are_complete(self) -> None:
        from thdpl.container import CONFIDENCE_LEVELS

        self.assertGreaterEqual(len(self.analysis.evidence), 20)
        for entry in self.analysis.evidence:
            self.assertTrue(entry.offsets)
            self.assertTrue(entry.observation)
            self.assertTrue(entry.method)
            # Confidence text may carry a qualifier ("confirmed (negative)"),
            # but must start with a documented level.
            self.assertTrue(
                any(entry.confidence.startswith(level) for level in CONFIDENCE_LEVELS),
                entry.confidence,
            )


class Phase02CheckTests(_ArtifactBacked):
    def test_all_checks_pass(self) -> None:
        checks = self.analysis.checks()
        failures = [check for check in checks if not check["verified"]]
        self.assertEqual(failures, [], json.dumps(failures, indent=2))

    def test_checks_are_stable_across_runs(self) -> None:
        first = [(c["test"], c["verified"]) for c in self.analysis.checks()]
        second = [(c["test"], c["verified"]) for c in self.analysis.checks()]
        self.assertEqual(first, second)


# --------------------------------------------------------------------------- #
# Report products
# --------------------------------------------------------------------------- #


class ReportProductTests(_ArtifactBacked):
    def test_json_is_self_describing_and_traces_to_the_artifact(self) -> None:
        payload = self.analysis.as_dict()
        self.assertEqual(payload["schema"], "thdpl/platform-evidence/v1")
        self.assertEqual(payload["phase"], "02")
        self.assertEqual(payload["artifact"]["sha256"], EXPECTED["sha256"])
        self.assertEqual(payload["artifact"]["size"], EXPECTED["size"])
        self.assertEqual(len(payload["candidates"]), len(self.analysis.candidates))
        self.assertEqual(len(payload["evidence"]), len(self.analysis.evidence))
        self.assertTrue(all(check["verified"] for check in payload["checks"]))

    def test_markdown_report_states_every_exit_criterion(self) -> None:
        text = P.render_markdown(self.analysis)
        for needle in (
            "PHASE 02 exit criteria",
            "Candidate tables",
            "ISA",
            "endianness",
            "load address",
            "Entry point",
            "Ghidra",
            "SPHE15",
            "MIPS",
            "demo_1500@sunmedia",
            "rom_net_upgrade.bin",
            "0x80010000",
            "0x8FF00000",
            "confidence",
        ):
            self.assertIn(needle, text)

    def test_markdown_has_no_machine_specific_paths(self) -> None:
        text = P.render_markdown(self.analysis)
        self.assertNotIn(str(REPO_ROOT), text)

    def test_markdown_is_deterministic(self) -> None:
        self.assertEqual(
            P.render_markdown(self.analysis),
            P.render_markdown(self.analysis),
        )


class CommittedReportTests(_ArtifactBacked):
    """The committed reports must still regenerate from the artifact."""

    def test_platform_evidence_json_matches_a_fresh_scan(self) -> None:
        committed = json.loads((REPORTS / "platform-evidence.json").read_text(encoding="utf-8"))
        fresh = self.analysis.as_dict()
        self.assertEqual(committed["artifact"]["sha256"], fresh["artifact"]["sha256"])
        self.assertEqual(committed["candidates"], fresh["candidates"])
        self.assertEqual(committed["evidence"], fresh["evidence"])
        self.assertEqual(
            [(c["test"], c["verified"]) for c in committed["checks"]],
            [(c["test"], c["verified"]) for c in fresh["checks"]],
        )

    def test_platform_identification_report_is_current(self) -> None:
        committed = (REPORTS / "platform-identification.md").read_text(encoding="utf-8")
        fresh = P.render_markdown(self.analysis)
        # The report is deterministic (no wall-clock timestamp), so it must match
        # the committed copy byte for byte.
        self.assertEqual(committed, fresh)


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #


class CliTests(_ArtifactBacked):
    def _run(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(SCANNER), *args],
            capture_output=True,
            text=True,
            timeout=300,
        )

    def test_verify_passes(self) -> None:
        completed = self._run("verify")
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        self.assertIn("checks passed", completed.stdout)

    def test_verify_json_is_machine_readable(self) -> None:
        completed = self._run("verify", "--json")
        self.assertEqual(completed.returncode, 0)
        payload = json.loads(completed.stdout)
        self.assertEqual(payload["passed"], payload["total"])
        self.assertTrue(all(check["verified"] for check in payload["checks"]))

    def test_scan_writes_both_products(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            completed = self._run("scan", "--out-dir", tmp, "--no-log")
            self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
            for name in ("platform-evidence.json", "platform-identification.md"):
                path = Path(tmp) / name
                self.assertTrue(path.is_file(), name)
                self.assertGreater(path.stat().st_size, 0)

    def test_missing_image_stops_with_exit_code_two(self) -> None:
        completed = self._run("verify", "--input", str(REPO_ROOT / "bin" / "does-not-exist.bin"))
        self.assertEqual(completed.returncode, 2)
        self.assertIn("ERROR", completed.stdout)

    def test_summary_reports_counts(self) -> None:
        completed = self._run("summary")
        self.assertEqual(completed.returncode, 0)
        payload = json.loads(completed.stdout)
        self.assertEqual(payload["size"], EXPECTED["size"])
        self.assertEqual(payload["checks_passed"], payload["checks_total"])

    def test_candidates_lists_the_decision_table(self) -> None:
        completed = self._run("candidates")
        self.assertEqual(completed.returncode, 0)
        self.assertIn("endianness", completed.stdout)
        self.assertIn("entry point", completed.stdout)

    def test_evidence_lists_the_ledger(self) -> None:
        completed = self._run("evidence")
        self.assertEqual(completed.returncode, 0)
        self.assertIn("[E01]", completed.stdout)
        completed_json = self._run("evidence", "--json")
        payload = json.loads(completed_json.stdout)
        self.assertGreaterEqual(len(payload["evidence"]), 20)


if __name__ == "__main__":
    unittest.main()
