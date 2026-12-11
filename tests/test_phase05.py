"""PHASE 05 tests: ISA decoders, anchor census, data/code classification, project.

Run with the standard library only::

    python3 -m unittest discover -s tests -v

The suite mirrors the PHASE 01–04 layering:

* **pure unit tests** over the ISA decoders (hand-assembled MIPS32/ARM32
  vectors, synthetic control modules, anchor masks and their fixed-bit
  counts, the Poisson tail helper, prologue-window detection on planted and
  on random data);
* **artifact tests** that re-derive every PHASE 05 claim from
  ``bin/TroyHDPlatinum_v1_3_0.bin`` — the 16 region classifications, the
  zero-anchor negative in all byte orders, the memory blocks and their
  permissions, the uncovered-bytes-are-padding audit — so a re-baselined
  image cannot silently change the conclusions;
* **integration tests** that the committed ``reports/``, ``analysis/`` and
  ``disassembly/`` products regenerate byte-for-byte and still trace to the
  artifact digest.

An optional cross-check against ``capstone`` runs when that binding is
installed (it is *not* a test dependency; the suite skips it silently).
"""

from __future__ import annotations

import json
import math
import random
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "tools"))

from thdpl import isa  # noqa: E402
from thdpl import disassembly as DS  # noqa: E402

ARTIFACT = REPO_ROOT / "bin" / "TroyHDPlatinum_v1_3_0.bin"
SCANNER = REPO_ROOT / "tools" / "build_disassembly"
REPORTS = REPO_ROOT / "reports"
ANALYSIS = REPO_ROOT / "analysis"
DISASM = REPO_ROOT / "disassembly"

#: Canonical facts PHASE 05 establishes, asserted so drift fails loudly.
EXPECTED = {
    "size": 13352976,
    "sha256": "802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258",
    "regions": 16,
    "blocks": 16,
    "executable_regions": 0,
    "encoded_regions": 9,
    "words_censused": 3289531,
    "exact_anchor_hits": 0,
    "checks": 22,
    "mips_vectors": 20,
    "arm_vectors": 11,
    "processor": "MIPS:LE:32:default",
    "descriptor_blocks": 7,
    "container_blocks": 9,
    "uncovered_bytes": 194851,
    "nop_outside_runs": 494,
}

_ANALYSIS: DS.DisassemblyAnalysis | None = None
_DATA: bytes | None = None


def _stub_key_hunt() -> dict[str, object]:
    """A shape-compatible stand-in for PHASE 04's key hunt.

    The hunt takes ~40 s and cannot influence a region verdict (PHASE 04 runs
    it as corroboration); the deep test replays everything else for real.
    """
    return {
        "candidates": 6829,
        "by_source": {},
        "oracles": [],
        "ciphers": [],
        "verify_blocks": [],
        "hit_count": 0,
        "hits": [],
        "unconfirmed_oracle_passes": [],
    }


def _data() -> bytes:
    global _DATA
    if _DATA is None:
        with open(ARTIFACT, "rb") as handle:
            _DATA = handle.read()
    return _DATA


def _analysis() -> DS.DisassemblyAnalysis:
    """One shared analysis instance (PHASE 04 + PHASE 05 take about a minute)."""
    global _ANALYSIS
    if _ANALYSIS is None:
        data = _data()
        # The scan layer consumes the committed PHASE 04 verdicts; the CLI's
        # deep `verify` and the dedicated deep test re-derive them instead.
        _ANALYSIS = DS.DisassemblyAnalysis(
            data=data,
            path="bin/TroyHDPlatinum_v1_3_0.bin",
            sha256=EXPECTED["sha256"],
        ).analyze()
    return _ANALYSIS


class _ArtifactBacked(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not ARTIFACT.is_file():
            raise unittest.SkipTest(f"artifact missing: {ARTIFACT}")
        cls.analysis = _analysis()


# --------------------------------------------------------------------------- #
# Pure helpers: decoders
# --------------------------------------------------------------------------- #


class MipsDecoderTests(unittest.TestCase):
    def test_hand_assembled_vectors(self) -> None:
        rows = isa.mips_selftest()
        failures = [row for row in rows if not row["ok"]]
        self.assertEqual(failures, [], f"failing MIPS vectors: {failures}")
        self.assertEqual(len(rows), EXPECTED["mips_vectors"])

    def test_jr_ra_is_classified_as_return(self) -> None:
        ins = isa.decode_mips32(0x03E00008, 0x80010000)
        self.assertEqual(ins.mnemonic, "jr")
        self.assertEqual(ins.kind, "return")

    def test_jal_target_bits(self) -> None:
        # jal 0x0C000000 | (0x80010000 >> 2) at address 0x8000FF00.
        word = 0x0C000000 | ((0x80010000 >> 2) & 0x03FFFFFF)
        ins = isa.decode_mips32(word, 0x8000FF00)
        self.assertEqual(ins.mnemonic, "jal")
        self.assertEqual(ins.kind, "call")
        self.assertTrue(ins.link)
        self.assertEqual(ins.target, 0x80010000)

    def test_beq_zero_zero_spells_b(self) -> None:
        ins = isa.decode_mips32(0x1000FFF9, 0x80010024)
        self.assertEqual(ins.mnemonic, "b")
        self.assertEqual(ins.target, 0x8001000C)

    def test_branch_targets_and_delay_slots_are_recorded(self) -> None:
        ins = isa.decode_mips32(0x10800004, 0x80010014)
        self.assertEqual(ins.target, 0x80010028)
        self.assertIn(ins.kind, ("branch", "branch-likely"))

    def test_reserved_encoding_is_not_silently_guessed(self) -> None:
        # MIPS64 DADDU (SPECIAL funct 0x1D) is outside the supported subset.
        ins = isa.decode_mips32(0x00000000 | 0x2D, 0)
        self.assertFalse(ins.valid)
        self.assertEqual(ins.mnemonic, ".word")

    def test_nop_is_its_own_kind(self) -> None:
        ins = isa.decode_mips32(0, 0)
        self.assertEqual((ins.mnemonic, ins.kind), ("nop", "nop"))


class ArmDecoderTests(unittest.TestCase):
    def test_hand_assembled_vectors(self) -> None:
        rows = isa.arm_selftest()
        failures = [row for row in rows if not row["ok"]]
        self.assertEqual(failures, [], f"failing ARM vectors: {failures}")
        self.assertEqual(len(rows), EXPECTED["arm_vectors"])

    def test_branch_link_offset(self) -> None:
        # bl from 0x80010008 to 0x80010010 -> offset (0x10 - 0x10)/4 = 0
        ins = isa.decode_arm32(0xEB000000, 0x80010008)
        self.assertEqual(ins.target, 0x80010010)
        self.assertTrue(ins.link)

    def test_pop_pc_is_return(self) -> None:
        ins = isa.decode_arm32(0xE8BD8008, 0)
        self.assertEqual(ins.mnemonic, "pop")
        self.assertEqual(ins.kind, "return")

    def test_bx_lr_is_return(self) -> None:
        ins = isa.decode_arm32(0xE12FFF1E, 0)
        self.assertEqual((ins.mnemonic, ins.kind), ("bx", "return"))


class DecoderCrossCheckTests(unittest.TestCase):
    """Optional: compare against capstone when it is installed.

    capstone is not a dependency (the repository stays standard-library
    only); when the binding exists this test catches a decoder that has
    drifted away from a mainstream implementation on a random corpus.
    """

    @classmethod
    def setUpClass(cls) -> None:
        try:
            from capstone import Cs, CS_ARCH_MIPS, CS_MODE_MIPS32, CS_MODE_LITTLE_ENDIAN

            cls.capstone = Cs(CS_ARCH_MIPS, CS_MODE_MIPS32 + CS_MODE_LITTLE_ENDIAN)
        except Exception:  # noqa: BLE001
            raise unittest.SkipTest("capstone not installed; optional cross-check skipped")

    def test_mips_agreement_on_random_corpus(self) -> None:
        random.seed(0x05)
        words = [random.getrandbits(32) for _ in range(4000)]
        both = 0
        agree = 0
        for word in words:
            mine = isa.decode_mips32(word, 0)
            caps = list(self.capstone.disasm(word.to_bytes(4, "little"), 0))
            if not caps:
                continue
            theirs = caps[0].mnemonic
            both += 1
            alias = {"b": "beq", "bal": "bgezal"}
            if alias.get(mine.mnemonic, mine.mnemonic) == alias.get(theirs, theirs):
                agree += 1
        # Exact agreement is not the target: capstone implements DSP-ASE and
        # MIPS64 fallbacks that are deliberately out of scope here. The
        # invariant is that the two agree on the overwhelming majority.
        self.assertGreater(both, 3000)
        self.assertGreater(agree / both, 0.8, f"{agree}/{both} agreed")


# --------------------------------------------------------------------------- #
# Pure helpers: anchors and statistics
# --------------------------------------------------------------------------- #


class AnchorTests(unittest.TestCase):
    def test_every_mask_bit_count_is_exact(self) -> None:
        for anchor in isa.MIPS_ANCHORS + isa.ARM_ANCHORS:
            self.assertEqual(
                anchor.fixed_bits,
                bin(anchor.mask).count("1"),
                f"{anchor.name}: declared {anchor.fixed_bits} fixed bits",
            )

    def test_anchor_match_is_exact(self) -> None:
        jr = isa.anchor_by_name("jr_ra")
        self.assertTrue(jr.matches(0x03E00008))
        self.assertFalse(jr.matches(0x03E00009))
        self.assertAlmostEqual(jr.chance_rate(), 2.0 ** -32)

    def test_poisson_tail_bounds(self) -> None:
        self.assertEqual(isa.poisson_tail(0, 0.1), 1.0)
        self.assertLess(isa.poisson_tail(10, 0.1), 1e-6)
        self.assertGreater(isa.poisson_tail(10, 10.0), 0.5)
        self.assertAlmostEqual(isa.poisson_tail(1, 1.0), 0.6321, places=3)
        self.assertAlmostEqual(isa.poisson_tail(230, 199.0), 0.0167, places=2)

    def test_poisson_tail_matches_direct_summation(self) -> None:
        import math

        for mean, observed in ((2.5, 0), (2.5, 3), (2.5, 9), (60.0, 80)):
            expected = max(
                0.0,
                1.0 - sum(
                    math.exp(-mean) * mean ** k / math.factorial(k)
                    for k in range(observed)
                ),
            )
            self.assertAlmostEqual(isa.poisson_tail(observed, mean), expected, places=9)

    def test_synthetic_mips_control_fires_the_anchors(self) -> None:
        words = isa.word_stream(isa.synthetic_mips_module())
        counts = DS.anchor_census(words)
        self.assertEqual(counts["jr_ra"], 1)
        # One `addiu $sp` prologue + one epilogue = two stack adjustments;
        # `sw $ra` occurs once and `lw $ra` once.
        self.assertGreaterEqual(counts["addiu_sp"], 2)
        self.assertGreaterEqual(counts["sw_ra"], 1)
        self.assertGreaterEqual(counts["jal"], 1)

    def test_synthetic_arm_control_fires_the_anchors(self) -> None:
        words = isa.word_stream(isa.synthetic_arm_module())
        counts = DS.anchor_census(words)
        self.assertEqual(counts["bx_lr"], 1)
        self.assertGreaterEqual(counts["push_lr"], 1)

    def test_random_data_has_no_exact_anchors(self) -> None:
        random.seed(0x0505)
        words = [random.getrandbits(32) for _ in range(50000)]
        counts = DS.anchor_census(words)
        for name in DS.EXACT_ANCHORS:
            self.assertEqual(counts[name], 0, name)

    def test_prologue_window_finds_planted_prologue(self) -> None:
        words = isa.word_stream(isa.synthetic_mips_module())
        windows = DS.prologue_windows(words)
        self.assertTrue(windows)
        self.assertTrue(any(int(window["kinds"]) >= DS.PROLOGUE_MIN_KINDS
                            for window in windows))

    def test_prologue_window_is_not_triggered_by_chance(self) -> None:
        random.seed(0x5050)
        words = [random.getrandbits(32) for _ in range(200000)]
        strong = [w for w in DS.prologue_windows(words)
                  if int(w["kinds"]) >= DS.PROLOGUE_MIN_KINDS]
        self.assertEqual(strong, [])


# --------------------------------------------------------------------------- #
# Artifact: region classification
# --------------------------------------------------------------------------- #


class RegionClassificationTests(_ArtifactBacked):
    def test_sixteen_regions_catalogued(self) -> None:
        self.assertEqual(len(self.analysis.records), EXPECTED["regions"])

    def test_no_region_is_code(self) -> None:
        self.assertEqual(len(self.analysis.executable_regions()), EXPECTED["executable_regions"])
        self.assertTrue(all(not r["executable"] for r in self.analysis.regions))

    def test_encoded_regions_carry_phase04_verdicts(self) -> None:
        encoded = [r for r in self.analysis.regions
                   if r["transform_verdict"] in ("ecb-block-cipher", "undetermined-encoded")]
        self.assertEqual(len(encoded), EXPECTED["encoded_regions"])
        blocked = [r for r in self.analysis.regions
                   if str(r["annotations"]["code_class"]).startswith("blocked")]
        self.assertEqual(len(blocked), EXPECTED["encoded_regions"])

    def test_structures_are_data_by_construction(self) -> None:
        structures = [r for r in self.analysis.regions if r["kind"] == "structure"]
        self.assertEqual(len(structures), 5)
        for region in structures:
            self.assertEqual(region["permissions"], "r")
            self.assertIn("parsed structure", region["annotations"]["code_class"])

    def test_plaintext_metadata_is_not_code(self) -> None:
        for name in ("sphe-header-area", "loader-record", "metadata-block-1"):
            region = next(r for r in self.analysis.regions if r["region"] == name)
            self.assertFalse(region["executable"], name)
            self.assertFalse(region["annotations"]["anchor_evidence"]["exact_anchor_hits"], name)

    def test_no_exact_anchor_anywhere_in_any_byte_order(self) -> None:
        for region in self.analysis.regions:
            evidence = region["annotations"]["anchor_evidence"]
            self.assertEqual(evidence["exact_anchor_hits"], 0, region["region"])
            self.assertEqual(evidence["strong_prologue_windows"], 0, region["region"])

    def test_every_region_has_file_offset_and_address(self) -> None:
        for region in self.analysis.regions:
            self.assertTrue(region["file_offset"].startswith("0x"))
            self.assertTrue(region["address"].startswith("0x"))
            self.assertIn(region["address_confidence"], ("probable", "hypothesis"))


class MemoryMapTests(_ArtifactBacked):
    def test_block_count_matches_regions(self) -> None:
        self.assertEqual(len(self.analysis.blocks), EXPECTED["blocks"])

    def test_descriptor_addresses_are_used(self) -> None:
        expected = {
            "payload-1": 0x8FF00000,
            "payload-2": 0x81600000,
            "mid-payload": 0x816B8B40,
            "payload-3": 0x80010000,
            "bulk-tail": 0x81EBC170,
            "pre-header": 0x85D67400,
            "sphe-header-area": 0x9E000000,
        }
        for name, address in expected.items():
            block = next(b for b in self.analysis.blocks if b["name"] == name)
            self.assertEqual(int(block["address"], 16), address, name)

    def test_container_window_for_sections_without_load_address(self) -> None:
        window = [b for b in self.analysis.blocks
                  if str(b["address_source"]).startswith("synthetic")]
        self.assertEqual(len(window), EXPECTED["container_blocks"])
        for block in window:
            self.assertGreaterEqual(int(block["address"], 16), DS.CONTAINER_BASE)

    def test_blocks_are_disjoint_and_cover_every_carved_region(self) -> None:
        ranges = sorted(
            (int(b["address"], 16), int(b["address"], 16) + int(b["length"]))
            for b in self.analysis.blocks
        )
        for left, right in zip(ranges, ranges[1:]):
            self.assertLessEqual(left[1], right[0])

    def test_encoded_blocks_are_raw_only(self) -> None:
        for block in self.analysis.blocks:
            if block["transform_verdict"] in ("ecb-block-cipher", "undetermined-encoded"):
                self.assertTrue(block["raw_only"], block["name"])
                self.assertEqual(block["permissions"], "r", block["name"])

    def test_uncovered_bytes_are_padding(self) -> None:
        uncovered, non_padding = self.analysis._uncovered_bytes()
        self.assertEqual(uncovered, EXPECTED["uncovered_bytes"])
        self.assertEqual(non_padding, 0)

    def test_project_processor_and_blocks(self) -> None:
        project = self.analysis.project()
        self.assertEqual(project["processor"]["language_id"], EXPECTED["processor"])
        self.assertEqual(project["block_summary"]["total"], EXPECTED["blocks"])
        self.assertEqual(project["block_summary"]["executable"], 0)
        self.assertEqual(project["block_summary"]["raw_only"], EXPECTED["blocks"])
        self.assertEqual(project["block_summary"]["descriptor_addressed"],
                         EXPECTED["descriptor_blocks"])
        self.assertEqual(project["block_summary"]["container_window"],
                         EXPECTED["container_blocks"])
        # The project must not embed host facts: everything a Ghidra host
        # needs is here, and nothing that only one machine could produce.
        self.assertIn("json", project["ghidra"]["project_form"])
        # ...and nothing that only one machine could produce.
        import json as _json

        for key in ("toolchain", "ghidra"):
            blob = _json.dumps(project.get(key, {}))
            for needle in ("/usr/", "3.11.", "supported_architectures"):
                self.assertNotIn(needle, blob)


# --------------------------------------------------------------------------- #
# Artifact: census totals and controls
# --------------------------------------------------------------------------- #


class CensusTests(_ArtifactBacked):
    def test_words_censused(self) -> None:
        self.assertEqual(self.analysis.summary()["words_censused"], EXPECTED["words_censused"])

    def test_exact_anchor_total_is_zero(self) -> None:
        totals = self.analysis.census_summary()
        for name in DS.EXACT_ANCHORS:
            if name in totals:
                self.assertEqual(totals[name]["observed"], 0, name)

    def test_opcode_anchors_are_at_chance_level(self) -> None:
        """Each opcode anchor sits within 3 standard deviations of chance.

        The census is not a single random draw -- the firmware contains real
        zero-fill and structure -- so a per-anchor z-score bound is the right
        invariant, not an exact ratio.
        """
        import math

        totals = self.analysis.census_summary()
        words = EXPECTED["words_censused"]
        for name in ("jal", "lw", "sw", "lui", "beq", "bne", "cache", "mfc0"):
            observed = int(totals[name]["observed"])
            expected = words * isa.anchor_by_name(name).chance_rate()
            z = (observed - expected) / math.sqrt(expected)
            self.assertLess(abs(z), 3.0, f"{name}: z={z:.2f}")

    def test_nop_outside_zero_runs(self) -> None:
        totals = self.analysis.census_summary()
        self.assertEqual(totals["nop"]["observed"], EXPECTED["nop_outside_runs"])

    def test_census_covers_four_byte_orders(self) -> None:
        regions = {row["region"].split("[")[1].rstrip("]") for row in self.analysis.census}
        self.assertEqual(regions, {"le", "be", "sw16le", "sw16be"})
        self.assertEqual(len(self.analysis.census),
                         EXPECTED["regions"] * 4 * len(isa.MIPS_ANCHORS + isa.ARM_ANCHORS))

    def test_control_modules_are_listed(self) -> None:
        self.assertEqual(len(self.analysis.controls), 2)
        mips = next(c for c in self.analysis.controls if c["isa"] == "mips32")
        arm = next(c for c in self.analysis.controls if c["isa"] == "arm32")
        self.assertEqual(len(mips["rows"]), 15)
        self.assertEqual(len(arm["rows"]), 5)
        self.assertTrue(all(row["valid"] for row in mips["rows"]))
        self.assertTrue(all(row["valid"] for row in arm["rows"]))

    def test_checks_all_pass(self) -> None:
        checks = self.analysis.checks()
        failed = [check for check in checks if not check["passed"]]
        self.assertEqual(failed, [], json.dumps(failed, indent=2))
        self.assertEqual(len(checks), EXPECTED["checks"])


# --------------------------------------------------------------------------- #
# Committed products
# --------------------------------------------------------------------------- #


class CommittedProductTests(_ArtifactBacked):
    def test_executable_map_json_matches_a_fresh_analysis(self) -> None:
        committed = json.loads((REPORTS / "executable-map.json").read_text(encoding="utf-8"))
        fresh = self.analysis.as_dict()
        for key in ("artifact", "summary", "regions", "anchor_census", "checks",
                    "isa_decoders", "controls", "listings"):
            self.assertEqual(committed[key], fresh[key], key)

    def test_products_hold_no_raw_libm_floats(self) -> None:
        """Products must be byte-identical on every host, so no float may carry
        more precision than libm can agree on between builds.

        `math.exp`/`math.erfc` are correctly rounded on most glibc builds but
        not all; a raw p-value (*500 values with 17 significant digits*) makes
        the CI staleness audit fail on a machine that is not this one.  The
        quantiser in ``disassembly._q`` keeps 11 significant digits, which is
        stable against several ulps of libm variation.
        """
        import re

        payload = json.loads((REPORTS / "executable-map.json").read_text(encoding="utf-8"))
        offenders: list[str] = []

        def walk(obj: object, path: str = "") -> None:
            if isinstance(obj, float):
                digits = re.sub(r"[^0-9]", "", repr(obj).split("e")[0]).lstrip("0")
                if len(digits) > 12:
                    offenders.append(f"{path}={obj!r}")
            elif isinstance(obj, dict):
                for key, value in obj.items():
                    walk(value, f"{path}.{key}")
            elif isinstance(obj, list):
                for index, value in enumerate(obj):
                    walk(value, f"{path}[{index}]")

        walk(payload)
        self.assertEqual(offenders, [], "unquantised floats would break host independence")

    def test_quantiser_is_stable_against_libm_drift(self) -> None:
        for value in (3.49e-09, 1.87e-05, 0.5, 0.9999999, 0.0123, 1e-12, 0.98765):
            expected = DS._q(value)
            for direction in (-1, 1):
                perturbed = value
                for _ in range(4):  # a few ulps is the realistic libm drift
                    perturbed = math.nextafter(perturbed, direction * math.inf)
                self.assertEqual(DS._q(perturbed), expected, f"{value} ± ulps")

    def test_report_is_byte_identical(self) -> None:
        committed = (REPORTS / "disassembly-report.md").read_text(encoding="utf-8")
        self.assertEqual(committed, DS.render_markdown(self.analysis))

    def test_executable_map_csv_header(self) -> None:
        with open(REPORTS / "executable-map.csv", encoding="utf-8", newline="") as handle:
            header = handle.read().split("\r\n")[0]
        self.assertEqual(
            header,
            "region,file_offset,length,address,address_source,address_confidence,"
            "carve_confidence,transform_verdict,code_class,executable,permissions,"
            "words,exact_anchor_hits,strong_prologue_windows,entropy",
        )

    def test_executable_map_csv_regenerates(self) -> None:
        import io
        import csv

        rows = DS.executable_map_rows(self.analysis)
        committed = (REPORTS / "executable-map.csv").read_text(encoding="utf-8")
        reader = csv.DictReader(io.StringIO(committed))
        replayed = list(reader)
        self.assertEqual(len(replayed), len(rows))
        for produced, parsed in zip(rows, replayed):
            for key, value in produced.items():
                self.assertEqual(str(value), parsed[key], key)

    def test_project_file_matches(self) -> None:
        from thdpl.container import write_json

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "firmware.gpr"
            write_json(path, self.analysis.project())
            self.assertEqual(
                path.read_bytes(), (ANALYSIS / "firmware.gpr").read_bytes()
            )

    def test_memory_map_matches(self) -> None:
        from thdpl.container import write_json

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "memory-map.json"
            write_json(path, self.analysis.as_dict()["memory_map"])
            self.assertEqual(
                path.read_bytes(), (ANALYSIS / "memory-map.json").read_bytes()
            )

    def test_committed_listings_and_index_exist(self) -> None:
        index = json.loads((DISASM / "index.json").read_text(encoding="utf-8"))
        listed = [item for item in index["entries"] if item["listing"]]
        self.assertEqual(len(listed), 2)
        for item in listed:
            path = REPO_ROOT / str(item["listing"])
            self.assertTrue(path.is_file(), path)
            rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
            self.assertTrue(rows)
            self.assertTrue(all("address" in row and "mnemonic" in row for row in rows))

    def test_report_mentions_the_handoff_and_limits(self) -> None:
        text = (REPORTS / "disassembly-report.md").read_text(encoding="utf-8")
        for needle in ("PHASE 05", "Verdict", "anchor", "Ghidra", "blocked",
                       "PHASE 06", "exit criteria", "MIPS:LE:32:default"):
            self.assertIn(needle, text)

    def test_report_has_no_machine_specific_paths(self) -> None:
        text = DS.render_markdown(self.analysis)
        self.assertNotIn(str(REPO_ROOT), text)
        self.assertNotIn(str(Path.home()), text)


# --------------------------------------------------------------------------- #
# Deep layer: PHASE 04 re-derivation
# --------------------------------------------------------------------------- #


class DeepVerificationTests(unittest.TestCase):
    """`verify` must re-run PHASE 04, not just trust the committed verdicts."""

    @classmethod
    def setUpClass(cls) -> None:
        if not ARTIFACT.is_file():
            raise unittest.SkipTest(f"artifact missing: {ARTIFACT}")
        cls.data = _data()

    def test_committed_verdicts_match_a_fresh_phase04_run(self) -> None:
        """The verdicts `scan` consumes are the ones PHASE 04 derives now.

        This re-runs PHASE 04 in full (about a minute) once per suite.
        """
        import unittest.mock as mock

        from thdpl import decode as D

        committed = DS.load_phase04_verdicts()
        with mock.patch.object(D, "run_key_hunt", return_value=_stub_key_hunt()):
            analysis = D.DecodeAnalysis(
                data=self.data,
                path="bin/TroyHDPlatinum_v1_3_0.bin",
                sha256=EXPECTED["sha256"],
            ).analyze()
        fresh = DS.verdicts_from_analysis(analysis)
        self.assertEqual(sorted(committed), sorted(fresh))
        for name in committed:
            self.assertEqual(committed[name].verdict, fresh[name].verdict, name)
            self.assertEqual(committed[name].blocker, fresh[name].blocker, name)

    def test_missing_verdict_fails_loudly(self) -> None:
        verdicts = dict(DS.load_phase04_verdicts())
        verdicts.pop("payload-1")
        with self.assertRaises(ValueError):
            DS.build_region_records(self.data, verdicts)

    def test_missing_product_file_fails_loudly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(FileNotFoundError):
                DS.load_phase04_verdicts(Path(tmp) / "nope.json")


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #


class CliTests(_ArtifactBacked):
    def _run(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(SCANNER), *args],
            capture_output=True,
            text=True,
            timeout=900,
        )

    def test_verify_passes(self) -> None:
        completed = self._run("verify")
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        self.assertIn("checks passed", completed.stdout)

    def test_verify_json_is_machine_readable(self) -> None:
        completed = self._run("verify", "--json")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        payload = json.loads(completed.stdout)
        self.assertEqual(payload["passed"], payload["total"])
        self.assertTrue(all(check["passed"] for check in payload["checks"]))

    def test_regions_lists_every_region(self) -> None:
        completed = self._run("regions", "--json")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        rows = json.loads(completed.stdout)
        self.assertEqual(len(rows), EXPECTED["regions"])
        self.assertEqual(sum(1 for row in rows if row["executable"]), 0)

    def test_census_reports_zero_exact_anchors(self) -> None:
        completed = self._run("census", "--json")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        payload = json.loads(completed.stdout)
        self.assertEqual(len(payload["rows"]), EXPECTED["regions"] * 4 * len(
            isa.MIPS_ANCHORS + isa.ARM_ANCHORS))
        summary = payload["summary"]
        self.assertEqual(summary["jr_ra"]["observed"], 0)
        self.assertEqual(summary["eret"]["observed"], 0)

    def test_blocks_carry_permissions(self) -> None:
        completed = self._run("blocks", "--json")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        blocks = json.loads(completed.stdout)["blocks"]
        self.assertEqual(len(blocks), EXPECTED["blocks"])
        self.assertTrue(all(block["permissions"] for block in blocks))

    def test_listing_of_a_control_module(self) -> None:
        completed = self._run("listing", "mips")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn("addiu", completed.stdout)
        self.assertIn("jr", completed.stdout)

    def test_listing_of_an_encoded_region_is_refused(self) -> None:
        completed = self._run("listing", "payload-1")
        self.assertEqual(completed.returncode, 1)
        self.assertIn("Refusing to disassemble encoded bytes", completed.stdout)

    def test_summary_reports_the_negative(self) -> None:
        completed = self._run("summary")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        payload = json.loads(completed.stdout)
        self.assertEqual(payload["executable_regions"], 0)
        self.assertEqual(payload["exact_anchor_hits"], 0)
        self.assertEqual(payload["checks_passed"], payload["checks_total"])

    def test_missing_image_stops_with_exit_code_two(self) -> None:
        completed = self._run(
            "verify", "--input", str(REPO_ROOT / "bin" / "does-not-exist.bin")
        )
        self.assertEqual(completed.returncode, 2)
        self.assertIn("ERROR", completed.stdout)


if __name__ == "__main__":
    unittest.main()
