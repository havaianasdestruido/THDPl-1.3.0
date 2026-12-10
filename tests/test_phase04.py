"""PHASE 04 tests: integrity CRCs, strict LZMA contract, region decisions and blockers.

Run with the standard library only::

    python3 -m unittest discover -s tests -v

Layering mirrors PHASES 01–03:

* **pure unit tests** for CRC-32/MPEG-2 (check vector + independent bitwise
  oracle + slicing-by-4 tails), `fast_entropy`, `rtc_head` / TFTP net-block
  parsers, header discovery tamper rejection, the in-memory repack helper, the
  strict LZMA-Alone decoder (known/unknown size, 8/16 MiB dicts, truncation,
  trailing bytes, size mismatch, cap), the synthetic MIPS fixture validator,
  block/run census and stdlib compressor probes;
* **artifact tests** that re-derive every PHASE 04 claim from
  ``bin/TroyHDPlatinum_v1_3_0.bin`` -- all four outer CRCs, header identity,
  coverage split, PATTERN_A half-pairing, PATTERN_B 48-byte lanes, mod-16 == 8
  framing, per-module digest negatives, the 9 explicit blockers, full-image
  partitioning, and an in-memory mutate -> detect -> repack -> restore
  round-trip that never touches ``bin/``;
* **committed-product and CLI tests** covering byte-for-byte regeneration,
  ``--out-dir`` / ``--no-log`` hermetic determinism, stale/missing product
  detection and exit codes.
"""

from __future__ import annotations

import csv
import hashlib
import importlib.machinery
import importlib.util
import json
import random
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "tools"))

from thdpl import provenance as prov  # noqa: E402
from thdpl.carve import PATTERN_A, PATTERN_B  # noqa: E402
from thdpl.container import entropy as ref_entropy  # noqa: E402
from thdpl import transform as T  # noqa: E402

ARTIFACT = REPO_ROOT / "bin" / "TroyHDPlatinum_v1_3_0.bin"
CLI = REPO_ROOT / "tools" / "decode_payloads"
REPORTS = REPO_ROOT / "reports"
DECODED = REPO_ROOT / "decoded"

EXPECTED = {
    "size": 13352976,
    "sha256": "802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258",
    "core_checks": 19,
    "verify_checks": 21,
    "regions": 16,
    "decoded_regions": 7,
    "inaccessible_regions": 9,
    "materialised": 9,
    "gaps": 10,
    "gap_bytes": 194851,
    "sphe_offset": 0xCBA000,
    "sphe_header_crc": 0xDB1E7B0A,
    "sphe_span_crc": 0x29644D21,
    "sphe_span": (0x80000, 0xCBA000),
    "loader_offset": 0x54A78,
    "loader_span_crc": 0x358E66DF,
    "loader_span": (0x26400, 0x54A78),
    "trailer_crc": 0x53EF35DD,
    "rtc": "2025-03-24T17:07:47",
    "oui": "322310",
    "tftp_url": "tftp://cdtftp01/user name/rom_net_upgrade.bin",
    "secondary_net": 0x7F01C,
    "pattern_a": 1064,
    "pattern_b": 37,
}

_ANALYSIS: T.TransformAnalysis | None = None
_DATA: bytes | None = None


def _analysis() -> T.TransformAnalysis:
    global _ANALYSIS, _DATA
    if _ANALYSIS is None:
        _DATA = ARTIFACT.read_bytes()
        _ANALYSIS = T.TransformAnalysis(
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


def _load_cli_module():
    loader = importlib.machinery.SourceFileLoader("decode_payloads_cli", str(CLI))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


# --------------------------------------------------------------------------- #
# Pure helpers: CRC-32/MPEG-2, byte order, entropy
# --------------------------------------------------------------------------- #


def _bitwise_mpeg2(data: bytes, init: int = 0xFFFFFFFF) -> int:
    """Independent bit-at-a-time MSB-first CRC oracle (no lookup table)."""
    crc = init
    for byte in data:
        crc ^= byte << 24
        for _ in range(8):
            if crc & 0x80000000:
                crc = ((crc << 1) ^ 0x04C11DB7) & 0xFFFFFFFF
            else:
                crc = (crc << 1) & 0xFFFFFFFF
    return crc


class Crc32Mpeg2Tests(unittest.TestCase):
    def test_standard_check_vector_and_empty(self) -> None:
        self.assertEqual(T.crc32_mpeg2(b"123456789"), 0x0376E6E7)
        self.assertEqual(T.crc32_mpeg2(b""), 0xFFFFFFFF)
        self.assertEqual(T.crc32_ieee(b"123456789"), 0xCBF43926)
        self.assertEqual(T.crc32_ieee(b""), 0)

    def test_slicing_by_4_matches_bytewise_and_bitwise_across_tails(self) -> None:
        rng = random.Random(0x04)
        for length in range(68):
            blob = bytes(rng.getrandbits(8) for _ in range(length))
            bit = _bitwise_mpeg2(blob)
            self.assertEqual(T.crc32_mpeg2_reference(blob), bit, length)
            self.assertEqual(T.crc32_mpeg2(blob), bit, length)

    def test_custom_init_and_buffer_types(self) -> None:
        blob = bytearray(range(37))
        for init in (0, 1, 0x12345678, 0xFFFFFFFF):
            want = _bitwise_mpeg2(bytes(blob), init)
            self.assertEqual(T.crc32_mpeg2(blob, init=init), want)
            self.assertEqual(T.crc32_mpeg2(memoryview(blob), init=init), want)
            self.assertEqual(T.crc32_mpeg2_reference(blob, init=init), want)
        self.assertEqual(T.crc32_mpeg2(b"123456789", init=0), 0x89A1897F)

    def test_invalid_init_rejected(self) -> None:
        for bad in (-1, 1 << 32):
            with self.assertRaises(ValueError):
                T.crc32_mpeg2(b"abc", init=bad)

    def test_table_first_entries_match_target_table(self) -> None:
        # Same first words as target / rom_header.cpp static table.
        self.assertEqual(T.CRC32_MPEG2_TABLE[:6], (0x00000000, 0x04C11DB7, 0x09823B6E, 0x0D4326D9, 0x130476DC, 0x17C56B6B))
        self.assertEqual(T.CRC32_MPEG2_TABLE[255], 0xB1F740B4)

    def test_bswap32_roundtrip(self) -> None:
        self.assertEqual(T.bswap32(0x29644D21), 0x214D6429)
        self.assertEqual(T.bswap32(T.bswap32(0xDEADBEEF)), 0xDEADBEEF)

    def test_fast_entropy_matches_reference(self) -> None:
        rng = random.Random(0x14)
        for blob in (b"", b"\x00" * 1000, b"\x00\xff" * 513, bytes(rng.getrandbits(8) for _ in range(5000))):
            self.assertAlmostEqual(T.fast_entropy(blob), ref_entropy(blob), places=12)


# --------------------------------------------------------------------------- #
# Pure helpers: RTC, net metadata, header discovery and repack on a mini image
# --------------------------------------------------------------------------- #


def _net_block(
    url: bytes = b"tftp://host/rom_net_upgrade.bin",
    user: bytes = b"demo_1500",
    secret: bytes = b"demo_1500@sunmedia",
    *,
    declared_delta: int = 0,
    strip_final_nul: bool = False,
) -> bytes:
    body = url + b"\x00" + user + b"\x00" + secret + (b"" if strip_final_nul else b"\x00")
    return struct.pack("<H", len(body) + declared_delta) + body


def _mini_image(*, unaligned_loader: bool = False) -> tuple[bytes, int, int]:
    """Small synthetic SPHE15-like image with descriptor, spans, LOADER and !BCV."""
    img = bytearray(b"\xff" * 0x6000)
    rec1 = 0x1000
    rec2 = 0x2000
    # Minimal structural fields for find_loader_header + repack_verified_crcs.
    img[rec2 : rec2 + 0x800] = bytes((i * 7 + 3) & 0xFF for i in range(0x800))
    ldr = rec2 + (0x801 if unaligned_loader else 0x800)
    ldr_span = ldr - rec2
    img[ldr : ldr + 6] = b"LOADER"
    struct.pack_into("<hhhH", img, ldr + 6, 1, 3, 1, 2)
    struct.pack_into("<I", img, ldr + 0x12, ldr_span)
    struct.pack_into("<H5B", img, ldr + 0x16, 2025, 3, 24, 17, 7, 47)
    img[ldr + 0x1D : ldr + 0x20] = bytes.fromhex("322310")
    struct.pack_into("<HHH", img, ldr + 0x20, 98, 98, 19)
    img[ldr + 0x80 : ldr + 0x90] = b"\xff" * 16

    main_start = 0x3000
    sphe = 0x4000
    img[main_start:sphe] = bytes((i * 13 + 1) & 0xFF for i in range(sphe - main_start))
    img[sphe : sphe + 0x2000] = b"\xff" * 0x2000
    img[sphe : sphe + 6] = b"SPHE15"
    struct.pack_into("<H", img, sphe + 6, main_start // 0x1000)
    struct.pack_into("<I", img, sphe + 0x0C, sphe - main_start)
    struct.pack_into("<H5B", img, sphe + 0x10, 2025, 3, 24, 17, 7, 47)
    img[sphe + 0x17 : sphe + 0x1A] = bytes.fromhex("322310")
    struct.pack_into("<HHHH", img, sphe + 0x1A, 98, 1, 98, 19)
    net = _net_block()
    img[sphe + 0x100 : sphe + 0x100 + len(net)] = net
    img[0x5FF0:] = T.TRAILER_PREFIX + b"\x00" * 4

    fixed = T.repack_verified_crcs(bytes(img), main_offset=sphe, loader_offset=ldr)
    return bytes(fixed.image), sphe, ldr


class HeaderAndNetParserTests(unittest.TestCase):
    def test_rtc_stamp_parse_and_plausibility(self) -> None:
        stamp = T.RtcStamp.parse(struct.pack("<H5B", 2025, 3, 24, 17, 7, 47))
        self.assertTrue(stamp.is_plausible)
        self.assertEqual(stamp.iso(), "2025-03-24T17:07:47")
        bad = T.RtcStamp.parse(struct.pack("<H5B", 2025, 13, 24, 17, 7, 47))
        self.assertFalse(bad.is_plausible)
        with self.assertRaises(ValueError):
            T.RtcStamp.parse(b"\xe9\x07")

    def test_net_metadata_valid_block(self) -> None:
        block = _net_block()
        parsed = T.parse_net_metadata(block, 0)
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertEqual(parsed.tftp_url, "tftp://host/rom_net_upgrade.bin")
        self.assertEqual(parsed.login, "demo_1500")
        self.assertEqual(parsed.secret, "demo_1500@sunmedia")
        self.assertEqual(parsed.total_size, len(block))
        self.assertEqual(parsed.declared_length, len(block) - 2)

    def test_net_metadata_rejects_malformed_blocks(self) -> None:
        for bad in (
            _net_block(declared_delta=1),
            _net_block(declared_delta=-1),
            _net_block(strip_final_nul=True),
            _net_block(user=b""),
            _net_block(url=b"http://host/x"),
            _net_block(user=b"bad\xffname"),
            b"\x02\x00a\x00",
        ):
            self.assertIsNone(T.parse_net_metadata(bad, 0), bad)

    def test_mini_image_headers_and_trailer_verify(self) -> None:
        img, sphe, ldr = _mini_image()
        main = T.find_main_header(img)
        loader = T.find_loader_header(img, [0x1000, 0x2000, 0x3000])
        trailer = T.check_trailer(img)
        self.assertIsNotNone(main)
        self.assertIsNotNone(loader)
        self.assertTrue(trailer.verified)
        assert main and loader
        self.assertEqual((main.offset, loader.offset), (sphe, ldr))
        self.assertTrue(main.header_verified and main.span_verified and main.extent_self_consistent)
        self.assertTrue(loader.span_verified and loader.extent_self_consistent)

    def test_unaligned_loader_is_not_accepted(self) -> None:
        img, sphe, ldr = _mini_image(unaligned_loader=True)
        self.assertIsNone(T.find_loader_header(img, [0x1000, 0x2000, 0x3000]))
        self.assertIsNotNone(T.find_main_header(img))

    def test_header_crc_tamper_rejected(self) -> None:
        img, sphe, ldr = _mini_image()
        bad = bytearray(img)
        bad[sphe + 0x20] ^= 0x01  # inside [0, 0xFC), outside main span
        self.assertIsNone(T.find_main_header(bytes(bad)))

    def test_main_span_tamper_detected_by_crc_helper(self) -> None:
        img, sphe, ldr = _mini_image()
        bad = bytearray(img)
        bad[0x3100] ^= 0x80
        found = T.find_main_header(bytes(bad))
        # Extent + header CRC still hold, so candidate is returned unverified.
        self.assertIsNotNone(found)
        assert found is not None
        self.assertTrue(found.header_verified)
        self.assertFalse(found.span_verified)
        self.assertFalse(T.check_trailer(bytes(bad)).verified)

    def test_loader_span_tamper_rejected(self) -> None:
        img, _, _ = _mini_image()
        bad = bytearray(img)
        bad[0x2400] ^= 0x01
        self.assertIsNone(T.find_loader_header(bytes(bad), [0x1000, 0x2000]))

    def test_trailer_detects_every_single_bit_flip_sampled(self) -> None:
        img, _, _ = _mini_image()
        for byte_off in (0, 0x123, 0x2345, 0x4001, 0x5FEF):
            for bit in (0, 3, 7):
                bad = bytearray(img)
                bad[byte_off] ^= 1 << bit
                self.assertFalse(T.check_trailer(bytes(bad)).verified, (byte_off, bit))


class RepackHelperTests(unittest.TestCase):
    def test_repack_fixes_outer_crcs_without_mutating_caller_buffer(self) -> None:
        img, sphe, ldr = _mini_image()
        caller = bytearray(img)
        caller[0x2100] ^= 0x55  # loader span
        caller[0x3200] ^= 0xAA  # main span
        before = bytes(caller)
        res = T.repack_verified_crcs(caller, main_offset=sphe, loader_offset=ldr)
        self.assertEqual(bytes(caller), before, "caller's bytearray must not be modified in place")
        changed = {p.field for p in res.patches if p.changed}
        self.assertEqual(changed, {"LOADER+0x0E", "SPHE+0x08", "SPHE+0xFC", "!BCV-crc32be"})
        self.assertIn("unresolved", res.unresolved_note)
        fixed = bytes(res.image)
        self.assertTrue(T.find_loader_header(fixed, [0x2000]).span_verified)  # type: ignore[union-attr]
        self.assertTrue(T.find_main_header(fixed).span_verified)  # type: ignore[union-attr]
        self.assertTrue(T.check_trailer(fixed).verified)

        # Idempotent on an already-valid image.
        again = T.repack_verified_crcs(fixed, main_offset=sphe, loader_offset=ldr)
        self.assertEqual(bytes(again.image), fixed)
        self.assertEqual(again.as_dict()["changed_fields"], [])

    def test_repack_refuses_bad_magic_or_short_input(self) -> None:
        img, sphe, ldr = _mini_image()
        with self.assertRaises(ValueError):
            T.repack_verified_crcs(b"short", main_offset=sphe, loader_offset=ldr)
        bad_tr = bytearray(img)
        bad_tr[-8:-4] = b"XXXX"
        with self.assertRaises(ValueError):
            T.repack_verified_crcs(bad_tr, main_offset=sphe, loader_offset=ldr)
        with self.assertRaises(ValueError):
            T.repack_verified_crcs(img, main_offset=sphe + 0x1000, loader_offset=ldr)


# --------------------------------------------------------------------------- #
# Pure helpers: strict LZMA-Alone contract + synthetic MIPS control
# --------------------------------------------------------------------------- #


class LzmaAloneTests(unittest.TestCase):
    def test_reference_dict_headers_known_and_unknown_size(self) -> None:
        plain = T.build_synthetic_mips_payload()
        for dict_size, prefix in ((1 << 23, "5d00008000"), (1 << 24, "5d00000001")):
            for known in (True, False):
                packed = T.encode_lzma_alone(plain, dict_size=dict_size, known_size=known)
                self.assertTrue(packed.hex().startswith(prefix), (dict_size, known))
                res = T.decode_lzma_alone(packed)
                self.assertTrue(res.accepted, res.reason)
                self.assertEqual(res.output, plain)
                assert res.params is not None
                self.assertEqual((res.params.lc, res.params.lp, res.params.pb), (3, 0, 2))
                self.assertEqual(res.params.dict_size, dict_size)
                self.assertEqual(res.params.declared_size, len(plain) if known else None)

    def test_invalid_property_bytes_rejected(self) -> None:
        params, _ = T.parse_lzma_alone_header(b"\x5d" + b"\x00" * 12)
        self.assertIsNotNone(params)
        for bad_props in (225, 255):
            p, reason = T.parse_lzma_alone_header(bytes([bad_props]) + b"\x00" * 12)
            self.assertIsNone(p)
            self.assertIn(">= 225", reason)
        # props = (0*5 + 4)*9 + 4 = 220 -> lc=4, lp=4 -> lc+lp = 8 > 4.
        p, reason = T.parse_lzma_alone_header(bytes([220]) + b"\x00" * 12)
        self.assertIsNone(p)
        self.assertIn("lc+lp=4+4", reason)
        p, reason = T.parse_lzma_alone_header(b"\x5d\x00")
        self.assertIsNone(p)
        self.assertIn("< 13-byte", reason)

    def test_trailing_bytes_rejected(self) -> None:
        packed = T.encode_lzma_alone(T.build_synthetic_mips_payload())
        res = T.decode_lzma_alone(packed + b"\xff" * 16)
        self.assertFalse(res.accepted)
        self.assertIn("trailing", res.reason)
        self.assertEqual(res.trailing_bytes, 16)

    def test_truncated_stream_rejected(self) -> None:
        plain = T.build_synthetic_mips_payload()
        for known in (True, False):
            packed = T.encode_lzma_alone(plain, known_size=known)
            res = T.decode_lzma_alone(packed[:-3])
            self.assertFalse(res.accepted, (known, res.reason))

    def test_declared_size_mismatch_rejected(self) -> None:
        import lzma

        plain = T.build_synthetic_mips_payload()
        unknown = T.encode_lzma_alone(plain, known_size=False)
        # Claiming *more* output than the unknown-size EOS produces must fail
        # either at EOS or at the explicit size equality check.
        larger = T.with_known_lzma_size(unknown, len(plain) + 16)
        res = T.decode_lzma_alone(larger)
        self.assertFalse(res.accepted, res.reason)
        # Corrupting props into an invalid stream raises LZMAError -> rejected.
        corrupt = bytes([0x5D, 0x00, 0x00, 0x80, 0x00]) + b"\xff" * 8 + b"\xff" * 32
        try:
            lzma.decompress(corrupt, format=lzma.FORMAT_ALONE)
        except lzma.LZMAError:
            pass
        self.assertFalse(T.decode_lzma_alone(corrupt).accepted)

    def test_output_cap_enforced(self) -> None:
        plain = T.build_synthetic_mips_payload()
        packed = T.encode_lzma_alone(plain)
        res = T.decode_lzma_alone(packed, max_output=128)
        self.assertFalse(res.accepted)
        self.assertIn("cap", res.reason)
        unknown = T.encode_lzma_alone(plain, known_size=False)
        res_unknown = T.decode_lzma_alone(unknown, max_output=128)
        self.assertFalse(res_unknown.accepted)
        self.assertIn("cap", res_unknown.reason)

    def test_synthetic_mips_validator_checks_structure(self) -> None:
        good = T.build_synthetic_mips_payload()
        self.assertEqual(T.validate_synthetic_mips_payload(good), [])
        bad_pro = b"\x00" * 4 + good[4:]
        self.assertTrue(any("prologue" in p for p in T.validate_synthetic_mips_payload(bad_pro)))
        bad_banner = good.replace(T.FIXTURE_BANNER, b"X" * len(T.FIXTURE_BANNER))
        self.assertTrue(any("banner" in p for p in T.validate_synthetic_mips_payload(bad_banner)))
        self.assertTrue(T.validate_synthetic_mips_payload(good[:-4]))
        self.assertTrue(any("epilogue" in p for p in T.validate_synthetic_mips_payload(good[:52] + b"\x00" * 16 + good[68:])))

    def test_with_known_size_rejects_short_header(self) -> None:
        with self.assertRaises(ValueError):
            T.with_known_lzma_size(b"\x5d\x00", 10)


# --------------------------------------------------------------------------- #
# Pure helpers: block census, probes, stored digest audit, log tool name
# --------------------------------------------------------------------------- #


class BlockAndProbeTests(unittest.TestCase):
    def test_block_runs_and_fill_exclusion(self) -> None:
        other = bytes(range(16))
        blob = (
            PATTERN_A  # singleton: counted, not a >=2 run
            + b"\x11" * 16
            + PATTERN_A * 3
            + PATTERN_B
            + other * 2
            + b"\x00" * 32
            + b"\xff" * 32
            + b"\xaa" * 8
        )
        prof = T.analyse_blocks(blob, file_offset=0x1000)
        self.assertEqual(prof["pattern_a_blocks"], 4)
        self.assertEqual(prof["pattern_a_runs_ge2"], [{"rel_offset": "0x0000020", "file_offset": "0x0001020", "blocks": 3}])
        self.assertEqual(prof["pattern_b_blocks"], 1)
        # PATTERN_B occurs once, so only PA (x4) and other (x2) repeat.
        self.assertEqual(prof["repeated_distinct"], 2)
        self.assertEqual(prof["other_repeated_distinct"], 1)
        self.assertEqual(prof["length_mod_16"], 8)
        self.assertTrue(prof["len_minus_8_mod_16_zero"])

    def test_compressor_probes_distinguish_real_stream_from_noise(self) -> None:
        packed = zlib.compress(b"SPHE15 transform probe\n" * 4000)
        probes = T.probe_stdlib_compressors(packed)
        self.assertTrue(probes["zlib"].startswith("candidate"), probes["zlib"])
        self.assertTrue(T.any_compressor_candidate(probes))
        rng = random.Random(0x44)
        noise = bytes(rng.getrandbits(8) for _ in range(16384))
        neg = T.probe_stdlib_compressors(noise)
        self.assertFalse(T.any_compressor_candidate(neg), neg)

    def test_short_accidental_deflate_is_not_a_candidate(self) -> None:
        raw = zlib.compress(b"A" * 8000)[2:-4] + b"\x00" * 4096
        verdict = T.probe_stdlib_compressors(raw)["raw-deflate"]
        self.assertTrue(verdict.startswith("rejected"), verdict)

    def test_stored_digest_audit_positive_and_negative(self) -> None:
        blob = b"123456789" * 100
        pos = T.audit_stored_digest(blob, T.crc32_mpeg2(blob))
        self.assertTrue(pos["verified"])
        self.assertIn("crc32_mpeg2_le", pos["matched"])
        pos_be = T.audit_stored_digest(blob, T.bswap32(T.crc32_mpeg2(blob)))
        self.assertIn("crc32_mpeg2_be", pos_be["matched"])
        neg = T.audit_stored_digest(blob, 0x12345678)
        self.assertFalse(neg["verified"])
        self.assertEqual(neg["matched"], [])

    def test_log_entry_tool_name_override_and_default(self) -> None:
        base = dict(
            phase="04",
            action="unit-test",
            command="python3 tools/decode_payloads scan",
            input_record={"path": "bin/x.bin", "sha256": "a" * 64, "size": 1},
            outputs=[],
        )
        self.assertEqual(prov.log_entry(**base)["tool"]["name"], "tools/baseline.py")
        custom = prov.log_entry(**base, tool_name="tools/decode_payloads")
        self.assertEqual(custom["tool"]["name"], "tools/decode_payloads")


# --------------------------------------------------------------------------- #
# Artifact: solved integrity layers and header identity
# --------------------------------------------------------------------------- #


class ArtifactIntegrityTests(_ArtifactBacked):
    def test_four_outer_crc_values_and_ranges(self) -> None:
        main = self.analysis.main_header
        ldr = self.analysis.loader_header
        tr = self.analysis.trailer
        assert main and ldr and tr
        self.assertEqual(main.offset, EXPECTED["sphe_offset"])
        self.assertEqual(main.stored_header_crc, EXPECTED["sphe_header_crc"])
        self.assertEqual(main.computed_header_crc, EXPECTED["sphe_header_crc"])
        self.assertEqual((main.span_start, main.span_end), EXPECTED["sphe_span"])
        self.assertEqual(main.file_len, 0xC3A000)
        self.assertEqual(main.computed_span_crc, EXPECTED["sphe_span_crc"])
        self.assertEqual(ldr.offset, EXPECTED["loader_offset"])
        self.assertEqual((ldr.span_start, ldr.span_end), EXPECTED["loader_span"])
        self.assertEqual(ldr.file_len, 0x2E678)
        self.assertEqual(ldr.computed_span_crc, EXPECTED["loader_span_crc"])
        self.assertEqual(tr.offset, 0xCBC000)
        self.assertEqual(tr.computed_crc, EXPECTED["trailer_crc"])
        self.assertTrue(main.header_verified and main.span_verified and ldr.span_verified and tr.verified)

    def test_header_identity_and_stamp(self) -> None:
        main, ldr = self.analysis.main_header, self.analysis.loader_header
        assert main and ldr
        self.assertEqual(main.rtc.iso(), EXPECTED["rtc"])
        self.assertEqual(ldr.rtc, main.rtc)
        self.assertEqual(main.oui_hex, EXPECTED["oui"])
        self.assertEqual(ldr.oui_hex, EXPECTED["oui"])
        self.assertEqual((main.sw_model, main.sw_version, main.hw_model, main.hw_version), (98, 1, 98, 19))
        self.assertEqual((ldr.sw_model, ldr.hw_model, ldr.hw_version), (98, 98, 19))
        self.assertEqual(main.demux_bytes_hex, "00ff04ff05")
        self.assertEqual(bytes(ldr.demux_bytes).hex(), "00ff04ff05")
        self.assertEqual(ldr.hwinfo_marker_hex, "1122334455")

    def test_tftp_metadata_and_secondary_copy(self) -> None:
        main = self.analysis.main_header
        copy = self.analysis.metadata_copy
        assert main and main.net and copy
        self.assertEqual(main.net.declared_length, 75)
        self.assertEqual(main.net.total_size, 77)
        self.assertEqual(main.net.tftp_url, EXPECTED["tftp_url"])
        self.assertEqual(main.net.login, "demo_1500")
        self.assertEqual(main.net.secret, "demo_1500@sunmedia")
        self.assertEqual(copy.offset, EXPECTED["secondary_net"])
        self.assertEqual(copy.total_size, 0x4D)
        self.assertEqual(
            self.data[copy.offset : copy.end],
            self.data[main.net.offset : main.net.end],
        )
        # Surrounding 0xFF bytes are the flash gap, NOT an in-record prefix.
        self.assertEqual(self.data[copy.offset : copy.offset + 2], b"\x4b\x00")

    def test_in_memory_mutate_detect_repack_restore_roundtrip(self) -> None:
        main, ldr = self.analysis.main_header, self.analysis.loader_header
        assert main and ldr
        mutated = bytearray(self.data)
        mutated[0x81000 + 0x123] ^= 0x01  # inside payload-3 / main span
        self.assertFalse(T.find_main_header(bytes(mutated)).span_verified)  # type: ignore[union-attr]
        self.assertFalse(T.check_trailer(bytes(mutated)).verified)

        fixed = T.repack_verified_crcs(mutated, main_offset=main.offset, loader_offset=ldr.offset)
        self.assertEqual(bytes(mutated[:4]), self.data[:4])
        self.assertTrue(T.find_main_header(bytes(fixed.image)).span_verified)  # type: ignore[union-attr]
        self.assertTrue(T.check_trailer(bytes(fixed.image)).verified)
        self.assertIn("unresolved", fixed.unresolved_note)

        # Flip the same byte back and recompute: exact original image restored.
        restored_mut = bytearray(fixed.image)
        restored_mut[0x81000 + 0x123] ^= 0x01
        restored = T.repack_verified_crcs(restored_mut, main_offset=main.offset, loader_offset=ldr.offset)
        self.assertEqual(bytes(restored.image), self.data)
        self.assertEqual(hashlib.sha256(restored.image).hexdigest(), EXPECTED["sha256"])


# --------------------------------------------------------------------------- #
# Artifact: region decisions, block geometry, digests and blockers
# --------------------------------------------------------------------------- #


class ArtifactRegionAndBlockerTests(_ArtifactBacked):
    def test_region_counts_and_no_fake_outputs(self) -> None:
        regions = self.analysis.regions
        self.assertEqual(len(regions), EXPECTED["regions"])
        decoded = [r for r in regions if r.status == "decoded-verified"]
        blocked = [r for r in regions if r.status == "inaccessible"]
        self.assertEqual(len(decoded), EXPECTED["decoded_regions"])
        self.assertEqual(len(blocked), EXPECTED["inaccessible_regions"])
        self.assertFalse(any(r.status == "failed" for r in regions))
        self.assertEqual({r.definition.name for r in decoded}, set(T.PLAINTEXT_SEGMENTS))
        self.assertEqual({r.definition.name for r in blocked}, set(T.OPAQUE_SEGMENTS))
        for r in blocked:
            self.assertEqual(r.output, "")
            self.assertIsNone(r.output_sha256)
            self.assertIsNone(r.output_size)
            self.assertIsNotNone(r.blocker_id)

    def test_verbatim_outputs_equal_source_slices_and_phase03_hashes(self) -> None:
        with open(REPO_ROOT / "segments" / "manifest.csv", encoding="utf-8", newline="") as handle:
            ph03 = {row["segment"]: row for row in csv.DictReader(handle)}
        for r in self.analysis.regions:
            if r.status != "decoded-verified":
                continue
            d = r.definition
            src = self.data[d.offset : d.end]
            self.assertEqual(r.output_sha256, hashlib.sha256(src).hexdigest())
            self.assertEqual(r.output_md5, hashlib.md5(src).hexdigest())
            self.assertEqual(r.output_sha256, ph03[d.name]["sha256"])

    def test_rec1_descriptor_is_probable_and_outside_inner_spans(self) -> None:
        rec1 = next(r for r in self.analysis.regions if r.definition.name == "descriptor-record@0x0010000")
        self.assertEqual(rec1.confidence, "probable")
        self.assertFalse(rec1.stored_range_authenticated)
        self.assertTrue(any("!BCV" in c for c in rec1.integrity_coverage))

    def test_all_opaque_regions_reject_stdlib_compressors(self) -> None:
        for r in self.analysis.regions:
            if r.status == "inaccessible":
                self.assertFalse(T.any_compressor_candidate(r.probes), (r.definition.name, r.probes))
                self.assertIn("rejected", r.probes["lzma-alone-strict"])

    def test_opaque_stored_coverage_split(self) -> None:
        inner = {r.definition.name for r in self.analysis.regions if r.status == "inaccessible" and r.stored_range_authenticated}
        outer = {r.definition.name for r in self.analysis.regions if r.status == "inaccessible" and not r.stored_range_authenticated}
        self.assertEqual(inner, {"payload-2", "mid-payload", "payload-3", "bulk-tail", "pre-header"})
        self.assertEqual(outer, {"head-block-1", "head-block-2", "config-area", "payload-1"})

    def test_pattern_a_alignment_and_half_pairing(self) -> None:
        pa = self.analysis.whole_image_patterns
        self.assertEqual(pa["pattern_a_total"], EXPECTED["pattern_a"])
        self.assertEqual(pa["pattern_a_alignment_phases"], [0])
        self.assertEqual(pa["pattern_a_half0_8byte_aligned"], 1064)
        self.assertEqual(pa["pattern_a_half1_8byte_aligned"], 1064)
        self.assertEqual(pa["pattern_a_paired_halves"], 1064)
        self.assertEqual(pa["pattern_a_unaligned16_half0"], 0)
        by_name = {r.definition.name: r for r in self.analysis.regions}
        counts = {n: by_name[n].blocks["pattern_a_blocks"] for n in T.ECB_STRUCTURED_SEGMENTS}
        self.assertEqual(counts, {"head-block-2": 11, "config-area": 953, "payload-1": 39, "pre-header": 61})
        self.assertEqual(sum(counts.values()), 1064)

    def test_pattern_b_stride_table(self) -> None:
        pb = self.analysis.whole_image_patterns["pattern_b"]
        self.assertEqual(pb["count"], EXPECTED["pattern_b"])
        self.assertTrue(pb["all_mod16_zero"])
        self.assertEqual(pb["record_base_file_offset"], "0x0001330")
        self.assertEqual(pb["lane_counts"], {"0x0000000": 16, "0x0000010": 16, "0x0000020": 5})
        self.assertEqual(pb["record_index_span"], [0, 46])
        self.assertEqual(pb["records_in_span"], 47)

    def test_mod16_eq_8_and_block_split(self) -> None:
        mod8 = {r.definition.name for r in self.analysis.regions if r.blocks["len_minus_8_mod_16_zero"]}
        self.assertEqual(mod8, set(T.MOD16_EQ_8_SEGMENTS))
        by_name = {r.definition.name: r for r in self.analysis.regions}
        for name in ("head-block-2", "config-area", "payload-1"):
            self.assertGreaterEqual(int(by_name[name].blocks["repeated_distinct"]), 40, name)
        self.assertEqual(by_name["pre-header"].blocks["repeated_distinct"], 1)
        for name in T.NONREPEATING_OPAQUE_SEGMENTS:
            self.assertLessEqual(int(by_name[name].blocks["repeated_distinct"]), 1, name)

    def test_per_module_digests_unresolved_and_stale_slots_preserved(self) -> None:
        audits = self.analysis.digest_audits
        self.assertEqual(len(audits), 7)
        self.assertFalse(any(a["verified"] for a in audits))
        by_seg = {a["segment"]: a for a in audits}
        self.assertEqual(by_seg["payload-1"]["expected"], "0x0297290C")
        self.assertEqual(by_seg["payload-3"]["expected"], "0x644738E5")
        self.assertEqual(by_seg["bulk-tail"]["expected"], "0x969A46B2")
        stale = {a["expected"] for a in audits if str(a["segment"]).startswith("empty-slot@")}
        self.assertEqual(stale, {"0x80EFD916", "0xA645B9CC"})

    def test_nine_blockers_are_specific_and_trace_to_raw_evidence(self) -> None:
        blockers = self.analysis.blockers
        self.assertEqual(len(blockers), 9)
        by_region = {r.definition.name: r for r in self.analysis.regions}
        for b in blockers:
            self.assertIn(b["region"], by_region)
            self.assertTrue(b["exact_blocker"])
            self.assertGreaterEqual(len(b["missing_requirements"]), 2, b["region"])
            self.assertGreaterEqual(len(b["ruled_out"]), 4, b["region"])
            self.assertTrue(b["validation_oracle"])
            self.assertTrue(b["stored_bytes_authenticated_by"])
            self.assertIn(by_region[b["region"]].input_sha256, b["raw_evidence"])
        self.assertEqual(len({b["exact_blocker"] for b in blockers}), 9)
        self.assertIn("m_config", json.dumps(blockers))

    def test_gaps_partition_full_image(self) -> None:
        gaps = self.analysis.gaps
        self.assertEqual(len(gaps), EXPECTED["gaps"])
        self.assertEqual(sum(int(g["length_dec"]) for g in gaps), EXPECTED["gap_bytes"])
        self.assertTrue(all(g["fill"] in ("0x00", "0xFF") for g in gaps))
        total = sum(d.length for d in self.analysis.segment_defs) + EXPECTED["gap_bytes"]
        self.assertEqual(total, EXPECTED["size"])

    def test_synthetic_fixture_is_deterministic_and_verified(self) -> None:
        fx = self.analysis.fixture
        plain = T.build_synthetic_mips_payload()
        packed = T.encode_lzma_alone(plain)
        self.assertTrue(fx["roundtrip_verified"])
        self.assertEqual(fx["mips_checks_failed"], [])
        self.assertEqual(fx["packed_sha256"], hashlib.sha256(packed).hexdigest())
        self.assertEqual(fx["unpacked_sha256"], hashlib.sha256(plain).hexdigest())
        self.assertTrue(str(fx["packed_header_hex"]).startswith("5d00008000"))


# --------------------------------------------------------------------------- #
# Checks, serialisation and committed products
# --------------------------------------------------------------------------- #


class CheckAndReportTests(_ArtifactBacked):
    def test_all_core_checks_pass_and_count_is_stable(self) -> None:
        checks = self.analysis.checks()
        self.assertEqual(len(checks), EXPECTED["core_checks"])
        failures = [c for c in checks if not c["passed"]]
        self.assertEqual(failures, [], json.dumps(failures, indent=2))
        again = [(c["check"], c["passed"]) for c in self.analysis.checks()]
        self.assertEqual([(c["check"], c["passed"]) for c in checks], again)

    def test_json_and_summary_trace_to_artifact(self) -> None:
        doc = self.analysis.as_dict()
        self.assertEqual(doc["schema"], "thdpl/transform-evidence/v1")
        self.assertEqual(doc["phase"], "04")
        self.assertEqual(doc["artifact"]["sha256"], EXPECTED["sha256"])
        self.assertEqual(doc["artifact"]["size"], EXPECTED["size"])
        s = self.analysis.summary()
        self.assertEqual(s["regions"], 16)
        self.assertEqual(s["decoded_verified_regions"], 7)
        self.assertEqual(s["inaccessible_regions"], 9)
        self.assertEqual(s["blockers"], 9)
        self.assertEqual(s["checks_passed"], s["checks_total"])

    def test_evidence_preserves_confirmed_and_unresolved(self) -> None:
        ids = {e["id"] for e in self.analysis.evidence}
        self.assertTrue({"T01", "T03", "T04", "T10", "T11"} <= ids)
        self.assertTrue(any(e["confidence"].startswith("confirmed") for e in self.analysis.evidence))
        self.assertTrue(any(e["confidence"].startswith("unresolved") for e in self.analysis.evidence))

    def test_markdown_is_deterministic_complete_and_portable(self) -> None:
        text = T.render_markdown(self.analysis)
        self.assertEqual(text, T.render_markdown(self.analysis))
        self.assertNotIn(str(REPO_ROOT), text)
        self.assertNotIn(str(Path.home()), text)
        self.assertNotIn("work/", text)
        for needle in (
            "PHASE 04",
            "Verdict",
            "CRC-32/MPEG-2",
            "0x29644D21",
            "0x358E66DF",
            "0xDB1E7B0A",
            "0x53EF35DD",
            "PATTERN_A",
            "PATTERN_B",
            "repack",
            "Per-module digest",
            "exact blockers",
            "Exit-criterion",
            "unresolved",
            "m_config",
        ):
            self.assertIn(needle, text)
        for r in self.analysis.regions:
            self.assertIn(r.definition.name, text)
        for b in self.analysis.blockers:
            self.assertIn(b["id"], text)


class CommittedProductTests(_ArtifactBacked):
    def test_committed_report_json_matches_fresh_analysis(self) -> None:
        committed = json.loads((REPORTS / "transform-pipeline.json").read_text(encoding="utf-8"))
        fresh = self.analysis.as_dict()
        self.assertEqual(committed, fresh)

    def test_committed_report_markdown_is_current(self) -> None:
        self.assertEqual(
            (REPORTS / "transform-pipeline.md").read_text(encoding="utf-8"),
            T.render_markdown(self.analysis),
        )

    def test_committed_manifests_match_fresh_rows(self) -> None:
        cli = _load_cli_module()
        doc = json.loads((DECODED / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(doc, cli.manifest_document(self.analysis))
        self.assertEqual(doc["schema"], "thdpl/decoded-manifest/v1")
        self.assertEqual(doc["artifact"]["sha256"], EXPECTED["sha256"])
        self.assertEqual(len(doc["outputs"]), EXPECTED["materialised"])
        self.assertEqual(len(doc["inaccessible_regions"]), EXPECTED["inaccessible_regions"])
        csv_text = (DECODED / "manifest.csv").read_text(encoding="utf-8")
        self.assertEqual(csv_text, cli.render_manifest_csv(doc["outputs"]))
        rows = list(csv.DictReader(csv_text.splitlines()))
        self.assertEqual(len(rows), EXPECTED["materialised"])
        for row in rows:
            params = json.loads(row["decoder_params"])
            self.assertIsInstance(params, dict)

    def test_present_decoded_files_match_manifest(self) -> None:
        doc = json.loads((DECODED / "manifest.json").read_text(encoding="utf-8"))
        for row in doc["outputs"]:
            path = REPO_ROOT / row["output"]
            if not path.is_file():
                continue
            payload = path.read_bytes()
            self.assertEqual(len(payload), int(row["output_size"]), path.name)
            self.assertEqual(hashlib.sha256(payload).hexdigest(), row["sha256"], path.name)
            self.assertEqual(hashlib.md5(payload).hexdigest(), row["md5"], path.name)


# --------------------------------------------------------------------------- #
# CLI integration
# --------------------------------------------------------------------------- #


class CliTests(_ArtifactBacked):
    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        cls._tmp = tempfile.TemporaryDirectory()
        cls.out_a = Path(cls._tmp.name) / "a"
        cls.out_b = Path(cls._tmp.name) / "b"
        for out in (cls.out_a, cls.out_b):
            completed = cls._run_static("scan", "--out-dir", str(out), "--no-log")
            if completed.returncode != 0:
                raise AssertionError(completed.stdout + completed.stderr)

    @classmethod
    def tearDownClass(cls) -> None:
        if hasattr(cls, "_tmp"):
            cls._tmp.cleanup()

    @staticmethod
    def _run_static(*args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(CLI), *args],
            capture_output=True,
            text=True,
            timeout=180,
        )

    def _run(self, *args: str) -> subprocess.CompletedProcess:
        return self._run_static(*args)

    @staticmethod
    def _tree_digests(root: Path) -> dict[str, str]:
        return {
            p.relative_to(root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(root.rglob("*"))
            if p.is_file()
        }

    def test_scan_out_dir_is_hermetic_and_byte_identical_to_committed(self) -> None:
        self.assertFalse((self.out_a / "analysis-log.jsonl").exists())
        self.assertEqual(
            (self.out_a / "transform-pipeline.json").read_bytes(),
            (REPORTS / "transform-pipeline.json").read_bytes(),
        )
        self.assertEqual(
            (self.out_a / "transform-pipeline.md").read_bytes(),
            (REPORTS / "transform-pipeline.md").read_bytes(),
        )
        for name in ("manifest.csv", "manifest.json"):
            self.assertEqual(
                (self.out_a / "decoded" / name).read_bytes(),
                (DECODED / name).read_bytes(),
                name,
            )
        doc = json.loads((self.out_a / "decoded" / "manifest.json").read_text(encoding="utf-8"))
        for row in doc["outputs"]:
            rel_path = Path(row["output"]).relative_to("decoded")
            produced = self.out_a / "decoded" / rel_path
            self.assertTrue(produced.is_file(), rel_path)
            self.assertEqual(hashlib.sha256(produced.read_bytes()).hexdigest(), row["sha256"])

    def test_no_log_scan_is_deterministic_across_directories(self) -> None:
        self.assertEqual(self._tree_digests(self.out_a), self._tree_digests(self.out_b))
        self.assertEqual(len(self._tree_digests(self.out_a)), 4 + EXPECTED["materialised"])

    def test_scan_removes_stale_generated_binaries_in_out_dir(self) -> None:
        stale = self.out_a / "decoded" / "obsolete.bin"
        stale.write_bytes(b"stale")
        stale_fx = self.out_a / "decoded" / "fixtures" / "obsolete.lzma"
        stale_fx.write_bytes(b"stale")
        completed = self._run("scan", "--out-dir", str(self.out_a), "--no-log")
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        self.assertFalse(stale.exists())
        self.assertFalse(stale_fx.exists())

    def test_product_checks_detect_missing_tampered_and_unlisted_files(self) -> None:
        cli = _load_cli_module()
        empty = Path(self._tmp.name) / "empty"
        empty.mkdir()
        orig_rep, orig_dec = cli.reports_dir, cli.decoded_dir
        try:
            cli.reports_dir = lambda: empty  # type: ignore[assignment]
            cli.decoded_dir = lambda: empty / "decoded"  # type: ignore[assignment]
            checks = {c["check"]: c for c in cli.product_checks(self.analysis)}
            self.assertFalse(checks["committed-phase04-products-current"]["passed"])
            self.assertFalse(checks["materialised-decoded-files-match-manifest"]["passed"])

            cli.reports_dir = lambda: self.out_b  # type: ignore[assignment]
            cli.decoded_dir = lambda: self.out_b / "decoded"  # type: ignore[assignment]
            checks = {c["check"]: c for c in cli.product_checks(self.analysis)}
            self.assertTrue(checks["committed-phase04-products-current"]["passed"], checks)
            self.assertTrue(checks["materialised-decoded-files-match-manifest"]["passed"], checks)

            target = self.out_b / "decoded" / "loader-record.bin"
            good = target.read_bytes()
            target.write_bytes(b"\x00" + good[1:])
            checks = {c["check"]: c for c in cli.product_checks(self.analysis)}
            self.assertTrue(checks["committed-phase04-products-current"]["passed"])
            self.assertFalse(checks["materialised-decoded-files-match-manifest"]["passed"])
            target.write_bytes(good)

            rogue = self.out_b / "decoded" / "rogue.bin"
            rogue.write_bytes(b"rogue")
            checks = {c["check"]: c for c in cli.product_checks(self.analysis)}
            self.assertFalse(checks["materialised-decoded-files-match-manifest"]["passed"])
            self.assertIn("unlisted", str(checks["materialised-decoded-files-match-manifest"]["observed"]))
            rogue.unlink()

            md_path = self.out_b / "transform-pipeline.md"
            good_md = md_path.read_text(encoding="utf-8")
            md_path.write_text(good_md + "\nstale\n", encoding="utf-8")
            checks = {c["check"]: c for c in cli.product_checks(self.analysis)}
            self.assertFalse(checks["committed-phase04-products-current"]["passed"])
            md_path.write_text(good_md, encoding="utf-8")
        finally:
            cli.reports_dir, cli.decoded_dir = orig_rep, orig_dec

    def test_verify_and_verify_json_pass_twenty_one_checks(self) -> None:
        text = self._run("verify")
        self.assertEqual(text.returncode, 0, text.stdout + text.stderr)
        self.assertIn(f"{EXPECTED['verify_checks']}/{EXPECTED['verify_checks']} checks passed", text.stdout)
        machine = self._run("verify", "--json")
        self.assertEqual(machine.returncode, 0, machine.stderr)
        payload = json.loads(machine.stdout)
        self.assertEqual(payload["schema"], "thdpl/phase04-verify/v1")
        self.assertEqual(payload["total"], EXPECTED["verify_checks"])
        self.assertEqual(payload["passed"], payload["total"])
        self.assertTrue(all(c["passed"] for c in payload["checks"]))

    def test_manifest_regions_blockers_and_summary(self) -> None:
        man = self._run("manifest", "--json")
        self.assertEqual(man.returncode, 0, man.stderr)
        man_doc = json.loads(man.stdout)
        self.assertEqual(len(man_doc["outputs"]), EXPECTED["materialised"])
        self.assertEqual(len(man_doc["inaccessible_regions"]), EXPECTED["inaccessible_regions"])

        regs = self._run("regions", "--json")
        self.assertEqual(regs.returncode, 0, regs.stderr)
        self.assertEqual(len(json.loads(regs.stdout)["regions"]), EXPECTED["regions"])

        blk = self._run("blockers")
        self.assertEqual(blk.returncode, 0, blk.stderr)
        self.assertIn("B-payload-3", blk.stdout)
        self.assertIn("9 inaccessible regions", blk.stdout)
        blk_json = json.loads(self._run("blockers", "--json").stdout)
        self.assertEqual(len(blk_json["blockers"]), 9)

        summ = self._run("summary")
        self.assertEqual(summ.returncode, 0, summ.stderr)
        payload = json.loads(summ.stdout)
        self.assertEqual(payload["size"], EXPECTED["size"])
        self.assertEqual(payload["checks_passed"], payload["checks_total"])

    def test_missing_or_mismatched_input_exits_two(self) -> None:
        missing = self._run("verify", "--input", str(REPO_ROOT / "bin" / "does-not-exist.bin"))
        self.assertEqual(missing.returncode, 2)
        self.assertIn("ERROR", missing.stdout)
        with tempfile.NamedTemporaryFile(suffix=".bin") as handle:
            handle.write(b"\x00" * EXPECTED["size"])
            handle.flush()
            wrong = self._run("summary", "--input", handle.name)
            self.assertEqual(wrong.returncode, 2)
            self.assertIn("ERROR", wrong.stdout)


if __name__ == "__main__":
    unittest.main()
