"""PHASE 02 evidence aggregation for hardware and ISA identification.

The module deliberately records candidates instead of selecting an ISA from the
``SPHE15`` label alone.  It combines byte-level observations from PHASE 01 with
pinned public references, then keeps family-level evidence separate from
firmware-specific conclusions.

No decoder, emulator, or third-party package is required.  The supplied image
is read-only; this module neither extracts nor transforms payload bytes.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from . import __version__
from .artifact import display_path
from .container import ImageMap, entropy, hexs

PHASE = "02"
REPORT_SCHEMA = "thdpl/phase02-platform-identification/v1"
VERIFY_SCHEMA = "thdpl/phase02-verify/v1"

# Reference IDs are stable and used by both the Markdown report and CSV table.
# URLs point to specific source revisions where possible.  These sources are
# leads, not substitutes for matching-board documentation or decoded bytes.
REFERENCES: tuple[dict[str, str], ...] = (
    {
        "id": "R1",
        "title": "Team-Proton public Linux 4.4.7 SPHE15xx BSP configuration",
        "url": (
            "https://github.com/Team-Proton/linux-sunplus-15xx/blob/"
            "5d783f95fb7c7f1b84fd2e3c62e61e82ff8e53ad/linux-4.4.7/.config"
        ),
        "scope": "family-level reference only",
        "relevance": (
            "The config selects CONFIG_SPHE1512, CONFIG_CPU_MIPS32_R2 and "
            "CONFIG_CPU_LITTLE_ENDIAN; it explicitly does not select SPHE1506. "
            "It proves a public SPHE15xx Linux/MIPS32R2/LE port exists, not that "
            "this Troy image uses that exact chip or OS."
        ),
    },
    {
        "id": "R2",
        "title": "Team-Proton SPHE15xx MIPS kernel defconfig",
        "url": (
            "https://github.com/Team-Proton/linux-sunplus-15xx/blob/"
            "5d783f95fb7c7f1b84fd2e3c62e61e82ff8e53ad/"
            "linux-4.4.7/arch/mips/configs/sphe15xx_defconfig"
        ),
        "scope": "family-level reference only",
        "relevance": (
            "The filename is under arch/mips and its config selects SPHE1512 and "
            "MIPS32 Release 2, while leaving SPHE1506 unset.  This is a concrete "
            "counterexample to treating the broad SPHE15 label as a unique part number."
        ),
    },
    {
        "id": "R3",
        "title": "Sunplus press release: MIPS 32-bit core license (2003-02-18)",
        "url": "https://www.sunplus.com/press/press.asp?id=3383C2A4A3B2D",
        "scope": "vendor-wide context, not SPHE15-specific",
        "relevance": (
            "Sunplus announced licenses for MIPS32 4KEc and 4Kp cores for consumer "
            "products.  It supports MIPS as a plausible Sunplus-family lead, but does "
            "not identify the CPU in this firmware."
        ),
    },
    {
        "id": "R4",
        "title": "Digital Eliteboard discussion: Edision Apache IP (2013)",
        "url": "https://www.digital-eliteboard.com/threads/neuer-receiver-von-edsion-apache-ip.293347/",
        "scope": "historical community observation; different receiver",
        "relevance": (
            "A post reports the same rom_net_upgrade.bin / demo_1500 / "
            "demo_1500@sunmedia strings in an Edision Apache IP firmware.  The "
            "strings therefore identify a wider software/package lineage, not a "
            "unique Troy board or SoC."
        ),
    },
    {
        "id": "R5",
        "title": "Tunisia-Sat discussion: SPHE15 Sunplus",
        "url": "https://www.tunisia-sat.com/forums/threads/4518298/",
        "scope": "unverified community lead",
        "relevance": (
            "Posts associate SPHE15 receivers with MIPS32 and eCos, but do not supply "
            "a verifiable mapping to this Troy image.  The OS claim is retained only "
            "as a lead and is not adopted as a finding."
        ),
    },
    {
        "id": "R6",
        "title": "Ghidra upstream MIPS processor module",
        "url": "https://github.com/NationalSecurityAgency/ghidra/tree/master/Ghidra/Processors/MIPS",
        "scope": "tool capability reference",
        "relevance": (
            "Upstream Ghidra contains a MIPS processor module.  This makes a stock "
            "MIPS language a viable candidate if MIPS is validated; it does not "
            "validate this image or select an endian/ISA variant."
        ),
    },
    {
        "id": "R7",
        "title": "Linux MIPS address-space definitions in the SPHE15xx BSP",
        "url": (
            "https://github.com/Team-Proton/linux-sunplus-15xx/blob/"
            "5d783f95fb7c7f1b84fd2e3c62e61e82ff8e53ad/"
            "linux-4.4.7/arch/mips/include/asm/addrspace.h"
        ),
        "scope": "MIPS address interpretation only",
        "relevance": (
            "Defines the 32-bit KSEG0 base as 0x80000000, KSEG1 as 0xA0000000, "
            "and CPHYSADDR as a 0x1fffffff mask.  The firmware descriptor values "
            "are only KSEG0-shaped if their +0x18 fields are addresses."
        ),
    },
)

# Text anchors are searched as case-insensitive ASCII and UTF-16LE.  The scan is
# descriptive: absence is not proof of absence when payload content is opaque.
TEXT_ANCHORS: tuple[tuple[str, bytes], ...] = (
    ("SPHE1506", b"sphe1506"),
    ("SPHE1512", b"sphe1512"),
    ("MIPS32", b"mips32"),
    ("MIPS", b"mips"),
    ("Linux version", b"linux version"),
    ("Linux", b"linux"),
    ("eCos", b"ecos"),
    ("CYGPKG", b"cygpkg"),
    ("uClibc", b"uclibc"),
    ("musl", b"musl"),
    ("BusyBox", b"busybox"),
    ("GCC version", b"gcc version"),
    ("GNU C compiler", b"gnu c compiler"),
    ("Buildroot", b"buildroot"),
)

PLATFORM_MARKERS: tuple[tuple[str, bytes], ...] = (
    ("platform_marker", b"SPHE15"),
    ("upgrade_filename", b"rom_net_upgrade.bin"),
    ("package_identity", b"demo_1500@sunmedia"),
)


@dataclass(frozen=True)
class PlatformAnalysis:
    """Computed PHASE 02 observations for one baselined artifact."""

    image_map: ImageMap

    @property
    def artifact_path(self) -> str:
        return self.image_map.path

    @property
    def size(self) -> int:
        return self.image_map.size

    @property
    def sha256(self) -> str:
        return self.image_map.sha256

    def marker_evidence(self) -> list[dict[str, object]]:
        rows: list[dict[str, object]] = []
        for name, marker in PLATFORM_MARKERS:
            offsets = find_all(self.image_map.data, marker)
            rows.append(
                {
                    "name": name,
                    "text": marker.decode("ascii"),
                    "length": len(marker),
                    "occurrences": len(offsets),
                    "offsets": [hexs(offset) for offset in offsets],
                }
            )
        return rows

    def address_candidates(self) -> list[dict[str, object]]:
        """Interpret descriptor +0x18 values as conditional MIPS address leads."""
        candidates: list[dict[str, object]] = []
        for record in self.image_map.descriptors:
            raw = self.image_map.data[record.offset + 0x18: record.offset + 0x1C]
            le_value = int.from_bytes(raw, "little")
            be_value = int.from_bytes(raw, "big")
            segment = mips32_segment(le_value)
            candidates.append(
                {
                    "record_offset": hexs(record.offset),
                    "payload_offset": hexs(record.data_offset),
                    "payload_length": hexs(record.data_length),
                    "field_offset": "+0x18",
                    "raw_hex": raw.hex(),
                    "little_endian": f"0x{le_value:08X}",
                    "big_endian": f"0x{be_value:08X}",
                    "little_endian_segment_if_mips32": segment,
                    "physical_alias_if_mips32": (
                        f"0x{mips32_physical_alias(le_value):08X}"
                        if segment in ("KSEG0", "KSEG1")
                        else None
                    ),
                    "interpretation": (
                        "possible load/destination address only; descriptor field meaning "
                        "is unverified"
                    ),
                    "confidence": "hypothesis",
                }
            )
        return candidates

    def text_scans(self) -> list[dict[str, object]]:
        data = self.image_map.data
        lowered = data.lower()
        utf16 = data.lower()
        rows: list[dict[str, object]] = []
        for label, needle in TEXT_ANCHORS:
            ascii_offsets = find_all(lowered, needle)
            utf16_offsets = find_all(utf16, needle.decode("ascii").encode("utf-16le"))
            rows.append(
                {
                    "term": label,
                    "ascii_occurrences": len(ascii_offsets),
                    "ascii_offsets": [hexs(offset) for offset in ascii_offsets[:32]],
                    "utf16le_occurrences": len(utf16_offsets),
                    "utf16le_offsets": [hexs(offset) for offset in utf16_offsets[:32]],
                    "offsets_truncated": len(ascii_offsets) > 32 or len(utf16_offsets) > 32,
                }
            )
        return rows

    def payload_entropy(self) -> list[dict[str, object]]:
        rows: list[dict[str, object]] = []
        for record in self.image_map.descriptors:
            content = self.image_map.data[record.data_offset:record.data_end]
            rows.append(
                {
                    "record_offset": hexs(record.offset),
                    "payload_offset": hexs(record.data_offset),
                    "length": record.data_length,
                    "length_hex": hexs(record.data_length),
                    "entropy_bits_per_byte": round(entropy(content), 6),
                    "classification": "unresolved; entropy is not a decoder or ISA test",
                }
            )
        return rows

    def signature_scan(self) -> list[dict[str, object]]:
        return [
            {
                "signature": item["signature"],
                "magic": item["magic"],
                "occurrences": item["occurrences"],
                "offsets": list(item["offsets"]),
                "truncated": item["truncated"],
            }
            for item in self.image_map.signature_scan
        ]

    def architecture_checks(self) -> list[dict[str, object]]:
        addresses = self.address_candidates()
        le_kseg0 = sum(
            candidate["little_endian_segment_if_mips32"] == "KSEG0"
            for candidate in addresses
        )
        be_kseg0 = sum(
            mips32_segment(int(str(candidate["big_endian"]), 16)) == "KSEG0"
            for candidate in addresses
        )
        marker_offsets = find_all(self.image_map.data, b"SPHE15")
        descriptor_checks = self.image_map.descriptor_structure_checks
        valid_descriptor_chain = bool(descriptor_checks) and all(
            bool(check["verified"]) for check in descriptor_checks
        )
        return [
            {
                "test": "SPHE15 marker located once at the known header offset",
                "expected": "one occurrence at 0xCBA000",
                "observed": ", ".join(hexs(offset) for offset in marker_offsets) or "none",
                "verified": marker_offsets == [0xCBA000],
                "note": "the marker identifies a family clue, not an exact SoC",
            },
            {
                "test": "PHASE 01 descriptor chain re-parses consistently",
                "expected": "3 records and all chain checks pass",
                "observed": f"{len(self.image_map.descriptors)} records; "
                f"{sum(bool(check['verified']) for check in descriptor_checks)}/"
                f"{len(descriptor_checks)} checks",
                "verified": len(self.image_map.descriptors) == 3 and valid_descriptor_chain,
                "note": "descriptor structure is reused; payload content remains unresolved",
            },
            {
                "test": "descriptor +0x18 values fit 32-bit MIPS KSEG0 in little-endian",
                "expected": "3/3 values in 0x80000000..0x9FFFFFFF",
                "observed": f"{le_kseg0}/{len(addresses)} values",
                "verified": len(addresses) == 3 and le_kseg0 == 3,
                "note": "this is conditional on +0x18 being an address; not an ISA proof",
            },
            {
                "test": "descriptor +0x18 big-endian interpretations do not fit KSEG0",
                "expected": "0/3 values in 0x80000000..0x9FFFFFFF",
                "observed": f"{be_kseg0}/{len(addresses)} values",
                "verified": len(addresses) == 3 and be_kseg0 == 0,
                "note": "a byte-order discriminator for this field only, not a global endian proof",
            },
            {
                "test": "container coverage and trailer checks pass",
                "expected": "all PHASE 01 coverage checks pass",
                "observed": f"{sum(bool(check['verified']) for check in self.image_map.coverage_checks())}/"
                f"{len(self.image_map.coverage_checks())} checks",
                "verified": all(bool(check["verified"]) for check in self.image_map.coverage_checks()),
                "note": "ensures PHASE 02 analysis stays anchored to the established map",
            },
        ]

    def candidates(self) -> list[dict[str, str]]:
        """Return the phase's explicit candidate/unknown decision table."""
        addresses = self.address_candidates()
        address_text = ", ".join(str(row["little_endian"]) for row in addresses)
        kseg_rows = sum(
            row["little_endian_segment_if_mips32"] == "KSEG0" for row in addresses
        )
        return [
            _candidate(
                "platform family",
                "Sunplus SPHE15xx family (exact chip not identified)",
                "probable",
                "The image has one SPHE15 marker at 0xCBA000 and repeats the Sunmedia package identity; a public SPHE15xx BSP exists.",
                "SPHE15 is a family/platform marker, not an exact part number; the package strings also occur in a different receiver family [R4].",
                "R1; R2; R4",
            ),
            _candidate(
                "exact SoC / board revision",
                "Unresolved",
                "unresolved",
                "The supplied image contains only the broad SPHE15 marker; no exact-board identifier was found in the scanned strings, and no matching Troy board manual or trusted loader has been established.",
                "The public SPHE15xx BSP selects SPHE1512 and explicitly excludes SPHE1506; it cannot identify this Troy board [R1; R2].",
                "R1; R2",
            ),
            _candidate(
                "CPU ISA and endian",
                "MIPS32 little-endian (leading candidate; not yet selected for disassembly)",
                "probable",
                f"All {kseg_rows}/3 descriptor +0x18 values are KSEG0-shaped as little-endian words ({address_text}); the public SPHE15xx Linux config is MIPS32R2 little-endian [R1; R7].",
                "The +0x18 field's meaning is still a hypothesis, and no executable instruction has been decoded from this image.",
                "R1; R7",
            ),
            _candidate(
                "CPU endianness",
                "Little-endian (leading candidate; not validated from executable instructions)",
                "probable",
                f"The three descriptor +0x18 words are coherent as little-endian KSEG0-shaped values ({address_text}); the related SPHE15xx BSP selects little-endian [R1; R7].",
                "The +0x18 field's meaning is unverified, and container-field byte order does not prove executable byte order.",
                "R1; R7",
            ),
            _candidate(
                "ISA revision / instruction mode",
                "MIPS32 Release 2 is a family-level candidate; MIPS16e or vendor extensions are not ruled out",
                "hypothesis",
                "The public SPHE15xx Linux config selects MIPS32R2 and has MIPS support [R1; R2].",
                "That config targets SPHE1512, not a proven match for this firmware; no code bytes are known to be executable.",
                "R1; R2",
            ),
            _candidate(
                "instruction width",
                "32-bit MIPS base instructions (candidate); mixed 16/32-bit mode unresolved",
                "hypothesis",
                "A public SPHE15xx config is MIPS32R2 [R1; R2].",
                "The image has no decoded instruction stream; MIPS16e or other mode switches must be checked after decoding.",
                "R1; R2",
            ),
            _candidate(
                "OS / runtime",
                "Linux is plausible for a related SPHE15xx target; eCos is an unverified community lead; target OS unresolved",
                "unresolved",
                "The family BSP contains Linux 4.4.7 configuration [R1]; a forum post reports eCos on similar-labelled devices [R5].",
                "Neither OS is named in the supplied image, and the BSP/forum reports are not matched to this Troy v1.3.0 artifact.",
                "R1; R5",
            ),
            _candidate(
                "ABI",
                "Unresolved (do not assume MIPS O32 or a vendor-specific ABI)",
                "unresolved",
                "No ELF header, recognizable compiler/build marker, symbol table, or decoded calling convention was identified.",
                "ABI inference is deferred until a validated executable is available.",
                "",
            ),
            _candidate(
                "memory map / ROM-RAM layout",
                "Conditional MIPS KSEG0-shaped address candidates only; physical RAM/ROM map unresolved",
                "hypothesis",
                f"The three descriptor +0x18 words fall in KSEG0; the Linux MIPS header defines the segment and alias mask [R7]. Values: {address_text}.",
                "No physical memory size, peripheral map, flash-to-CPU mapping, or memory initialization sequence has been validated.",
                "R7",
            ),
            *[
                _candidate(
                    f"load-address candidate ({row['record_offset']})",
                    f"{row['little_endian']} (conditional MIPS KSEG0 virtual address)",
                    "hypothesis",
                    (
                        f"Descriptor {row['record_offset']} +0x18 stores {row['raw_hex']} "
                        f"(LE {row['little_endian']}, BE {row['big_endian']}); under a "
                        f"MIPS32 interpretation the conditional alias is "
                        f"{row['physical_alias_if_mips32']}."
                    ),
                    "Descriptor field semantics are unverified; this is not an approved load address.",
                    "R7",
                )
                for row in addresses
            ],
            _candidate(
                "entry point",
                "Unresolved",
                "unresolved",
                "No validated vector table, boot log, executable header, or control-flow target was found.",
                "Do not use the start of a high-entropy region as an entry point.",
                "",
            ),
            _candidate(
                "disassembler",
                "Ghidra's stock MIPS module is the preferred candidate if MIPS32 LE is validated",
                "hypothesis",
                "The upstream Ghidra repository contains a MIPS processor module [R6].",
                "Ghidra is not installed on this analysis host; no language variant, base address, or entry point is committed.",
                "R6",
            ),
        ]

    def as_dict(self) -> dict[str, object]:
        return {
            "schema": REPORT_SCHEMA,
            "phase": PHASE,
            "status": "provisional",
            "tool": {"name": "tools/platform_id", "version": __version__},
            "artifact": {
                "path": self.artifact_path,
                "size_bytes": self.size,
                "size_hex": hexs(self.size),
                "sha256": self.sha256,
            },
            "markers": self.marker_evidence(),
            "descriptor_address_candidates": self.address_candidates(),
            "payload_entropy": self.payload_entropy(),
            "text_anchor_scan": self.text_scans(),
            "signature_scan": self.signature_scan(),
            "candidates": self.candidates(),
            "checks": self.architecture_checks(),
            "decision": {
                "leading_isa_candidate": "MIPS32 little-endian",
                "selected_for_disassembly": False,
                "exact_soc": None,
                "os": None,
                "abi": None,
                "load_address": None,
                "entry_point": None,
                "reason": (
                    "Candidate evidence is useful for planning, but payloads have not "
                    "passed decode/structural validation and the exact receiver board is unknown."
                ),
            },
            "references": [dict(reference) for reference in REFERENCES],
            "exit_criteria": {
                "candidate_table_with_evidence": "met",
                "exact_soc_identified": "not met",
                "validated_isa_endian_for_disassembly": "not met",
                "load_address_and_entry_point": "not met",
                "os_or_runtime_identified": "not met",
                "phase_status": "provisional; continue after PHASE 03/04 or matching hardware evidence",
            },
            "notes": [
                "The six-byte SPHE15 marker is not treated as an exact chip identifier.",
                "High entropy is reported only as a measurement; it is not called encryption or compression.",
                "No payload is labelled executable and no disassembler base address is selected.",
            ],
        }

    def render_markdown(self) -> str:
        payload = self.as_dict()
        artifact = payload["artifact"]
        assert isinstance(artifact, dict)
        lines = [
            "# PHASE 02 — Hardware and executable architecture identification",
            "",
            "**Status:** provisional — the evidence narrows the architecture but is not sufficient to lock a disassembler configuration.",
            "",
            f"**Artifact:** `{artifact['path']}` — {artifact['size_bytes']:,} bytes (`{artifact['size_hex']}`)",
            f"**SHA-256:** `{artifact['sha256']}`",
            "**Decision:** MIPS32 little-endian is the leading family-level candidate, but it is **not selected for disassembly**; exact SoC, OS, ABI, load map and entry point remain unresolved.",
            "",
            "Reproduce and verify this report with:",
            "",
            "```sh",
            "python3 tools/platform_id scan",
            "python3 tools/platform_id verify",
            "make phase02",
            "```",
            "",
            "## 1. What the supplied bytes establish",
            "",
            "| Observation | Result | Confidence / limitation |",
            "|---|---|---|",
            "| Platform marker | `SPHE15` occurs once at `0xCBA000` | Confirmed bytes; Sunplus family interpretation is probable, not an exact SoC identification |",
            "| Package identity | `demo_1500@sunmedia` occurs twice; `rom_net_upgrade.bin` occurs twice | Confirmed strings; the same family tokens are reported in a different receiver [R4] |",
            "| Descriptor +0x18 words | `0x8FF00000`, `0x81600000`, `0x80010000` when read little-endian | Confirmed values; address/load semantics remain hypothesis |",
            "| ELF / executable evidence | No ELF magic found; executable status is not established for any payload | No code has been confirmed; payloads are still PHASE 03/04 work |",
            "| OS / toolchain strings | No direct MIPS, Linux, eCos, SPHE1506/1512, uClibc, musl, BusyBox or tested compiler/build marker found | Negative string scan only; opaque payloads can hide markers |",
            "",
            "The marker and descriptor facts are re-derived from the immutable image. The word interpretations below are explicitly conditional; a plausible address is not proof that a field is a load address.",
            "",
            "## 2. Candidate decision table",
            "",
            "The CSV twin, `reports/platform-candidates.csv`, is the flat machine-readable version of this table. Confidence describes the stated candidate, not a completed disassembly decision.",
            "",
            "| Subject | Candidate | Confidence | Evidence and limitation |",
            "|---|---|---|---|",
        ]
        for candidate in payload["candidates"]:  # type: ignore[union-attr]
            row = candidate
            evidence = _escape_cell(f"{row['evidence']} Limitation: {row['limitations']}")
            lines.append(
                f"| {_escape_cell(row['subject'])} | {_escape_cell(row['candidate'])} | "
                f"{row['confidence']} | {evidence} |"
            )
        lines.extend(
            [
                "",
                "## 3. Conditional load-address / memory-map candidates",
                "",
                "The descriptor parser found three records. All three +0x18 values map into 32-bit MIPS KSEG0 **if** interpreted as little-endian MIPS virtual addresses; the big-endian readings do not. The field is still unexplained by PHASE 01, so these are leads only—not approved load addresses.",
                "",
                "| Descriptor | Payload offset / length | Raw +0x18 bytes | LE word | BE word | KSEG0 physical alias if MIPS32 |",
                "|---|---|---|---|---|---|",
            ]
        )
        for row in payload["descriptor_address_candidates"]:  # type: ignore[union-attr]
            alias = row["physical_alias_if_mips32"] or "—"
            lines.append(
                f"| `{row['record_offset']}` | `{row['payload_offset']}` / `{row['payload_length']}` | "
                f"`{row['raw_hex']}` | `{row['little_endian']}` | `{row['big_endian']}` | `{alias}` |"
            )
        lines.extend(
            [
                "",
                "`KSEG0` is the 32-bit MIPS range `0x80000000–0x9FFFFFFF`; the conditional physical alias applies the MIPS `0x1FFFFFFF` mask [R7]. The mapping does **not** establish RAM capacity, peripheral space, flash mapping, or which payload is loaded where.",
                "",
                "## 4. Payload and signature observations",
                "",
                "| Descriptor payload | Length | Shannon entropy (bits/byte) | Interpretation |",
                "|---|---:|---:|---|",
            ]
        )
        for row in payload["payload_entropy"]:  # type: ignore[union-attr]
            lines.append(
                f"| `{row['payload_offset']}` | {row['length']:,} (`{row['length_hex']}`) | "
                f"{row['entropy_bits_per_byte']:.6f} | {row['classification']} |"
            )
        lines.extend(
            [
                "",
                "These near-uniform entropy measurements do not distinguish encrypted, compressed, encoded, or other high-entropy data. No transform has been applied. PHASE 01's broad signature scan found no ELF, uImage, gzip, bzip2, XZ, SquashFS, UBIFS, ZIP, RAR, 7z, cramfs or romfs magic. Its 209 two-byte JFFS2 byte-pattern hits are not accepted as filesystem evidence because random/high-entropy data can produce short-magic coincidences; no filesystem structure has been validated.",
                "",
                "The exact text scans (ASCII and UTF-16LE) and per-signature counts are in `reports/platform-identification.json`; absence is not proof when a payload may be opaque.",
                "",
                "## 5. External research and evidence quality",
                "",
                "- The pinned SPHE15xx Linux BSP config selects `SPHE1512`, MIPS32 Release 2 and little-endian, while explicitly leaving `SPHE1506` unset [R1, R2]. This is a useful same-family architecture lead, but the model mismatch means it cannot identify this receiver or its runtime.",
                "- Sunplus itself announced licensing MIPS32 4KEc/4Kp cores for consumer products in 2003 [R3]. This is vendor-wide background, not proof that SPHE15 or this artifact uses those cores.",
                "- The historical `demo_1500@sunmedia` occurrence in an Edision Apache IP discussion shows that the package tokens are shared more broadly than this Troy model [R4].",
                "- A community thread labels similar SPHE15 devices MIPS32/eCos [R5], while the public family BSP is Linux. Neither report is matched to this firmware, so **OS remains unresolved**.",
                "- If MIPS32 is confirmed, upstream Ghidra has a stock MIPS processor module [R6]. The current host's PHASE 00 inventory has no installed Ghidra; GNU `objdump -i` exposes only x86 targets here. No disassembly project or language variant is created in this phase.",
                "",
                "## 6. Phase 02 exit criteria and handoff",
                "",
                "| Exit criterion | State |",
                "|---|---|",
                "| Candidate table has evidence and confidence | Met (see §2) |",
                "| Exact SoC / receiver board revision identified | **Not met** |",
                "| ISA, endian and instruction mode validated from this artifact | **Not met** — MIPS32 LE remains a leading candidate only |",
                "| Load address, entry point and physical memory map validated | **Not met** |",
                "| OS, runtime and ABI identified from direct evidence | **Not met** |",
                "",
                "Do not create a final Ghidra program or treat `0x8FF00000`, `0x81600000` or `0x80010000` as confirmed program bases yet. Continue with PHASE 03/04 carving and transform tests; once an output has a validated executable header or a stable instruction/control-flow analysis, cross-check MIPS endianness, ISA mode, address references and ABI. A matching-board dump, SoC top-marking, trusted loader or UART boot log would independently resolve the hardware/runtime unknowns.",
                "",
                "## References",
                "",
            ]
        )
        for reference in payload["references"]:  # type: ignore[union-attr]
            lines.append(
                f"- [{reference['id']}] [{reference['title']}]({reference['url']}) — "
                f"{reference['scope']}. {reference['relevance']}"
            )
        lines.extend(
            [
                "",
                f"Machine-readable report schema: `{REPORT_SCHEMA}`. Generated by `tools/platform_id` {__version__} using only the standard library; public references are static citations and are not fetched by the tool.",
                "",
            ]
        )
        return "\n".join(lines)


def _candidate(
    subject: str,
    candidate: str,
    confidence: str,
    evidence: str,
    limitations: str,
    source_refs: str,
) -> dict[str, str]:
    return {
        "subject": subject,
        "candidate": candidate,
        "confidence": confidence,
        "evidence": evidence,
        "limitations": limitations,
        "source_refs": source_refs,
    }


def _escape_cell(value: str) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ")


def find_all(data: bytes, needle: bytes) -> list[int]:
    """Return every (overlapping) byte offset at which ``needle`` occurs."""
    if not needle:
        return []
    offsets: list[int] = []
    cursor = 0
    while True:
        offset = data.find(needle, cursor)
        if offset < 0:
            return offsets
        offsets.append(offset)
        cursor = offset + 1


def mips32_segment(value: int) -> str | None:
    """Return the classic 32-bit MIPS segment containing ``value``."""
    if not 0 <= value <= 0xFFFFFFFF:
        return None
    segment = value & 0xE0000000
    if segment == 0x80000000:
        return "KSEG0"
    if segment == 0xA0000000:
        return "KSEG1"
    if segment == 0xC0000000:
        return "KSEG2"
    if segment == 0xE0000000:
        return "KSEG3"
    return "KUSEG"


def mips32_physical_alias(value: int) -> int:
    """Apply the traditional 32-bit MIPS direct-segment physical alias mask."""
    return value & 0x1FFFFFFF


def _candidate_rows(analysis: PlatformAnalysis) -> list[dict[str, str]]:
    return analysis.candidates()


def render_candidates_csv(analysis: PlatformAnalysis) -> str:
    import csv
    import io

    output = io.StringIO(newline="")
    writer = csv.DictWriter(
        output,
        fieldnames=["subject", "candidate", "confidence", "evidence", "limitations", "source_refs"],
        lineterminator="\n",
    )
    writer.writeheader()
    writer.writerows(_candidate_rows(analysis))
    return output.getvalue()


def build_platform_analysis(data: bytes, path: str, sha256: str) -> PlatformAnalysis:
    """Build a complete PHASE 02 record using the PHASE 01 parser as its base."""
    image_map = ImageMap(data=data, path=path, sha256=sha256).scan()
    return PlatformAnalysis(image_map=image_map)


def artifact_label(path: Path) -> str:
    """Return a stable report label without embedding an external absolute path."""
    label = display_path(path)
    if Path(label).is_absolute():
        return f"external-input/{path.name}"
    return label


def file_output_records(paths: list[Path], root: Path) -> list[dict[str, object]]:
    """Hash generated outputs for the append-only provenance ledger."""
    import hashlib

    records: list[dict[str, object]] = []
    for path in paths:
        content = path.read_bytes()
        try:
            display = path.resolve().relative_to(root.resolve()).as_posix()
        except ValueError:
            display = display_path(path)
        records.append(
            {
                "path": display,
                "sha256": hashlib.sha256(content).hexdigest(),
                "size": len(content),
            }
        )
    return records
