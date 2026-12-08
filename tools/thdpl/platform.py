"""PHASE 02 platform and executable-architecture evidence model.

This module records what can and cannot be inferred about the target from the
baselined bytes and a pinned, third-party SPHE15xx Linux reference tree. It
never treats a family-level source as proof of the exact Troy board, and it
never treats high entropy as proof of encryption, compression, or machine code.

The analyzer is intentionally small and deterministic: it uses the PHASE 01
descriptor parser, byte searches, and the standard library only. No network
access is needed to regenerate its reports.
"""

from __future__ import annotations

import hashlib
from typing import Any

from .container import (
    STANDARD_SIGNATURES,
    DescriptorRecord,
    entropy,
    find_all,
    find_descriptors,
    hexs,
    verify_descriptor_chain,
)

PHASE = "02"

# External evidence is pinned to a commit so that report regeneration does not
# depend on a moving branch. This is a community Linux port, not a vendor source.
REFERENCE_COMMIT = "36af1fd9004cb74af87912b30a1469e64862fad8"
REFERENCE_BASE = (
    "https://github.com/Team-Proton/linux-sunplus-15xx/blob/"
    f"{REFERENCE_COMMIT}/"
)
REFERENCES: tuple[dict[str, str], ...] = (
    {
        "id": "sphe15xx-device-tree",
        "title": "SPHE15xx device-tree family and CPU compatible",
        "url": REFERENCE_BASE
        + "linux-4.4.7/arch/mips/boot/dts/sunplus/sphe15xx.dtsi",
        "observation": (
            "lists sunplus,sphe1502 / sphe1506 / sphe1512 / sphe15xx and "
            "declares the CPU compatible as mips,mips24KEc"
        ),
    },
    {
        "id": "sphe15xx-defconfig",
        "title": "SPHE15xx Linux kernel configuration",
        "url": REFERENCE_BASE + "linux-4.4.7/arch/mips/configs/sphe15xx_defconfig",
        "observation": (
            "sets CONFIG_SPHE15XX, CONFIG_SPHE1512, and CONFIG_CPU_MIPS32_R2"
        ),
    },
    {
        "id": "sphe15xx-load-address",
        "title": "SPHE15xx kernel load-address rule",
        "url": REFERENCE_BASE + "linux-4.4.7/arch/mips/sphe15xx/Platform",
        "observation": (
            "uses 0xffffffff80010000 as the kernel load address for SPHE1506 "
            "and SPHE1512 builds"
        ),
    },
    {
        "id": "sphe15xx-mipsel-toolchain",
        "title": "SPHE15xx reference project's mipsel toolchain",
        "url": REFERENCE_BASE + "toolchain/mipsel-linux-musl.tar.xz",
        "observation": (
            "the project includes a mipsel-linux-musl toolchain; this supports "
            "little-endian MIPS for that project, not necessarily this firmware"
        ),
    },
)

PLATFORM_MARKER = b"SPHE15"
UPGRADE_URL = b"tftp://cdtftp01/user name/rom_net_upgrade.bin"
ACCOUNT_IDENTITY = b"demo_1500@sunmedia"
OS_MARKERS: tuple[tuple[str, bytes], ...] = (
    ("Linux", b"Linux"),
    ("eCos", b"eCos"),
    ("eCos-lowercase", b"ecos"),
    ("FreeRTOS", b"FreeRTOS"),
    ("VxWorks", b"VxWorks"),
)

# These signatures are useful negative checks for a conventional executable or
# filesystem container. Their absence does not rule out raw or wrapped code.
SIGNATURE_NAMES = ("ELF", "uImage", "squashfs", "ubifs")
MIPS32_KSEG0_START = 0x80000000
MIPS32_KSEG0_END = 0xA0000000
MIPS_REFERENCE_LOAD_ADDRESS = 0x80010000


def _signature_map() -> dict[str, bytes]:
    return dict(STANDARD_SIGNATURES)


def _u32_at(data: bytes, offset: int, byteorder: str) -> int | None:
    raw = data[offset : offset + 4]
    if len(raw) != 4:
        return None
    return int.from_bytes(raw, byteorder)


def _field18_candidate(record: DescriptorRecord, data: bytes) -> dict[str, object]:
    value = record.field18
    in_kseg0 = MIPS32_KSEG0_START <= value < MIPS32_KSEG0_END
    payload = data[record.data_offset : record.data_end]
    return {
        "record_offset": hexs(record.offset),
        "field_offset": hexs(record.offset + 0x18),
        "field_value": f"0x{value:08X}",
        "payload_offset": hexs(record.data_offset),
        "payload_length": record.data_length,
        "payload_end": hexs(record.data_end),
        "payload_entropy_bits_per_byte": round(entropy(payload), 6),
        "in_mips32_kseg0_if_interpreted_as_virtual_address": in_kseg0,
        "semantic_confidence": "hypothesis",
        "note": (
            "field +0x18 is unexplained in PHASE 01; membership in a MIPS32 "
            "address window is a consistency clue, not proof that this is an address"
        ),
    }


def _header_region_length(data: bytes, header_offsets: list[int], records: list[DescriptorRecord]) -> dict[str, object] | None:
    if len(header_offsets) != 1:
        return None
    offset = header_offsets[0] + 0x0C
    little = _u32_at(data, offset, "little")
    big = _u32_at(data, offset, "big")
    if little is None or big is None:
        return None
    implied_start = header_offsets[0] - little if header_offsets[0] >= little else None
    last_record = records[-1].offset if records else None
    matches_record = implied_start is not None and implied_start == last_record
    return {
        "field_offset": hexs(offset),
        "raw_hex": data[offset : offset + 4].hex(),
        "u32_little": f"0x{little:08X}",
        "u32_big": f"0x{big:08X}",
        "little_endian_implied_start": hexs(implied_start) if implied_start is not None else None,
        "implied_start_matches_last_descriptor": matches_record,
        "confidence": "probable" if matches_record else "hypothesis",
        "note": (
            "the field's little-endian interpretation lands on the last descriptor "
            "boundary; this supports the length interpretation but does not identify "
            "the payload ISA"
        ),
    }


def _check(name: str, passed: bool, expected: str, observed: str, note: str) -> dict[str, object]:
    return {
        "name": name,
        "passed": bool(passed),
        "expected": expected,
        "observed": observed,
        "note": note,
    }


def analyze_platform(
    data: bytes,
    artifact_path: str,
    *,
    expected_sha256: str | None = None,
    expected_size: int | None = None,
) -> dict[str, Any]:
    """Build the PHASE 02 evidence record from one already-read image.

    The caller is responsible for resolving the input and, for the official CLI,
    comparing it with the committed PHASE 00 expectations. This pure function is
    exposed separately so tests can exercise its evidence model.
    """
    sha256 = hashlib.sha256(data).hexdigest()
    records = find_descriptors(data)
    chain_checks = verify_descriptor_chain(records, data)

    marker_offsets = find_all(data, PLATFORM_MARKER)
    url_offsets = find_all(data, UPGRADE_URL)
    identity_offsets = find_all(data, ACCOUNT_IDENTITY)
    header = _header_region_length(data, marker_offsets, records)

    field18_candidates = [_field18_candidate(record, data) for record in records]
    signature_map = _signature_map()
    signature_findings = []
    for name in SIGNATURE_NAMES:
        marker = signature_map[name]
        offsets = find_all(data, marker)
        signature_findings.append(
            {
                "name": name,
                "magic_hex": marker.hex(),
                "occurrence_count": len(offsets),
                "first_offsets": [hexs(offset) for offset in offsets[:16]],
            }
        )

    os_marker_findings = []
    for name, marker in OS_MARKERS:
        offsets = find_all(data, marker)
        os_marker_findings.append(
            {
                "name": name,
                "occurrence_count": len(offsets),
                "first_offsets": [hexs(offset) for offset in offsets[:16]],
            }
        )

    family_reference_matches = len(marker_offsets) == 1 and bool(url_offsets) and bool(identity_offsets)
    mips_address_values = [
        candidate["field_value"] for candidate in field18_candidates
        if candidate["in_mips32_kseg0_if_interpreted_as_virtual_address"]
    ]
    reference_address_matches = any(
        record.field18 == MIPS_REFERENCE_LOAD_ADDRESS for record in records
    )
    no_os_marker = all(item["occurrence_count"] == 0 for item in os_marker_findings)
    no_entry_point_claim = True

    checks = [
        _check(
            "baseline sha256",
            expected_sha256 is None or sha256 == expected_sha256.lower(),
            expected_sha256 or "not supplied",
            sha256,
            "the CLI also validates the complete PHASE 00 expectations record",
        ),
        _check(
            "baseline file size",
            expected_size is None or len(data) == expected_size,
            str(expected_size) if expected_size is not None else "not supplied",
            str(len(data)),
            "the PHASE 02 report is tied to the same immutable sample as PHASE 00",
        ),
        _check(
            "SPHE15 family markers",
            family_reference_matches,
            "one SPHE15 header marker and repeated upgrade identity strings",
            f"SPHE15={len(marker_offsets)}, upgrade-url={len(url_offsets)}, identity={len(identity_offsets)}",
            "marker presence is confirmed; interpreting it as the exact SoC is not",
        ),
        _check(
            "descriptor chain",
            len(records) == 3 and all(item["verified"] for item in chain_checks),
            "three structurally consistent descriptor records",
            f"{len(records)} records, {sum(bool(item['verified']) for item in chain_checks)}/{len(chain_checks)} chain checks passed",
            "descriptor extents and links are reused from the PHASE 01 parser",
        ),
        _check(
            "MIPS32 KSEG0 address-window consistency",
            len(mips_address_values) == len(records) and bool(records),
            "every +0x18 field falls in 0x80000000..0x9FFFFFFF if treated as an address",
            ", ".join(mips_address_values) or "no matching values",
            "this tests a candidate interpretation only; +0x18 remains unexplained",
        ),
        _check(
            "SPHE15xx load-address cross-reference",
            reference_address_matches,
            f"one descriptor field equals 0x{MIPS_REFERENCE_LOAD_ADDRESS:08X}",
            "matched" if reference_address_matches else "not matched",
            "a pinned third-party SPHE15xx port uses the sign-extended form as a kernel load address",
        ),
        _check(
            "OS strings are not over-interpreted",
            no_os_marker,
            "OS stays unresolved when no direct ASCII marker is found",
            "no direct Linux/eCos/FreeRTOS/VxWorks ASCII markers" if no_os_marker else "one or more markers present",
            "absence of strings is not proof that an OS is absent, especially in unidentified payloads",
        ),
        _check(
            "entry point remains unclaimed",
            no_entry_point_claim,
            "no entry point asserted from a load-address candidate",
            "entry point unresolved",
            "0x80010000 is recorded only as a possible load/memory address",
        ),
    ]

    candidate_register: list[dict[str, object]] = [
        {
            "topic": "platform family",
            "candidate": "Sunplus SPHE15xx",
            "confidence": "probable",
            "evidence": [
                "the image has one SPHE15 marker and repeats the demo_1500@sunmedia upgrade metadata",
                "the pinned SPHE15xx reference tree contains matching SPHE15xx device-tree and platform definitions",
            ],
            "limitation": "the image does not identify the exact receiver board revision or silicon part number",
        },
        {
            "topic": "exact SoC / board revision",
            "candidate": "unresolved",
            "confidence": "unresolved",
            "evidence": [
                "the target header says SPHE15, not a complete part number or board ID",
                "the external family tree covers SPHE1502, SPHE1506, and SPHE1512, without linking this Troy image to one of them",
            ],
            "limitation": "do not select SPHE1502, SPHE1506, or SPHE1512 for this receiver without a board marking or exact matching vendor artifact",
        },
        {
            "topic": "CPU / ISA",
            "candidate": "MIPS32 Release 2, MIPS24KEc-class",
            "confidence": "probable",
            "evidence": [
                "the pinned SPHE15xx DTS names mips,mips24KEc and the family defconfig enables CONFIG_CPU_MIPS32_R2",
                "descriptor field +0x18 at record 0x0080000 is 0x80010000, matching the low 32 bits of the reference kernel load address",
            ],
            "limitation": "family-level corroboration only; no target payload has been validated as executable MIPS code",
        },
        {
            "topic": "executable byte order",
            "candidate": "little-endian MIPS",
            "confidence": "probable",
            "evidence": [
                "PHASE 01 structural dwords decode consistently as little-endian",
                "the pinned family project includes a mipsel-linux-musl toolchain",
            ],
            "limitation": "container metadata byte order does not prove payload instruction endianness; no instruction bytes are confirmed",
        },
        {
            "topic": "load address",
            "candidate": "0x80010000 (possible); 0x81600000 and 0x8FF00000 (unexplained +0x18 values)",
            "confidence": "hypothesis",
            "evidence": [
                "all three descriptor +0x18 values fall inside the conventional MIPS32 KSEG0 virtual-address window if interpreted as addresses",
                "0x80010000 matches the pinned SPHE15xx kernel load-address rule",
            ],
            "limitation": "PHASE 01 classifies +0x18 as unexplained; none of these values is promoted to a confirmed load address",
        },
        {
            "topic": "entry point / memory map",
            "candidate": "unresolved",
            "confidence": "unresolved",
            "evidence": [
                "no validated entry-point field or decoded control flow is available",
                "the +0x18 descriptor values do not establish the receiver's RAM/ROM map",
            ],
            "limitation": "a load address is not an entry point; no target-specific RAM size or address map is asserted",
        },
        {
            "topic": "OS / runtime / ABI",
            "candidate": "unresolved",
            "confidence": "unresolved",
            "evidence": [
                "no direct ASCII Linux, eCos, FreeRTOS, or VxWorks markers occur in the supplied image",
                "a Linux port exists for related SPHE15xx devices, but that does not identify the runtime in this firmware",
            ],
            "limitation": "no operating system, ABI, or system-call model is selected",
        },
    ]

    return {
        "schema": "thdpl/platform-identification/v1",
        "phase": PHASE,
        "status": "in_progress",
        "generated_by": "python3 tools/identify_platform scan",
        "artifact": {
            "path": artifact_path,
            "size_bytes": len(data),
            "size_hex": f"0x{len(data):X}",
            "sha256": sha256,
        },
        "observations": {
            "platform_marker": {
                "value": PLATFORM_MARKER.decode("ascii"),
                "offsets": [hexs(offset) for offset in marker_offsets],
                "presence_confidence": "confirmed",
                "family_interpretation_confidence": "probable",
            },
            "upgrade_metadata": {
                "url_offsets": [hexs(offset) for offset in url_offsets],
                "identity_offsets": [hexs(offset) for offset in identity_offsets],
                "confidence": "confirmed",
                "interpretation": "repeated platform/update metadata; not a board ID or OS marker",
            },
            "header_region_length_candidate": header,
            "signature_scan": signature_findings,
            "os_ascii_markers": os_marker_findings,
        },
        "descriptor_address_candidates": field18_candidates,
        "candidate_register": candidate_register,
        "disassembler_decision": {
            "selected": False,
            "provisional_candidate": "MIPS32 Release 2 little-endian; MIPS24KEc-class",
            "confidence": "probable at SPHE15xx family level only",
            "reason": (
                "the family reference and descriptor address coincidence make MIPS the leading candidate, "
                "but no target payload has been validated as code and no instruction stream has "
                "been confirmed; decoding/carving must precede disassembler configuration"
            ),
        },
        "references": [dict(reference) for reference in REFERENCES],
        "open_questions": [
            "What exact SPHE15xx silicon part and Troy receiver board revision produced this image?",
            "Are any descriptor payloads raw MIPS code, compressed output, encrypted data, or another proprietary format?",
            "Does descriptor field +0x18 encode a load address, and what are the semantics of fields +0x1C and later?",
            "What is the actual entry point, RAM/ROM map, and instruction endianness of the executable payload?",
            "Does this v1.3.0 firmware use Linux, eCos, a proprietary RTOS, or a bare-metal runtime?",
        ],
        "checks": checks,
        "summary": {
            "platform_family_candidate": "Sunplus SPHE15xx",
            "isa_candidate": "MIPS32 Release 2 / MIPS24KEc-class, little-endian",
            "exact_soc": "unresolved",
            "entry_point": "unresolved",
            "os_runtime": "unresolved",
            "disassembler_selected": False,
            "checks_passed": sum(1 for item in checks if item["passed"]),
            "checks_total": len(checks),
        },
    }


def render_markdown(analysis: dict[str, Any]) -> str:
    """Render the deterministic human-readable PHASE 02 report."""
    artifact = analysis["artifact"]
    observations = analysis["observations"]
    summary = analysis["summary"]
    signature_summary = ", ".join(
        f"{item['name']}={item['occurrence_count']}"
        for item in observations["signature_scan"]
    )
    os_summary = ", ".join(
        f"{item['name']}={item['occurrence_count']}"
        for item in observations["os_ascii_markers"]
    )
    lines: list[str] = []

    def add(*parts: str) -> None:
        lines.extend(parts)

    add(
        "# PHASE 02 — Platform and executable-architecture identification",
        "",
        "**Status: in progress.** The evidence narrows the likely platform family and ISA, "
        "but does not yet validate executable bytes, an exact SoC, an entry point, or a runtime.",
        "",
        f"**Artifact:** `{artifact['path']}` — {artifact['size_bytes']:,} bytes "
        f"(`{artifact['size_hex']}`), `sha256:{artifact['sha256']}`",
        "",
        "**Generated by:** `python3 tools/identify_platform scan` (deterministic; no network access required)",
        "",
        "Reproduce and verify with:",
        "",
        "```sh",
        "python3 tools/identify_platform scan --no-log",
        "python3 tools/identify_platform verify",
        "make phase02",
        "```",
        "",
        "---",
        "",
        "## 1. Current assessment",
        "",
        "| Question | Current finding | Confidence | Boundary of the claim |",
        "|---|---|---|---|",
        "| Platform family | Sunplus SPHE15xx is the leading family candidate | **probable** | The target carries `SPHE15` and repeated `demo_1500@sunmedia` metadata; this is not an exact part number. |",
        "| Exact SoC / receiver board | **Unresolved** | unresolved | No board ID, revision, or complete silicon identifier is present in validated metadata. |",
        "| CPU / ISA | MIPS32 Release 2, MIPS24KEc-class is the leading candidate | **probable at family level** | Supported by a pinned SPHE15xx Linux port and one descriptor-field coincidence; target instructions are not validated. |",
        "| Executable byte order | Little-endian MIPS is the leading candidate | **probable at family level** | Container integers are little-endian and the reference port uses `mipsel`; container byte order alone does not prove instruction endianness. |",
        "| Load address | `0x80010000` is a candidate; `0x81600000` and `0x8FF00000` are unexplained fields | **hypothesis** | PHASE 01 still labels descriptor `+0x18` as unexplained; no value is promoted to fact. |",
        "| Entry point / memory map | **Unresolved** | unresolved | A possible load address is not an entry point; no receiver-specific RAM map has been established. |",
        "| OS / runtime / ABI | **Unresolved** | unresolved | A community Linux port for related SPHE15xx parts does not prove this image runs Linux. |",
        "",
        "The architecture is **not selected for disassembly yet**. MIPS32 Release 2 little-endian is a working candidate only; PHASE 03/04 must first identify and validate a payload as executable bytes.",
        "",
        "## 2. Evidence from the supplied image",
        "",
        "| Observation | Result | Confidence / implication |",
        "|---|---|---|",
        f"| `SPHE15` marker | `{', '.join(observations['platform_marker']['offsets']) or 'not found'}` | Presence confirmed; exact SoC unresolved. |",
        f"| Upgrade URL | {len(observations['upgrade_metadata']['url_offsets'])} copies at `{', '.join(observations['upgrade_metadata']['url_offsets'])}` | Repeated update metadata; not an OS or board identifier. |",
        f"| `demo_1500@sunmedia` | {len(observations['upgrade_metadata']['identity_offsets'])} copies at `{', '.join(observations['upgrade_metadata']['identity_offsets'])}` | Supports the SPHE15xx family lead; does not distinguish the exact chip. |",
        f"| Descriptor records | {len(analysis['descriptor_address_candidates'])} records; linked payload extents re-derived by the PHASE 01 parser | Extents are structural; their content remains unresolved. |",
        f"| Standard signatures | {signature_summary} | No ELF/uImage, SquashFS, or UBIFS marker; raw/proprietary payloads remain possible. |",
        f"| Direct OS strings | {os_summary} | No direct ASCII marker found; absence is not proof that an OS is absent. |",
        "",
        "PHASE 01 reports descriptor-payload entropy of approximately 7.997–8.000 bits/byte. This is deliberately treated as **ambiguous**: it does not establish compression, encryption, or code. The standard-signature sweep also found no ELF magic; the two printable `ELF` substrings recorded in PHASE 00/01 are not `7F 45 4C 46` headers.",
        "",
        "### Descriptor `+0x18` address candidates",
        "",
        "All three little-endian dwords fall in `0x80000000–0x9FFFFFFF`, the conventional MIPS32 KSEG0 virtual-address window *if* the field is an address. PHASE 01 left the field semantics as a hypothesis, so this is a consistency check, not proof.",
        "",
        "| Record | Payload file range | `+0x18` value | Entropy (bits/byte) | KSEG0 if interpreted as address? | Assessment |",
        "|---|---|---:|---:|---|---|",
    )
    for candidate in analysis["descriptor_address_candidates"]:
        address_note = (
            "matches the family reference load-address low word"
            if int(str(candidate["field_value"]), 16) == MIPS_REFERENCE_LOAD_ADDRESS
            else "meaning unresolved"
        )
        end = int(str(candidate["payload_end"]), 16)
        start = int(str(candidate["payload_offset"]), 16)
        add(
            f"| `{candidate['record_offset']}` | `[{candidate['payload_offset']}, {candidate['payload_end']})` "
            f"({end - start:,} bytes) | `{candidate['field_value']}` | "
            f"{candidate['payload_entropy_bits_per_byte']:.6f} | "
            f"{'yes' if candidate['in_mips32_kseg0_if_interpreted_as_virtual_address'] else 'no'} | {address_note}; field meaning remains a hypothesis. |"
        )

    length_field = observations["header_region_length_candidate"]
    if length_field and length_field["implied_start_matches_last_descriptor"]:
        length_note = (
            f"The header dword at `{length_field['field_offset']}` reads as "
            f"`{length_field['u32_little']}` little-endian; subtracting it from the "
            f"header offset lands on the final descriptor at "
            f"`{length_field['little_endian_implied_start']}`. As PHASE 01 documents, "
            "this supports a region-length interpretation but does not identify the payload ISA."
        )
    else:
        length_note = (
            "No candidate header length field was corroborated against the final "
            "descriptor boundary; payload ISA remains unresolved."
        )
    add(
        "",
        length_note,
        "",
        "## 3. Pinned family-level reference evidence",
        "",
        "A public, third-party Linux port has source under `arch/mips/` for the **SPHE15xx family**. Its relevant files provide a strong lead, not a vendor confirmation for this Troy image:",
        "",
        "| Reference | What it says |",
        "|---|---|",
    )
    for reference in analysis["references"]:
        add(f"| [{reference['title']}]({reference['url']}) | {reference['observation']}. |")
    add(
        "",
        f"All links are pinned to commit `{REFERENCE_COMMIT}` of `Team-Proton/linux-sunplus-15xx`. The repository is a community Linux port, not a vendor-authored Troy HD Platinum hardware manual or a matching firmware sample. Its DTS lists multiple SPHE15xx parts; its `SPHE1512` configuration therefore cannot be used to identify the exact SoC in this image.",
        "",
        "The address coincidence is noteworthy: the target's descriptor at `0x0080000` has an unexplained `+0x18` value of `0x80010000`, matching the low 32 bits of the reference port's sign-extended `0xffffffff80010000` kernel load address. This raises the MIPS hypothesis, but does **not** show that the target descriptor field is a load address or that the image's entry point is `0x80010000`.",
        "",
        "## 4. Candidate register",
        "",
        "| Topic | Candidate | Confidence | Evidence and limitation |",
        "|---|---|---|---|",
    )
    for item in analysis["candidate_register"]:
        evidence = "; ".join(str(value) for value in item["evidence"])
        add(
            f"| {item['topic']} | {item['candidate']} | **{item['confidence']}** | "
            f"{evidence}; limitation: {item['limitation']} |"
        )
    add(
        "",
        "## 5. Disassembler and runtime decision",
        "",
        f"- **Provisional ISA candidate:** {analysis['disassembler_decision']['provisional_candidate']} ({analysis['disassembler_decision']['confidence']}).",
        "- **Selected processor model:** none. Do not configure a Ghidra/Rizin project or label any range as code until a payload is decoded and instruction flow is validated.",
        "- **Operating system/runtime:** unresolved. The family-level Linux port is not target-specific evidence; `eCos` remains unproven as well.",
        "- **Memory map and entry point:** unresolved. Keep `0x80010000` as a load-address hypothesis only; do not treat it as an entry point.",
        "- **Safety rule:** high entropy and a MIPS-shaped address do not justify a disassembly claim. Preserve byte offsets and revisit after PHASE 03/04.",
        "",
        "## 6. Remaining work before PHASE 02 can close",
        "",
    )
    for question in analysis["open_questions"]:
        add(f"- {question}")
    add(
        "",
        "**Exit status:** the family-level candidate and its limits are documented, and no exact SoC, OS, ABI, or entry point is asserted from `SPHE15` alone. PHASE 02 remains **in progress** because target-level instruction evidence and board/revision identification are still missing.",
        "",
        "## 7. Reproducibility checks",
        "",
        "| Check | Result | Expected / observed |",
        "|---|---|---|",
    )
    for item in analysis["checks"]:
        add(
            f"| {item['name']} | {'PASS' if item['passed'] else 'FAIL'} | "
            f"{item['expected']} / {item['observed']} |"
        )
    add(
        "",
        f"{summary['checks_passed']}/{summary['checks_total']} evidence checks passed. Passing these checks means the report is reproducible for this artifact; it does not mean the phase's unresolved hardware questions have been answered.",
        "",
    )
    return "\n".join(lines)


def render_json(analysis: dict[str, Any]) -> str:
    """Render stable machine-readable JSON with one trailing newline."""
    import json

    return json.dumps(analysis, indent=2, sort_keys=True) + "\n"
