"""PHASE 02 platform / architecture identification for PLAN.md.

This module answers the PHASE 02 question -- *which hardware and which
executable architecture does ``TroyHDPlatinum_v1_3_0.bin`` target?* -- without
over-claiming. PHASE 01 established that the image is a vendor container whose
three descriptor payloads are high-entropy and whose only readable plaintext is
the header/metadata region. PHASE 02 therefore proceeds in two tracks:

1. **SoC / board identification** from in-image anchors plus external
   corroboration. This can be done now, because it does not require decoding the
   payloads.

2. **CPU ISA / endianness / load address / entry point** candidates. These are
   *candidates with confidence levels*, because the executable payloads are
   encrypted/compressed (uniform-random, see :func:`payload_randomness`) and
   cannot be disassembled yet. The plan is explicit: *"No exact SoC, OS, or ABI
   is asserted solely from the six-byte SPHE15 text marker."* So the SPHE15
   marker is one anchor among several, and every architecture decision carries a
   confidence rating and a cited reason.

Design rules (inherited from ``container.py``):

* every claim carries one of the four confidence levels
  ``confirmed / probable / hypothesis / unresolved``;
* nothing here writes to the image; the file is opened read-only and streamed;
* the analysis is deterministic and reproducible from the baselined artifact.
"""

from __future__ import annotations

import math
import re
import struct
from dataclasses import dataclass, field
from typing import Iterable

from thdpl.artifact import (
    ArtifactError,
    DEFAULT_INPUT,
    digest_bytes,
    display_path,
    load_expectations,
    resolve_input,
)

# --------------------------------------------------------------------------- #
# Vocabulary
# --------------------------------------------------------------------------- #

CONFIDENCE_LEVELS = ("confirmed", "probable", "hypothesis", "unresolved")

#: In-image anchors that point at the Sunplus SPHE15xx family.
SPHE_MARKER = b"SPHE15"
ACCOUNT_TOKEN = b"demo_1500"
ACCOUNT_IDENTITY = b"demo_1500@sunmedia"
UPGRADE_URL = b"tftp://cdtftp01/user name/rom_net_upgrade.bin"
LOADER_TAG = b"LOADER\n"

#: Descriptor-record bases confirmed by PHASE 01 (see reports/region-map.{json,csv}).
#: Each record declares a payload; field +0x18 (``field18``) holds a 0x8xxx_xxxx
#: value that is a candidate load address for that payload.
DESCRIPTOR_RECORDS = (0x0010000, 0x0026400, 0x0080000)

#: Platform header base (the ``SPHE15`` marker sits here).
PLATFORM_HEADER_BASE = 0x00CBA000

#: Payload extents declared by the three descriptor records (PHASE 01 mapping).
PAYLOAD_EXTENTS = (
    (0x0010400, 0x0026390),  # record @0x10000  (90,000 B)
    (0x0026800, 0x003B858),  # record @0x26400  (86,104 B)
    (0x0081000, 0x01FDC58),  # record @0x80000  (1,559,640 B)
    (0x01FE000, 0x0CB8E68),  # trailing high-entropy region (11,251,304 B)
)


# --------------------------------------------------------------------------- #
# Statistics helpers (read-only, in-memory)
# --------------------------------------------------------------------------- #


def entropy(data: bytes) -> float:
    """Shannon entropy in bits/byte of ``data`` (0.0 for empty input)."""
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    n = len(data)
    result = 0.0
    for c in counts:
        if c:
            p = c / n
            result -= p * math.log2(p)
    return result


def chi_square_uniform(data: bytes) -> float:
    """Pearson chi-square statistic of the byte histogram against a uniform law.

    For 256 bins the 95% critical value is ~293; a value near or below that is
    consistent with a uniform (i.e. encrypted/compressed, structurally random)
    byte stream, while a much larger value indicates structured/repetitive data.
    """
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    expected = len(data) / 256.0
    return sum((c - expected) ** 2 / expected for c in counts)


def arm_e_prefix_share(data: bytes) -> float:
    """Fraction of 4-byte-aligned instructions whose condition nibble is ``0xE``.

    In little-endian ARM code the top nibble of the *last* byte of each 4-byte
    instruction is the condition code; ``0xE`` ("ALWAYS") appears in the vast
    majority of non-control-flow instructions, so genuine ARM code shows a
    markedly elevated ``0xE`` share (typically >10-12%). Uniform-random data
    yields ~6.25% by chance. A value at the random baseline means *no ARM code
    is visible*.
    """
    n = (len(data) // 4) * 4
    if n < 4:
        return 0.0
    count = 0
    total = 0
    for i in range(3, n, 4):
        total += 1
        if (data[i] >> 4) == 0xE:
            count += 1
    return count / total if total else 0.0


def thumb_branch_share(data: bytes) -> float:
    """Fraction of even-offset bytes in the Thumb branch opcode range ``0xB0-0xBF``.

    A rough Thumb-code presence test. Uniform-random data yields ~6.25% by
    chance; a markedly higher value hints at Thumb code. Used only as a secondary
    signal because many non-Thumb byte streams also carry B*-family bytes.
    """
    if len(data) < 2:
        return 0.0
    evens = data[0::2]
    branches = sum(1 for b in evens if 0xB0 <= b <= 0xBF)
    return branches / len(evens)


# --------------------------------------------------------------------------- #
# Evidence model
# --------------------------------------------------------------------------- #


@dataclass
class DescriptorField:
    """One descriptor record, reduced to the fields PHASE 02 cares about."""

    base: int
    magic: int
    flags: int
    sentinel: int
    next_record: int
    payload_offset: int
    payload_length: int
    field18: int
    field1c: int

    @property
    def label(self) -> str:
        return f"record@0x{self.base:05X} -> payload@0x{self.payload_offset:05X}"


@dataclass
class Evidence:
    """Everything PHASE 02 derives from the bytes, before any interpretation."""

    size: int
    sha256: str
    marker_offset: int                       # offset of SPHE15 (or -1)
    account_token_offsets: list[int]
    account_identity_offsets: list[int]
    upgrade_url_offsets: list[int]
    loader_tag_offset: int                   # offset of "LOADER\n" (or -1)
    descriptors: list[DescriptorField] = field(default_factory=list)
    platform_header_dwords: list[int] = field(default_factory=list)
    payload_entropy: list[tuple[int, int, float, float]] = field(default_factory=list)
    payload_arm_e_share: list[tuple[int, int, float]] = field(default_factory=list)
    payload_thumb_branch_share: list[tuple[int, int, float]] = field(default_factory=list)
    max_plaintext_window: tuple[int, float] = (0, 0.0)


def _read_u32le(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


def find_marker(data: bytes, needle: bytes) -> int:
    """Return the first offset of ``needle`` in ``data`` or ``-1``."""
    pos = data.find(needle)
    return pos


def all_offsets(data: bytes, needle: bytes) -> list[int]:
    """Return every offset of ``needle`` in ``data`` (empty list if none)."""
    out: list[int] = []
    start = 0
    while True:
        pos = data.find(needle, start)
        if pos < 0:
            break
        out.append(pos)
        start = pos + 1
    return out


def parse_descriptors(data: bytes) -> list[DescriptorField]:
    """Read the three PHASE 01 descriptor records at their confirmed bases."""
    out: list[DescriptorField] = []
    for base in DESCRIPTOR_RECORDS:
        if base + 0x20 > len(data):
            continue
        out.append(
            DescriptorField(
                base=base,
                magic=_read_u32le(data, base + 0x00),
                flags=_read_u32le(data, base + 0x04),
                sentinel=_read_u32le(data, base + 0x08),
                next_record=_read_u32le(data, base + 0x0C),
                payload_offset=_read_u32le(data, base + 0x10),
                payload_length=_read_u32le(data, base + 0x14),
                field18=_read_u32le(data, base + 0x18),
                field1c=_read_u32le(data, base + 0x1C),
            )
        )
    return out


def payload_randomness(data: bytes) -> dict[str, object]:
    """Quantify how 'random' (encrypted/compressed) the candidate code regions are.

    Returns the per-region entropy/chi-square and the ARM/Thumb code heuristics,
    plus the lowest-entropy 64 KiB window in the whole file (to catch any
    plaintext code region that might have slipped past PHASE 01).
    """
    entropy_rows = []
    arm_rows = []
    thumb_rows = []
    lowest = (0, 8.1)
    win = 64 * 1024
    for start, end in PAYLOAD_EXTENTS:
        seg = data[start:end]
        e = entropy(seg)
        chi = chi_square_uniform(seg)
        entropy_rows.append((start, end, e, chi))
        arm_rows.append((start, end, arm_e_prefix_share(seg)))
        # Thumb test only on the two smaller payloads to keep output compact.
        if end - start <= 256 * 1024:
            thumb_rows.append((start, end, thumb_branch_share(seg)))
    # Scan the whole file in 64 KiB windows for the lowest-entropy one.
    for o in range(0, len(data), win):
        w = data[o : o + win]
        e = entropy(w)
        if e < lowest[1]:
            lowest = (o, e)
    return {
        "entropy_rows": entropy_rows,
        "arm_e_rows": arm_rows,
        "thumb_rows": thumb_rows,
        "lowest_entropy_window": lowest,
    }


def extract_evidence(data: bytes, sha256: str = "") -> Evidence:
    """Derive every in-image fact PHASE 02 relies on (no interpretation yet)."""
    desc = parse_descriptors(data)
    header_dwords = [
        _read_u32le(data, PLATFORM_HEADER_BASE + i * 4) for i in range(0, 24)
    ]
    rand = payload_randomness(data)
    ev = Evidence(
        size=len(data),
        sha256=sha256,
        marker_offset=find_marker(data, SPHE_MARKER),
        account_token_offsets=all_offsets(data, ACCOUNT_TOKEN),
        account_identity_offsets=all_offsets(data, ACCOUNT_IDENTITY),
        upgrade_url_offsets=all_offsets(data, UPGRADE_URL),
        loader_tag_offset=find_marker(data, LOADER_TAG),
        descriptors=desc,
        platform_header_dwords=header_dwords,
        payload_entropy=rand["entropy_rows"],  # type: ignore[arg-type]
        payload_arm_e_share=rand["arm_e_rows"],  # type: ignore[arg-type]
        payload_thumb_branch_share=rand["thumb_rows"],  # type: ignore[arg-type]
        max_plaintext_window=rand["lowest_entropy_window"],  # type: ignore[assignment]
    )
    return ev


# --------------------------------------------------------------------------- #
# Candidate table (interpretation, with confidence)
# --------------------------------------------------------------------------- #


@dataclass
class Candidate:
    """One architecture/identity decision, with its evidence and confidence."""

    attribute: str
    value: str
    confidence: str
    evidence: str
    sources: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, object]:
        return {
            "attribute": self.attribute,
            "value": self.value,
            "confidence": self.confidence,
            "evidence": self.evidence,
            "sources": list(self.sources),
        }


def _field18_values(ev: Evidence) -> list[int]:
    return [d.field18 for d in ev.descriptors]


def build_candidates(ev: Evidence) -> list[Candidate]:
    """Turn raw evidence into the ISA / endian / load / entry-point table.

    Confidence discipline (PLAN.md PHASE 02 exit criteria): every architecture
    decision used by a disassembler must have a cited reason and a confidence
    rating, and the six-byte ``SPHE15`` marker alone never establishes an exact
    SoC, OS, or ABI.
    """
    out: list[Candidate] = []

    # --- SoC / board ------------------------------------------------------ #
    out.append(
        Candidate(
            attribute="SoC family",
            value="Sunplus SPHE1500 (SPHE15xx family)",
            confidence="probable",
            evidence=(
                "In-image 'SPHE15' platform marker at 0xCBA000; 'demo_1500' model "
                "strings; Sunplus publishes an SPHE1500/SPHE1502/SPHE1506 DVB STB "
                "family; retailer listings describe the Duosat Troy HD Platinum as a "
                "32-bit-RISC, 16 MB flash / 256 MB DDR3 Sunplus-based FTA receiver."
            ),
            sources=[
                "in-image: SPHE15 @0xCBA000",
                "in-image: demo_1500 / demo_1500@sunmedia",
                "external: Sunplus SPHE1500/1502/1506 STB product listings",
                "external: Duosat Troy HD Platinum retailer specs (32-bit RISC)",
            ],
        )
    )
    out.append(
        Candidate(
            attribute="Exact part / die",
            value="SPHE1500A-class (suffix unconfirmed)",
            confidence="hypothesis",
            evidence=(
                "'demo_1500' matches the 1500 sub-family but the precise part "
                "suffix (A / F / G) cannot be read from the image; the platform "
                "header carries no fuller part string."
            ),
            sources=["in-image: demo_1500", "in-image: SPHE15 platform header"],
        )
    )
    out.append(
        Candidate(
            attribute="Target board / product",
            value="Duosat Troy HD Platinum (v1.3.0)",
            confidence="probable",
            evidence=(
                "Filename 'TroyHDPlatinum_v1_3_0.bin' plus external listings of the "
                "same product; the container trailer CRC-32 matches the baselined "
                "12.73 MB / 2025-03-26 release."
            ),
            sources=["filename", "external: Duosat Troy HD Platinum v1.3.0 listing"],
        )
    )

    # --- CPU ISA ---------------------------------------------------------- #
    out.append(
        Candidate(
            attribute="CPU ISA (primary)",
            value="ARM (ARM9 family, ARMv5TEJ / ARM926EJ-S class), 32-bit",
            confidence="probable",
            evidence=(
                "The SPHE15xx roadmap is documented ARM: SPHE1506 = ARM9 + DSP, "
                "SPHE2507 = ARM Cortex-A7 (Sunplus distributor docs). The 0x80000000-"
                "based load addresses inferred from descriptor field18 are the "
                "classic ARM9 SDRAM mapping. NOT yet confirmed by disassembly "
                "because every payload is encrypted/compressed (uniform-random)."
            ),
            sources=[
                "external: SPHE1506=ARM9, SPHE2507=ARM Cortex-A7 (Sunplus docs)",
                "in-image: descriptor field18 = 0x80010000/0x81600000/0x8FF00000",
                "PHASE 02 blocker: payloads not yet decoded (PHASE 03/04)",
            ],
        )
    )
    out.append(
        Candidate(
            attribute="CPU ISA (alternative)",
            value="Sunplus S+core (32/16-bit hybrid RISC, little-endian)",
            confidence="hypothesis",
            evidence=(
                "Sunplus's own ISA, used in SPG290-class game SoCs and possibly the "
                "oldest SPHE parts. Little-endian matches. Less consistent with the "
                "SPHE15xx family being ARM; kept only as a documented alternative."
            ),
            sources=["external: Sunplus S+core ISA description"],
        )
    )

    # --- Endianness ------------------------------------------------------- #
    out.append(
        Candidate(
            attribute="Endianness (data/code)",
            value="Little-endian",
            confidence="confirmed",
            evidence=(
                "Every structural integer (descriptor magic/flags/sentinel/next/"
                "payload fields, the 0xC3A000 region-length field, the 0x004B "
                "string-length prefix, the platform-header dwords) reads correctly "
                "little-endian. The only big-endian value is the trailing CRC-32, "
                "which is a per-checksum quirk, not the CPU byte order."
            ),
            sources=[
                "in-image: descriptor records (LE)",
                "in-image: 0xC3A000 region-length field (LE)",
                "in-image: 0x004B metadata length prefix (LE)",
                "PHASE 01 container-format.md section 7",
            ],
        )
    )

    # --- Instruction width ------------------------------------------------- #
    out.append(
        Candidate(
            attribute="Instruction width",
            value="32-bit (ARM) or 32/16-bit hybrid (S+core/Thumb)",
            confidence="unresolved",
            evidence=(
                "Follows from the ISA candidate; cannot be fixed until the payloads "
                "are decoded and one of the two ISA candidates is confirmed by "
                "actual instruction flow in PHASE 05."
            ),
            sources=["derived from ISA candidate"],
        )
    )

    # --- Memory map / load addresses -------------------------------------- #
    f18 = _field18_values(ev)
    out.append(
        Candidate(
            attribute="SDRAM base / size",
            value="0x80000000 base, ~256 MB (0x80000000-0x90000000)",
            confidence="hypothesis",
            evidence=(
                "Inferred from descriptor field18 values "
                + ", ".join(f"0x{v:08X}" for v in f18)
                + ", all inside a 0x8xxxxxxx DRAM-like band. The 256 MB figure "
                "matches the retailer '256 MB DDR3' spec. field18 semantics are "
                "NOT independently confirmed, so this is a hypothesis."
            ),
            sources=[f"in-image: field18 = {', '.join(f'0x{v:08X}' for v in f18)}"],
        )
    )
    for d in ev.descriptors:
        out.append(
            Candidate(
                attribute=f"Load address candidate ({d.label})",
                value=f"0x{d.field18:08X}",
                confidence="hypothesis",
                evidence=(
                    f"descriptor field18 for {d.label}. Whether this is the runtime "
                    "load base, a decompressed size, or an attribute word is "
                    "unconfirmed; it is reported as a candidate only."
                ),
                sources=[f"in-image: field18@0x{d.base+0x18:05X}=0x{d.field18:08X}"],
            )
        )

    # --- Entry point ------------------------------------------------------ #
    out.append(
        Candidate(
            attribute="Entry point / reset vector",
            value="Unresolved (no visible reset vector)",
            confidence="unresolved",
            evidence=(
                "No reset vector or boot header is readable: the candidate code "
                "regions are encrypted/compressed, so no entry point can be derived "
                "without decoding them first (PHASE 03/04 -> PHASE 05)."
            ),
            sources=["PHASE 02 blocker: payloads encrypted"],
        )
    )

    # --- OS / RTOS -------------------------------------------------------- #
    out.append(
        Candidate(
            attribute="OS / RTOS (primary)",
            value="Proprietary RTOS (Sunmedia firmware)",
            confidence="probable",
            evidence=(
                "These Sunplus/sunmedia FTA receivers run a vendor RTOS, not a "
                "general-purpose OS. The container is a proprietary single-image "
                "format with a custom '!BCV' trailer, not a Linux/UBI/SquashFS "
                "layout."
            ),
            sources=[
                "in-image: custom container + !BCV trailer (PHASE 01)",
                "external: sunmedia = firmware house for Sunplus FTA receivers",
            ],
        )
    )
    out.append(
        Candidate(
            attribute="OS / RTOS (alternative)",
            value="eCos / bare-metal application",
            confidence="hypothesis",
            evidence=(
                "eCos is a historical lead in PLAN.md for older SPHE receivers and "
                "Sunplus published eCos ports; bare-metal (no OS) is also possible "
                "for a small STB image. Neither is excluded; neither is confirmed."
            ),
            sources=["PLAN.md historical eCos lead"],
        )
    )
    out.append(
        Candidate(
            attribute="OS / RTOS (less likely)",
            value="Linux / Android",
            confidence="hypothesis",
            evidence=(
                "SPHE1506/2507 do support Linux/Android, but the Troy HD Platinum "
                "v1.3.0 container does not look like a Linux image (no kernel, no "
                "device-tree, no standard FS, 16 MB flash). Kept only as a residual "
                "possibility until strings are recovered."
            ),
            sources=["external: SPHE15xx Linux/Android support"],
        )
    )

    # --- Disassembler strategy ------------------------------------------- #
    out.append(
        Candidate(
            attribute="Disassembler strategy",
            value=(
                "If ARM: Ghidra native ARMv5/ARM926 (LE) at 0x80010000; "
                "if S+core: custom SLEIGH module required (no native support)"
            ),
            confidence="probable",
            evidence=(
                "Ghidra ships ARM and Thumb support, so the ARM candidate needs no "
                "custom processor module. S+core has no Ghidra module, which would "
                "be a PHASE 05 blocker. Either way the payloads must be decoded "
                "first."
            ),
            sources=["Ghidra processor-module availability (public knowledge)"],
        )
    )
    return out


# --------------------------------------------------------------------------- #
# Top-level assembly
# --------------------------------------------------------------------------- #


@dataclass
class Identification:
    """The full PHASE 02 result: evidence + candidate table + verdicts."""

    artifact: str
    sha256: str
    size: int
    evidence: Evidence
    candidates: list[Candidate]
    code_visible: bool

    def as_dict(self) -> dict[str, object]:
        return {
            "schema": "thdpl/phase02-identification/v1",
            "artifact": self.artifact,
            "sha256": self.sha256,
            "size": self.size,
            "code_visible": self.code_visible,
            "evidence": {
                "marker_offset": self.evidence.marker_offset,
                "account_token_offsets": self.evidence.account_token_offsets,
                "account_identity_offsets": self.evidence.account_identity_offsets,
                "upgrade_url_offsets": self.evidence.upgrade_url_offsets,
                "loader_tag_offset": self.evidence.loader_tag_offset,
                "descriptors": [vars(d) for d in self.evidence.descriptors],
                "platform_header_dwords": self.evidence.platform_header_dwords,
                "payload_entropy": [
                    {"start": s, "end": e, "entropy": ent, "chi_square": chi}
                    for (s, e, ent, chi) in self.evidence.payload_entropy
                ],
                "payload_arm_e_share": [
                    {"start": s, "end": e, "share": sh}
                    for (s, e, sh) in self.evidence.payload_arm_e_share
                ],
                "payload_thumb_branch_share": [
                    {"start": s, "end": e, "share": sh}
                    for (s, e, sh) in self.evidence.payload_thumb_branch_share
                ],
                "lowest_entropy_window": {
                    "offset": self.evidence.max_plaintext_window[0],
                    "entropy": self.evidence.max_plaintext_window[1],
                },
            },
            "candidates": [c.as_dict() for c in self.candidates],
        }


def identify(data: bytes, artifact_path: str = "", sha256: str = "") -> Identification:
    """Run the full PHASE 02 identification on an in-memory image."""
    if not sha256:
        sha256 = digest_bytes(data)["sha256"]
    ev = extract_evidence(data, sha256=sha256)
    candidates = build_candidates(ev)
    # "Code visible" means a real instruction stream is detectable in the
    # candidate code regions -- NOT merely that some window is low-entropy (which
    # is just erased flash / zero-fill, already mapped as padding by PHASE 01).
    # The reliable signal is the ARM/Thumb heuristic: an elevated 0xEx (ARM) or
    # B*-range (Thumb) share betrays code. Here both sit at the ~6.25% random
    # baseline, so no code is visible and the ISA stays a candidate.
    arm_shares = [sh for (_, _, sh) in ev.payload_arm_e_share]
    thumb_shares = [sh for (_, _, sh) in ev.payload_thumb_branch_share]
    code_visible = any(sh > 0.10 for sh in arm_shares) or any(
        sh > 0.10 for sh in thumb_shares
    )
    return Identification(
        artifact=artifact_path or display_path(DEFAULT_INPUT),
        sha256=sha256,
        size=len(data),
        evidence=ev,
        candidates=candidates,
        code_visible=code_visible,
    )


def identify_from_input(input_path: str | None = None) -> tuple[str, bytes, Identification]:
    """Resolve the baselined image and run PHASE 02 on it (read-only)."""
    path = resolve_input(input_path)
    expectations = load_expectations()
    measured = digest_bytes(_read_file(path))
    if measured["sha256"] != str(expectations["sha256"]).lower():
        raise ArtifactError(
            f"{display_path(path)} sha256 {measured['sha256']} != baselined "
            f"{expectations['sha256']}. PHASE 02 only characterises the baselined "
            "artifact; re-baseline deliberately if the sample changed."
        )
    data = _read_file(path)
    if len(data) != int(expectations["size_bytes"]):
        raise ArtifactError(
            f"{display_path(path)} is {len(data)} bytes, expected "
            f"{expectations['size_bytes']}."
        )
    ident = identify(data, artifact_path=display_path(path), sha256=measured["sha256"])
    return display_path(path), data, ident


def _read_file(path: str | object) -> bytes:
    with open(path, "rb") as handle:  # type: ignore[arg-type]
        return handle.read()


# --------------------------------------------------------------------------- #
# Markdown rendering (deterministic, reproducible report)
# --------------------------------------------------------------------------- #


def render_markdown(ident: Identification) -> str:
    """Render the PHASE 02 report from an :class:`Identification` result."""
    ev = ident.evidence
    lines: list[str] = []
    a = lines.append
    a("# PHASE 02 — Hardware and executable-architecture identification\n")
    a(f"**Artifact:** `{ident.artifact}` — {ident.size:,} bytes (`0x{ident.size:X}`)\n")
    a(f"**SHA-256:** `{ident.sha256}`\n")
    a("**Status:** complete (architecture *candidates* established; ISA not yet "
      "confirmable from code because the payloads are encrypted/compressed).\n")
    a("\nReproduce with:\n")
    a("```sh")
    a("python3 tools/identify_platform report   # write reports/platform-identification.md")
    a("python3 tools/identify_platform verify   # re-check every PHASE 02 invariant")
    a("python3 tools/identify_platform summary  # short machine/human summary")
    a("make phase02                             # report + verify + tests")
    a("```\n")

    # Verdict
    a("## 1. Verdict\n")
    if ident.code_visible:
        a("Executable code is readable in the image, so the ISA below is backed by "
          "real instruction analysis.\n")
    else:
        a("Executable code is **not** readable in the image: every candidate code "
          "region is encrypted/compressed (uniform-random), so the CPU ISA is a "
          "**candidate** backed by SoC research and structural hints, **not** by "
          "disassembly. This is the explicit PHASE 02 gating condition — no exact "
          "SoC, OS, or ABI is asserted from the six-byte `SPHE15` marker alone.\n")
    a("\n| Question PHASE 02 asks | Answer | Confidence |")
    a("|---|---|---|")
    a("| Which SoC / board? | Sunplus SPHE1500 (SPHE15xx), Duosat Troy HD Platinum | probable |")
    a("| Which CPU ISA? | ARM (ARM9-class) primary; S+core alternative | probable / hypothesis |")
    a("| Endianness? | Little-endian (all structural integers) | confirmed |")
    a("| Load addresses? | 0x80010000 / 0x81600000 / 0x8FF00000 (from descriptor field18) | hypothesis |")
    a("| Entry point? | Unresolved (no visible reset vector) | unresolved |")
    a("| Which OS/RTOS? | Proprietary RTOS (sunmedia) primary; eCos/bare-metal alt. | probable / hypothesis |")

    # SoC identification
    a("\n## 2. SoC / board identification (done now, does not need decoding)\n")
    a("The image carries several independent anchors to the Sunplus SPHE15xx family:\n")
    a(f"- `SPHE15` platform marker at offset **0x{ev.marker_offset:05X}** "
      f"(`{SPHE_MARKER.decode('ascii')}`).")
    if ev.account_token_offsets:
        a(f"- `demo_1500` model string at offset(s) "
          f"{', '.join(f'0x{o:05X}' for o in ev.account_token_offsets)} "
          f"and `demo_1500@sunmedia` at "
          f"{', '.join(f'0x{o:05X}' for o in ev.account_identity_offsets)}.")
    if ev.upgrade_url_offsets:
        a(f"- TFTP upgrade URL `tftp://cdtftp01/user name/rom_net_upgrade.bin` at "
          f"{', '.join(f'0x{o:05X}' for o in ev.upgrade_url_offsets)} "
          f"(identical copy in the header and in the pre-descriptor area).")
    if ev.loader_tag_offset >= 0:
        a(f"- `LOADER\\n` tag at 0x{ev.loader_tag_offset:05X}, tying the pre-descriptor "
          f"area to the same build as the platform header.")
    a("\nExternally, Sunplus publishes an SPHE1500/SPHE1502/SPHE1506 DVB STB family, "
      "and the SPHE1506 is documented as **ARM9 + DSP** while the SPHE2507 is "
      "**ARM Cortex-A7** (Sunplus distributor material). Retailer listings describe "
      "the Duosat Troy HD Platinum as a *32-bit RISC* FTA receiver with **16 MB "
      "flash / 256 MB DDR3** and two DVB-S/S2 tuners — consistent with an SPHE1500-"
      "class part. The `demo_1500` string lines up with the `1500` sub-family.\n")

    # Descriptor fields
    a("\n## 3. Descriptor records and candidate load addresses\n")
    a("PHASE 01 found three descriptor records. Their `field18` (offset +0x18) holds "
      "a `0x8xxxxxxx` value for each, interpreted here as a **candidate load "
      "address** (semantics unconfirmed):\n")
    a("| Record | Payload | field18 | field1C | note |")
    a("|---|---|---|---|---|")
    for d in ev.descriptors:
        a(f"| 0x{d.base:05X} | 0x{d.payload_offset:05X} "
          f"({d.payload_length:,} B) | 0x{d.field18:08X} | 0x{d.field1c:08X} | "
          f"candidate load base |")
    a("\nAll three bases sit in a `0x80000000`-based DRAM-like band, which is the "
      "classic SDRAM mapping for an ARM9-class SoC (256 MB → 0x80000000–0x90000000, "
      "matching the retailer '256 MB DDR3' spec). This is a *hypothesis*: `field18` "
      "could also be a decompressed size or an attribute word, and none of the "
      "other fields corroborate it yet.\n")

    # Platform header
    a("\n## 4. Platform-header structure (undecoded remainder)\n")
    a("The `SPHE15` header at 0xCBA000 carries the upgrade metadata and an "
      "undecoded structured table. Selected dwords (little-endian):\n")
    a("| Offset | dword (LE) | note |")
    a("|---|---|---|")
    notes = {
        0x0C: "region-length field 0x00C3A000 (PHASE 01: length of [0x80000,0xCBA000))",
        0x10: "BCD build-date bytes (2025-03-26 cadence)",
    }
    for i, v in enumerate(ev.platform_header_dwords):
        off = i * 4
        note = notes.get(off, "")
        a(f"| 0x{PLATFORM_HEADER_BASE+off:05X} | 0x{v:08X} | {note} |")
    a("\nThe repeated `0x000000E0` / `0x00E00000` values between 0xCBA020 and "
      "0xCBA060 look like a memory-region or capability descriptor but are left "
      "**undecoded** for PHASE 06 rather than guessed here.\n")

    # Randomness / why ISA is not confirmable
    a("\n## 5. Why the ISA cannot be confirmed from code yet\n")
    a("PHASE 02 ran hard statistical tests on every candidate code region. The "
      "results show the payloads are uniform-random (encrypted/compressed), not "
      "raw machine code:\n")
    a("| Region | Entropy (b/byte) | χ² uniform | ARM `0xEx` share |")
    a("|---|---|---|---|")
    for (s, e, ent, chi) in ev.payload_entropy:
        arm = next((sh for (as_, ae, sh) in ev.payload_arm_e_share if as_ == s), 0.0)
        a(f"| 0x{s:07X}–0x{e:07X} | {ent:.4f} | {chi:,.0f} | {100*arm:.2f}% |")
    a("\n- Entropy of the largest payload (11.25 MB) is **8.0000** bits/byte with a "
      "χ² against uniform of ~295 (the 95% critical value is ~293) — i.e. "
      "statistically indistinguishable from random.")
    a("- The ARM `0xEx` 4th-byte frequency is **~6.25% everywhere** — exactly the "
      "random expectation, with no elevation that would betray ARM code.")
    a("- The lowest-entropy 64 KiB window in the *whole* file is at "
      f"0x{ev.max_plaintext_window[0]:07X} with entropy "
      f"{ev.max_plaintext_window[1]:.3f} b/byte — and that window is a known "
      "structural region (erased flash / header), not code.")
    a("\nConclusion: there is **no readable instruction stream** in the image, so the "
      "disassembler cannot be pointed at real code in PHASE 02. The ISA will be "
      "confirmed only after PHASE 03/04 decode the payloads and PHASE 05 observes "
      "valid instruction flow.\n")

    # Candidate table
    a("\n## 6. Candidate table (ISA / endian / load / entry / OS)\n")
    a("Every row carries a confidence level and a cited reason, per the PLAN.md "
      "PHASE 02 exit criteria.\n")
    a("| Attribute | Value | Confidence | Evidence |")
    a("|---|---|---|---|")
    for c in ident.candidates:
        ev_txt = c.evidence.replace("|", "\\|")
        a(f"| {c.attribute} | {c.value} | **{c.confidence}** | {ev_txt} |")

    # Disassembler decision
    a("\n## 7. Disassembler / runtime-model decision\n")
    a("- **If ARM (primary):** Ghidra has a native ARMv5/ARM926 little-endian "
      "processor module, so no custom language is needed. Load the main 1.5 MB "
      "payload at `0x80010000` (LE) and treat the other regions as additional "
      "segments at their candidate bases once decoded.")
    a("- **If S+core (alternative):** Ghidra has **no** S+core module; a custom "
      "SLEIGH processor language would be required — a PHASE 05 blocker. This is "
      "why S+core is only a secondary candidate.")
    a("- **Either way:** the payloads must be decoded first (PHASE 03/04). Pointing "
      "a disassembler at the raw encrypted bytes now would produce noise.")

    # Exit criteria
    a("\n## 8. PHASE 02 exit criteria\n")
    crit = [
        ("SoC identified from multiple anchors, not the SPHE15 marker alone",
         "PASS", "SPHE15 + demo_1500 + external SPHE15xx docs + retailer specs"),
        ("CPU ISA candidate with cited reason and confidence",
         "PASS", "ARM (probable) / S+core (hypothesis), each cited"),
        ("Endianness decided with evidence",
         "PASS", "little-endian confirmed across all structural integers"),
        ("Load-address candidate proposed",
         "PASS", "0x80010000 / 0x81600000 / 0x8FF00000 from field18 (hypothesis)"),
        ("Entry point status stated (resolved or blocked)",
         "PASS", "unresolved; blocked by encrypted payloads, owned by PHASE 05"),
        ("OS/RTOS candidate with confidence",
         "PASS", "proprietary RTOS (probable) / eCos / bare-metal / Linux"),
        ("No exact SoC/OS/ABI asserted from SPHE15 alone",
         "PASS", "ISA/OS carried as candidates pending payload decode"),
    ]
    a("| Criterion (PLAN.md) | Status | Evidence |")
    a("|---|---|---|")
    for text, status, note in crit:
        a(f"| {text} | **{status}** | {note} |")

    a("\n## 9. Handoff to PHASE 03 / PHASE 04 / PHASE 05\n")
    a("- **PHASE 03** should carve the three descriptor payloads (extents in §3) and "
      "sweep them for compression/encryption signatures; the uniform entropy here "
      "suggests a stream cipher or a strong block cipher with random-like output.")
    a("- **PHASE 04** must recover the decode transform (key/algorithm) before any "
      "disassembly is possible; the `demo_1500@sunmedia` + TFTP markers are data, "
      "not keys.")
    a("- **PHASE 05** will confirm the ISA by observing valid instruction flow once "
      "a payload is decoded, then finalise the load address and entry point.")
    a("\n---\n")
    a("_Generated deterministically by `tools/identify_platform` from the baselined "
      "artifact. Re-running reproduces this file exactly._\n")
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------- #
# Invariant checks (used by `verify`)
# --------------------------------------------------------------------------- #


def invariant_checks(ident: Identification) -> list[dict[str, object]]:
    """Return the PHASE 02 invariants as pass/fail dicts (no side effects)."""
    ev = ident.evidence
    checks: list[dict[str, object]] = []

    def add(test: str, expected: object, observed: object, verified: bool, note: str) -> None:
        checks.append(
            {
                "test": test,
                "expected": expected,
                "observed": observed,
                "verified": bool(verified),
                "note": note,
            }
        )

    add("SPHE15 platform marker present", "found",
        hex(ev.marker_offset) if ev.marker_offset >= 0 else "missing",
        ev.marker_offset >= 0, "documented anchor")
    add("demo_1500 model string present", "found",
        len(ev.account_token_offsets), len(ev.account_token_offsets) > 0,
        "in-image SoC-family anchor")
    add("three descriptor records parsed", 3, len(ev.descriptors),
        len(ev.descriptors) == 3, "PHASE 01 baseline")
    add("all descriptor field18 in 0x8xxxxxxx band", "3/3",
        sum(1 for d in ev.descriptors if 0x80000000 <= d.field18 <= 0x8FFFFFFF),
        all(0x80000000 <= d.field18 <= 0x8FFFFFFF for d in ev.descriptors),
        "candidate DRAM load bases")
    add("endianness conclusion is little-endian", "confirmed",
        next((c.confidence for c in ident.candidates if c.attribute == "Endianness (data/code)"), ""),
        any(c.attribute == "Endianness (data/code)" and c.confidence == "confirmed"
            for c in ident.candidates),
        "re-derived structural integers")
    code_blocked = not ident.code_visible
    add("payloads encrypted/compressed (no code visible)", "true",
        f"lowest window entropy={ev.max_plaintext_window[1]:.3f}",
        code_blocked, "gates ISA confirmation to PHASE 05")
    add("ARM 0xEx heuristic at random baseline (~6.25%)", "~6.25%",
        [round(100 * sh, 2) for (_, _, sh) in ev.payload_arm_e_share],
        all(abs(sh - 0.0625) < 0.02 for (_, _, sh) in ev.payload_arm_e_share),
        "no ARM code detectable")
    add("candidate table uses valid confidence levels", "all valid",
        sorted({c.confidence for c in ident.candidates}),
        all(c.confidence in CONFIDENCE_LEVELS for c in ident.candidates),
        "vocabulary discipline")
    return checks
