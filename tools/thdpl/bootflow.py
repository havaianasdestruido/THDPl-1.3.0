"""PHASE 06: boot flow, OS/runtime boundaries and module relationships.

This module is the read-only machinery behind ``tools/map_bootflow``.  It does
**not** re-parse the container from scratch: PHASE 01 mapped it, PHASE 03
carved the 16 sections and parsed the payload directory, PHASE 04 determined
each region's transform, PHASE 05 proved that no stored region is executable
code.  PHASE 06 consumes those results and answers the phase's own question --
*what does each component do and how is the firmware assembled?* -- at the
level the evidence allows:

The container boot contract (confirmed/probable)
    The descriptor chain is a loader-visible module directory: a linked list of
    records whose sub-entry tables declare payloads as
    ``(file_off, file_len, load_addr, unpacked)`` quadruples -- the LMA /
    LMA_SIZE convention documented for Sunplus firmware tools and echoed by the
    public 1506F boot log.  The chain walk order, the load windows, their
    adjacency arithmetic and the module grouping per record are all re-derived
    from the bytes here.

The first-stage loader parameter block (probable)
    The plaintext ``LOADER`` record in the pre-descriptor area carries dwords
    that point at the descriptor-chain root and at the third record, shares
    its build stamp and a parameter marker with the ``SPHE15`` platform
    header, and therefore reads as the boot parameter block the SoC's
    first-stage loader consumes before walking the chain.

The network-upgrade contract (probable)
    The metadata string block -- stored twice, byte-identical, once standalone
    and once inside the SPHE15 header -- carries the TFTP endpoint, the image
    file name and the ``model@vendor`` identity of the documented
    Sunplus/Sunmedia reference template.  Every occurrence is traced and
    classified against PLAN.md's four-way question (boot parameter / download
    credential / diagnostics / unused data).

What this phase cannot do, and says so
    *Call graphs and code-level boot flow.*  PHASE 05 proved zero decoded
    instructions exist in the image and PHASE 04 left nine regions blocked, so
    every question that needs executed code -- entry point, module call
    relationships, the update implementation, OS/runtime identity -- is mapped
    to its carrier region and individually listed as **unresolved** with the
    precise remaining requirement.  The call-graph export is therefore empty
    *by evidence*, not by omission.

The module writes nothing; ``tools/map_bootflow scan`` owns I/O.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Sequence

from .artifact import REPO_ROOT
from .carve import SubEntry, ascii_strings, build_segment_defs, parse_subentries
from .container import find_all, find_descriptors, hexs
from .decode import VERDICT_PLAINTEXT
from .disassembly import (
    Phase04Verdict,
    load_phase04_verdicts,
    unquantised_floats,
    verdicts_from_analysis,
)
from .platform import parse_build_stamp

# --------------------------------------------------------------------------- #
# Constants
# --------------------------------------------------------------------------- #

PHASE = "06"

#: The disassembly project's processor model (PHASE 02/05).  Cited in the
#: reports so the two phases cannot drift apart silently.
PROCESSOR = "MIPS:LE:32:default"

#: Module roles.  A role is a *structural* reading of what a segment is in the
#: container's assembly; it is never a claim about decoded behaviour.
ROLE_LOADER_PARAMS = "first-stage loader parameter block"
ROLE_DIRECTORY = "module directory record"
ROLE_MODULE_PAYLOAD = "declared module payload"
ROLE_PLATFORM_META = "platform identity + upgrade metadata"
ROLE_METADATA_COPY = "upgrade metadata copy"
ROLE_UNCLASSIFIED_DATA = "unclassified pre-descriptor data"
ROLE_INTEGRITY_TRAILER = "integrity trailer"

#: Role assignment for the six sections PHASE 03 bounded without a descriptor.
#: Everything else is derived from the descriptor geometry itself.
SEGMENT_ROLES: dict[str, str] = {
    "head-block-1": ROLE_UNCLASSIFIED_DATA,
    "head-block-2": ROLE_UNCLASSIFIED_DATA,
    "config-area": ROLE_UNCLASSIFIED_DATA,
    "loader-record": ROLE_LOADER_PARAMS,
    "metadata-block-1": ROLE_METADATA_COPY,
    "container-trailer": ROLE_INTEGRITY_TRAILER,
}

#: One-line gloss per role, used when a module has no special-case note.
MODULE_DEFAULT_NOTES: dict[str, str] = {
    ROLE_DIRECTORY: (
        "module directory record: header fields (payload pointer, load address, "
        "unpacked size) + sub-entry table"
    ),
    ROLE_MODULE_PAYLOAD: (
        "declared payload body; internal composition is the PHASE 04 verdict "
        "carried in the transform column"
    ),
    ROLE_PLATFORM_META: (
        "platform identity header: SPHE15 magic, build stamp, parameter marker "
        "and the upgrade metadata copy"
    ),
    ROLE_METADATA_COPY: (
        "byte-identical copy of the upgrade metadata string block "
        "(also inside the SPHE15 header)"
    ),
    ROLE_UNCLASSIFIED_DATA: (
        "pre-descriptor bytes; no plaintext structure explains them (PHASE 04)"
    ),
    ROLE_INTEGRITY_TRAILER: (
        "covers the whole image: 8 x 00 + '!BCV' + big-endian CRC-32 (PHASE 01)"
    ),
}

#: PLAN.md's four-way question about the upgrade strings, plus the one extra
#: class the evidence forces ("download-parameter" is not a credential).
STRING_TAXONOMY: tuple[str, ...] = (
    "boot-parameter",
    "download-parameter",
    "download-credential",
    "diagnostics",
    "unused-data",
)

#: PLAN.md's receiver-function categories: investigation targets, not claims
#: that any of them exist as separate components.
RECEIVER_CATEGORIES: tuple[tuple[str, str], ...] = (
    ("tuner-demod", "tuner/demodulator control"),
    ("transport-stream", "transport-stream processing"),
    ("audio-video", "audio/video decode and presentation"),
    ("ui", "user interface (menus, display, OSD)"),
    ("remote-control", "remote-control input"),
    ("storage", "storage/flash access"),
    ("networking", "networking (Ethernet/TCP-IP)"),
    ("update-recovery", "update/recovery (net upgrade, reflash)"),
    ("configuration", "configuration and persistent settings"),
)

#: The 12-byte build stamp offsets shared with PHASE 02 (SPHE15+0x10, LOADER+0x16).
BUILD_STAMP_OFFSETS = (0xCBA010, 0x54A8E)
BUILD_STAMP_LEN = 12

#: The 4-byte parameter marker shared by the SPHE15 header and the LOADER
#: record (PHASE 02's ``SHARED_FRAGMENT_OFFSETS``).
PARAM_MARKER_OFFSETS = (0xCBA053, 0x54A9F)
PARAM_MARKER_LEN = 4

#: Dword values a plaintext field may meaningfully reference: record offsets,
#: payload file offsets, load addresses and the SPHE region-length field.
XREF_TARGET_LABELS: tuple[tuple[str, int], ...] = (
    ("descriptor-record-1", 0x00010000),
    ("descriptor-record-2", 0x00026400),
    ("descriptor-record-3", 0x00080000),
    ("payload-1", 0x00010400),
    ("payload-2", 0x00026800),
    ("payload-3", 0x00081000),
    ("mid-payload", 0x0003BC00),
    ("bulk-tail", 0x01FE0000),
    ("pre-header", 0x00CB9000),
    ("sphe-header-area", 0x00CBA000),
    ("lma-payload-1", 0x8FF00000),
    ("lma-payload-2", 0x81600000),
    ("lma-payload-3", 0x80010000),
    ("lma-mid-payload", 0x816B8B40),
    ("lma-bulk-tail", 0x81EBC170),
    ("lma-pre-header", 0x85D67400),
    ("lma-sphe-header-area", 0x9E000000),
    ("sphe-region-length", 0x00C3A000),
)

#: MIPS KSEG0-style cached DRAM view (PHASE 02): windows here are "in map".
DRAM_VIEW_START = 0x80000000
DRAM_VIEW_END = 0x90000000

#: A shared fragment below this length can occur by chance; at or above it the
#: random expectation across the plaintext corpus is < 1e-6.
FRAGMENT_SEED = 4
FRAGMENT_STRONG = 8


# --------------------------------------------------------------------------- #
# Small pure helpers (unit-tested without the artifact)
# --------------------------------------------------------------------------- #


def parse_metadata_strings(block: bytes) -> dict[str, object]:
    """Parse one length-prefixed, NUL-separated metadata string block.

    Framing derived from the bytes (both copies agree)::

        +0x00  u16 LE  total length of the string area
        +0x02  ...     NUL-terminated ASCII strings filling exactly that area

    Returns the parsed strings, the declared length and a validity flag.  The
    caller decides where the block sits; nothing here is offset-specific.
    """
    if len(block) < 3:
        return {"declared_length": 0, "strings": [], "total": 0, "valid": False}
    declared = int.from_bytes(block[0:2], "little")
    area = block[2 : 2 + declared]
    strings: list[str] = []
    cursor = 0
    complete = True
    while cursor < len(area):
        end = area.find(b"\x00", cursor)
        if end < 0:
            complete = False
            break
        strings.append(area[cursor:end].decode("ascii", errors="replace"))
        cursor = end + 1
    return {
        "declared_length": declared,
        "strings": strings,
        "total": 2 + declared,
        "string_bytes": sum(len(s) + 1 for s in strings),
        "valid": complete and 2 + declared <= len(block),
        "fills_exactly": complete and sum(len(s) + 1 for s in strings) == declared,
    }


def parse_upgrade_url(text: str) -> dict[str, object] | None:
    """Split a ``scheme://host/path`` upgrade parameter into its parts.

    Returns ``None`` when ``text`` is not URL-shaped.  The reading is purely
    lexical -- whether the device ever uses these fields is a different
    question and stays in the report's classification.
    """
    if "://" not in text:
        return None
    scheme, _, rest = text.partition("://")
    if not scheme or "/" not in rest:
        return None
    host, _, path = rest.partition("/")
    file_name = path.rsplit("/", 1)[-1]
    user_component = path.rsplit("/", 1)[0] if "/" in path else ""
    return {
        "scheme": scheme,
        "host": host,
        "path": path,
        "user_component": user_component,
        "file_name": file_name,
    }


def classify_metadata_string(text: str) -> dict[str, object]:
    """Classify one metadata string against PLAN.md's four-way question.

    The classification is lexical (URL-shaped, ``model@vendor`` identity, bare
    token) plus one structural test: a credential reading requires a component
    that could be a secret.  A literal ``user name`` with an embedded space is
    a placeholder, so the credential reading is *tested and rejected*, not
    merely doubted.
    """
    url = parse_upgrade_url(text)
    if url is not None:
        user_component = str(url["user_component"])
        placeholder = " " in user_component or user_component.lower() in (
            "user name",
            "username",
            "user",
            "",
        )
        return {
            "verdict": "download-parameter",
            "credential_reading": (
                "rejected -- the user component "
                f"{user_component!r} is a literal placeholder (embedded space), "
                "matching the documented Sunplus/Sunmedia reference template "
                "(PHASE 02 E03/E04)"
                if placeholder
                else "unresolved -- the user component could be a credential"
            ),
            "url": url,
            "plan_answer": (
                "download parameter (TFTP endpoint + image name), not a "
                "credential: the user component is a placeholder default"
                if placeholder
                else "download parameter with a non-placeholder user component"
            ),
        }
    if "@" in text and "://" not in text:
        model, _, vendor = text.partition("@")
        return {
            "verdict": "boot-parameter",
            "credential_reading": "not applicable",
            "url": None,
            "plan_answer": (
                f"boot/platform parameter: `model@vendor` platform identity "
                f"tag (model {model!r}, vendor {vendor!r})"
            ),
        }
    return {
        "verdict": "boot-parameter",
        "credential_reading": "not applicable",
        "url": None,
        "plan_answer": "boot/platform parameter: model/demo identifier token",
    }


def fragment_chance_estimate(corpus: int, pairs: int, length: int) -> float:
    """Expected random matches of an exact ``length``-byte window.

    ``corpus`` is the total scanned plaintext size and ``pairs`` the number of
    cross-region window pairs; the estimate is ``pairs / 256**length``.
    """
    if length <= 0:
        return float(pairs)
    return pairs / float(256**length)


def shared_fragments(
    regions: Sequence[tuple[str, int, bytes]],
    seed: int = FRAGMENT_SEED,
) -> list[dict[str, object]]:
    """Maximal byte sequences shared by two *distinct* plaintext regions.

    ``regions`` is ``(name, absolute_offset, bytes)``.  The scan seeds on
    ``seed``-byte windows, extends every cross-region hit maximally in both
    directions, and groups the result by fragment content.  Constant-fill
    windows (only 0x00/0xFF) and single-byte repetitions are never reported:
    they are padding, not structure.
    """
    indexed = {name: (offset, blob) for name, offset, blob in regions}
    seeds: dict[bytes, list[tuple[str, int]]] = {}
    for name, offset, blob in regions:
        for index in range(0, len(blob) - seed + 1):
            window = blob[index : index + seed]
            if all(b in (0x00, 0xFF) for b in window):
                continue
            if len(set(window)) == 1:
                continue
            seeds.setdefault(window, []).append((name, offset + index))
    # Extend every cross-region seed hit into its maximal common substring.
    contents: dict[bytes, None] = {}
    for occurrences in seeds.values():
        for i in range(len(occurrences)):
            for j in range(i + 1, len(occurrences)):
                name_a, off_a = occurrences[i]
                name_b, off_b = occurrences[j]
                if name_a == name_b:
                    continue
                base_a, blob_a = indexed[name_a]
                base_b, blob_b = indexed[name_b]
                rel_a = off_a - base_a
                rel_b = off_b - base_b
                left = 0
                while (
                    rel_a - left - 1 >= 0
                    and rel_b - left - 1 >= 0
                    and blob_a[rel_a - left - 1] == blob_b[rel_b - left - 1]
                ):
                    left += 1
                right = seed
                while (
                    rel_a + right < len(blob_a)
                    and rel_b + right < len(blob_b)
                    and blob_a[rel_a + right] == blob_b[rel_b + right]
                ):
                    right += 1
                contents[blob_a[rel_a - left : rel_a + right]] = None
    # Re-scan: a fragment can occur at positions pairwise extension alone would
    # report inconsistently (e.g. three records sharing one field), so the
    # occurrence list comes from a direct search of every region.  Grouping has
    # two rounds: maximal matches are trimmed to their non-fill *core*, then
    # cores that differ only in one stray edge byte collapse to one row per
    # shared constant (representative = fewest edge-fill bytes, then longest).
    grouped: dict[bytes, list[bytes]] = {}
    maximal_seen: dict[bytes, int] = {}
    for content in contents:
        core = _trim_fill_edges(content)
        if len(core) < seed or len(set(core)) == 1:
            continue
        key = _trim_fill_edges(core, min_run=1)
        grouped.setdefault(key, []).append(core)
        maximal_seen[core] = max(maximal_seen.get(core, 0), len(content))
    rows: list[dict[str, object]] = []
    for key, variants in grouped.items():
        rep = min(variants, key=lambda core: (len(core) - len(key), -len(core)))
        occurrences: list[dict[str, object]] = []
        for name, offset, blob in regions:
            for hit in find_all(blob, rep):
                occurrences.append({"region": name, "offset": hexs(offset + hit)})
        if len({item["region"] for item in occurrences}) < 2:
            continue
        rows.append(
            {
                "length": len(rep),
                "maximal_length": max(maximal_seen.get(core, len(rep)) for core in variants),
                "hex": rep.hex(),
                "text": "".join(chr(b) if 32 <= b < 127 else "." for b in rep),
                "occurrences": sorted(
                    occurrences, key=lambda item: (str(item["region"]), str(item["offset"]))
                ),
                "regions": sorted({str(item["region"]) for item in occurrences}),
            }
        )
    rows.sort(key=lambda item: (-int(item["length"]), str(item["hex"])))
    return rows


def _trim_fill_edges(content: bytes, min_run: int = 2) -> bytes:
    """Trim edge runs of ``min_run`` or more 0x00/0xFF bytes from ``content``.

    ``min_run=2`` keeps single padding bytes at an edge: they are often real
    data (the metadata block's NUL terminator, the build stamp's trailing
    zero).  ``min_run=1`` gives the padding-insensitive key used for grouping.
    A run of *mixed* fill (``00 00 ff ff``) is trimmed in full.
    """
    start = 0
    end = len(content)

    while end - start >= min_run and content[start] in (0x00, 0xFF):
        value = content[start]
        last = start
        while last + 1 < end and content[last + 1] == value:
            last += 1
        if last - start + 1 < min_run:
            break
        start = last + 1
    while end - start >= min_run and content[end - 1] in (0x00, 0xFF):
        value = content[end - 1]
        last = end - 1
        while last - 1 >= start and content[last - 1] == value:
            last -= 1
        if end - last < min_run:
            break
        end = last
    return content[start:end]


# --------------------------------------------------------------------------- #
# The full analysis
# --------------------------------------------------------------------------- #


@dataclass
class BootflowAnalysis:
    """Full PHASE 06 analysis of the baselined image."""

    data: bytes
    path: str
    sha256: str
    phase04: dict[str, Phase04Verdict] | None = None
    decode: object | None = None

    def __post_init__(self) -> None:
        if self.phase04 is None and self.decode is not None:
            self.phase04 = verdicts_from_analysis(self.decode)
        if self.phase04 is None:
            self.phase04 = load_phase04_verdicts()
        self.size = len(self.data)
        self.records: list[object] = []
        self.subentries_by_record: dict[int, list[SubEntry]] = {}
        self.segments: list[object] = []
        self.chain: dict[str, object] = {}
        self.modules: list[dict[str, object]] = []
        self.load_windows: list[dict[str, object]] = []
        self.dram: dict[str, object] = {}
        self.load_sequence: list[dict[str, object]] = []
        self.loader_record: dict[str, object] = {}
        self.sphe_header: dict[str, object] = {}
        self.metadata_blocks: list[dict[str, object]] = []
        self.string_trace: list[dict[str, object]] = []
        self.stages: list[dict[str, object]] = []
        self.entries: list[dict[str, object]] = []
        self.categories: list[dict[str, object]] = []
        self.structures: list[dict[str, object]] = []
        self.field_xrefs: list[dict[str, object]] = []
        self.dword_xrefs: list[dict[str, object]] = []
        self.fragments: list[dict[str, object]] = []
        self.call_graph: dict[str, object] = {}
        self.os_runtime: dict[str, object] = {}
        self.unresolved: list[dict[str, object]] = []
        self.graph: dict[str, object] = {}

    # -- pipeline ---------------------------------------------------------- #

    def analyze(self) -> "BootflowAnalysis":
        # 1. Geometry (same derivation as PHASE 03/04: descriptors, sub-entries,
        #    carved sections; no re-carving, no invented boundaries).
        self.records = find_descriptors(self.data)
        for record in self.records:
            rec_off = record.offset  # type: ignore[attr-defined]
            header_size = record.data_offset - rec_off  # type: ignore[attr-defined]
            entries, _term, _ff = parse_subentries(self.data, rec_off, header_size)
            self.subentries_by_record[rec_off] = entries
        self.segments = build_segment_defs(
            self.data, self.records, self.subentries_by_record
        )

        # 2. The descriptor chain as the container's boot order.
        self.chain = self._build_chain()

        # 3. Module inventory, load windows and the DRAM map arithmetic.
        self.modules = self._build_modules()
        self.load_windows = self._build_load_windows()
        self.dram = self._build_dram_map()
        self.load_sequence = self._build_load_sequence()

        # 4. The plaintext boot metadata: LOADER record, SPHE15 header,
        #    metadata string block(s), and the string trace.
        self.loader_record = self._parse_loader_record()
        self.sphe_header = self._parse_sphe_header()
        self.metadata_blocks = self._parse_metadata_blocks()
        self.string_trace = self._build_string_trace()

        # 5. The model: stages, entry candidates, categories, structures.
        self.stages = self._build_stages()
        self.entries = self._build_entry_candidates()
        self.categories = self._build_categories()
        self.structures = self._build_structures()

        # 6. Cross-references: field-derived edges, the plaintext dword scan
        #    and shared-fragment links; the call graph stays empty by evidence.
        self.field_xrefs = self._build_field_xrefs()
        self.dword_xrefs = self._build_dword_xrefs()
        self.fragments = self._scan_fragments()
        self.call_graph = self._build_call_graph()

        # 7. OS/runtime boundary and the unresolved ledger.
        self.os_runtime = self._build_os_runtime()
        self.unresolved = self._build_unresolved()
        self.graph = self._build_graph()
        return self

    # -- helpers ----------------------------------------------------------- #

    def _verdict_for(self, name: str) -> Phase04Verdict:
        assert self.phase04 is not None
        try:
            return self.phase04[name]
        except KeyError as exc:  # pragma: no cover - guarded by checks/tests
            raise ValueError(f"no PHASE 04 verdict for segment {name!r}") from exc

    def _seg(self, name: str) -> object:
        for seg in self.segments:
            if seg.name == name:  # type: ignore[attr-defined]
                return seg
        raise ValueError(f"no carved segment {name!r}")

    def _plaintext_regions(self) -> list[tuple[str, int, bytes]]:
        out: list[tuple[str, int, bytes]] = []
        for seg in self.segments:
            verdict = self._verdict_for(str(seg.name))
            if verdict.verdict == VERDICT_PLAINTEXT:
                out.append(
                    (str(seg.name), int(seg.offset), bytes(self.data[seg.offset : seg.end]))  # type: ignore[attr-defined]
                )
        return out

    # -- chain ------------------------------------------------------------- #

    def _build_chain(self) -> dict[str, object]:
        """Walk the descriptor chain exactly the way a loader would."""
        by_offset = {record.offset: record for record in self.records}  # type: ignore[attr-defined]
        walk: list[dict[str, object]] = []
        links: list[dict[str, object]] = []
        cursor = self.records[0].offset if self.records else 0  # type: ignore[attr-defined]
        seen: set[int] = set()
        while cursor and cursor in by_offset and cursor not in seen:
            seen.add(cursor)
            record = by_offset[cursor]
            walk.append(
                {
                    "order": len(walk) + 1,
                    "record": hexs(cursor),
                    "magic": f"0x{record.magic:08X}",  # type: ignore[attr-defined]
                    "payload": hexs(record.data_offset),  # type: ignore[attr-defined]
                    "payload_length": hexs(record.data_length),  # type: ignore[attr-defined]
                }
            )
            links.append(
                {
                    "from": hexs(cursor),
                    "to": hexs(record.next_record) if record.next_record else None,  # type: ignore[attr-defined]
                    "via": f"record+0x0C next-record pointer",
                }
            )
            cursor = record.next_record  # type: ignore[attr-defined]
        return {
            "root": hexs(self.records[0].offset) if self.records else None,  # type: ignore[attr-defined]
            "terminator": hexs(cursor),
            "walk": walk,
            "links": links,
            "walk_covers_all_records": len(walk) == len(self.records),
            "walk_equals_file_order": [w["record"] for w in walk]
            == [hexs(r.offset) for r in self.records],  # type: ignore[attr-defined]
            "record_count": len(self.records),
        }

    # -- modules ----------------------------------------------------------- #

    def _role_for(self, seg: object) -> tuple[str, str]:
        """Return ``(role, confidence)`` for one carved section."""
        name = str(seg.name)  # type: ignore[attr-defined]
        if name in SEGMENT_ROLES:
            confidence = {
                ROLE_LOADER_PARAMS: "probable",
                ROLE_METADATA_COPY: "confirmed (plaintext), role probable",
                ROLE_INTEGRITY_TRAILER: "confirmed",
            }.get(SEGMENT_ROLES[name], "probable")
            return SEGMENT_ROLES[name], confidence
        if name.startswith("descriptor-record@"):
            return ROLE_DIRECTORY, "probable"
        if getattr(seg, "load_addr", None) is not None:
            return ROLE_MODULE_PAYLOAD, "probable"
        return ROLE_UNCLASSIFIED_DATA, "unresolved"

    def _build_modules(self) -> list[dict[str, object]]:
        rows: list[dict[str, object]] = []
        for seg in self.segments:
            verdict = self._verdict_for(str(seg.name))  # type: ignore[attr-defined]
            role, confidence = self._role_for(seg)
            note = ""
            if str(seg.name) == "pre-header":  # type: ignore[attr-defined]
                note = (
                    "update-staging candidate (hypothesis): 4 KiB page, PATTERN_A "
                    "block run, loads exactly where bulk-tail's window ends"
                )
            elif str(seg.name) == "config-area":  # type: ignore[attr-defined]
                note = (
                    "configuration candidate (hypothesis): 32 KiB structured area "
                    "before the first descriptor; role unproven"
                )
            elif str(seg.name) == "loader-record":  # type: ignore[attr-defined]
                note = (
                    "carries dwords referencing descriptor-record-1 and "
                    "descriptor-record-3 plus the shared build stamp"
                )
            if not note:
                note = MODULE_DEFAULT_NOTES.get(
                    role,
                    "structure documented in reports/boot-flow.md §9; "
                    "behaviour lives in encoded payloads",
                )
            rows.append(
                {
                    "name": seg.name,  # type: ignore[attr-defined]
                    "kind": seg.kind,  # type: ignore[attr-defined]
                    "role": role,
                    "role_confidence": confidence,
                    "parent": seg.parent,  # type: ignore[attr-defined]
                    "file_offset": hexs(seg.offset),  # type: ignore[attr-defined]
                    "length": hexs(seg.length),  # type: ignore[attr-defined]
                    "lma": f"0x{seg.load_addr:08X}" if getattr(seg, "load_addr", None) is not None else None,  # type: ignore[attr-defined]
                    "unpacked": hexs(seg.unpacked) if getattr(seg, "unpacked", None) is not None else None,  # type: ignore[attr-defined]
                    "ratio": (
                        round(seg.unpacked / seg.length, 4)  # type: ignore[attr-defined]
                        if getattr(seg, "unpacked", None) is not None and seg.length  # type: ignore[attr-defined]
                        else None
                    ),
                    "transform_verdict": verdict.verdict,
                    "decode_status": verdict.decode_status,
                    "note": note,
                }
            )
        return rows

    # -- load windows and DRAM map ----------------------------------------- #

    def _build_load_windows(self) -> list[dict[str, object]]:
        windows: list[dict[str, object]] = []
        for seg in self.segments:
            lma = getattr(seg, "load_addr", None)
            unpacked = getattr(seg, "unpacked", None)
            if lma is None or unpacked is None:
                continue
            in_map = DRAM_VIEW_START <= lma < DRAM_VIEW_END
            windows.append(
                {
                    "segment": seg.name,  # type: ignore[attr-defined]
                    "record": seg.parent,  # type: ignore[attr-defined]
                    "file_offset": hexs(seg.offset),  # type: ignore[attr-defined]
                    "stored_length": seg.length,  # type: ignore[attr-defined]
                    "lma": lma,
                    "lma_hex": f"0x{lma:08X}",
                    "unpacked": unpacked,
                    "unpacked_hex": hexs(unpacked),
                    "window_end": lma + unpacked,
                    "window_end_hex": f"0x{lma + unpacked:08X}",
                    "ratio": round(unpacked / seg.length, 4) if seg.length else 0.0,
                    "in_dram_view": in_map,
                }
            )
        windows.sort(key=lambda item: int(item["lma"]))
        return windows

    def _build_dram_map(self) -> dict[str, object]:
        windows = self.load_windows
        dram = [w for w in windows if w["in_dram_view"]]
        outliers = [w for w in windows if not w["in_dram_view"]]
        overlaps: list[dict[str, str]] = []
        for i in range(len(dram)):
            for j in range(i + 1, len(dram)):
                a, b = dram[i], dram[j]
                if int(a["lma"]) < int(b["window_end"]) and int(b["lma"]) < int(a["window_end"]):
                    overlaps.append({"a": str(a["segment"]), "b": str(b["segment"])})
        adjacency: list[dict[str, object]] = []
        for i in range(len(dram)):
            for j in range(len(dram)):
                if i == j:
                    continue
                a, b = dram[i], dram[j]
                if int(a["window_end"]) == int(b["lma"]):
                    adjacency.append(
                        {
                            "from": a["segment"],
                            "to": b["segment"],
                            "at": f"0x{int(a['window_end']):08X}",
                            "kind": "exact",
                        }
                    )
        gaps: list[dict[str, object]] = []
        for a, b in zip(dram, dram[1:]):
            gap = int(b["lma"]) - int(a["window_end"])
            if gap > 0:
                gaps.append(
                    {
                        "after": a["segment"],
                        "before": b["segment"],
                        "gap": hexs(gap),
                        "gap_bytes": gap,
                    }
                )
        # Per-record spans (descriptor grouping) over the DRAM-view windows.
        spans: dict[str, dict[str, object]] = {}
        for window in dram:
            record = str(window["record"])
            span = spans.setdefault(
                record, {"record": record, "start": int(window["lma"]), "end": int(window["window_end"]), "modules": []}
            )
            span["start"] = min(int(span["start"]), int(window["lma"]))
            span["end"] = max(int(span["end"]), int(window["window_end"]))
            span["modules"].append(window["segment"])
        span_list = [
            {
                "record": span["record"],
                "start": f"0x{int(span['start']):08X}",
                "end": f"0x{int(span['end']):08X}",
                "modules": sorted(span["modules"]),
            }
            for span in spans.values()
        ]
        span_list.sort(key=lambda item: str(item["start"]))
        contained: list[dict[str, str]] = []
        for i, a in enumerate(span_list):
            for b in span_list:
                if a is b:
                    continue
                if str(a["start"]) >= str(b["start"]) and str(a["end"]) <= str(b["end"]):
                    contained.append({"inner": str(a["record"]), "outer": str(b["record"])})
        return {
            "view": "MIPS KSEG0-style cached DRAM (0x8xxxxxxx = physical 0x0xxxxxxx)",
            "dram_windows": [w["segment"] for w in dram],
            "outlier_windows": [
                {"segment": w["segment"], "lma": w["lma_hex"], "note": (
                    "flash-resident metadata: LMA outside the 256 MiB map; the entry "
                    "type 0x80000000 may mark it non-loaded (PHASE 03 E09 hypothesis)"
                )}
                for w in outliers
            ],
            "overlaps": overlaps,
            "adjacency": adjacency,
            "gaps": gaps,
            "record_spans": span_list,
            "record_span_containment": contained,
        }

    def _build_load_sequence(self) -> list[dict[str, object]]:
        """The container's load contract, walked in chain order.

        Within one record the only structural order is table position: the
        record's own payload pointer sits in the header at +0x10 and the
        sub-entry table at +0x20.  Which the loader consumes first is
        *unresolved* (no order field exists), so the steps below are labelled
        candidate order and the report says so.
        """
        steps: list[dict[str, object]] = []
        order = 0
        for record in self.records:
            parent = f"descriptor-record@{hexs(record.offset)}"  # type: ignore[attr-defined]
            members = [
                seg for seg in self.segments
                if seg.parent == parent  # type: ignore[attr-defined]
                and getattr(seg, "subentry", None) is not None
                and getattr(seg, "load_addr", None) is not None
            ]
            # Header payload (pointer at +0x10) first, then sub-entries in
            # slot order (table at +0x20; slot order == file-offset order).
            members.sort(key=lambda seg: (0 if seg.subentry == "header" else 1, seg.offset))  # type: ignore[attr-defined]
            for seg in members:
                order += 1
                verdict = self._verdict_for(str(seg.name))  # type: ignore[attr-defined]
                steps.append(
                    {
                        "step": order,
                        "record": hexs(record.offset),  # type: ignore[attr-defined]
                        "segment": seg.name,  # type: ignore[attr-defined]
                        "file_offset": hexs(seg.offset),  # type: ignore[attr-defined]
                        "stored_length": hexs(seg.length),  # type: ignore[attr-defined]
                        "lma": f"0x{seg.load_addr:08X}" if getattr(seg, "load_addr", None) is not None else None,  # type: ignore[attr-defined]
                        "unpacked": hexs(seg.unpacked) if getattr(seg, "unpacked", None) is not None else None,  # type: ignore[attr-defined]
                        "contract": (
                            "copy file_off..+file_len to LMA, unpack to `unpacked` bytes "
                            "(m_info.lma/lma_size convention, PHASE 04 oracle 1)"
                            if getattr(seg, "load_addr", None) is not None
                            else "no load address declared"
                        ),
                        "transform": verdict.verdict,
                        "decode_status": verdict.decode_status,
                    }
                )
        return steps

    # -- plaintext boot metadata ------------------------------------------- #

    def _parse_loader_record(self) -> dict[str, object]:
        seg = self._seg("loader-record")
        offset = int(seg.offset)  # type: ignore[attr-defined]
        blob = self.data[offset : seg.end]  # type: ignore[attr-defined]
        tag = blob[:7]
        dwords = {
            f"+0x{index:02X}": int.from_bytes(blob[index : index + 4], "little")
            for index in range(0, len(blob) - 3, 4)
        }
        stamp = self.data[BUILD_STAMP_OFFSETS[1] : BUILD_STAMP_OFFSETS[1] + BUILD_STAMP_LEN]
        targets = {value: label for label, value in XREF_TARGET_LABELS}
        refs = [
            {"relative": rel, "value": f"0x{value:08X}", "references": targets[value]}
            for rel, value in dwords.items()
            if value in targets
        ]
        return {
            "offset": hexs(offset),
            "tag": tag.decode("ascii", errors="replace"),
            "tag_valid": tag == b"LOADER\n",
            "size": hexs(seg.length),  # type: ignore[attr-defined]
            "build_stamp_hex": stamp.hex(),
            "build_stamp_matches_sphe": stamp
            == self.data[BUILD_STAMP_OFFSETS[0] : BUILD_STAMP_OFFSETS[0] + BUILD_STAMP_LEN],
            "param_marker_hex": self.data[
                PARAM_MARKER_OFFSETS[1] : PARAM_MARKER_OFFSETS[1] + PARAM_MARKER_LEN
            ].hex(),
            "pointer_references": refs,
            "pointer_reference_count": len(refs),
        }

    def _parse_sphe_header(self) -> dict[str, object]:
        seg = self._seg("sphe-header-area")
        offset = int(seg.offset)  # type: ignore[attr-defined]
        blob = self.data[offset : offset + 0x60]
        region_length = int.from_bytes(blob[0x0C:0x10], "little")
        stamp = self.data[BUILD_STAMP_OFFSETS[0] : BUILD_STAMP_OFFSETS[0] + BUILD_STAMP_LEN]
        return {
            "offset": hexs(offset),
            "magic": blob[0:6].decode("ascii", errors="replace"),
            "magic_valid": blob[0:6] == b"SPHE15",
            "region_length_field": f"0x{region_length:08X}",
            "region_length_reading": (
                f"0x80000 + 0x{region_length:08X} = "
                f"0x{0x80000 + region_length:08X} (the header's own file offset; "
                "PHASE 01's verified reading)"
            ),
            "region_length_consistent": 0x80000 + region_length == offset,
            "build_stamp": parse_build_stamp(stamp),
            "build_stamp_hex": stamp.hex(),
            "param_marker_hex": self.data[
                PARAM_MARKER_OFFSETS[0] : PARAM_MARKER_OFFSETS[0] + PARAM_MARKER_LEN
            ].hex(),
        }

    def _parse_metadata_blocks(self) -> list[dict[str, object]]:
        """Locate every metadata string block by its *content*, then parse it.

        The block is found by the TFTP URL inside each region that carries it;
        the 2-byte length prefix sits immediately before the first string.  No
        offset is hard-coded; both copies are required to parse identically.
        """
        needle = b"tftp://"
        blocks: list[dict[str, object]] = []
        for seg in self.segments:
            blob = self.data[seg.offset : seg.end]  # type: ignore[attr-defined]
            hit = blob.find(needle)
            if hit < 0 or hit < 2:
                continue
            block_offset = int(seg.offset) + hit - 2  # type: ignore[attr-defined]
            parsed = parse_metadata_strings(self.data[block_offset : block_offset + 2 + 512])
            blocks.append(
                {
                    "segment": seg.name,  # type: ignore[attr-defined]
                    "block_offset": hexs(block_offset),
                    "strings_offset": hexs(block_offset + 2),
                    **parsed,
                }
            )
        return blocks

    def _build_string_trace(self) -> list[dict[str, object]]:
        """Trace every metadata string and classify it against PLAN.md's question."""
        trace: list[dict[str, object]] = []
        seen: list[str] = []
        for block in self.metadata_blocks:
            for text in block["strings"]:  # type: ignore[index]
                if text in seen:
                    continue
                seen.append(str(text))
                classification = classify_metadata_string(str(text))
                occurrences = [
                    {"offset": hexs(hit), "block": hexs(hit - 2)}
                    for hit in find_all(self.data, str(text).encode("ascii") + b"\x00")
                ]
                in_structures = []
                for occ in occurrences:
                    absolute = int(str(occ["offset"]), 16)
                    for seg in self.segments:
                        if seg.offset <= absolute < seg.end:  # type: ignore[attr-defined]
                            in_structures.append(str(seg.name))  # type: ignore[attr-defined]
                            break
                trace.append(
                    {
                        "text": text,
                        "length": len(str(text)),
                        "occurrence_count": len(occurrences),
                        "occurrences": occurrences,
                        "structures": sorted(set(in_structures)),
                        "verdict": classification["verdict"],
                        "credential_reading": classification["credential_reading"],
                        "url": classification["url"],
                        "plan_answer": classification["plan_answer"],
                        "confidence": "probable",
                    }
                )
        return trace

    # -- stages ------------------------------------------------------------ #

    def _build_stages(self) -> list[dict[str, object]]:
        walk = " -> ".join(str(item["record"]) for item in self.chain["walk"]) + " -> 0"  # type: ignore[index]
        adjacency = self.dram["adjacency"]  # type: ignore[index]
        adjacency_text = (
            f"{adjacency[0]['from']} -> {adjacency[0]['to']} at {adjacency[0]['at']} (exact)"
            if adjacency
            else "none"
        )
        url_row = next(
            (row for row in self.string_trace if row["verdict"] == "download-parameter"),
            None,
        )
        endpoint = "unresolved"
        if url_row and url_row["url"]:
            url = url_row["url"]
            endpoint = f"tftp://{url['host']}/{url['path']}"
        payload3 = self._window_for("payload-3")
        payload1 = self._window_for("payload-1")
        stages: list[dict[str, object]] = [
            {
                "id": "rom-boot",
                "name": "SoC boot ROM fetch",
                "actor": "SPHE15xx boot ROM (mask ROM, not in the image)",
                "status": "unresolved",
                "inputs": [],
                "finding": (
                    "no boot code is stored in this image; the ROM's flash-read "
                    "behaviour is undocumented in the sources this project may use"
                ),
                "requirement": (
                    "the SPHE15xx boot ROM documentation or a passive serial boot "
                    "log from the device"
                ),
            },
            {
                "id": "loader-params",
                "name": "First-stage loader parameter block",
                "actor": "first-stage loader (region unidentified)",
                "status": "probable",
                "inputs": ["loader-record"],
                "finding": (
                    f"the LOADER record at {self.loader_record['offset']} carries "
                    f"{self.loader_record['pointer_reference_count']} dwords referencing "
                    f"descriptor records (chain root and record 3), the shared build "
                    f"stamp and the shared parameter marker"
                ),
                "requirement": "",
            },
            {
                "id": "chain-walk",
                "name": "Descriptor-chain walk (module directory)",
                "actor": "first-stage loader / container reader",
                "status": "confirmed (structure)",
                "inputs": [f"descriptor-record@{item['record']}" for item in self.chain["walk"]],  # type: ignore[index]
                "finding": (
                    f"next-record pointers form the chain {walk}; each record's "
                    f"sub-entry table declares payloads as (file_off, file_len, "
                    f"LMA, unpacked) quadruples"
                ),
                "requirement": "",
            },
            {
                "id": "module-load",
                "name": "Module load and unpack",
                "actor": "first-stage loader / container reader",
                "status": "probable (contract), execution unresolved",
                "inputs": [str(step["segment"]) for step in self.load_sequence],
                "finding": (
                    f"{len(self.load_sequence)} declared payloads load into "
                    f"{len([w for w in self.load_windows if w['in_dram_view']])} DRAM "
                    f"windows ({len(self.load_windows)} total, "
                    f"{len(self.dram['outlier_windows'])} flagged outlier); "  # type: ignore[index]
                    f"DRAM adjacency: {adjacency_text}"
                ),
                "requirement": (
                    "the decoded loader code (PHASE 04 blocker) to confirm copy order "
                    "and the unpack routine"
                ),
            },
            {
                "id": "integrity-check",
                "name": "Image and payload integrity",
                "actor": "loader and/or vendor upgrade tooling",
                "status": "probable / unresolved",
                "inputs": ["container-trailer"],
                "finding": (
                    "the container trailer CRC-32 verifies over every preceding byte "
                    "(PHASE 01/04, confirmed); the seven per-payload digest fields "
                    "match no standard checksum (496 trials, PHASE 04) and stay "
                    "algorithm-unresolved"
                ),
                "requirement": "the vendor digest routine or a second sample pair",
            },
            {
                "id": "runtime-start",
                "name": "Runtime entry / application start",
                "actor": "loaded module code",
                "status": "blocked",
                "inputs": [],
                "finding": (
                    "no vector table, no entry-point field and zero decoded "
                    "instructions (PHASE 05); the entry candidates are ranked in "
                    "the entry table but none is confirmed"
                ),
                "requirement": (
                    "decoded executable bytes (PHASE 04 key/unpacker) so the entry "
                    "census in PHASE 05 can light up"
                ),
            },
            {
                "id": "net-upgrade",
                "name": "Network upgrade (TFTP download and reflash)",
                "actor": "vendor upgrade tooling + device update code",
                "status": "probable (metadata contract), implementation blocked",
                "inputs": ["metadata-block-1", "sphe-header-area", "pre-header"],
                "finding": (
                    f"the platform metadata declares the upgrade source {endpoint} "
                    f"with the model identity `demo_1500@sunmedia`; who downloads, "
                    f"who verifies and who flashes lives inside the encoded payloads"
                ),
                "requirement": (
                    "decoded update code (PHASE 04) plus PHASE 08 protocol work on "
                    "the recovered metadata"
                ),
            },
            {
                "id": "recovery",
                "name": "Failure / recovery path",
                "actor": "unresolved",
                "status": "unresolved",
                "inputs": [],
                "finding": (
                    "no plaintext structure in the image describes a recovery or "
                    "fallback path; none can be excluded either"
                ),
                "requirement": (
                    "decoded code or a device recovery-mode observation (PHASE 09)"
                ),
            },
        ]
        return stages

    def _window_for(self, name: str) -> dict[str, object] | None:
        for window in self.load_windows:
            if window["segment"] == name:
                return window
        return None

    def _build_entry_candidates(self) -> list[dict[str, object]]:
        p1 = self._window_for("payload-1")
        p3 = self._window_for("payload-3")
        mid = self._window_for("mid-payload")
        return [
            {
                "rank": 1,
                "target": "first-stage loader (region unidentified)",
                "address": None,
                "confidence": "unresolved",
                "rationale": (
                    "the SoC boot ROM reads flash before any descriptor exists; the "
                    "LOADER record's pointers presuppose loader code that is not "
                    "plaintext anywhere in the image (head-block-1/2 are encoded)"
                ),
                "requirement": "PHASE 04 decode of head-block-1/head-block-2",
            },
            {
                "rank": 2,
                "target": "payload-1",
                "address": p1["lma_hex"] if p1 else None,
                "confidence": "probable",
                "rationale": (
                    "identity ratio 1.000 (stored == unpacked: copied verbatim), "
                    "top-of-DRAM window, first descriptor in the chain -- PHASE 02's "
                    "ranked candidate for the first in-image module to run"
                ),
                "requirement": "decoded payload-1 bytes; a vector table at its base",
            },
            {
                "rank": 3,
                "target": "payload-3 (main application body)",
                "address": p3["lma_hex"] if p3 else None,
                "confidence": "probable",
                "rationale": (
                    "largest unpacked window "
                    f"({p3['unpacked_hex'] if p3 else '?'} bytes), conventional DRAM "
                    "+64 KiB base (0x80010000), contiguous low-memory placement of a "
                    "kernel/RTOS-class body (PHASE 02 E15/E16)"
                ),
                "requirement": "decoded payload-3 bytes; entry/start symbol or vector table",
            },
            {
                "rank": 4,
                "target": "mid-payload (payload-2 cluster continuation)",
                "address": mid["lma_hex"] if mid else None,
                "confidence": "hypothesis",
                "rationale": (
                    "loads inside record 2's span; could be an extension module of "
                    "payload-2 rather than an entry point"
                ),
                "requirement": "decoded mid-payload bytes",
            },
        ]

    # -- categories -------------------------------------------------------- #

    def _build_categories(self) -> list[dict[str, object]]:
        rows: list[dict[str, object]] = []
        for key, label in RECEIVER_CATEGORIES:
            if key == "networking":
                rows.append(
                    {
                        "category": key,
                        "label": label,
                        "status": "probable (parameters), implementation unresolved",
                        "candidate_regions": ["metadata-block-1", "sphe-header-area"],
                        "evidence": (
                            "TFTP upgrade endpoint and image name in platform metadata "
                            "(string trace); no stack/firmware evidence is decodable"
                        ),
                        "requirement": "decoded payload code (PHASE 04)",
                    }
                )
            elif key == "update-recovery":
                rows.append(
                    {
                        "category": key,
                        "label": label,
                        "status": "probable (contract), implementation blocked",
                        "candidate_regions": ["metadata-block-1", "sphe-header-area", "pre-header"],
                        "evidence": (
                            "the `rom_net_upgrade.bin` network-upgrade contract "
                            "(string trace) plus per-payload digest fields and the "
                            "container CRC-32 (integrity gate); pre-header is a "
                            "staging candidate (hypothesis)"
                        ),
                        "requirement": "decoded update code; recovery path unresolved",
                    }
                )
            elif key == "configuration":
                rows.append(
                    {
                        "category": key,
                        "label": label,
                        "status": "hypothesis",
                        "candidate_regions": ["config-area", "pre-header"],
                        "evidence": (
                            "PHASE 03 bounded a 32 KiB structured `config-area` and a "
                            "4 KiB `pre-header` page before the platform header; no "
                            "field semantics are recoverable while both are encoded"
                        ),
                        "requirement": "PHASE 04 decode of config-area/pre-header",
                    }
                )
            elif key == "storage":
                rows.append(
                    {
                        "category": key,
                        "label": label,
                        "status": "partially mapped (container level)",
                        "candidate_regions": ["container geometry (PHASE 01/03)"],
                        "evidence": (
                            "the flash container layout itself is mapped byte-accurately "
                            "(descriptor chain, erased-flash padding, trailer); any "
                            "filesystem or settings store is inside encoded payloads"
                        ),
                        "requirement": "decoded payload code (PHASE 04); PHASE 08 for formats",
                    }
                )
            else:
                rows.append(
                    {
                        "category": key,
                        "label": label,
                        "status": "unresolved",
                        "candidate_regions": ["payload-1", "payload-2", "payload-3", "mid-payload", "bulk-tail"],
                        "evidence": (
                            "no plaintext evidence exists for this function; every "
                            "candidate module body is encoded (PHASE 04)"
                        ),
                        "requirement": "decoded payload code (PHASE 04)",
                    }
                )
        return rows

    # -- structures -------------------------------------------------------- #

    def _build_structures(self) -> list[dict[str, object]]:
        structures: list[dict[str, object]] = []
        for record in self.records:
            structures.append(
                {
                    "name": f"descriptor-record@{hexs(record.offset)}",  # type: ignore[attr-defined]
                    "file_offset": hexs(record.offset),  # type: ignore[attr-defined]
                    "length": hexs(record.header_size),  # type: ignore[attr-defined]
                    "kind": "module directory record",
                    "fields": [
                        "+0x00 magic/digest (unexplained)",
                        "+0x04 flags = 1 (probable)",
                        "+0x08 sentinel = 0x40000000 (probable)",
                        "+0x0C next record offset (probable)",
                        "+0x10 payload file offset (probable)",
                        "+0x14 payload length (probable)",
                        "+0x18 load address / LMA (probable)",
                        "+0x1C unpacked size (probable)",
                        f"+0x20 sub-entry table ({len(self.subentries_by_record.get(record.offset, []))} slots parsed)",  # type: ignore[attr-defined]
                    ],
                    "confidence": "probable",
                    "provenance": "PHASE 01 field model; sub-entries PHASE 03",
                }
            )
        structures.append(
            {
                "name": "loader-record",
                "file_offset": self.loader_record["offset"],
                "length": "0x88",
                "kind": "first-stage loader parameter block",
                "fields": [
                    "+0x00 tag `LOADER\\n` (confirmed)",
                    "+0x08 dword 0x00010000 -> descriptor-record-1 (probable pointer)",
                    "+0x16 12-byte build stamp (shared with SPHE15+0x10)",
                    "+0x27 parameter marker `ff 04 ff 05` (shared with SPHE15+0x53)",
                    "+0x2B pattern 0x1122334455667788 (vendor template marker)",
                    "+0x38 dword 0x00080000 -> descriptor-record-3 (probable pointer)",
                    "+0x4C dword 0x00080000 -> descriptor-record-3 (probable pointer)",
                ],
                "confidence": "probable",
                "provenance": "PHASE 01 (tag/stamp), PHASE 02 (xrefs), PHASE 06 (boot reading)",
            }
        )
        structures.append(
            {
                "name": "sphe-header-area",
                "file_offset": self.sphe_header["offset"],
                "length": "0x2000",
                "kind": "platform identity + upgrade metadata",
                "fields": [
                    "+0x00 magic `SPHE15` (confirmed)",
                    f"+0x0C region-length field {self.sphe_header['region_length_field']} (probable; PHASE 01)",
                    "+0x10 12-byte build stamp (shared with LOADER+0x16)",
                    "+0x53 parameter marker `ff 04 ff 05` (shared with LOADER+0x27)",
                    "+0xFC metadata string block (length-prefixed, 3 strings)",
                ],
                "confidence": "probable",
                "provenance": "PHASE 01/02; metadata block parsed by PHASE 06",
            }
        )
        structures.append(
            {
                "name": "metadata-block-1",
                "file_offset": "0x007F01C",
                "length": "0x4D",
                "kind": "upgrade metadata copy",
                "fields": [
                    "+0x00 u16 LE length prefix (confirmed by arithmetic)",
                    "+0x02 three NUL-terminated strings (see string trace)",
                ],
                "confidence": "confirmed (framing), role probable",
                "provenance": "PHASE 01/03; framing parsed by PHASE 06",
            }
        )
        structures.append(
            {
                "name": "container-trailer",
                "file_offset": "0x00CBC000",
                "length": "0x10",
                "kind": "integrity trailer",
                "fields": [
                    "+0x00 8 zero bytes",
                    "+0x08 magic `!BCV` (confirmed)",
                    "+0x0C CRC-32 big-endian over [0x0, 0xCBC000) (verified, PHASE 01/04)",
                ],
                "confidence": "confirmed",
                "provenance": "PHASE 01/04",
            }
        )
        return structures

    # -- cross-references --------------------------------------------------- #

    def _build_field_xrefs(self) -> list[dict[str, object]]:
        """Authoritative reference edges: every parsed field that points somewhere."""
        edges: list[dict[str, object]] = []
        for record in self.records:
            edges.append(
                {
                    "source": f"descriptor-record@{hexs(record.offset)}",  # type: ignore[attr-defined]
                    "field": "+0x0C",
                    "kind": "walks-to",
                    "target": f"descriptor-record@{hexs(record.next_record)}" if record.next_record else None,  # type: ignore[attr-defined]
                    "value": hexs(record.next_record),  # type: ignore[attr-defined]
                    "confidence": "probable",
                }
            )
            edges.append(
                {
                    "source": f"descriptor-record@{hexs(record.offset)}",  # type: ignore[attr-defined]
                    "field": "+0x10",
                    "kind": "declares",
                    "target": hexs(record.data_offset),  # type: ignore[attr-defined]
                    "value": hexs(record.data_offset),  # type: ignore[attr-defined]
                    "confidence": "probable",
                }
            )
            for entry in self.subentries_by_record.get(record.offset, []):  # type: ignore[attr-defined]
                if not entry.is_nonempty:
                    continue
                edges.append(
                    {
                        "source": f"sub-entry {hexs(entry.entry_offset)}",
                        "field": "+0x0C",
                        "kind": "declares",
                        "target": hexs(entry.file_off),
                        "value": hexs(entry.file_off),
                        "confidence": "probable",
                    }
                )
                edges.append(
                    {
                        "source": f"sub-entry {hexs(entry.entry_offset)}",
                        "field": "+0x14",
                        "kind": "loads-to",
                        "target": f"0x{entry.load_addr:08X}",
                        "value": f"0x{entry.load_addr:08X}",
                        "confidence": "probable",
                    }
                )
        edges.append(
            {
                "source": "sphe-header-area",
                "field": "+0x0C",
                "kind": "declares-region-length",
                "target": hexs(0xC3A000),
                "value": hexs(0xC3A000),
                "confidence": "probable (PHASE 01 reading)",
            }
        )
        return edges

    def _build_dword_xrefs(self) -> list[dict[str, object]]:
        """Discovery scan: every plaintext dword that equals a known target."""
        targets = {value: label for label, value in XREF_TARGET_LABELS}
        out: list[dict[str, object]] = []
        for name, offset, blob in self._plaintext_regions():
            for index in range(0, len(blob) - 3, 4):
                value = int.from_bytes(blob[index : index + 4], "little")
                if value in targets:
                    out.append(
                        {
                            "region": name,
                            "field_offset": hexs(offset + index),
                            "relative": f"+0x{index:02X}",
                            "value": f"0x{value:08X}",
                            "references": targets[value],
                            "confidence": "probable",
                        }
                    )
        return out

    def _scan_fragments(self) -> list[dict[str, object]]:
        regions = self._plaintext_regions()
        corpus = sum(len(blob) for _n, _o, blob in regions)
        pairs = 0
        sizes = [len(blob) for _n, _o, blob in regions]
        for i in range(len(sizes)):
            for j in range(i + 1, len(sizes)):
                pairs += sizes[i] * sizes[j]
        fragments = shared_fragments(regions)
        for fragment in fragments:
            length = int(fragment["length"])
            content = bytes.fromhex(str(fragment["hex"]))
            fill = sum(1 for byte in content if byte in (0x00, 0xFF)) / length
            fragment["fill_fraction"] = round(fill, 3)
            fragment["expected_random"] = f"{fragment_chance_estimate(corpus, pairs, length):.3g}"
            if fill > 0.5:
                fragment["reading"] = (
                    "fill-dominated (shared zero fields / empty sub-entry slots)"
                )
            elif length >= FRAGMENT_STRONG:
                fragment["reading"] = "meaningful by construction (chance expectation ~0)"
            else:
                fragment["reading"] = "corroborated by parsed structures (short fragment)"
        return fragments

    def _build_call_graph(self) -> dict[str, object]:
        return {
            "status": "blocked",
            "nodes": [],
            "edges": [],
            "reason": (
                "PHASE 05 proved zero decoded instructions in every stored region and "
                "PHASE 04 leaves nine regions blocked; no call site, function start or "
                "vtable can exist in the evidence available to this phase"
            ),
            "requirement": (
                "a decoded executable region (PHASE 04 key or unpacker); the day one "
                "decodes, `tools/build_disassembly scan` lists it and this export can "
                "grow real edges"
            ),
        }

    # -- boundary and ledger ------------------------------------------------ #

    def _build_os_runtime(self) -> dict[str, object]:
        long_strings = [
            text for _offset, text in ascii_strings(self.data) if len(text) >= 18
        ]
        return {
            "verdict": "unresolved",
            "statement": (
                "no operating-system or runtime boundary is detectable in the stored "
                "bytes; whatever executes lives inside the encoded payloads"
            ),
            "negatives": [
                "no ELF, uImage or filesystem magic anywhere in the image (PHASE 03, "
                "breadth-first sweep)",
                "no OS banner or version string above the random-chance ceiling: the "
                f"only >=18-byte strings in 13.35 MB are the metadata strings "
                f"({len(long_strings)} runs, all inside the two metadata blocks)",
                "no symbol tables, import tables or relocation records (PHASE 05 "
                "census; not a single decoded instruction exists)",
                "the container contract (LMA/unpacked-size pairs, m_info.lma/lma_size "
                "naming) is loader-level, not OS-level",
            ],
            "candidates": [
                {
                    "hypothesis": "vendor RTOS / bare-metal scheduler",
                    "support": "typical for SPHE15xx-class STB SoCs of this generation",
                    "confidence": "hypothesis (no artifact evidence)",
                },
                {
                    "hypothesis": "embedded Linux-class kernel",
                    "support": "none in the artifact; listed only to keep the field open",
                    "confidence": "hypothesis (no artifact evidence)",
                },
            ],
            "requirement": "decoded payload code (PHASE 04) or a passive boot log (PHASE 09)",
        }

    def _build_unresolved(self) -> list[dict[str, object]]:
        return [
            {
                "id": "U1",
                "question": "Where is the runtime entry point / vector table?",
                "status": "unresolved",
                "blocker": (
                    "zero decoded instructions (PHASE 05); no entry-point field exists "
                    "in any parsed structure"
                ),
                "requirement": "decoded executable bytes (PHASE 04) + entry census re-run",
            },
            {
                "id": "U2",
                "question": "In what order are modules loaded and started?",
                "status": "unresolved",
                "blocker": (
                    "the container has no order field; only table position and the "
                    "chain walk exist, and the loader code is encoded"
                ),
                "requirement": "decoded first-stage loader, or a vendor boot log for this model",
            },
            {
                "id": "U3",
                "question": "What computes the per-payload digest fields?",
                "status": "unresolved",
                "blocker": "496 checksum trials match nothing (PHASE 04 §3)",
                "requirement": "the vendor digest routine or a second sample pair",
            },
            {
                "id": "U4",
                "question": "What is the OS/runtime, and where is its boundary?",
                "status": "unresolved",
                "blocker": "no OS fingerprint exists in stored bytes (see OS/runtime section)",
                "requirement": "decoded payload code (PHASE 04) or a passive boot log (PHASE 09)",
            },
            {
                "id": "U5",
                "question": "Who downloads rom_net_upgrade.bin, verifies it, and flashes it?",
                "status": "unresolved",
                "blocker": (
                    "the upgrade contract is in metadata (probable); the implementing "
                    "code is inside the encoded payloads"
                ),
                "requirement": "decoded update code (PHASE 04) + PHASE 08 protocol analysis",
            },
            {
                "id": "U6",
                "question": "What is the failure/recovery path?",
                "status": "unresolved",
                "blocker": "no plaintext evidence and no decoded code",
                "requirement": "decoded code or a controlled recovery-mode observation (PHASE 09)",
            },
            {
                "id": "U7",
                "question": "What do the unexplained SPHE15 header and LOADER record fields mean?",
                "status": "unresolved",
                "blocker": (
                    "SPHE15+0x08 dword, the +0x20..+0x52 dword-pattern region and the "
                    "LOADER dwords beyond the pointers have no corroborating field"
                ),
                "requirement": "vendor header specification or a second sample of the format",
            },
            {
                "id": "U8",
                "question": "Where does the first-stage loader live?",
                "status": "unresolved",
                "blocker": (
                    "head-block-1/head-block-2 are encoded (PHASE 04) and the LOADER "
                    "record is parameters, not code"
                ),
                "requirement": "PHASE 04 decode of the pre-descriptor area payloads",
            },
        ]

    # -- module graph ------------------------------------------------------- #

    def _build_graph(self) -> dict[str, object]:
        nodes: list[dict[str, object]] = [
            {"id": "boot-rom", "kind": "external", "label": "SPHE15xx boot ROM (not in image)"},
            {"id": "upgrade-host", "kind": "external", "label": "TFTP upgrade host (cdtftp01)"},
        ]
        for row in self.modules:
            nodes.append(
                {
                    "id": row["name"],
                    "kind": row["role"],
                    "label": f"{row['name']} @ {row['file_offset']}",
                    "lma": row["lma"],
                }
            )
        edges: list[dict[str, object]] = [
            {"from": "boot-rom", "to": "loader-record", "kind": "reads-parameters"},
        ]
        for edge in self.field_xrefs:
            if edge["kind"] == "walks-to" and edge["target"]:
                edges.append(
                    {
                        "from": edge["source"],
                        "to": edge["target"],
                        "kind": "walks-to",
                        "confidence": edge["confidence"],
                    }
                )
            elif edge["kind"] == "declares":
                target_name = None
                for seg in self.segments:
                    if hexs(seg.offset) == edge["target"]:  # type: ignore[attr-defined]
                        target_name = str(seg.name)  # type: ignore[attr-defined]
                        break
                if target_name:
                    edges.append(
                        {
                            "from": edge["source"],
                            "to": target_name,
                            "kind": "declares",
                            "confidence": edge["confidence"],
                        }
                    )
        edges.append({"from": "loader-record", "to": "descriptor-record@0x0010000", "kind": "points-at", "confidence": "probable"})
        edges.append({"from": "loader-record", "to": "descriptor-record@0x0080000", "kind": "points-at", "confidence": "probable"})
        edges.append(
            {
                "from": "loader-record",
                "to": "sphe-header-area",
                "kind": "same-build (build stamp + parameter marker)",
                "confidence": "confirmed",
            }
        )
        edges.append(
            {
                "from": "metadata-block-1",
                "to": "sphe-header-area",
                "kind": "metadata-copy (byte-identical block)",
                "confidence": "confirmed",
            }
        )
        for item in self.dram["adjacency"]:  # type: ignore[index]
            edges.append(
                {
                    "from": item["from"],
                    "to": item["to"],
                    "kind": f"adjacent-in-dram ({item['at']})",
                    "confidence": "confirmed",
                }
            )
        edges.append({"from": "sphe-header-area", "to": "upgrade-host", "kind": "upgrade-target", "confidence": "probable"})
        edges.append({"from": "container-trailer", "to": "boot-rom", "kind": "integrity-cover (CRC-32 whole image)", "confidence": "confirmed"})
        return {
            "nodes": nodes,
            "edges": edges,
            "note": (
                "relationships are structural (directory, load windows, metadata "
                "sharing); code-level call edges do not exist yet -- see call_graph"
            ),
        }

    # -- summary / exports --------------------------------------------------- #

    def summary(self) -> dict[str, object]:
        checks = self.checks()
        return {
            "size": self.size,
            "size_hex": hexs(self.size),
            "records": len(self.records),
            "declared_payloads": sum(1 for row in self.modules if row["role"] == ROLE_MODULE_PAYLOAD),
            "modules": len(self.modules),
            "load_windows": len(self.load_windows),
            "dram_windows": len([w for w in self.load_windows if w["in_dram_view"]]),
            "load_steps": len(self.load_sequence),
            "stages": len(self.stages),
            "stages_blocked": sum(1 for s in self.stages if s["status"] in ("blocked", "unresolved")),
            "entry_candidates": len(self.entries),
            "strings_traced": len(self.string_trace),
            "categories": len(self.categories),
            "call_graph_edges": 0,
            "shared_fragments": len(self.fragments),
            "unresolved_items": len(self.unresolved),
            "checks_passed": sum(1 for check in checks if check["passed"]),
            "checks_total": len(checks),
            "processor": PROCESSOR,
        }

    def as_dict(self) -> dict[str, object]:
        model = self._model()
        model["checks"] = self.checks()
        return model

    def _model(self, include_summary: bool = True) -> dict[str, object]:
        """The boot model without the checks list (safe for the audit scan).

        ``include_summary=False`` drops the summary block as well: the summary
        derives from :meth:`checks`, so the checks' own host-independence scan
        must not pull it back in.
        """
        model: dict[str, object] = {
            "schema": "thdpl/boot-model/v1",
            "phase": PHASE,
            "artifact": {
                "path": self.path,
                "sha256": self.sha256,
                "size": self.size,
                "size_hex": hexs(self.size),
            },
            "descriptor_chain": self.chain,
            "loader_record": self.loader_record,
            "sphe_header": self.sphe_header,
            "metadata_blocks": self.metadata_blocks,
            "modules": self.modules,
            "load_windows": [
                {
                    **{k: v for k, v in window.items() if k not in ("lma", "window_end", "stored_length", "unpacked")},
                    "stored_length": hexs(int(window["stored_length"])),
                    "unpacked": hexs(int(window["unpacked"])),
                }
                for window in self.load_windows
            ],
            "dram_map": self.dram,
            "load_sequence": self.load_sequence,
            "stages": self.stages,
            "entry_candidates": self.entries,
            "string_trace": self.string_trace,
            "os_runtime": self.os_runtime,
            "categories": self.categories,
            "structures": self.structures,
            "call_graph": self.call_graph,
            "unresolved": self.unresolved,
        }
        if include_summary:
            # Spliced after `artifact` so the product reads like the others.
            ordered: dict[str, object] = {}
            for key, value in model.items():
                ordered[key] = value
                if key == "artifact":
                    ordered["summary"] = self.summary()
            model = ordered
        return model

    def xrefs_dict(self) -> dict[str, object]:
        return {
            "schema": "thdpl/xrefs/v1",
            "phase": PHASE,
            "artifact": {
                "path": self.path,
                "sha256": self.sha256,
                "size": self.size,
            },
            "string_xrefs": self.string_trace,
            "field_xrefs": self.field_xrefs,
            "dword_xrefs": self.dword_xrefs,
            "shared_fragments": self.fragments,
            "call_graph": self.call_graph,
        }

    def graph_dict(self) -> dict[str, object]:
        return {
            "schema": "thdpl/module-graph/v1",
            "phase": PHASE,
            "artifact": {
                "path": self.path,
                "sha256": self.sha256,
                "size": self.size,
            },
            **self.graph,
        }

    # -- checks -------------------------------------------------------------- #

    def checks(self) -> list[dict[str, object]]:
        if getattr(self, "_checks_cache", None) is not None:
            return self._checks_cache
        out: list[dict[str, object]] = []

        def add(name: str, expected: object, observed: object, passed: bool, note: str = "") -> None:
            out.append(
                {
                    "check": name,
                    "expected": expected,
                    "observed": observed,
                    "passed": bool(passed),
                    **({"note": note} if note else {}),
                }
            )

        chain = self.chain
        add(
            "chain-walk-covers-all-records",
            "walk visits every record once and terminates at 0",
            f"{len(chain['walk'])}/{chain['record_count']} records, terminator {chain['terminator']}",  # type: ignore[arg-type]
            bool(chain["walk_covers_all_records"]) and chain["terminator"] == hexs(0),
        )
        add(
            "chain-order-equals-file-order",
            "walk order == ascending file order",
            "equal" if chain["walk_equals_file_order"] else "differs",
            bool(chain["walk_equals_file_order"]),
        )

        roles_missing = [row["name"] for row in self.modules if not row["role"]]
        add(
            "every-segment-has-a-role",
            f"{len(self.modules)} segments each carry a structural role",
            f"{len(self.modules) - len(roles_missing)}/{len(self.modules)}",
            not roles_missing,
        )

        payloads = [row for row in self.modules if row["role"] == ROLE_MODULE_PAYLOAD]
        add(
            "declared-payloads-mapped",
            "7 declared payloads (3 header + 4 sub-entry) carry LMA/unpacked contracts",
            f"{len(payloads)} mapped",
            len(payloads) == 7 and all(row["lma"] for row in payloads),
        )

        overlaps = self.dram["overlaps"]  # type: ignore[index]
        add(
            "load-windows-pairwise-disjoint",
            "no two DRAM-view windows overlap",
            f"{len(overlaps)} overlaps",
            not overlaps,
        )

        outliers = self.dram["outlier_windows"]  # type: ignore[index]
        add(
            "load-windows-256mb-map",
            "6 windows inside the 256 MiB KSEG0-style view, outliers flagged",
            f"{len([w for w in self.load_windows if w['in_dram_view']])} in map, "
            f"{len(outliers)} flagged ({', '.join(str(w['segment']) for w in outliers) or 'none'})",
            len([w for w in self.load_windows if w["in_dram_view"]]) == 6
            and [w["segment"] for w in outliers] == ["sphe-header-area"],
        )

        adjacency = self.dram["adjacency"]  # type: ignore[index]
        bulk_pre = [
            item for item in adjacency
            if item["from"] == "bulk-tail" and item["to"] == "pre-header"
        ]
        add(
            "bulk-pre-lma-adjacency",
            "bulk-tail window end == pre-header window start (0x85D67400)",
            bulk_pre[0]["at"] if bulk_pre else "no adjacency",
            bool(bulk_pre) and str(bulk_pre[0]["at"]) == "0x85D67400",
            "independent re-derivation of PHASE 03 E02",
        )

        containment = self.dram["record_span_containment"]  # type: ignore[index]
        inner_outer = {
            (str(item["inner"]), str(item["outer"])) for item in containment
        }
        add(
            "record-spans-interleave",
            "record-2's DRAM span sits inside record-3's (modules interleave across records)",
            f"{len(containment)} containment pairs",
            ("descriptor-record@0x0026400", "descriptor-record@0x0080000") in inner_outer,
        )

        ranks = [entry["rank"] for entry in self.entries]
        add(
            "entry-candidates-ranked",
            ">= 3 ranked candidates, none claimed confirmed, each with a requirement",
            f"{len(self.entries)} candidates, ranks {ranks}, "
            f"confirmed={sum(1 for e in self.entries if e['confidence'] == 'confirmed')}",
            len(self.entries) >= 3
            and ranks == sorted(ranks)
            and all(e["requirement"] for e in self.entries)
            and all(e["confidence"] != "confirmed" for e in self.entries),
        )

        stage_ids = {stage["id"] for stage in self.stages}
        add(
            "boot-stages-accounted",
            "8 stages from ROM fetch to recovery, each with status + evidence",
            f"{len(self.stages)} stages: {', '.join(sorted(stage_ids))}",
            len(self.stages) == 8 and all(stage["finding"] and stage["status"] for stage in self.stages),
        )

        by_id = {stage["id"]: stage for stage in self.stages}
        add(
            "exit-startup-paths-mapped-or-unresolved",
            "startup path (runtime-start) mapped or listed unresolved with a requirement",
            f"runtime-start: {by_id['runtime-start']['status']}",
            bool(by_id["runtime-start"]["requirement"]),
            "PLAN.md exit criterion",
        )
        add(
            "exit-update-and-recovery-mapped-or-unresolved",
            "firmware-update path mapped; failure/recovery listed with a requirement",
            f"net-upgrade: {by_id['net-upgrade']['status']}; recovery: {by_id['recovery']['status']}",
            bool(by_id["net-upgrade"]["finding"]) and bool(by_id["recovery"]["requirement"]),
            "PLAN.md exit criterion",
        )

        blocks = self.metadata_blocks
        identical = (
            len(blocks) == 2
            and blocks[0]["strings"] == blocks[1]["strings"]
            and blocks[0]["declared_length"] == blocks[1]["declared_length"]
        )
        add(
            "string-copies-identical",
            "both metadata string blocks parse to identical strings/lengths",
            f"{len(blocks)} blocks, identical={identical}",
            identical,
        )
        add(
            "string-block-length-prefix",
            "u16 LE length prefix == total string bytes (framing confirmed)",
            "; ".join(
                f"{block['block_offset']}: declared {block['declared_length']}, strings {block['string_bytes']}"
                for block in blocks
            ),
            all(block["valid"] and block["fills_exactly"] for block in blocks)
            and all(int(block["declared_length"]) == int(block["string_bytes"]) for block in blocks),  # type: ignore[arg-type]
        )

        classifications_ok = all(
            row["verdict"] in STRING_TAXONOMY and row["plan_answer"] for row in self.string_trace
        )
        add(
            "every-string-classified",
            "each traced string carries a taxonomy verdict + PLAN.md answer",
            f"{sum(1 for row in self.string_trace if row['verdict'] in STRING_TAXONOMY)}"
            f"/{len(self.string_trace)}",
            classifications_ok and len(self.string_trace) == 3,
        )
        add(
            "string-occurrences-complete",
            "occurrence counts come from a whole-image scan",
            "; ".join(f"{row['text'][:24]}: {row['occurrence_count']}" for row in self.string_trace),
            all(
                row["occurrence_count"] == len(row["occurrences"]) and row["occurrence_count"] >= 2
                for row in self.string_trace
            ),
        )
        long_strings = [text for _o, text in ascii_strings(self.data) if len(text) >= 18]
        tracked = {str(row["text"]) for row in self.string_trace}
        extra = sorted({text for text in long_strings if text not in tracked})
        add(
            "meaningful-strings-are-the-tracked-ones",
            "every >=18-byte string in the image is one of the three metadata strings",
            f"{len(long_strings)} runs, untracked: {extra or 'none'}",
            not extra,
            "re-derived string census (chance ceiling: expected ~0.1 runs at 18 bytes)",
        )
        add(
            "no-string-is-diagnostic-or-unused",
            "no traced string classified diagnostics/unused-data; credential reading tested",
            "; ".join(f"{row['verdict']}" for row in self.string_trace),
            all(row["verdict"] not in ("diagnostics", "unused-data") for row in self.string_trace)
            and all(row["credential_reading"] for row in self.string_trace),
        )

        loader_refs = self.loader_record["pointer_reference_count"]
        add(
            "loader-record-xrefs-found",
            ">= 2 LOADER dwords reference descriptor records",
            f"{loader_refs} pointer references",
            int(loader_refs) >= 2,  # type: ignore[arg-type]
        )
        add(
            "build-stamp-shared",
            "12-byte build stamp identical in LOADER record and SPHE15 header",
            f"identical={self.loader_record['build_stamp_matches_sphe']}, "
            f"stamp {self.loader_record['build_stamp_hex']}",
            bool(self.loader_record["build_stamp_matches_sphe"])
            and self.loader_record["build_stamp_hex"] == self.sphe_header["build_stamp_hex"],
        )
        marker_shared = (
            self.loader_record["param_marker_hex"] == self.sphe_header["param_marker_hex"]
            and self.loader_record["param_marker_hex"] == "ff04ff05"
        )
        add(
            "parameter-marker-shared",
            "the `ff 04 ff 05` marker links the LOADER record and the SPHE15 header",
            f"loader={self.loader_record['param_marker_hex']} sphe={self.sphe_header['param_marker_hex']}",
            marker_shared,
            "re-derived at +0x27/+0x53; PHASE 02's shared fragment",
        )

        fragments_ok = all(
            int(fragment["length"]) >= FRAGMENT_SEED
            and len(fragment["regions"]) >= 2
            for fragment in self.fragments
        )
        linking = [
            fragment for fragment in self.fragments
            if set(fragment["regions"]) >= {"loader-record", "sphe-header-area"}  # type: ignore[arg-type]
        ]
        add(
            "shared-fragments-link-structures",
            "every reported fragment spans >= 2 regions; loader<->sphe are linked",
            f"{len(self.fragments)} fragments, {len(linking)} link loader-record<->sphe-header-area",
            fragments_ok and len(linking) >= 2,
        )

        field_targets = {
            (str(edge["source"]), str(edge["field"])) for edge in self.field_xrefs
        }
        dword_keys = {
            (str(item["region"]), str(item["relative"])) for item in self.dword_xrefs
        }
        missing = []
        for record in self.records:
            for rel in ("+0x0C", "+0x10"):
                key = (f"descriptor-record@{hexs(record.offset)}", rel)  # type: ignore[attr-defined]
                if key in field_targets and key not in dword_keys:
                    # The chain terminator (+0x0C of the last record) is 0 and
                    # is not an xref target; every non-zero pointer must show up.
                    value = record.next_record if rel == "+0x0C" else record.data_offset  # type: ignore[attr-defined]
                    if value != 0:
                        missing.append(key)
        add(
            "structure-xrefs-cover-fields",
            "every parsed non-zero pointer field also shows up in the dword scan",
            f"{len(self.field_xrefs)} field edges, {len(self.dword_xrefs)} dword hits, {len(missing)} missing",
            not missing,
        )

        add(
            "call-graph-blocked-without-edges",
            "call graph is empty with an explicit blocker and requirement",
            f"status={self.call_graph['status']}, edges={len(self.call_graph['edges'])}",  # type: ignore[arg-type]
            self.call_graph["status"] == "blocked"
            and not self.call_graph["edges"]
            and bool(self.call_graph["requirement"]),  # type: ignore[arg-type]
        )

        add(
            "categories-accounted",
            "all 9 PLAN.md receiver categories mapped or explicitly unresolved",
            f"{len(self.categories)}/{len(RECEIVER_CATEGORIES)}: "
            + ", ".join(f"{row['category']}={row['status']}" for row in self.categories),
            len(self.categories) == len(RECEIVER_CATEGORIES)
            and all(row["status"] and row["evidence"] for row in self.categories),
        )
        add(
            "os-runtime-boundary-explicit",
            "OS/runtime verdict documented with its negative evidence",
            f"verdict={self.os_runtime['verdict']}, {len(self.os_runtime['negatives'])} negatives",  # type: ignore[arg-type]
            bool(self.os_runtime["verdict"]) and len(self.os_runtime["negatives"]) >= 3,  # type: ignore[arg-type]
        )
        add(
            "unresolved-ledger-precise",
            "every unresolved item has a blocker and a requirement",
            f"{sum(1 for item in self.unresolved if item['blocker'] and item['requirement'])}"
            f"/{len(self.unresolved)}",
            all(item["blocker"] and item["requirement"] for item in self.unresolved),
        )
        add(
            "exit-major-entry-and-modules-accounted",
            "entry candidates ranked + every module boundary assigned a role",
            f"{len(self.entries)} entries, {len(self.modules)} modules",
            len(self.entries) >= 3
            and all(row["role"] and row["role_confidence"] for row in self.modules),
            "PLAN.md exit criterion",
        )

        offenders = unquantised_floats(self._model(include_summary=False), "boot-model")
        add(
            "products-hold-no-raw-libm-floats",
            "no float beyond 12 digits (host-independent products)",
            f"{len(offenders)} unquantised floats",
            not offenders,
        )
        self._checks_cache = out
        return out


# --------------------------------------------------------------------------- #
# Deep verification layer (used by ``tools/map_bootflow verify``)
# --------------------------------------------------------------------------- #


def deep_verification(data: bytes, path: str, sha256: str) -> BootflowAnalysis:
    """Re-run PHASE 04 from the bytes, then the PHASE 06 analysis on top.

    Mirrors ``thdpl.disassembly.deep_verification``: the scan layer consumes
    the committed PHASE 04 verdicts, and this proves they are still the
    verdicts PHASE 04 produces from these bytes *now*.
    """
    from .decode import DecodeAnalysis

    decode_analysis = DecodeAnalysis(data=data, path=path, sha256=sha256).analyze()
    return BootflowAnalysis(
        data=data,
        path=path,
        sha256=sha256,
        phase04=verdicts_from_analysis(decode_analysis),
        decode=decode_analysis,
    ).analyze()


# --------------------------------------------------------------------------- #
# Tabular export
# --------------------------------------------------------------------------- #


def module_map_rows(analysis: BootflowAnalysis) -> list[dict[str, object]]:
    """Flat rows for ``reports/module-map.csv``."""
    categories_by_region: dict[str, list[str]] = {}
    for row in analysis.categories:
        for region in row["candidate_regions"]:
            categories_by_region.setdefault(str(region), []).append(str(row["category"]))
    rows: list[dict[str, object]] = []
    for module in analysis.modules:
        rows.append(
            {
                "name": module["name"],
                "kind": module["kind"],
                "role": module["role"],
                "role_confidence": module["role_confidence"],
                "parent": module["parent"],
                "file_offset": module["file_offset"],
                "length": module["length"],
                "lma": module["lma"] or "",
                "unpacked": module["unpacked"] or "",
                "ratio": module["ratio"] if module["ratio"] is not None else "",
                "transform_verdict": module["transform_verdict"],
                "decode_status": module["decode_status"],
                "categories": ";".join(categories_by_region.get(str(module["name"]), [])),
                "note": module["note"],
            }
        )
    return rows


MODULE_MAP_FIELDS = (
    "name", "kind", "role", "role_confidence", "parent", "file_offset",
    "length", "lma", "unpacked", "ratio", "transform_verdict", "decode_status",
    "categories", "note",
)


def module_map_csv(analysis: BootflowAnalysis) -> str:
    """Deterministic CSV rendering (shared by ``scan`` and the product audit)."""
    import csv
    import io

    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=MODULE_MAP_FIELDS, extrasaction="ignore",
                            lineterminator="\n")
    writer.writeheader()
    writer.writerows(module_map_rows(analysis))
    return buffer.getvalue()


def boot_stage_rows(analysis: BootflowAnalysis) -> list[dict[str, object]]:
    return [
        {
            "id": stage["id"],
            "name": stage["name"],
            "actor": stage["actor"],
            "status": stage["status"],
            "inputs": ";".join(str(item) for item in stage["inputs"]),
            "finding": stage["finding"],
            "requirement": stage["requirement"],
        }
        for stage in analysis.stages
    ]


# --------------------------------------------------------------------------- #
# Report rendering (deterministic; the product audit compares text)
# --------------------------------------------------------------------------- #


def _q(value: object) -> str:
    return f"`{value}`" if value is not None else "—"


def render_markdown_bootflow(analysis: BootflowAnalysis) -> str:
    summary = analysis.summary()
    checks = analysis.checks()
    chain = analysis.chain
    lines: list[str] = []
    add = lines.append

    add("# PHASE 06 — Boot flow, OS/runtime boundaries and module relationships")
    add("")
    add("**Status:** complete (with explicitly blocked code-level paths, §7–§8)")
    add("**Phase objective (PLAN.md):** establish what each executable component does "
        "and how the whole firmware is assembled.")
    add(f"**Artifact:** `{analysis.path}` — {analysis.size:,} bytes ({hexs(analysis.size)})")
    add(f"**Canonical digest:** `sha256:{analysis.sha256}`")
    add("**Generated by:** `python3 tools/map_bootflow scan` (deterministic; the run "
        "time is recorded in `reports/analysis-log.jsonl`)")
    add("")
    add("Reproduce everything in this report with:")
    add("")
    add("```sh")
    add("python3 tools/map_bootflow scan      # writes reports/boot-flow.md,")
    add("                                       #   reports/module-map.md,")
    add("                                       #   reports/boot-model.json,")
    add("                                       #   reports/module-map.csv and")
    add("                                       #   analysis/{xrefs,module-graph}.json")
    add("python3 tools/map_bootflow verify    # re-checks every PHASE 06 invariant")
    add("make phase06                         # scan + verify + tests")
    add("```")
    add("")
    add("Every number below is re-derived from the image and the committed PHASE 04 "
        "verdicts (`reports/transform-pipeline.json`); nothing is hard-coded without a "
        "verifying check in §10. `scan` is the fast layer and fails loudly if the "
        "PHASE 04 product is missing. `verify` is the deep layer: it re-runs PHASE 04 "
        "from the bytes, re-checks its verdicts, and audits every product.")
    add("")
    add("---")
    add("")

    # 1. Verdict
    add("## 1. Verdict")
    add("")
    add("PHASE 06 reconstructs the firmware's assembly and boot flow. On this image "
        "the *container-level* answer is solid and the *code-level* answer is blocked, "
        "and the difference is the whole point of this report:")
    add("")
    add("| Question PHASE 06 asks | Answer | Confidence |")
    add("|---|---|---|")
    add("| How is the firmware assembled? | "
        f"A **vendor module container**: {chain['record_count']} descriptor records form a "
        f"walkable chain ({' -> '.join(str(i['record']) for i in chain['walk'])} -> 0) whose "
        f"sub-entry tables declare {summary['declared_payloads']} payloads as "
        "(file offset, stored length, load address, unpacked size) quadruples | confirmed (structure) |")
    add("| Bootloader + app, or modules? | "
        "**Multiple independently loaded modules** behind a first-stage loader: the "
        "plaintext `LOADER` record carries pointers into the descriptor chain and "
        "shares its build stamp with the `SPHE15` platform header | probable |")
    add(f"| Where do the modules load? | "
        f"{summary['dram_windows']} DRAM windows in a 256 MiB KSEG0-style map "
        f"({summary['load_windows']} total, 1 flagged outlier); bulk-tail's window ends "
        "**exactly** where pre-header's begins | probable |")
    add("| What is the entry point? | "
        f"{len(analysis.entries)} ranked candidates (§5); **none confirmed** — no vector "
        "table exists in stored bytes | unresolved |")
    add("| What is the update/recovery path? | "
        "The **TFTP network-upgrade contract** is fully traced (§6): endpoint "
        "`cdtftp01`, image `rom_net_upgrade.bin`, identity `demo_1500@sunmedia`; the "
        "implementing code is inside the encoded payloads | probable (contract), "
        "implementation blocked |")
    add("| What OS/runtime is this? | "
        "**Unresolved** (§7): zero OS fingerprints exist in stored bytes; the boundary "
        "is exactly where PHASE 04's blocker sits | unresolved |")
    add("| Can call graphs be built? | "
        "**No** (§8): zero decoded instructions (PHASE 05), so the call-graph export is "
        "empty *by evidence* and says so | confirmed (negative) |")
    add("")
    add("The companion report [`reports/module-map.md`](module-map.md) carries the "
        "module inventory, the relationship graph and the receiver-function category "
        "map; machine-readable forms are `reports/boot-model.json`, "
        "`reports/module-map.csv`, `analysis/xrefs.json` and `analysis/module-graph.json`.")
    add("")
    add("---")
    add("")

    # 2. Method
    add("## 2. Method — what PHASE 06 can and cannot see")
    add("")
    add("The phase's tasks assume code to trace. PHASE 05 proved there is none in "
        "stored form, so the method is deliberately two-layered:")
    add("")
    add("1. **Reconstruct the boot contract from parsed structure.** The descriptor "
        "chain, the sub-entry tables, the LOADER record and the SPHE15 header are "
        "plaintext (PHASE 04 verdict `none-plaintext`). Every field that points "
        "somewhere is re-walked here; the loader's own arithmetic (window adjacency, "
        "the region-length field) is re-derived, not copied from earlier reports.")
    add("2. **Trace the upgrade strings by content and classify them.** The metadata "
        "string block is located by its content (the TFTP URL), not by offset; both "
        "copies must parse identically. Each string is classified against PLAN.md's "
        "four-way question — boot parameter / download credential / diagnostics / "
        "unused data — with the credential reading *tested* rather than assumed.")
    add("3. **Cross-reference everything that is decodable.** Field-derived edges "
        "(directory pointers, load addresses), a dword scan of every plaintext region "
        "against every known structural value, and a shared-fragment scan that links "
        "structures by common bytes (build stamp, parameter marker, the metadata copy).")
    add("4. **Map every code-level question to its carrier and stop.** Where the "
        "answer lives inside an encoded region, the stage/entry/category row names "
        "that region and carries PHASE 04's blocker and requirement forward verbatim. "
        "No code-level claim is made from ciphertext.")
    add("")
    add("---")
    add("")

    # 3. The boot chain
    add("## 3. The container boot chain")
    add("")
    add("### 3.1 Chain walk")
    add("")
    add("| # | Record | Magic | Declares payload | Payload length |")
    add("|---|---|---|---|---|")
    for item in chain["walk"]:  # type: ignore[union-attr]
        add(f"| {item['order']} | `{item['record']}` | `{item['magic']}` | `{item['payload']}` | "
            f"{int(str(item['payload_length']), 16):,} B |")
    add("")
    add(f"The walk terminates at `{chain['terminator']}`; it covers "
        f"{len(chain['walk'])}/{chain['record_count']} records and its order equals "
        "ascending file order (checks `chain-walk-covers-all-records`, "
        "`chain-order-equals-file-order`). Each record's `+0x0C` dword is the next "
        "record's file offset — the chain *is* the loader's module directory.")
    add("")
    add("### 3.2 The LOADER record — first-stage loader parameters (probable)")
    add("")
    loader = analysis.loader_record
    add(f"The plaintext record at `{loader['offset']}` begins with the tag "
        f"`{loader['tag']!r}` (valid: {loader['tag_valid']}) and is the only structure "
        "in the pre-descriptor area that *points at the directory*: "
        f"{loader['pointer_reference_count']} of its dwords equal descriptor record "
        "offsets (`+0x08` -> `0x00010000`, `+0x38`/`+0x4C` -> `0x00080000`, see "
        "`loader-record-xrefs-found`). It also carries:")
    add("")
    add(f"- the **12-byte build stamp** `{loader['build_stamp_hex']}` at `+0x16`, byte-identical "
        f"to SPHE15+0x10 (check `build-stamp-shared`; the stamp parses as "
        f"`{analysis.sphe_header['build_stamp']['iso_reading']}` under PHASE 02's reading) — "
        "the two structures come from the same build;")
    add(f"- the **parameter marker** `{loader['param_marker_hex']}` at `+0x27`, shared with "
        "SPHE15+0x53 (check `parameter-marker-shared`);")
    add("- the vendor template pattern `1122334455667788` at `+0x2B` — the same "
        "fill-the-form defaults the reference template ships with.")
    add("")
    add("Reading: the record is the **boot parameter block the first-stage loader "
        "consumes before walking the chain** (probable). The loader code itself is not "
        "plaintext anywhere — `head-block-1`/`head-block-2` are encoded — which is "
        "unresolved item U8.")
    add("")
    add("### 3.3 Load sequence (candidate order)")
    add("")
    add("Within one record the only structural order is table position (the header "
        "payload pointer at `+0x10`, sub-entries at `+0x20`); no order field exists, so "
        "the step order below is *candidate* order and the real copy order is U2.")
    add("")
    add("| Step | Record | Segment | File offset | Stored | LMA | Unpacked | Transform |")
    add("|---|---|---|---|---|---|---|---|")
    for step in analysis.load_sequence:
        add(f"| {step['step']} | `{step['record']}` | `{step['segment']}` | "
            f"`{step['file_offset']}` | {int(str(step['stored_length']), 16):,} B | "
            f"{_q(step['lma'])} | {int(str(step['unpacked']), 16):,} B | "
            f"{step['decode_status']} |")
    add("")
    add("Each step's contract is the Sunplus `m_info.lma/lma_size` convention PHASE 04 "
        "validated against the public 1506F boot log: copy the stored bytes to the "
        "LMA and unpack to exactly `unpacked` bytes. The unpacked/stored ratio is the "
        "size-altering each module expects (1.000 for payload-1 = verbatim copy).")
    add("")
    add("---")
    add("")

    # 4. Load windows
    add("## 4. Load windows and the DRAM map")
    add("")
    add("| Segment | LMA | Unpacked window | Stored | Ratio | Record |")
    add("|---|---|---|---|---|---|")
    for window in analysis.load_windows:
        add(f"| `{window['segment']}` | `{window['lma_hex']}` | "
            f"`[{window['lma_hex']}, {window['window_end_hex']})` | "
            f"{int(window['stored_length']):,} B | {window['ratio']} | `{window['record']}` |")
    add("")
    dram = analysis.dram
    add(f"Six windows sit in the 256 MiB KSEG0-style view "
        f"(physical = virtual - 0x80000000: `0x00010000`, `0x01600000`, "
        f"`0x0FF00000`, ...); the SPHE15 window at `0x9E000000` is the documented "
        f"outlier and stays a hypothesis (flash-resident metadata, entry type "
        f"`0x80000000` may mark it non-loaded). Pairwise overlaps: "
        f"{len(dram['overlaps'])}. Derived arithmetic:")
    add("")
    for item in dram["adjacency"]:
        add(f"- **exact adjacency** — `{item['from']}`'s window ends at `{item['at']}`, "
            f"exactly where `{item['to']}`'s begins (re-derived; PHASE 03 E02)")
    for gap in dram["gaps"]:
        add(f"- gap {gap['gap']} ({int(gap['gap_bytes']):,} B) between `{gap['after']}` and `{gap['before']}`")
    add("")
    add("Per-record spans over the DRAM-view windows:")
    add("")
    add("| Record | Span | Modules |")
    add("|---|---|---|")
    for span in dram["record_spans"]:
        add(f"| `{span['record']}` | `[{span['start']}, {span['end']})` | "
            f"{', '.join(f'`{m}`' for m in span['modules'])} |")
    add("")
    add("The spans interleave: record 2's span sits *inside* record 3's "
        "(check `record-spans-interleave`), so the records group modules logically, "
        "not as contiguous DRAM slabs. Read the map as a coherent 256 MiB "
        "layout: payload-3 at the conventional DRAM +64 KiB offset, payload-2/mid at "
        "22 MiB, bulk-tail + pre-header ending at 85.8 MiB, payload-1 in the top "
        "1 MiB (PHASE 02 E15/E16).")
    add("")
    add("---")
    add("")

    # 5. Entry candidates
    add("## 5. Entry-point candidates")
    add("")
    add("| Rank | Target | Address | Confidence | Rationale | Remaining requirement |")
    add("|---|---|---|---|---|---|")
    for entry in analysis.entries:
        add(f"| {entry['rank']} | {entry['target']} | {_q(entry['address'])} | "
            f"{entry['confidence']} | {entry['rationale']} | {entry['requirement']} |")
    add("")
    add("Nothing here is *confirmed*: PHASE 05's census found zero function prologues "
        "and zero vector-table shapes in stored bytes, and the container has no "
        "entry-point field. The ranking re-expresses PHASE 02's evidence with the "
        "addresses re-derived from the sub-entry tables (check `entry-candidates-ranked`).")
    add("")
    add("---")
    add("")

    # 6. Update path
    add("## 6. The firmware-update path and the upgrade strings")
    add("")
    add("PLAN.md asks specifically what the strings around `rom_net_upgrade.bin` and "
        "`demo_1500@sunmedia` are — boot parameters, download credentials, diagnostics, "
        "or unused data. This phase answers for each string, with the credential "
        "reading tested:")
    add("")
    add("| String | Verdict | PLAN.md answer | Confidence |")
    add("|---|---|---|---|")
    for row in analysis.string_trace:
        add(f"| `{row['text']}` | **{row['verdict']}** | {row['plan_answer']} | {row['confidence']} |")
    add("")
    add("### 6.1 Occurrences and framing")
    add("")
    blocks = analysis.metadata_blocks
    add(f"The block is stored **twice, byte-identical** (check `string-copies-identical`):")
    add("")
    add("| Copy | Structure | Block offset | Strings offset | Declared length |")
    add("|---|---|---|---|---|")
    for block in blocks:
        add(f"| {blocks.index(block) + 1} | `{block['segment']}` | `{block['block_offset']}` | "
            f"`{block['strings_offset']}` | {block['declared_length']} B |")
    add("")
    add("Framing (re-derived, both copies agree): a u16 LE length prefix whose value "
        f"equals the total string bytes exactly ({blocks[0]['declared_length']} = "
        f"{blocks[0]['string_bytes']}, check `string-block-length-prefix`), then three "
        "NUL-terminated strings filling it. Copy 1 sits standalone in the erased gap "
        "before the third descriptor record; copy 2 sits inside the SPHE15 platform "
        "header — the structure the vendor upgrade tooling reads (probable).")
    add("")
    add("### 6.2 The four-way classification")
    add("")
    for row in analysis.string_trace:
        add(f"- **`{row['text']}`** — {row['plan_answer']}. "
            f"Credential reading: {row['credential_reading']}.")
    add("")
    add("- **Diagnostics: none.** The whole-image string census "
        "(check `meaningful-strings-are-the-tracked-ones`) shows the only strings above "
        "the random-chance ceiling are these three; there is no diagnostic channel in "
        "stored bytes.")
    add("- **Unused data: rejected.** Both copies live inside declared structures "
        "(a carved segment and a sub-entry payload), inside the container CRC-32, and "
        "are byte-identical — dead data does not get duplicated into the platform "
        "header.")
    add("- **Download credential: rejected for the only candidate.** The URL's user "
        "component is `user name` — a literal placeholder with an embedded space, the "
        "documented Sunplus/Sunmedia reference-template default (PHASE 02 E03/E04), "
        "not a secret. This is the phase's direct answer to the credential hypothesis.")
    add("")
    add("### 6.3 The update contract")
    add("")
    url_row = next(row for row in analysis.string_trace if row["verdict"] == "download-parameter")
    url = url_row["url"]
    add(f"Read together the metadata is the **network-upgrade contract** the README's "
        "question is about: a TFTP endpoint (`{host}`), a directory component "
        "(`{user}`), an image name (`{file}`) and a platform identity "
        "(`demo_1500@sunmedia`) that the vendor's update flow matches against the "
        "device. What *uses* this contract — who issues the TFTP read, who checks the "
        "per-payload digests, who writes flash — is inside the encoded payloads and "
        "therefore unresolved item U5, with PHASE 08 owning the protocol side once "
        "bytes decode.".format(
            host=url["host"], user=url["user_component"], file=url["file_name"]
        ))
    add("")
    add("`pre-header` (4 KiB, PATTERN_A block run, loads exactly where bulk-tail's "
        "window ends) is recorded as an update-staging *hypothesis*, not a finding.")
    add("")
    add("---")
    add("")

    # 7. OS/runtime
    add("## 7. OS/runtime boundary")
    add("")
    osr = analysis.os_runtime
    add(f"**Verdict: {osr['verdict']}.** {osr['statement']}")
    add("")
    add("Negative evidence (each item is re-derived or carried from a verified phase):")
    add("")
    for item in osr["negatives"]:
        add(f"- {item}")
    add("")
    add("Candidate hypotheses, recorded so the question stays open but bounded:")
    add("")
    for candidate in osr["candidates"]:
        add(f"- **{candidate['hypothesis']}** — {candidate['support']} "
            f"({candidate['confidence']})")
    add("")
    add(f"Requirement: {osr['requirement']}.")
    add("")
    add("---")
    add("")

    # 8. Call graphs and cross-references
    add("## 8. Call graphs, cross-references and module relationships")
    add("")
    cg = analysis.call_graph
    add(f"### 8.1 Call graph — {cg['status']} (by evidence)")
    add("")
    add(f"{cg['reason']}. The export (`analysis/xrefs.json` -> `call_graph`) carries "
        f"**0 nodes and 0 edges** and this reason inline, so a consumer can never "
        f"mistake an empty graph for an unexplored one. Requirement: {cg['requirement']}.")
    add("")
    add("### 8.2 Structural cross-references (what exists instead)")
    add("")
    add(f"- **Field-derived edges: {len(analysis.field_xrefs)}** — every parsed pointer "
        "field (chain `+0x0C`, payload `+0x10`, sub-entry `+0x0C`/`+0x14`, the SPHE "
        "region-length field). Full list in `analysis/xrefs.json`.")
    add(f"- **Dword scan hits: {len(analysis.dword_xrefs)}** — every 4-byte-aligned "
        "value in the seven plaintext regions that equals a known record offset, "
        "payload offset, load address or the region-length field "
        "(check `structure-xrefs-cover-fields` proves the two derivations agree).")
    add(f"- **Shared-fragment links: {len(analysis.fragments)}** — maximal byte "
        "sequences shared by two distinct plaintext regions, grouped by their "
        "non-fill core, with the random expectation per length. Fill-dominated "
        "matches (shared zero fields of the empty sub-entry slots) are listed "
        "individually in `analysis/xrefs.json` and aggregated below:")
    add("")
    structural = [f for f in analysis.fragments if float(f["fill_fraction"]) <= 0.5]
    fillish = [f for f in analysis.fragments if float(f["fill_fraction"]) > 0.5]
    add("| Length | Fragment | Occurrences | Expected at random | Reading |")
    add("|---|---|---|---|---|")
    for fragment in structural:
        items = fragment["occurrences"]
        shown = items[:4]
        occ = "; ".join(f"{item['region']}@{item['offset']}" for item in shown)
        if len(items) > len(shown):
            occ += f"; … +{len(items) - len(shown)} more (xrefs.json)"
        text = fragment["text"] if any(32 <= b < 127 for b in bytes.fromhex(str(fragment["hex"]))) else ""
        add(f"| {fragment['length']} | `{fragment['hex'][:32]}{'…' if len(str(fragment['hex'])) > 32 else ''}`"
            f"{f' ({text[:24]})' if text else ''} | {occ} | {fragment['expected_random']} | "
            f"{fragment['reading']} |")
    add("")
    if fillish:
        longest = max(int(f["length"]) for f in fillish)
        add(f"- *fill-dominated aggregate* — {len(fillish)} further fragments between "
            f"the descriptor records' sub-entry tables (longest core {longest} B: the "
            "shared `0x80000002` type dword inside runs of zero fill). Each is below "
            "the structural threshold individually; together they document that "
            "records 2 and 3 share one sub-entry slot layout.")
    add("")
    add("### 8.3 Module relationships")
    add("")
    add("`analysis/module-graph.json` carries the relationship graph "
        f"({len(analysis.graph['nodes'])} nodes, {len(analysis.graph['edges'])} edges): "
        "directory edges (record -> payload), the LOADER record's pointers, the "
        "same-build link (build stamp + parameter marker), the metadata-copy link, "
        "DRAM adjacency, the upgrade-target edge to the external TFTP host, and the "
        "trailer's integrity cover. All edges are structural; code-level call edges "
        "are the ones §8.1 refuses to invent. The full inventory and category map "
        "live in [`reports/module-map.md`](module-map.md).")
    add("")
    add("---")
    add("")

    # 9. Structures and global state
    add("## 9. Structures as understanding grows")
    add("")
    add("Every major structure in the image is now field-mapped to the extent the "
        "evidence allows (full list in `reports/boot-model.json` -> `structures`):")
    add("")
    add("| Structure | Offset | Kind | Confidence | Provenance |")
    add("|---|---|---|---|---|")
    for structure in analysis.structures:
        add(f"| `{structure['name']}` | `{structure['file_offset']}` | {structure['kind']} | "
            f"{structure['confidence']} | {structure['provenance']} |")
    add("")
    add("Global state that code would expose — function-pointer tables, hardware "
        "register maps, inter-module interfaces — is **not recoverable** while every "
        "module body is encoded; those items are U1/U4/U5, not omissions. The "
        "structures above are the interfaces this phase *can* document: the loader's "
        "directory contract (sub-entry quadruples), the platform identity block, and "
        "the integrity gate (per-payload digests + container CRC-32).")
    add("")
    add("---")
    add("")

    # 10. Verification
    add("## 10. Verification")
    add("")
    add("| Check | Expected | Observed | Result |")
    add("|---|---|---|---|")
    for check in checks:
        state = "PASS" if check["passed"] else "FAIL"
        add(f"| {check['check']} | {check['expected']} | {check['observed']} | **{state}** |")
    add("")
    passed = sum(1 for check in checks if check["passed"])
    add(f"{passed}/{len(checks)} checks passed. `python3 tools/map_bootflow verify` "
        "re-derives all of them — plus the full PHASE 04 oracle battery and a "
        "byte-for-byte audit of every committed product — and exits non-zero on any "
        "mismatch. `make phase06` runs it together with the test suite.")
    add("")
    add("---")
    add("")

    # 11. Exit criteria
    add("## 11. PHASE 06 exit criteria")
    add("")
    add("| Criterion (PLAN.md) | Status | Evidence |")
    add("|---|---|---|")
    add("| Major entry points and module boundaries are accounted for | **PASS** | "
        f"§5 ranks {len(analysis.entries)} entry candidates with requirements "
        f"(none over-claimed); [`module-map.md`](module-map.md) assigns every one of "
        f"the {len(analysis.modules)} carved sections a structural role and boundary; "
        "checks `exit-major-entry-and-modules-accounted`, `entry-candidates-ranked` |")
    add("| Important firmware-update, startup and failure/recovery paths are mapped "
        "or individually listed as unresolved | **PASS** | §3 (startup/chain), §6 "
        "(update, fully traced at contract level), stage table lists recovery as "
        "unresolved with requirement; ledger U1–U8 pins each gap; checks "
        "`exit-startup-paths-mapped-or-unresolved`, "
        "`exit-update-and-recovery-mapped-or-unresolved` |")
    add("")
    add("Deliverables per PLAN.md: `reports/boot-flow.md` (this file), "
        "`reports/module-map.md`, and the call-graph/cross-reference/memory-map "
        "exports (`analysis/xrefs.json`, `analysis/module-graph.json`, building on "
        "PHASE 05's `analysis/memory-map.json` and `docs/disassembly-project.md`).")
    add("")
    add("---")
    add("")

    # 12. Handoff
    add("## 12. Handoff to PHASE 07")
    add("")
    add("PHASE 07 decompiles executable code. It still has none, and this phase "
        "quantifies what that costs and what to do the day it changes:")
    add("")
    add("1. **The decode blocker is the only blocker.** Every unresolved item "
        "U1–U8 reduces to the same requirement: decoded payload bytes (PHASE 04's "
        "key/unpacker). The moment one region decodes, `tools/build_disassembly scan` "
        "lists it, and PHASE 07's first inputs are the entry candidates of §5 in "
        "rank order.")
    add("2. **Start at the ranked entries, not at offset zero.** payload-1 "
        "(identity-ratio, top-of-DRAM) and payload-3 (main body at 0x80010000) are "
        "the two places a function prologue should appear first; PHASE 05's census "
        "(`make census05`) is the fast sanity check that a decode produced real code.")
    add("3. **The structures in §9 are the naming evidence.** Field names from the "
        "loader contract (`lma`, `lma_size`, digests) and the upgrade metadata "
        "(endpoint, identity) are legitimate semantic labels for the functions that "
        "consume them — the first cross-references the decompiler will confirm.")
    add("4. **Do not decompile the container metadata as code.** The LOADER record, "
        "SPHE15 header and trailer are parsed structures (module-map.md roles); they "
        "belong in PHASE 08's configuration/protocol work, not in a disassembly.")
    add("")
    add("---")
    add("")

    # Appendix
    add("## Appendix A — the unresolved ledger")
    add("")
    add("| ID | Question | Blocker | Requirement |")
    add("|---|---|---|---|")
    for item in analysis.unresolved:
        add(f"| {item['id']} | {item['question']} | {item['blocker']} | {item['requirement']} |")
    add("")
    add("## Appendix B — tool and reproducibility")
    add("")
    add("| Item | Value |")
    add("|---|---|")
    add("| Analyzer | `tools/map_bootflow` (`tools/thdpl/bootflow.py`) |")
    add("| Python | standard library only |")
    add(f"| Input | `{analysis.path}`, `sha256:{analysis.sha256}` |")
    add("| Consumes | PHASE 01–05 geometry/verdicts, re-derived from the bytes; "
        "PHASE 04 verdicts from `reports/transform-pipeline.json` (scan) or re-run "
        "(verify) |")
    add("| Commands | `scan`, `verify`, `boot`, `modules`, `xrefs`, `strings`, `summary` |")
    add("| Outputs | `reports/boot-flow.md`, `reports/module-map.md`, "
        "`reports/boot-model.json`, `reports/module-map.csv`, `analysis/xrefs.json`, "
        "`analysis/module-graph.json` |")
    add("")
    return "\n".join(lines) + "\n"


def render_markdown_modulemap(analysis: BootflowAnalysis) -> str:
    summary = analysis.summary()
    lines: list[str] = []
    add = lines.append

    add("# PHASE 06 — Module map and relationships")
    add("")
    add("**Status:** complete (module roles structural; code-level behaviour blocked)")
    add("**Companion report:** [`boot-flow.md`](boot-flow.md) — boot chain, entry "
        "candidates, update path, verification and the exit-criteria audit.")
    add(f"**Artifact:** `{analysis.path}` — `sha256:{analysis.sha256}`")
    add("**Generated by:** `python3 tools/map_bootflow scan` (deterministic)")
    add("")
    add("This report answers the *assembly* half of PHASE 06: which modules the "
        "firmware contains, what each one is structurally, how they relate, and which "
        "receiver-function candidates map where. Roles are readings of the container "
        "contract — never claims about decoded behaviour.")
    add("")
    add("---")
    add("")

    # 1. Inventory
    add("## 1. Module inventory")
    add("")
    add(f"All {len(analysis.modules)} carved sections (PHASE 03 boundaries, PHASE 04 "
        "transform verdicts carried forward):")
    add("")
    add("| # | Module | Role | Confidence | Parent | Offset | Length | LMA | Unpacked | Transform |")
    add("|---|---|---|---|---|---|---|---|---|---|")
    for index, row in enumerate(analysis.modules, start=1):
        unpacked = (
            f"{int(str(row['unpacked']), 16):,} B" if row["unpacked"] else "—"
        )
        add(f"| {index} | `{row['name']}` | {row['role']} | {row['role_confidence']} | "
            f"`{row['parent']}` | `{row['file_offset']}` | {int(str(row['length']), 16):,} B | "
            f"{_q(row['lma'])} | {unpacked} | {row['decode_status']} |")
    add("")
    add("Notes carried per module (also in `reports/module-map.csv`):")
    add("")
    for row in analysis.modules:
        if row["note"]:
            add(f"- `{row['name']}` — {row['note']}")
    add("")
    add("The nine encoded modules (transform verdict `ecb-block-cipher` or "
        "`undetermined-encoded`) are the firmware's real payload bodies; their "
        "internal composition is exactly what PHASE 04's blockers withhold.")
    add("")
    add("---")
    add("")

    # 2. Declared payload contracts
    add("## 2. Declared payload contracts")
    add("")
    add(f"{summary['declared_payloads']} payloads are declared by the directory "
        "(3 header payloads + 4 sub-entry payloads). Each declaration is a quadruple "
        "(file offset, stored length, load address, unpacked size) — the Sunplus "
        "`m_info.lma/lma_size` convention (PHASE 02 E15, corroborated by the bulk -> "
        "pre-header adjacency arithmetic):")
    add("")
    add("| Segment | Declared by | File range | Load window | Ratio |")
    add("|---|---|---|---|---|")
    for window in analysis.load_windows:
        add(f"| `{window['segment']}` | `{window['record']}` | "
            f"`[{window['file_offset']}, {hexs(int(str(window['file_offset']), 16) + int(window['stored_length']))})` | "
            f"`[{window['lma_hex']}, {window['window_end_hex']})` | {window['ratio']} |")
    add("")
    add("Machine-readable: `reports/boot-model.json` -> `load_windows`, `load_sequence`.")
    add("")
    add("---")
    add("")

    # 3. Relationships
    add("## 3. Module relationships")
    add("")
    graph = analysis.graph
    add(f"`analysis/module-graph.json` exports the graph ({len(graph['nodes'])} nodes, "
        f"{len(graph['edges'])} edges). Edge kinds:")
    add("")
    add("| Kind | Meaning | Confidence |")
    add("|---|---|---|")
    add("| `walks-to` | descriptor-chain next pointer (loader's directory order) | probable |")
    add("| `declares` | record/sub-entry declares a payload at a file offset | probable |")
    add("| `points-at` | LOADER record dword references a descriptor record | probable |")
    add("| `same-build` | shared 12-byte build stamp + parameter marker | confirmed |")
    add("| `metadata-copy` | byte-identical metadata string block | confirmed |")
    add("| `adjacent-in-dram` | one module's load window ends where the next begins | confirmed |")
    add("| `upgrade-target` | upgrade metadata names the external TFTP host | probable |")
    add("| `integrity-cover` | trailer CRC-32 spans the whole image | confirmed |")
    add("")
    add("### 3.1 The three structural clusters")
    add("")
    add("1. **Boot cluster** (pre-descriptor area): `head-block-1`, `head-block-2`, "
        "`config-area` (all encoded), `loader-record` (plaintext parameters) and "
        "`metadata-block-1` (upgrade metadata copy). No descriptor covers this area — "
        "whatever reads it happens *before* the chain walk.")
    add("2. **Directory** (descriptor records 1–3): the module table itself, plus "
        "the payloads it declares interleaved in DRAM across records.")
    add("3. **Platform cluster** (image tail): `pre-header`, `sphe-header-area`, "
        "`container-trailer` — update staging candidate, platform identity + upgrade "
        "contract, and the integrity gate.")
    add("")
    add("Call-level relationships (`calls`, `shares-state`, vtables) are deliberately "
        "absent: the call-graph export is blocked-by-evidence "
        "(`analysis/xrefs.json` -> `call_graph`) until a payload decodes.")
    add("")
    add("---")
    add("")

    # 4. Category map
    add("## 4. Receiver-function category map")
    add("")
    add("PLAN.md lists receiver functions to *investigate*, not guaranteed "
        "components. Where the plaintext has something to say, it is cited; where the "
        "answer lives in encoded bytes, the carrier region and requirement are named:")
    add("")
    add("| Category | Status | Candidate regions | Evidence | Requirement |")
    add("|---|---|---|---|---|")
    for row in analysis.categories:
        regions = ", ".join(f"`{r}`" for r in row["candidate_regions"])
        add(f"| {row['label']} | {row['status']} | {regions} | {row['evidence']} | "
            f"{row['requirement']} |")
    add("")
    add("No category is marked absent: with the module bodies encoded, absence of "
        "evidence is recorded as unresolved, never as 'does not exist'.")
    add("")
    add("---")
    add("")

    # 5. Global state and interfaces
    add("## 5. Global state and inter-module interfaces")
    add("")
    add("What the container itself defines as interface between components:")
    add("")
    add("- **Loader directory interface**: sub-entry quadruples "
        "(`type | reserved | checksum | file_off | file_len | load_addr | unpacked`, "
        "0x1C bytes, little-endian) — the contract every module is declared against.")
    add("- **Integrity interface**: per-payload digest fields (algorithm unresolved, "
        "U3) plus the container CRC-32 (verified). A future decode can be validated "
        "against these fields the moment the algorithm is known.")
    add("- **Upgrade interface**: the metadata block (endpoint, image name, model "
        "identity) — the device/tool handshake PHASE 08 will formalise.")
    add("- **Build identity**: the 12-byte build stamp shared by the loader record "
        "and the platform header.")
    add("")
    add("Function-pointer tables, scheduler state, hardware register maps and "
        "module-to-module call interfaces exist only inside encoded bodies; they are "
        "tracked as U1/U4/U5 and belong to PHASE 07 once bytes decode.")
    add("")
    add("---")
    add("")

    # 6. Verification pointer
    add("## 6. Verification and exit criteria")
    add("")
    add(f"The invariant battery ({summary['checks_total']} checks: chain walk, load "
        "windows, string tracing, cross-references, category coverage, "
        "host-independence) is listed and audited in "
        "[`boot-flow.md` §10](boot-flow.md); the PHASE 06 exit-criteria audit is "
        "[`boot-flow.md` §11](boot-flow.md). Reproduce with:")
    add("")
    add("```sh")
    add("python3 tools/map_bootflow scan      # regenerate both reports + exports")
    add("python3 tools/map_bootflow verify    # re-check every invariant")
    add("make phase06                         # scan + verify + tests")
    add("```")
    add("")
    add("## 7. Handoff")
    add("")
    add("PHASE 08 (resources, configuration, protocols) should take the upgrade "
        "metadata and the structure field models of `boot-flow.md` §9 as its input; "
        "PHASE 07 needs decoded code first (see `boot-flow.md` §12).")
    add("")
    return "\n".join(lines) + "\n"
