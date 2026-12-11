"""PHASE 05 executable-code inventory and declarative disassembly project.

The PHASE 04 transform analysis is authoritative for whether source bytes can be
used as instructions. This module deliberately refuses to decode stored,
encoded payloads as if they were raw MIPS: a plausible opcode histogram over
ciphertext is not disassembly evidence.

For the current image, PHASE 04 exposes seven plaintext structures/data regions
and leaves nine regions encoded. Consequently, this phase can establish a
reproducible candidate map and a processor/memory-map project specification, but
it must emit zero instruction listings and zero mapped executable blocks.

The project JSON is an equivalent, reviewable raw-binary project manifest for a
future Ghidra (or compatible) import. It captures the selected language,
endianness, instruction alignment, candidate load windows, and the explicit
policy not to map or mark any bytes executable until they are decoded and
validated.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import re
from collections import Counter
from typing import Any, Mapping, Sequence

from .container import hexs

INVENTORY_SCHEMA = "thdpl/executable-map/v1"
PROJECT_SCHEMA = "thdpl/disassembly-project/v1"
DISASSEMBLY_SCHEMA = "thdpl/disassembly-manifest/v1"

CSV_FIELDS: tuple[str, ...] = (
    "region",
    "file_offset",
    "file_offset_dec",
    "file_length",
    "file_length_dec",
    "file_end_exclusive",
    "sha256",
    "container_kind",
    "phase04_status",
    "phase04_verdict",
    "content_class",
    "code_candidate",
    "isa_candidate",
    "isa_confidence",
    "endianness",
    "endianness_confidence",
    "instruction_width_bytes",
    "load_address",
    "load_size",
    "load_end_exclusive",
    "mapping_status",
    "permissions",
    "entry_point_status",
    "disassembly_status",
    "blocker",
)


class ExecutableInventoryError(ValueError):
    """Raised when the phase inputs are inconsistent or cannot be trusted."""


def _integer(value: object, label: str) -> int:
    """Parse an integer or a prefixed hexadecimal value with useful errors."""
    if isinstance(value, bool):
        raise ExecutableInventoryError(f"{label} must be an integer, not a boolean")
    if isinstance(value, int):
        result = value
    elif isinstance(value, str):
        text = value.strip()
        if not text:
            raise ExecutableInventoryError(f"{label} is empty")
        try:
            result = int(text, 16 if text.lower().startswith("0x") else 10)
        except ValueError as exc:
            raise ExecutableInventoryError(f"{label} is not an integer: {value!r}") from exc
    else:
        raise ExecutableInventoryError(f"{label} must be an integer or string")
    if result < 0:
        raise ExecutableInventoryError(f"{label} must be non-negative")
    return result


def _hex(value: int) -> str:
    """Use the repository's seven-digit offset/address convention."""
    return hexs(value)


def _require_mapping(value: object, label: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise ExecutableInventoryError(f"{label} must be a JSON object")
    return value


def _require_list(value: object, label: str) -> list[Any]:
    if not isinstance(value, list):
        raise ExecutableInventoryError(f"{label} must be a JSON array")
    return value


def _verify_artifact_record(
    document: Mapping[str, Any], *, label: str, path: str, sha256: str, size: int
) -> None:
    record = _require_mapping(document.get("artifact"), f"{label}.artifact")
    recorded_sha = str(record.get("sha256", "")).lower()
    recorded_size = _integer(record.get("size", -1), f"{label}.artifact.size")
    if recorded_sha != sha256:
        raise ExecutableInventoryError(
            f"{label} refers to sha256 {recorded_sha or '<missing>'}, expected {sha256}"
        )
    if recorded_size != size:
        raise ExecutableInventoryError(
            f"{label} refers to {recorded_size} bytes, expected {size}"
        )
    recorded_path = record.get("path")
    if recorded_path is not None and str(recorded_path) != path:
        raise ExecutableInventoryError(
            f"{label} refers to {recorded_path!r}, expected {path!r}"
        )


def _platform_model(platform: Mapping[str, Any]) -> dict[str, Any]:
    """Extract the evidence-backed processor settings from PHASE 02."""
    candidates = _require_list(platform.get("candidates"), "platform.candidates")
    by_dimension: dict[str, Mapping[str, Any]] = {}
    for row in candidates:
        candidate = _require_mapping(row, "platform candidate")
        dimension = str(candidate.get("dimension", ""))
        if dimension in by_dimension:
            raise ExecutableInventoryError(f"duplicate PHASE 02 candidate {dimension!r}")
        by_dimension[dimension] = candidate

    required = (
        "CPU ISA",
        "endianness",
        "instruction width",
        "entry point",
        "disassembler target (Ghidra)",
    )
    missing = [dimension for dimension in required if dimension not in by_dimension]
    if missing:
        raise ExecutableInventoryError(
            "PHASE 02 platform evidence is missing candidates: " + ", ".join(missing)
        )

    isa = by_dimension["CPU ISA"]
    endian = by_dimension["endianness"]
    width = by_dimension["instruction width"]
    entry = by_dimension["entry point"]
    target = by_dimension["disassembler target (Ghidra)"]
    isa_name = str(isa.get("candidate", ""))
    endian_name = str(endian.get("candidate", ""))
    width_name = str(width.get("candidate", ""))
    target_name = str(target.get("candidate", ""))

    language_match = re.search(r"\b(MIPS:(?:LE|BE):32:default)\b", target_name)
    if not language_match:
        raise ExecutableInventoryError(
            "PHASE 02 does not specify a supported MIPS32 Ghidra language id"
        )
    language_id = language_match.group(1)
    if "little-endian" in endian_name:
        byte_order = "little"
    elif "big-endian" in endian_name:
        byte_order = "big"
    else:
        raise ExecutableInventoryError(f"unsupported or unresolved endianness candidate: {endian_name!r}")
    width_match = re.match(r"\s*(\d+)\s+bytes", width_name)
    if not width_match:
        raise ExecutableInventoryError(f"unsupported instruction-width candidate: {width_name!r}")
    instruction_width = int(width_match.group(1))
    language_endian = "little" if ":LE:" in language_id else "big"
    if language_endian != byte_order:
        raise ExecutableInventoryError(
            f"Ghidra language {language_id} conflicts with PHASE 02 endianness {byte_order}"
        )

    entry_text = str(entry.get("candidate", "")).strip()
    entry_address = None
    if entry_text.lower().startswith("0x"):
        entry_address = _hex(_integer(entry_text, "entry point candidate"))

    return {
        "isa_candidate": isa_name,
        "isa_confidence": str(isa.get("confidence", "unresolved")),
        "cpu_variant_candidate": isa_name,
        "language_id": language_id,
        "endianness": byte_order,
        "endianness_confidence": str(endian.get("confidence", "unresolved")),
        "instruction_width_bytes": instruction_width,
        "instruction_width_confidence": str(width.get("confidence", "unresolved")),
        "entry_point": entry_address,
        "entry_point_status": "candidate-address" if entry_address else "unresolved",
        "target_evidence": str(target.get("evidence", "")),
    }


def _partition_phase04(
    decoded_manifest: Mapping[str, Any], segment_by_name: Mapping[str, Mapping[str, Any]]
) -> dict[str, dict[str, Any]]:
    """Require PHASE 04 to account for each carved region exactly once."""
    state_by_name: dict[str, dict[str, Any]] = {}
    sections = (
        ("blocked", "blocked"),
        ("plaintext_regions", "plaintext"),
        ("decoded", "decoded"),
    )
    for key, state in sections:
        rows = _require_list(decoded_manifest.get(key), f"decoded.{key}")
        for item in rows:
            row = _require_mapping(item, f"decoded.{key} entry")
            name = str(row.get("region", ""))
            if not name:
                raise ExecutableInventoryError(f"decoded.{key} entry has no region name")
            if name not in segment_by_name:
                raise ExecutableInventoryError(
                    f"PHASE 04 {key} entry {name!r} is absent from the PHASE 03 segment manifest"
                )
            if name in state_by_name:
                raise ExecutableInventoryError(f"region {name!r} appears in multiple PHASE 04 groups")
            segment = segment_by_name[name]

            if state in ("blocked", "plaintext"):
                offset = _integer(row.get("offset", -1), f"{key}.{name}.offset")
                length = _integer(row.get("length", -1), f"{key}.{name}.length")
                if offset != segment["offset_int"] or length != segment["length_int"]:
                    raise ExecutableInventoryError(
                        f"PHASE 04 range for {name!r} does not match the PHASE 03 slice"
                    )
            else:
                source_offset = row.get("input", row.get("offset"))
                if source_offset is not None:
                    offset = _integer(source_offset, f"decoded.{name}.input")
                    if offset != segment["offset_int"]:
                        raise ExecutableInventoryError(
                            f"decoded input offset for {name!r} does not match the PHASE 03 slice"
                        )

            if state == "blocked" and not str(row.get("blocker", "")).strip():
                raise ExecutableInventoryError(f"blocked region {name!r} has no blocker")
            state_by_name[name] = {"status": state, **dict(row)}

    expected_names = set(segment_by_name)
    observed_names = set(state_by_name)
    if observed_names != expected_names:
        missing = sorted(expected_names - observed_names)
        extra = sorted(observed_names - expected_names)
        details = []
        if missing:
            details.append("unclassified: " + ", ".join(missing))
        if extra:
            details.append("unexpected: " + ", ".join(extra))
        raise ExecutableInventoryError(
            "PHASE 04 does not classify every carved region (" + "; ".join(details) + ")"
        )
    return state_by_name


def _region_content_class(segment: Mapping[str, Any], phase04: Mapping[str, Any]) -> tuple[str, str, str]:
    """Return a conservative content class, code-candidate value and status."""
    kind = str(segment["kind"])
    region = str(segment["segment"])
    phase_status = str(phase04["status"])
    if phase_status == "blocked":
        content = "encoded-payload-unclassified" if kind == "payload" else "encoded-data-unclassified"
        candidate = "possible-not-proven" if kind == "payload" else "no-current-code-evidence"
        status = "blocked-encoded-input"
    elif phase_status == "plaintext":
        if kind == "structure":
            content = "identified-container-structure"
        elif kind == "data":
            content = "identified-metadata-or-configuration"
        elif region == "sphe-header-area":
            content = "identified-platform-header-data"
        else:
            content = "plaintext-region-not-identified-as-code"
        candidate = "no-current-code-evidence"
        status = "not-code-identified-data"
    else:
        content = "decoded-content-requires-code-data-review"
        candidate = "unclassified"
        status = "awaiting-code-data-review"
    return content, candidate, status


def _make_segment_rows(
    artifact: bytes,
    segment_manifest: Mapping[str, Any],
    phase04_by_name: Mapping[str, Mapping[str, Any]],
    architecture: Mapping[str, Any],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    raw_rows = _require_list(segment_manifest.get("segments"), "segments.segments")
    parsed: list[dict[str, Any]] = []
    seen_names: set[str] = set()
    for item in raw_rows:
        source = _require_mapping(item, "segment manifest entry")
        segment = dict(source)
        name = str(segment.get("segment", ""))
        if not name or name in seen_names:
            raise ExecutableInventoryError(f"missing or duplicate segment name: {name!r}")
        seen_names.add(name)
        offset = _integer(segment.get("offset_dec", segment.get("offset")), f"{name}.offset")
        length = _integer(segment.get("length_dec", segment.get("length")), f"{name}.length")
        end = offset + length
        if length <= 0 or end > len(artifact):
            raise ExecutableInventoryError(
                f"segment {name!r} range [{_hex(offset)}, {_hex(end)}) is outside the artifact"
            )
        # The decimal and displayed-hex fields are both serialized by PHASE 03;
        # check both so one stale or corrupted representation cannot be used.
        if "offset" in segment and _integer(segment["offset"], f"{name}.offset") != offset:
            raise ExecutableInventoryError(f"offset representations disagree for {name!r}")
        if "length" in segment and _integer(segment["length"], f"{name}.length") != length:
            raise ExecutableInventoryError(f"length representations disagree for {name!r}")
        if "end" in segment and _integer(segment["end"], f"{name}.end") != end:
            raise ExecutableInventoryError(f"end representation disagrees for {name!r}")
        actual = hashlib.sha256(artifact[offset:end]).hexdigest()
        if actual != str(segment.get("sha256", "")).lower():
            raise ExecutableInventoryError(
                f"segment {name!r} sha256 mismatch: manifest {segment.get('sha256')}, actual {actual}"
            )
        output_size = _integer(segment.get("output_size", length), f"{name}.output_size")
        if output_size != length:
            raise ExecutableInventoryError(
                f"segment {name!r} output size {output_size} does not equal its source slice {length}"
            )

        load_address: int | None = None
        memory_size: int | None = None
        raw_address = segment.get("load_addr", "")
        raw_size = segment.get("unpacked", "")
        if raw_address:
            load_address = _integer(raw_address, f"{name}.load_addr")
            if not raw_size:
                raise ExecutableInventoryError(f"segment {name!r} has a load address but no unpacked size")
            memory_size = _integer(raw_size, f"{name}.unpacked")
            if memory_size <= 0 or load_address + memory_size > 0x1_0000_0000:
                raise ExecutableInventoryError(f"segment {name!r} has an invalid 32-bit load window")
        elif raw_size:
            raise ExecutableInventoryError(f"segment {name!r} has an unpacked size but no load address")

        segment.update(
            {
                "offset_int": offset,
                "length_int": length,
                "end_int": end,
                "sha256_actual": actual,
                "load_address_int": load_address,
                "memory_size_int": memory_size,
            }
        )
        parsed.append(segment)

    ordered = sorted(parsed, key=lambda row: (row["offset_int"], row["end_int"]))
    previous_end = -1
    previous_name = ""
    for row in ordered:
        if row["offset_int"] < previous_end:
            raise ExecutableInventoryError(
                f"PHASE 03 file ranges overlap: {previous_name!r} and {row['segment']!r}"
            )
        previous_end = row["end_int"]
        previous_name = str(row["segment"])

    windows: list[dict[str, Any]] = []
    rows: list[dict[str, Any]] = []
    for segment in ordered:
        name = str(segment["segment"])
        phase04 = phase04_by_name[name]
        content_class, code_candidate, disassembly_status = _region_content_class(segment, phase04)
        load_address = segment["load_address_int"]
        memory_size = segment["memory_size_int"]
        if load_address is not None and memory_size is not None:
            load_end = load_address + memory_size
            window = {
                "region": name,
                "file_offset": _hex(segment["offset_int"]),
                "file_length": _hex(segment["length_int"]),
                "load_address": _hex(load_address),
                "memory_size": _hex(memory_size),
                "load_end_exclusive": _hex(load_end),
                "address_confidence": str(segment.get("confidence", "unresolved")),
                "source_status": str(phase04["status"]),
                "mapped": False,
                "permissions": "not-assigned",
                "mapping_reason": (
                    "Descriptor load metadata is a candidate mapping only. This source slice "
                    "is not mapped until a validated decoded representation exists; code/data "
                    "permissions therefore remain unknown."
                ),
            }
            windows.append(window)
            mapping_status = "candidate-load-window; not-mapped"
            permissions = "not-assigned"
            load_address_text = _hex(load_address)
            load_size_text = _hex(memory_size)
            load_end_text = _hex(load_end)
        else:
            mapping_status = "no-load-address"
            permissions = "not-assigned"
            load_address_text = ""
            load_size_text = ""
            load_end_text = ""

        blocker = str(phase04.get("blocker", ""))
        if not blocker and phase04["status"] == "plaintext":
            blocker = "PHASE 04 identified plaintext structure/metadata; no executable bytes are claimed."
        elif not blocker and phase04["status"] == "decoded":
            blocker = "Decoded bytes require an explicit code-versus-data review before disassembly."
        rows.append(
            {
                "region": name,
                "file_offset": _hex(segment["offset_int"]),
                "file_offset_dec": segment["offset_int"],
                "file_length": _hex(segment["length_int"]),
                "file_length_dec": segment["length_int"],
                "file_end_exclusive": _hex(segment["end_int"]),
                "sha256": segment["sha256_actual"],
                "container_kind": str(segment.get("kind", "unresolved")),
                "phase04_status": str(phase04["status"]),
                "phase04_verdict": str(phase04.get("verdict", "none-plaintext" if phase04["status"] == "plaintext" else phase04["status"])),
                "content_class": content_class,
                "code_candidate": code_candidate,
                "candidate_reason": (
                    "Container class is payload, but payload does not mean executable code. "
                    "The bytes remain encoded and have no instruction-level confirmation."
                    if code_candidate == "possible-not-proven"
                    else "No verified executable content is available for this range."
                ),
                "isa_candidate": str(architecture["isa_candidate"]),
                "isa_confidence": str(architecture["isa_confidence"]),
                "endianness": str(architecture["endianness"]),
                "endianness_confidence": str(architecture["endianness_confidence"]),
                "instruction_width_bytes": int(architecture["instruction_width_bytes"]),
                "load_address": load_address_text,
                "load_size": load_size_text,
                "load_end_exclusive": load_end_text,
                "mapping_status": mapping_status,
                "permissions": permissions,
                "entry_point_status": str(architecture["entry_point_status"]),
                "disassembly_status": disassembly_status,
                "blocker": blocker,
            }
        )

    windows.sort(key=lambda row: (_integer(row["load_address"], "load window address"), row["region"]))
    previous_end = -1
    previous_name = ""
    for window in windows:
        start = _integer(window["load_address"], f"{window['region']}.load_address")
        end = _integer(window["load_end_exclusive"], f"{window['region']}.load_end_exclusive")
        if start < previous_end:
            raise ExecutableInventoryError(
                f"candidate load windows overlap: {previous_name!r} and {window['region']!r}"
            )
        previous_end = end
        previous_name = str(window["region"])

    return rows, windows


def build_executable_inventory(
    *,
    artifact: bytes,
    artifact_path: str,
    segment_manifest: Mapping[str, Any],
    decoded_manifest: Mapping[str, Any],
    platform_evidence: Mapping[str, Any],
) -> dict[str, Any]:
    """Build the Phase 05 inventory after verifying all Phase 03/04 inputs.

    The bytes passed as ``artifact`` are treated as read-only. Every range hash
    is re-derived from the original image, so ignored/generated carve files are
    not a trust dependency.
    """
    if not isinstance(artifact, bytes) or not artifact:
        raise ExecutableInventoryError("artifact must be a non-empty bytes object")
    artifact_sha256 = hashlib.sha256(artifact).hexdigest()
    artifact_size = len(artifact)
    _verify_artifact_record(
        segment_manifest,
        label="segments manifest",
        path=artifact_path,
        sha256=artifact_sha256,
        size=artifact_size,
    )
    _verify_artifact_record(
        decoded_manifest,
        label="decoded manifest",
        path=artifact_path,
        sha256=artifact_sha256,
        size=artifact_size,
    )
    _verify_artifact_record(
        platform_evidence,
        label="platform evidence",
        path=artifact_path,
        sha256=artifact_sha256,
        size=artifact_size,
    )

    for document, expected_schema, label in (
        (segment_manifest, "thdpl/segment-manifest/v1", "segments manifest"),
        (decoded_manifest, "thdpl/decoded-manifest/v1", "decoded manifest"),
        (platform_evidence, "thdpl/platform-evidence/v1", "platform evidence"),
    ):
        if document.get("schema") != expected_schema:
            raise ExecutableInventoryError(
                f"{label} schema {document.get('schema')!r}, expected {expected_schema!r}"
            )

    # Parse and validate the raw ranges before joining them to Phase 04.
    raw_segment_rows = _require_list(segment_manifest.get("segments"), "segments.segments")
    segment_by_name: dict[str, Mapping[str, Any]] = {}
    for item in raw_segment_rows:
        row = _require_mapping(item, "segment manifest entry")
        name = str(row.get("segment", ""))
        if not name or name in segment_by_name:
            raise ExecutableInventoryError(f"missing or duplicate segment name: {name!r}")
        segment_by_name[name] = row

    # _make_segment_rows enriches each row with validated integer offsets and
    # hashes; _partition_phase04 needs those parsed values for exact matching.
    parsed_for_join: dict[str, Mapping[str, Any]] = {}
    for item in raw_segment_rows:
        row = _require_mapping(item, "segment manifest entry")
        name = str(row["segment"])
        parsed_for_join[name] = {
            "offset_int": _integer(row.get("offset_dec", row.get("offset")), f"{name}.offset"),
            "length_int": _integer(row.get("length_dec", row.get("length")), f"{name}.length"),
        }
    phase04_by_name = _partition_phase04(decoded_manifest, parsed_for_join)
    architecture = _platform_model(platform_evidence)
    segment_rows, load_windows = _make_segment_rows(
        artifact, segment_manifest, phase04_by_name, architecture
    )

    counts = Counter(row["phase04_status"] for row in segment_rows)
    payload_regions = sum(1 for row in segment_rows if row["container_kind"] == "payload")
    encoded_payloads = sum(
        1 for row in segment_rows
        if row["container_kind"] == "payload" and row["phase04_status"] == "blocked"
    )
    decoded_count = counts.get("decoded", 0)
    status = "blocked-no-decoded-executable-input" if decoded_count == 0 else "awaiting-code-data-review"
    summary = {
        "carved_regions": len(segment_rows),
        "phase04_blocked_regions": counts.get("blocked", 0),
        "phase04_plaintext_regions": counts.get("plaintext", 0),
        "phase04_decoded_regions": decoded_count,
        "payload_regions": payload_regions,
        "encoded_payload_candidates": encoded_payloads,
        "candidate_load_windows": len(load_windows),
        "confirmed_executable_ranges": 0,
        "mapped_memory_blocks": 0,
        "instructions_emitted": 0,
        "entry_point_known": architecture["entry_point"] is not None,
    }

    checks = [
        {
            "check": "artifact-identity",
            "passed": True,
            "expected": f"{artifact_size} bytes / sha256 {artifact_sha256}",
            "observed": f"{artifact_size} bytes / sha256 {artifact_sha256}",
        },
        {
            "check": "phase03-segment-slices-verified",
            "passed": True,
            "expected": f"every one of {len(segment_rows)} manifest slices matches its SHA-256",
            "observed": f"{len(segment_rows)} slices verified from the immutable image bytes",
        },
        {
            "check": "phase04-partitions-all-segments",
            "passed": True,
            "expected": f"each of {len(segment_rows)} segments is plaintext, blocked, or decoded exactly once",
            "observed": (
                f"{counts.get('plaintext', 0)} plaintext / {counts.get('blocked', 0)} blocked / "
                f"{decoded_count} decoded"
            ),
        },
        {
            "check": "candidate-load-windows-do-not-overlap",
            "passed": True,
            "expected": "disjoint half-open 32-bit address windows",
            "observed": f"{len(load_windows)} disjoint candidate windows; none mapped",
        },
        {
            "check": "no-encoded-bytes-mapped-as-instructions",
            "passed": True,
            "expected": "zero mapped executable blocks and zero instruction listings without decoded bytes",
            "observed": f"{summary['mapped_memory_blocks']} mapped blocks / {summary['instructions_emitted']} instructions",
        },
    ]

    return {
        "schema": INVENTORY_SCHEMA,
        "phase": "05",
        "artifact": {
            "path": artifact_path,
            "sha256": artifact_sha256,
            "size": artifact_size,
        },
        "status": status,
        "summary": summary,
        "architecture": architecture,
        "segments": segment_rows,
        "candidate_load_windows": load_windows,
        "checks": checks,
        "notes": [
            "PHASE 04 classifies stored bytes, not runtime instructions; encoded payloads are not fed to an ISA decoder.",
            "A container segment of kind 'payload' is only a candidate loaded image, not proof that its contents are code.",
            "The MIPS32 little-endian model and load addresses remain probable until decoded bytes validate the ISA and mapping.",
            "No entry point, vectors, jump tables, relocation records, functions, or executable memory permissions are established.",
        ],
    }


def project_manifest(inventory: Mapping[str, Any]) -> dict[str, Any]:
    """Return the explicit, no-false-code disassembly project specification."""
    arch = _require_mapping(inventory.get("architecture"), "inventory.architecture")
    windows = _require_list(inventory.get("candidate_load_windows"), "inventory.candidate_load_windows")
    return {
        "schema": PROJECT_SCHEMA,
        "phase": "05",
        "project_name": "Troy HD Platinum v1.3.0",
        "project_format": "declarative raw-binary project manifest (Ghidra-compatible settings)",
        "artifact": dict(inventory["artifact"]),
        "status": str(inventory.get("status", "unresolved")),
        "processor": {
            "language_id": str(arch["language_id"]),
            "isa_candidate": str(arch["isa_candidate"]),
            "isa_confidence": str(arch["isa_confidence"]),
            "cpu_variant_candidate": str(arch["cpu_variant_candidate"]),
            "endianness": str(arch["endianness"]),
            "endianness_confidence": str(arch["endianness_confidence"]),
            "instruction_width_bytes": int(arch["instruction_width_bytes"]),
            "instruction_width_confidence": str(arch["instruction_width_confidence"]),
            "compiler_spec_id": "default",
        },
        "loader": {
            "format": "raw-binary",
            "source_path": str(inventory["artifact"]["path"]),
            "source_sha256": str(inventory["artifact"]["sha256"]),
            "default_image_base": None,
            "entry_point": arch["entry_point"],
            "entry_point_status": str(arch["entry_point_status"]),
            "instruction_alignment_bytes": int(arch["instruction_width_bytes"]),
            "auto_analysis_enabled": False,
        },
        "candidate_load_windows": [dict(window) for window in windows],
        "memory_blocks": [],
        "mapping_policy": {
            "permissions": "not-assigned-until-content-is-validated",
            "map_stored_encoded_payloads": False,
            "mark_any_range_executable": False,
            "reason": (
                "No decoded executable byte stream or entry point exists. Candidate LMA windows are metadata only; "
                "do not import ciphertext as raw code or infer execute permission from a payload label."
            ),
        },
        "disassembler": {
            "preferred": "Ghidra",
            "language_id": str(arch["language_id"]),
            "execution_performed": False,
            "baseline_availability": "not-installed (see reports/tooling.md)",
        },
    }


def disassembly_manifest(inventory: Mapping[str, Any]) -> dict[str, Any]:
    """Return an explicit empty listing manifest instead of omitting output."""
    summary = _require_mapping(inventory.get("summary"), "inventory.summary")
    architecture = _require_mapping(inventory.get("architecture"), "inventory.architecture")
    segments = _require_list(inventory.get("segments"), "inventory.segments")
    blocked = [
        {
            "region": row["region"],
            "file_offset": row["file_offset"],
            "file_length": row["file_length"],
            "reason": row["blocker"],
        }
        for row in segments
        if row["phase04_status"] == "blocked"
    ]
    return {
        "schema": DISASSEMBLY_SCHEMA,
        "phase": "05",
        "artifact": dict(inventory["artifact"]),
        "status": str(inventory.get("status", "unresolved")),
        "project_spec": "analysis/firmware-project.json",
        "processor_language_id": str(architecture["language_id"]),
        "entry_point": architecture["entry_point"],
        "entry_point_status": architecture["entry_point_status"],
        "regions_considered": int(summary["carved_regions"]),
        "candidate_payload_regions": int(summary["payload_regions"]),
        "encoded_payload_candidates": int(summary["encoded_payload_candidates"]),
        "confirmed_executable_ranges": 0,
        "mapped_memory_blocks": 0,
        "instruction_count": 0,
        "function_count": 0,
        "vector_tables": [],
        "jump_tables": [],
        "relocations": [],
        "cross_references": [],
        "listings": [],
        "blockers": blocked,
        "overall_blocker": (
            "No decoded executable input exists. PHASE 04 reports every encoded range and the exact "
            "missing transform/key requirements; plaintext ranges are identified as structures or metadata."
        ),
    }


def _csv_row(segment: Mapping[str, Any]) -> dict[str, Any]:
    return {field: segment.get(field, "") for field in CSV_FIELDS}


def render_map_csv(inventory: Mapping[str, Any]) -> str:
    """Render the stable PHASE 05 offset/address map."""
    output = io.StringIO(newline="")
    writer = csv.DictWriter(output, fieldnames=CSV_FIELDS, lineterminator="\n")
    writer.writeheader()
    for row in _require_list(inventory.get("segments"), "inventory.segments"):
        writer.writerow(_csv_row(_require_mapping(row, "inventory segment")))
    return output.getvalue()


def render_inventory_markdown(inventory: Mapping[str, Any]) -> str:
    """Render the human-readable PHASE 05 findings and blockers."""
    summary = _require_mapping(inventory.get("summary"), "inventory.summary")
    arch = _require_mapping(inventory.get("architecture"), "inventory.architecture")
    artifact = _require_mapping(inventory.get("artifact"), "inventory.artifact")
    segments = _require_list(inventory.get("segments"), "inventory.segments")
    windows = _require_list(inventory.get("candidate_load_windows"), "inventory.candidate_load_windows")
    lines: list[str] = []

    def add(text: str = "") -> None:
        lines.append(text)

    add("# PHASE 05 — Executable-code inventory and disassembly project")
    add("")
    add("**Status: disassembly blocked — no decoded executable bytes are available.**")
    add("")
    add(f"**Artifact:** `{artifact['path']}` ({int(artifact['size']):,} bytes)")
    add("")
    add(f"**SHA-256:** `{artifact['sha256']}`")
    add("**Generated by:** `python3 tools/inventory_executables scan` (deterministic; source slices are re-hashed from the original image)")
    add("")
    add("---")
    add("")
    add("## 1. Verdict")
    add("")
    add(
        "The PHASE 03 carved ranges were matched to PHASE 04's transform manifest. "
        "PHASE 04 leaves all encoded regions blocked and produces no decoded output, so "
        "there is no validated instruction stream to disassemble. The stored payload "
        "bytes are **not** passed to a MIPS decoder: doing so would treat ciphertext or "
        "an unknown encoding as machine code. This is a data-availability blocker, not "
        "a negative claim that the firmware contains no code."
    )
    add("")
    add("| Inventory measure | Result |")
    add("|---|---:|")
    add(f"| PHASE 03 carved ranges verified against the image | {summary['carved_regions']} |")
    add(f"| PHASE 04 plaintext structure/data ranges | {summary['phase04_plaintext_regions']} |")
    add(f"| PHASE 04 encoded/blocked ranges | {summary['phase04_blocked_regions']} |")
    add(f"| Decoded ranges | {summary['phase04_decoded_regions']} |")
    add(f"| Payload-kind ranges (not proof of executable code) | {summary['payload_regions']} |")
    add(f"| Encoded payload candidates | {summary['encoded_payload_candidates']} |")
    add(f"| Candidate load windows (not mapped) | {summary['candidate_load_windows']} |")
    add(f"| Confirmed executable ranges / mapped memory blocks / instructions | {summary['confirmed_executable_ranges']} / {summary['mapped_memory_blocks']} / {summary['instructions_emitted']} |")
    add("")

    add("## 2. Processor model and project configuration")
    add("")
    add("| Setting | Value | Confidence / status |")
    add("|---|---|---|")
    add(f"| ISA candidate | {arch['isa_candidate']} | {arch['isa_confidence']} (PHASE 02; not instruction-verified) |")
    add(f"| Raw-binary language id | `{arch['language_id']}` | configured in `analysis/firmware-project.json` |")
    add(f"| Endianness | {arch['endianness']} | {arch['endianness_confidence']} |")
    add(f"| Instruction width/alignment candidate | {arch['instruction_width_bytes']} bytes | {arch['instruction_width_confidence']} |")
    add(f"| Entry point | {arch['entry_point'] or 'unresolved'} | {arch['entry_point_status']} |")
    add("| Ghidra project availability | not installed in the PHASE 00 tool inventory | no `.gpr` or processor run produced |")
    add("| Mapped memory blocks / permissions | none / not assigned | no decoded bytes; no range marked executable |")
    add("")
    add(
        "`analysis/firmware-project.json` is the equivalent declarative project: raw-binary loader, "
        "the selected MIPS little-endian language id, explicit candidate load windows, and a "
        "deny-by-default mapping policy. It intentionally has no default image base, entry point, "
        "or mapped blocks. The full firmware container is not a single flat MIPS program."
    )
    add("")
    add("The host's GNU `objdump -i` reports only i386/iamcu backends (no MIPS); `ghidra`, `rizin` and `radare2` were absent from the PHASE 00 tool inventory. Even with a disassembler installed, the current encoded input is not valid evidence for instruction analysis.")
    add("")

    add("## 3. Candidate runtime/load windows")
    add("")
    add("These descriptor-derived addresses are **probable load windows**, not proof of executable mappings. Each row remains unmapped and has no permissions assigned until its bytes are decoded and classified.")
    add("")
    add("| Region | File offset | Stored size | Candidate address | Candidate memory size | Source status |")
    add("|---|---:|---:|---:|---:|---|")
    for window in windows:
        add(
            f"| `{window['region']}` | `{window['file_offset']}` | `{window['file_length']}` | "
            f"`{window['load_address']}` | `{window['memory_size']}` | {window['source_status']} / unmapped |"
        )
    add("")
    add("Candidate windows are pairwise disjoint in the half-open address model; adjacency between the bulk-tail and pre-header windows is not overlap. Their descriptor LMA/unpacked-size interpretation remains probable per PHASE 02/03.")
    add("")

    add("## 4. File-offset inventory")
    add("")
    add("Every carved range below has a SHA-256 re-derived from the image. `possible-not-proven` means only that the PHASE 03 kind is `payload`; it does not call the bytes code.")
    add("")
    add("| Region | File range `[start,end)` | Kind | PHASE 04 | Code status | Load address |")
    add("|---|---:|---|---|---|---:|")
    for row in segments:
        add(
            f"| `{row['region']}` | `{row['file_offset']}`–`{row['file_end_exclusive']}` | "
            f"{row['container_kind']} | {row['phase04_verdict']} | {row['code_candidate']} | "
            f"{row['load_address'] or '—'} |"
        )
    add("")
    add("The machine-readable address map is [`executable-map.csv`](executable-map.csv); the JSON inventory records all blockers and hashes.")
    add("")

    add("## 5. What was not established")
    add("")
    add("With no decoded executable bytes, there is no supportable identification of vectors, entry points, interrupt/service tables, literal pools, jump tables, relocation data, function boundaries, code-vs-resource splits, branch targets, string cross-references, or call flow. No disassembly listing is fabricated; `disassembly/manifest.json` records zero instructions and the exact region blockers.")
    add("")
    add("The immediate requirement is the Phase 04 blocker: the cipher key/key derivation for the four ECB-like regions (AES is probable, not confirmed), plus a Sunplus packer/unpacker or matching sample to resolve the other encoded regions. Only after decoded bytes pass an independent validation oracle should the project map memory and enable code analysis.")
    add("")
    add("## 6. Reproduction and verification")
    add("")
    add("```sh")
    add("python3 tools/inventory_executables scan")
    add("python3 tools/inventory_executables verify")
    add("make phase05")
    add("```")
    add("")
    add("The scanner reads `bin/TroyHDPlatinum_v1_3_0.bin`, `segments/manifest.json`, `decoded/manifest.json` and `reports/platform-evidence.json`; it verifies their artifact identity, re-hashes each source slice, and writes a deterministic map, project specification, and empty disassembly manifest. It never writes to the firmware image.")
    add("")
    add("## 7. Exit-criterion status")
    add("")
    add("| PHASE 05 criterion | Result | Evidence / blocker |")
    add("|---|---|---|")
    add("| Find and classify candidate machine-code regions | **Blocked** | all nine encoded regions lack decoded bytes; payload kind alone is not code evidence |")
    add("| Use the architecture and memory-map evidence rather than guessing | **Partial** | MIPS:LE:32:default and seven candidate LMA windows captured with Phase 02 confidence; no instruction-level validation |")
    add("| Create a disassembly project with base addresses, permissions, endian and processor | **Partial** | declarative equivalent project written; blocks/permissions intentionally unassigned and no entry point exists |")
    add("| Cross-check instruction quality on independent anchors | **Blocked** | no instruction stream, branch targets or code/string xrefs available |")
    add("| Separate code from constants, resources and padding | **Partial** | known plaintext structures/data are excluded; encoded payload content remains unclassified |")
    add("| Preserve file-offset/address mappings | **PASS for candidate ranges** | `reports/executable-map.csv` includes source offsets, hashes and probable load windows |")
    add("")
    add("**Phase disposition:** the inventory and project scaffolding are reproducible; executable-code discovery and disassembly remain blocked, so PHASE 05 is not reported complete.")
    add("")
    return "\n".join(lines)


def json_text(payload: object) -> str:
    """Stable JSON text shared by the CLI and tests."""
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


def generated_products(inventory: Mapping[str, Any]) -> dict[str, bytes]:
    """Return all generated Phase 05 products as repository-relative bytes."""
    return {
        "reports/executable-map.json": json_text(inventory).encode("utf-8"),
        "reports/executable-map.csv": render_map_csv(inventory).encode("utf-8"),
        "reports/executable-inventory.md": render_inventory_markdown(inventory).encode("utf-8"),
        "analysis/firmware-project.json": json_text(project_manifest(inventory)).encode("utf-8"),
        "disassembly/manifest.json": json_text(disassembly_manifest(inventory)).encode("utf-8"),
    }
