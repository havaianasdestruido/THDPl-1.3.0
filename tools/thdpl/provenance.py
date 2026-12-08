"""Provenance records, hash files and the append-only analysis log.

Three machine-readable artifacts are produced here:

``reports/hashes.txt``
    Human- and machine-readable digest record, grouped per algorithm. Each block
    is directly consumable by the matching GNU coreutils checker.

``reports/provenance.json``
    Full record of the measured artifact, the evidence copy, the environment and
    the command that produced it.

``reports/analysis-log.jsonl``
    Append-only evidence ledger; one JSON object per operation, with input and
    output digests so any derived file can be traced back to the source image.
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Sequence

from . import __version__
from .artifact import StatRecord, display_path, environment_snapshot, git_snapshot

#: Order in which digest blocks appear in ``hashes.txt``.
HASH_BLOCK_ORDER = ("sha256", "md5", "sha1")

LOG_FILENAME = "analysis-log.jsonl"
HASHES_FILENAME = "hashes.txt"
PROVENANCE_FILENAME = "provenance.json"


def utc_now() -> str:
    return datetime.now(tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# --------------------------------------------------------------------------- #
# hashes.txt
# --------------------------------------------------------------------------- #


def render_hashes(
    records: Sequence[tuple[str, str, str]],
    header_lines: Iterable[str] = (),
) -> str:
    """Render digest records as ``hashes.txt``.

    Args:
        records: ``(algorithm, hexdigest, relative_path)`` tuples.
        header_lines: comment lines placed at the top of the file.

    The layout is deliberately compatible with ``sha256sum -c`` per block::

        # --- sha256 ---
        <64 hex>  <path>
    """
    lines = [f"# {line}" if line else "#" for line in header_lines]
    if lines:
        lines.append("#")
    for algorithm in HASH_BLOCK_ORDER:
        block = [record for record in records if record[0] == algorithm]
        if not block:
            continue
        lines.append(f"# --- {algorithm} ---")
        for _, digest, path in block:
            lines.append(f"{digest}  {path}")
        lines.append("#")
    while lines and lines[-1] == "#":
        lines.pop()
    return "\n".join(lines) + "\n"


def parse_hashes(text: str) -> list[tuple[str, str, str]]:
    """Parse ``hashes.txt`` back into ``(algorithm, digest, path)`` tuples.

    Raises:
        ValueError: if a digest line appears before any algorithm header, or if a
            hex digest has an impossible length for its algorithm.
    """
    expected_length = {"sha256": 64, "md5": 32, "sha1": 40}
    current: str | None = None
    parsed: list[tuple[str, str, str]] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("#"):
            marker = line.lstrip("#").strip()
            for algorithm in HASH_BLOCK_ORDER:
                if marker in (f"--- {algorithm} ---", algorithm):
                    current = algorithm
                    break
            continue
        parts = line.split()
        if len(parts) != 2:
            raise ValueError(f"unparsable hash line: {raw!r}")
        digest, path = parts
        if current is None:
            raise ValueError(f"digest line without algorithm header: {raw!r}")
        if len(digest) != expected_length[current]:
            raise ValueError(
                f"{current} digest has length {len(digest)}, expected {expected_length[current]}: {raw!r}"
            )
        parsed.append((current, digest.lower(), path))
    return parsed


# --------------------------------------------------------------------------- #
# provenance.json
# --------------------------------------------------------------------------- #


def build_provenance(
    *,
    command: str,
    tool_version: str,
    input_stat: StatRecord,
    input_digests: dict[str, str],
    expectations: dict[str, object],
    evidence_stat: StatRecord | None,
    evidence_digests: dict[str, str] | None,
    generated_by: str,
) -> dict[str, object]:
    """Assemble the full provenance record for the baseline snapshot."""
    return {
        "schema": "thdpl/provenance/v1",
        "generated_by": generated_by,
        "tool": {"name": "tools/baseline.py", "version": tool_version or __version__},
        "command": command,
        "timestamp_utc": utc_now(),
        "artifact": {
            "name": expectations.get("artifact", Path(input_stat.path).name),
            "source_path": display_path(input_stat.path),
            "stat": input_stat.as_dict(path=display_path(input_stat.path)),
            "digests": dict(input_digests),
            "expectations_match": not _has_problems(input_digests, input_stat, expectations),
        },
        "expected": {
            "size_bytes": expectations.get("size_bytes"),
            "sha256": expectations.get("sha256"),
            "md5": expectations.get("md5"),
            "sha1": expectations.get("sha1"),
            "recorded_by": expectations.get("recorded_by"),
        },
        "evidence_copy": (
            {
                "path": display_path(evidence_stat.path),
                "stat": evidence_stat.as_dict(path=display_path(evidence_stat.path)),
                "digests": dict(evidence_digests or {}),
            }
            if evidence_stat and evidence_digests
            else None
        ),
        "provenance_notes": expectations.get("provenance"),
        "environment": environment_snapshot(),
        "repository": git_snapshot(),
        "storage_policy": {
            "canonical_artifact": "bin/TroyHDPlatinum_v1_3_0.bin (tracked, never modified)",
            "evidence_copy": (
                "evidence/TroyHDPlatinum_v1_3_0.bin (mode 0444, regenerated from the "
                "canonical artifact, git-ignored to avoid a duplicate 13 MB blob)"
            ),
            "working_copies": "work/ (git-ignored, disposable)",
        },
    }


def _has_problems(
    digests_map: dict[str, str], stat: StatRecord, expectations: dict[str, object]
) -> bool:
    if stat.size != int(expectations.get("size_bytes", -1)):
        return True
    return any(
        str(digests_map.get(algorithm, "")).lower() != str(expectations.get(algorithm, "")).lower()
        for algorithm in ("sha256", "md5", "sha1")
    )


def write_json(path: Path, payload: object) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=False) + "\n", encoding="utf-8")
    return path


# --------------------------------------------------------------------------- #
# analysis-log.jsonl
# --------------------------------------------------------------------------- #


def _file_record(path: Path, digest: str, size: int) -> dict[str, object]:
    return {"path": str(path), "sha256": digest, "size": size}


def log_entry(
    *,
    phase: str,
    action: str,
    command: str,
    input_record: dict[str, object],
    outputs: Sequence[dict[str, object]],
    status: str = "ok",
    notes: str | None = None,
    tool_name: str = "tools/baseline.py",
    tool_version: str | None = None,
) -> dict[str, object]:
    entry: dict[str, object] = {
        "schema": "thdpl/analysis-log/v1",
        "timestamp_utc": utc_now(),
        "phase": phase,
        "action": action,
        "command": command,
        "tool": {"name": tool_name, "version": tool_version or __version__},
        "environment": {
            "python_version": environment_snapshot()["python_version"],
            "commit": git_snapshot()["commit"],
        },
        "input": input_record,
        "outputs": list(outputs),
        "status": status,
    }
    if notes:
        entry["notes"] = notes
    return entry


def append_log(path: Path, entry: dict[str, object]) -> bool:
    """Append ``entry`` unless an equivalent entry is already the last one.

    De-duplication keeps repeated idempotent runs (``make init`` twice) from
    spamming the ledger while still recording genuine re-runs with different
    inputs or outputs. Returns True when a line was written.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    fingerprint = json.dumps(
        {
            "action": entry.get("action"),
            "command": entry.get("command"),
            "input": entry.get("input"),
            "outputs": [
                {"path": output.get("path"), "sha256": output.get("sha256")}
                for output in entry.get("outputs", [])  # type: ignore[union-attr]
            ],
        },
        sort_keys=True,
    )
    if path.is_file():
        last_line = ""
        with open(path, "r", encoding="utf-8") as handle:
            for line in handle:
                if line.strip():
                    last_line = line
        if last_line:
            try:
                previous = json.loads(last_line)
            except json.JSONDecodeError:
                previous = None
            if previous is not None:
                previous_fingerprint = json.dumps(
                    {
                        "action": previous.get("action"),
                        "command": previous.get("command"),
                        "input": previous.get("input"),
                        "outputs": [
                            {"path": output.get("path"), "sha256": output.get("sha256")}
                            for output in previous.get("outputs", [])
                        ],
                    },
                    sort_keys=True,
                )
                if previous_fingerprint == fingerprint:
                    return False
    with open(path, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(entry, sort_keys=False) + "\n")
        handle.flush()
        os.fsync(handle.fileno())
    return True


def file_record(path: Path, digest: str, size: int) -> dict[str, object]:
    """Public alias used by the CLI to build output records."""
    return _file_record(path, digest, size)
