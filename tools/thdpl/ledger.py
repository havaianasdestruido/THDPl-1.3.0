"""Append-only evidence ledger.

Every analysis step in this case writes one JSON object per line to
``reports/analysis-log.jsonl``. Each record ties an observation to:

* the exact input file(s) and their SHA-256 at the time of the operation,
* the tool that produced it and the command line that reproduces it,
* any outputs it generated, with their hashes,
* the observation itself, the hypothesis it supports (if any) and a
  confidence rating from ``PLAN.md``'s vocabulary.

Append-only and monotonic ``seq`` numbering make the log tamper-evident in the
same weak sense as a hash chain: the verifier can detect an edit to any input
or output that still exists on disk, and any gap in the sequence.
"""

from __future__ import annotations

import json
import os
import shlex
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Iterable, Mapping

from .clock import utc_now_iso
from .evidence import md5_file, sha256_file

#: Confidence vocabulary used throughout the case.
CONFIDENCE_LEVELS = ("confirmed", "probable", "unresolved")

DEFAULT_LEDGER = Path("reports") / "analysis-log.jsonl"


def file_record(path: os.PathLike[str] | str, base: Path | None = None) -> dict[str, Any]:
    """Describe a file by relative path, size and both hashes."""
    p = Path(path)
    record: dict[str, Any] = {
        "path": _relative(p, base),
        "size": p.stat().st_size,
        "sha256": sha256_file(p),
        "md5": md5_file(p),
    }
    return record


def _relative(path: Path, base: Path | None) -> str:
    if base is None:
        return path.as_posix()
    try:
        return path.resolve().relative_to(base.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


@dataclass
class LedgerEntry:
    """One recorded step."""

    seq: int
    timestamp_utc: str
    phase: str
    tool: str
    command: str
    reproduce: str
    observation: str
    confidence: str = "confirmed"
    hypothesis: str | None = None
    inputs: list[dict[str, Any]] = field(default_factory=list)
    outputs: list[dict[str, Any]] = field(default_factory=list)
    notes: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.confidence not in CONFIDENCE_LEVELS:
            raise ValueError(
                f"confidence must be one of {CONFIDENCE_LEVELS}, got {self.confidence!r}"
            )

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


class Ledger:
    """Writer/reader for the JSONL analysis log."""

    def __init__(self, path: os.PathLike[str] | str = DEFAULT_LEDGER, base: Path | None = None):
        self.path = Path(path)
        self.base = base if base is not None else Path.cwd()

    # -- reading ---------------------------------------------------------
    def entries(self) -> list[LedgerEntry]:
        if not self.path.is_file():
            return []
        result: list[LedgerEntry] = []
        with self.path.open("r", encoding="utf-8") as handle:
            for lineno, line in enumerate(handle, 1):
                text = line.strip()
                if not text:
                    continue
                try:
                    raw = json.loads(text)
                except json.JSONDecodeError as exc:
                    raise ValueError(f"{self.path}:{lineno}: invalid JSON ({exc})") from exc
                result.append(LedgerEntry(**raw))
        return result

    def next_seq(self) -> int:
        entries = self.entries()
        return (entries[-1].seq + 1) if entries else 0

    # -- writing ---------------------------------------------------------
    def append(
        self,
        *,
        phase: str,
        tool: str,
        observation: str,
        confidence: str = "confirmed",
        hypothesis: str | None = None,
        inputs: Iterable[os.PathLike[str] | str] = (),
        outputs: Iterable[os.PathLike[str] | str] = (),
        notes: Mapping[str, Any] | None = None,
        command: str | None = None,
        reproduce: str | None = None,
    ) -> LedgerEntry:
        entry = LedgerEntry(
            seq=self.next_seq(),
            timestamp_utc=utc_now_iso(),
            phase=phase,
            tool=tool,
            command=command if command is not None else " ".join(shlex.quote(a) for a in sys.argv),
            reproduce=reproduce or f"python3 tools/{tool}.py",
            observation=observation,
            confidence=confidence,
            hypothesis=hypothesis,
            inputs=[file_record(p, self.base) for p in inputs],
            outputs=[file_record(p, self.base) for p in outputs],
            notes=dict(notes or {}),
        )
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry.as_dict(), sort_keys=True) + "\n")
        return entry


def verify_ledger(
    ledger: Ledger,
    strict_outputs: bool = False,
    ignored_paths: Iterable[str] = (),
) -> dict[str, Any]:
    """Check sequence continuity and that recorded inputs still hash the same.

    By default only *inputs* are treated as immutable evidence: report files
    listed as outputs are expected to be regenerated (and are re-verified by
    ``reports/manifest.json`` instead). ``strict_outputs=True`` hashes everything.
    """
    ignored = {Path(p).as_posix() for p in ignored_paths}
    entries = ledger.entries()
    problems: list[str] = []
    checked_inputs = 0
    checked_outputs = 0
    missing: list[str] = []

    for index, entry in enumerate(entries):
        if entry.seq != index:
            problems.append(f"seq gap at index {index}: found {entry.seq}")

    for entry in entries:
        for kind, records, enabled in (
            ("input", entry.inputs, True),
            ("output", entry.outputs, strict_outputs),
        ):
            if not enabled:
                continue
            for record in records:
                rel = record["path"]
                if rel in ignored:
                    continue
                path = Path(rel)
                if not path.is_absolute():
                    path = ledger.base / rel
                if not path.is_file():
                    missing.append(rel)
                    problems.append(f"seq {entry.seq}: missing {kind} {rel}")
                    continue
                actual = sha256_file(path)
                if actual != record["sha256"]:
                    problems.append(
                        f"seq {entry.seq}: {kind} {rel} hash drift "
                        f"(recorded {record['sha256'][:16]}…, actual {actual[:16]}…)"
                    )
                if kind == "input":
                    checked_inputs += 1
                else:
                    checked_outputs += 1

    return {
        "ok": not problems,
        "entries": len(entries),
        "checked_inputs": checked_inputs,
        "checked_outputs": checked_outputs,
        "missing": missing,
        "problems": problems,
        "strict_outputs": strict_outputs,
    }
