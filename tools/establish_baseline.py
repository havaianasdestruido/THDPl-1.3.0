#!/usr/bin/env python3
"""Establish and verify the Phase 00 firmware evidence baseline.

The input image is always treated as read-only.  A byte-for-byte evidence copy
is stored under evidence/original/ with write permissions removed, while a
separate disposable copy is stored under evidence/working/.

Only the Python standard library is required.  Optional external analysis
tools are inventoried when available; their absence does not prevent the
baseline from being established.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable


DEFAULT_INPUT = Path("bin/TroyHDPlatinum_v1_3_0.bin")
EXPECTED_SIZE = 13_352_976
EXPECTED_SHA256 = "802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258"
EXPECTED_MD5 = "7f07fdeb2a83dbd7aeef00f8c96f6b6e"
PUBLIC_LISTING_URL = "https://vitordasani.com/atualizacoes/duosat/duosat-troy-hd-platinum"
SCHEMA_VERSION = 1

EVIDENCE_COPY = Path("evidence/original/TroyHDPlatinum_v1_3_0.bin")
WORKING_COPY = Path("evidence/working/TroyHDPlatinum_v1_3_0.bin")
BASELINE_JSON = Path("reports/baseline.json")
BASELINE_MD = Path("reports/baseline.md")
HASHES_TXT = Path("reports/hashes.txt")
ANALYSIS_LOG = Path("reports/analysis-log.md")

CASE_DIRECTORIES = (
    Path("evidence/original"),
    Path("evidence/working"),
    Path("reports"),
    Path("segments/raw"),
    Path("decoded"),
    Path("analysis"),
    Path("disassembly"),
    Path("decompilation/auto"),
    Path("decompilation/reviewed"),
    Path("resources"),
    Path("reconstruction/src"),
    Path("reconstruction/include"),
    Path("reconstruction/resources"),
    Path("tests"),
    Path("tools"),
)


class BaselineError(RuntimeError):
    """Raised when evidence cannot be established or verified safely."""


@dataclass(frozen=True)
class FileIdentity:
    """Hash and filesystem metadata for one file."""

    path: str
    size: int
    sha256: str
    md5: str
    mode: str
    mtime_utc: str
    mtime_epoch_ns: int


def _root_path(root: Path | str) -> Path:
    return Path(root).expanduser().resolve()


def _display_path(path: Path, root: Path) -> str:
    resolved = path.resolve()
    try:
        return resolved.relative_to(root).as_posix()
    except ValueError:
        return resolved.as_posix()


def _path_from_root(path: Path | str, root: Path) -> Path:
    """Make a path absolute without following a final symbolic link."""

    candidate = Path(path).expanduser()
    if not candidate.is_absolute():
        candidate = root / candidate
    return candidate


def _resolve_under_root(path: Path | str, root: Path) -> Path:
    return _path_from_root(path, root).resolve()


def hash_file(path: Path | str, algorithm: str = "sha256") -> str:
    """Return a file digest without loading the whole image into memory."""

    normalized = algorithm.lower().replace("-", "")
    if normalized not in {"sha256", "md5"}:
        raise ValueError(f"unsupported hash algorithm: {algorithm}")
    digest = hashlib.new(normalized, usedforsecurity=False)
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _format_mtime(timestamp_ns: int) -> str:
    seconds, nanoseconds = divmod(timestamp_ns, 1_000_000_000)
    instant = datetime.fromtimestamp(seconds, tz=timezone.utc)
    return instant.strftime("%Y-%m-%dT%H:%M:%S") + f".{nanoseconds:09d}Z"


def identify_file(path: Path, root: Path) -> FileIdentity:
    """Collect hashes and metadata for a regular file."""

    if not path.is_file():
        raise BaselineError(f"required file is missing or is not a regular file: {path}")
    metadata = path.stat()
    return FileIdentity(
        path=_display_path(path, root),
        size=metadata.st_size,
        sha256=hash_file(path, "sha256"),
        md5=hash_file(path, "md5"),
        mode=f"{stat.S_IMODE(metadata.st_mode):04o}",
        mtime_utc=_format_mtime(metadata.st_mtime_ns),
        mtime_epoch_ns=metadata.st_mtime_ns,
    )


def _run_version_command(argv: list[str]) -> dict[str, Any]:
    name = Path(argv[0]).name
    executable = shutil.which(argv[0])
    if executable is None:
        return {
            "name": name,
            "available": False,
            "path": None,
            "version_command": shlex.join(argv),
            "version": None,
            "note": "not installed or not on PATH",
        }

    result: dict[str, Any] = {
        "name": name,
        "available": True,
        "path": executable,
        "version_command": shlex.join(argv),
        "version": None,
        "note": None,
    }
    if argv[0] == "analyzeHeadless":
        result["version_command"] = "analyzeHeadless (PATH lookup only)"
        result["note"] = "Ghidra has no portable standalone --version query; path presence is recorded."
        return result
    try:
        completed = subprocess.run(
            argv,
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            errors="replace",
            timeout=10,
        )
        lines = [line.strip() for line in completed.stdout.splitlines() if line.strip()]
        result["version"] = lines[0][:500] if lines else None
        result["exit_code"] = completed.returncode
        if completed.returncode != 0:
            result["note"] = "version command returned a non-zero exit status"
    except (OSError, subprocess.TimeoutExpired) as error:
        result["note"] = f"version query failed: {error}"
    return result


def collect_tool_inventory() -> list[dict[str, Any]]:
    """Record portable version queries for tools relevant to later phases."""

    specifications: list[tuple[list[str], str | None]] = [
        ([sys.executable, "--version"], None),
        (["git", "--version"], None),
        (["file", "--version"], None),
        (["strings", "--version"], None),
        (["sha256sum", "--version"], None),
        (["md5sum", "--version"], None),
        (["binwalk", "--version"], None),
        (["rizin", "-v"], None),
        (["rz-bin", "-v"], None),
        (["analyzeHeadless"], "Ghidra has no portable standalone --version query; path presence is recorded."),
    ]
    inventory = []
    for argv, note in specifications:
        entry = _run_version_command(argv)
        if note and entry["available"]:
            entry["version"] = None
            entry["note"] = note
        inventory.append(entry)
    return inventory


def _git_value(root: Path, arguments: list[str]) -> str | None:
    try:
        completed = subprocess.run(
            ["git", *arguments],
            cwd=root,
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            errors="replace",
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if completed.returncode != 0:
        return None
    value = completed.stdout.strip()
    return value or None


def collect_git_metadata(root: Path, input_path: Path) -> dict[str, Any]:
    relative_input = _display_path(input_path, root)
    return {
        "commit": _git_value(root, ["rev-parse", "HEAD"]),
        "branch": _git_value(root, ["branch", "--show-current"]),
        "input_blob": _git_value(root, ["rev-parse", f"HEAD:{relative_input}"]),
        "remote_url": _git_value(root, ["remote", "get-url", "origin"]),
    }


def _atomic_copy(source: Path, destination: Path, mode: int) -> None:
    """Copy source to destination atomically, preserving timestamps."""

    destination.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{destination.name}.", suffix=".tmp", dir=destination.parent
    )
    os.close(descriptor)
    temporary = Path(temporary_name)
    try:
        shutil.copy2(source, temporary)
        temporary.chmod(mode)
        with temporary.open("rb") as stream:
            os.fsync(stream.fileno())
        os.replace(temporary, destination)
    finally:
        if temporary.exists():
            temporary.unlink()


def prepare_copy(
    source: Path,
    destination: Path,
    root: Path,
    expected_sha256: str,
    mode: int,
    immutable: bool,
) -> FileIdentity:
    """Create or validate a copy while refusing to overwrite bad evidence."""

    if destination.is_symlink():
        raise BaselineError(f"copy destination must not be a symbolic link: {destination}")
    if destination.exists():
        if not destination.is_file():
            raise BaselineError(f"copy destination is not a regular file: {destination}")
        if os.path.samefile(source, destination):
            raise BaselineError("input and copy destination must be different files")
        if immutable:
            existing_hash = hash_file(destination, "sha256")
            if existing_hash != expected_sha256:
                raise BaselineError(
                    f"existing evidence copy failed integrity check: {destination} "
                    f"(expected {expected_sha256}, found {existing_hash}); it was not overwritten"
                )
            if stat.S_IMODE(destination.stat().st_mode) != mode:
                destination.chmod(mode)
            return identify_file(destination, root)

    _atomic_copy(source, destination, mode)
    copied_hash = hash_file(destination, "sha256")
    if copied_hash != expected_sha256:
        destination.unlink(missing_ok=True)
        raise BaselineError(
            f"copy failed integrity check: {destination} "
            f"(expected {expected_sha256}, found {copied_hash})"
        )
    return identify_file(destination, root)


def _write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.tmp")
    with temporary.open("w", encoding="utf-8", newline="\n") as stream:
        stream.write(content)
    os.replace(temporary, path)


def _tool_table(tools: Iterable[dict[str, Any]]) -> str:
    lines = [
        "| Tool | Available | Path | Version / status |",
        "|---|---:|---|---|",
    ]
    for tool in tools:
        availability = "yes" if tool["available"] else "no"
        path = tool["path"] or "—"
        detail = tool["version"] or tool["note"] or "version not reported"
        detail = detail.replace("|", "\\|")
        path = str(path).replace("|", "\\|")
        lines.append(f"| `{tool['name']}` | {availability} | `{path}` | {detail} |")
    return "\n".join(lines)


def _identity_row(identity: FileIdentity) -> str:
    return (
        f"| `{identity.path}` | {identity.size} | `{identity.sha256}` | "
        f"`{identity.md5}` | `{identity.mode}` | `{identity.mtime_utc}` |"
    )


def _reproduction_command(root: Path, input_argument: str) -> str:
    script_root = _root_path(Path(__file__).parent.parent)
    script = _display_path(Path(__file__), root)
    parts = ["python3", script]
    if root != script_root:
        parts.extend(["--root", str(root)])
    if input_argument != DEFAULT_INPUT.as_posix():
        parts.extend(["--input", input_argument])
    return shlex.join(parts)


def _output_hashes(root: Path, paths: Iterable[Path]) -> dict[str, str]:
    return {
        _display_path(path, root): hash_file(path, "sha256")
        for path in paths
        if path.exists()
    }


def establish_baseline(
    root: Path | str,
    input_path: Path | str = DEFAULT_INPUT,
    *,
    expected_size: int = EXPECTED_SIZE,
    expected_sha256: str = EXPECTED_SHA256,
    expected_md5: str = EXPECTED_MD5,
    collect_tools: bool = True,
) -> dict[str, Any]:
    """Create the Phase 00 evidence baseline and its reports."""

    root = _root_path(root)
    source = _resolve_under_root(input_path, root)
    evidence = root / EVIDENCE_COPY
    working = root / WORKING_COPY

    if not source.exists():
        raise BaselineError(f"input image not found: {_display_path(source, root)}")
    if not source.is_file():
        raise BaselineError(f"input image is not a regular file: {_display_path(source, root)}")
    if source in {evidence.resolve(), working.resolve()}:
        raise BaselineError("input image must not be the evidence or working copy")

    source_before = identify_file(source, root)
    if source_before.size != expected_size:
        raise BaselineError(
            f"input size mismatch: expected {expected_size} bytes, found {source_before.size}"
        )
    if source_before.sha256 != expected_sha256:
        raise BaselineError(
            "input SHA-256 mismatch: "
            f"expected {expected_sha256}, found {source_before.sha256}"
        )
    if source_before.md5 != expected_md5:
        raise BaselineError(
            f"input MD5 mismatch: expected {expected_md5}, found {source_before.md5}"
        )

    for directory in CASE_DIRECTORIES:
        (root / directory).mkdir(parents=True, exist_ok=True)

    evidence_identity = prepare_copy(
        source, evidence, root, expected_sha256, 0o444, immutable=True
    )
    working_identity = prepare_copy(
        source, working, root, expected_sha256, 0o644, immutable=False
    )

    source_after = identify_file(source, root)
    if source_after != source_before:
        raise BaselineError("input image changed while the baseline was being established")

    tools = collect_tool_inventory() if collect_tools else []
    git_metadata = collect_git_metadata(root, source)
    generated_at = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    input_argument = _display_path(source, root)
    reproduction_command = _reproduction_command(root, input_argument)
    script_identity = identify_file(Path(__file__), root)

    baseline: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "phase": "00",
        "status": "pass",
        "generated_at_utc": generated_at,
        "input_sha256": expected_sha256,
        "reproduction_command": reproduction_command,
        "script": {
            "path": script_identity.path,
            "sha256": script_identity.sha256,
        },
        "expected": {
            "size": expected_size,
            "sha256": expected_sha256,
            "md5": expected_md5,
        },
        "input": source_before.__dict__,
        "evidence_copy": evidence_identity.__dict__,
        "working_copy": working_identity.__dict__,
        "input_unchanged": True,
        "provenance": {
            "source": "Supplied by the user in the repository; exact external download URL was not provided.",
            "repository_path": source_before.path,
            "public_listing_url": PUBLIC_LISTING_URL,
            "public_listing_note": "Context from PLAN.md only; not proof of the artifact's internal format.",
            "download_url": None,
        },
        "git": git_metadata,
        "environment": {
            "python_version": platform.python_version(),
            "platform": platform.platform(),
        },
        "tools": tools,
        "commands": {
            "baseline": reproduction_command,
            "hash_equivalents": [
                f"sha256sum {shlex.quote(source_before.path)}",
                f"md5sum {shlex.quote(source_before.path)}",
            ],
            "verify": "python3 tools/establish_baseline.py --verify",
            "tests": "python3 -m unittest discover -s tests -v",
        },
        "notes": [
            "The repository input is treated as read-only evidence and was not modified.",
            "The evidence copy is byte-identical and has mode 0444.",
            "The working copy is byte-identical, disposable, and has mode 0644.",
            "No firmware format, architecture, decryption, or decompilation claim is made in Phase 00.",
            "Binary evidence/working copies are generated locally and ignored by Git to avoid duplicating the 13 MB input.",
        ],
    }

    hashes_content = "\n".join(
        [
            "# THDPl-1.3.0 Phase 00 baseline hashes",
            f"# Generated at: {generated_at}",
            f"# Generated by: {reproduction_command}",
            f"# Input SHA-256: {expected_sha256}",
            "# Format: <digest>  <repository-relative path>",
            "",
            "## SHA-256",
            f"{source_before.sha256}  {source_before.path}",
            f"{evidence_identity.sha256}  {evidence_identity.path}",
            f"{working_identity.sha256}  {working_identity.path}",
            "",
            "## MD5",
            f"{source_before.md5}  {source_before.path}",
            f"{evidence_identity.md5}  {evidence_identity.path}",
            f"{working_identity.md5}  {working_identity.path}",
            "",
        ]
    )
    _write_text(root / HASHES_TXT, hashes_content)

    tool_table = _tool_table(tools) if tools else "Tool inventory collection was disabled for this run."
    baseline_markdown = f"""# Phase 00 baseline report

**Status:** PASS

**Generated (UTC):** {generated_at}

**Input SHA-256:** `{expected_sha256}`

## Scope

This report preserves and identifies the supplied firmware image. It does not classify the container, identify a CPU, decode payloads, or claim source recovery. Those questions belong to later phases.

## Artifact identity

| Property | Expected | Observed | Result |
|---|---|---|---|
| Size (bytes) | {expected_size} | {source_before.size} | PASS |
| SHA-256 | `{expected_sha256}` | `{source_before.sha256}` | PASS |
| MD5 | `{expected_md5}` | `{source_before.md5}` | PASS |

The input was hashed before and after copying and was not modified.

## Filesystem and provenance

| Field | Value |
|---|---|
| Repository input | `{source_before.path}` |
| Source mode | `{source_before.mode}` |
| Source modification time (UTC, nanosecond precision) | `{source_before.mtime_utc}` |
| Source modification time (epoch nanoseconds) | {source_before.mtime_epoch_ns} |
| Git commit at baseline creation | `{git_metadata['commit'] or 'unavailable'}` |
| Git branch at baseline creation | `{git_metadata['branch'] or 'unavailable'}` |
| Git blob for input | `{git_metadata['input_blob'] or 'unavailable'}` |
| Git remote | `{git_metadata['remote_url'] or 'unavailable'}` |
| External download URL | Not provided |
| Public listing context | {PUBLIC_LISTING_URL} |

The public listing is recorded only as provenance context from `PLAN.md`; it is not evidence for the image's internal format.

## Evidence handling

| Path | Bytes | SHA-256 | MD5 | Mode | Modification time (UTC) |
|---|---:|---|---|---|---|
{_identity_row(source_before)}
{_identity_row(evidence_identity)}
{_identity_row(working_identity)}

- `evidence/original/` is the read-only evidence copy (mode `0444`).
- `evidence/working/` is a separate writable copy (mode `0644`) for later transformations.
- Existing evidence is verified and never overwritten when its hash differs.
- The binary copies are generated locally and ignored by Git; the canonical input remains `bin/TroyHDPlatinum_v1_3_0.bin`.

## Reproduction

From the repository root:

```sh
{reproduction_command}
python3 tools/establish_baseline.py --verify
python3 -m unittest discover -s tests -v
```

The baseline script uses only the Python standard library. Hash-only equivalents for the input are:

```sh
sha256sum {shlex.quote(source_before.path)}
md5sum {shlex.quote(source_before.path)}
```

## Tool inventory

{tool_table}

Tools marked unavailable were not used. No `file`, `strings`, signature-scanner, binwalk, Rizin, or Ghidra analysis was performed during Phase 00; their versions/paths are inventoried for later reproducible phases.

## Operation log

| Operation | Implementation | Result |
|---|---|---|
| Hash and stat input | `tools/establish_baseline.py` (`identify_file`) | PASS |
| Verify expected size/SHA-256/MD5 | `tools/establish_baseline.py` (`establish_baseline`) | PASS |
| Create/validate read-only evidence copy | `prepare_copy(..., immutable=True)` | PASS |
| Create separate working copy | `prepare_copy(..., immutable=False)` | PASS |
| Re-hash input after copying | `tools/establish_baseline.py` (`identify_file`) | PASS |
| Write reports and hashes | `tools/establish_baseline.py` (`_write_text`) | PASS |

The machine-readable record is `reports/baseline.json`; the command-oriented record is `reports/analysis-log.md`.

## Limitations

- The exact external download URL was not supplied.
- The source modification time is the timestamp exposed by this environment, not a verified vendor release timestamp.
- MD5 is recorded for compatibility with the plan, not as a security guarantee.
- Phase 00 makes no claim about firmware contents beyond the confirmed identity and preservation of the supplied bytes.
"""
    _write_text(root / BASELINE_MD, baseline_markdown)

    analysis_log = f"""# Phase 00 reproducible analysis log

**Generated (UTC):** {generated_at}

**Input:** `{source_before.path}`

**Input SHA-256:** `{expected_sha256}`

**Input size:** {source_before.size} bytes

## Command

Run from the repository root:

```sh
{reproduction_command}
```

This single command performed the operations below using `{script_identity.path}` (SHA-256 `{script_identity.sha256}`).

## Operations

1. Stat and hash the input with Python `hashlib` (`SHA-256`, then `MD5`).
2. Compare size, SHA-256, and MD5 with the Phase 00 expected values; stop on mismatch.
3. Create `evidence/original/TroyHDPlatinum_v1_3_0.bin` as an atomic byte-for-byte copy and set mode `0444`.
4. Create `evidence/working/TroyHDPlatinum_v1_3_0.bin` as a separate atomic byte-for-byte copy and set mode `0644`.
5. Hash both copies and re-hash the input to prove preservation.
6. Record filesystem metadata, Git metadata, Python/platform details, and optional tool versions.
7. Write `reports/hashes.txt`, `reports/baseline.md`, `reports/analysis-log.md`, and `reports/baseline.json`.

Equivalent external hash commands:

```sh
sha256sum {shlex.quote(source_before.path)}
md5sum {shlex.quote(source_before.path)}
```

Independent metadata and Git cross-check commands:

```sh
stat --printf='path=%n\\nsize=%s\\nmode=%a\\nmtime=%y\\n' {shlex.quote(source_before.path)}
git ls-files -s -- {shlex.quote(source_before.path)}
```

Exact version-query commands and exit statuses are recorded in `reports/baseline.json`.

## Verification

```sh
python3 tools/establish_baseline.py --verify
python3 -m unittest discover -s tests -v
```

`--verify` is non-mutating: it checks the baseline script hash, source, evidence copy, working copy, report hashes, expected values, and evidence read-only mode against `reports/baseline.json`.

## Environment

- Python: `{platform.python_version()}`
- Platform: `{platform.platform()}`

## Tool inventory

{tool_table}

## Result

PASS — source size {source_before.size}, SHA-256 `{source_before.sha256}`, MD5 `{source_before.md5}`. Evidence and working copies have the same SHA-256. No analysis beyond evidence preservation was performed.
"""
    _write_text(root / ANALYSIS_LOG, analysis_log)

    report_paths = (root / BASELINE_MD, root / HASHES_TXT, root / ANALYSIS_LOG)
    baseline["outputs"] = {
        "reports": _output_hashes(root, report_paths),
        "evidence_copy": evidence_identity.path,
        "working_copy": working_identity.path,
    }
    _write_text(
        root / BASELINE_JSON,
        json.dumps(baseline, indent=2, sort_keys=True) + "\n",
    )
    return baseline


def verify_baseline(root: Path | str) -> dict[str, Any]:
    """Verify a previously generated baseline without modifying any file."""

    root = _root_path(root)
    record_path = root / BASELINE_JSON
    if not record_path.is_file():
        raise BaselineError(f"baseline record not found: {_display_path(record_path, root)}")
    try:
        record = json.loads(record_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise BaselineError(f"cannot read baseline record: {error}") from error

    if not isinstance(record, dict):
        raise BaselineError("baseline record must be a JSON object")
    if record.get("schema_version") != SCHEMA_VERSION:
        raise BaselineError(f"unsupported baseline schema version: {record.get('schema_version')}")
    if record.get("status") != "pass":
        raise BaselineError("baseline record does not have pass status")
    for section in ("script", "expected", "input", "evidence_copy", "working_copy", "outputs"):
        if not isinstance(record.get(section), dict):
            raise BaselineError(f"baseline record has an invalid {section!r} section")
    for section in ("input", "evidence_copy", "working_copy"):
        if not isinstance(record[section].get("path"), str):
            raise BaselineError(f"baseline record has an invalid {section!r} path")
    if not isinstance(record["script"].get("path"), str):
        raise BaselineError("baseline record has an invalid script path")
    if not isinstance(record["outputs"].get("reports", {}), dict):
        raise BaselineError("baseline record has an invalid reports section")

    script_record = record["script"]
    script_path = _path_from_root(script_record.get("path", ""), root)
    if not script_path.is_file():
        raise BaselineError(f"baseline script is missing: {script_record.get('path')}")
    if hash_file(script_path, "sha256") != script_record.get("sha256"):
        raise BaselineError("baseline script hash mismatch; regenerate the baseline")

    expected = record.get("expected", {})
    source_path = _path_from_root(record["input"]["path"], root)
    evidence_path = _path_from_root(record["evidence_copy"]["path"], root)
    working_path = _path_from_root(record["working_copy"]["path"], root)

    for label, path in (
        ("input", source_path),
        ("evidence copy", evidence_path),
        ("working copy", working_path),
    ):
        if label != "input" and path.is_symlink():
            raise BaselineError(
                f"{label} must not be a symbolic link: {_display_path(path, root)}"
            )
        if not path.is_file():
            raise BaselineError(f"{label} is missing: {_display_path(path, root)}")
        actual_size = path.stat().st_size
        actual_sha256 = hash_file(path, "sha256")
        actual_md5 = hash_file(path, "md5")
        if actual_size != expected.get("size"):
            raise BaselineError(f"{label} size mismatch: {actual_size}")
        if actual_sha256 != expected.get("sha256"):
            raise BaselineError(f"{label} SHA-256 mismatch: {actual_sha256}")
        if actual_md5 != expected.get("md5"):
            raise BaselineError(f"{label} MD5 mismatch: {actual_md5}")

    evidence_mode = stat.S_IMODE(evidence_path.stat().st_mode)
    if evidence_mode & 0o222:
        raise BaselineError(
            f"evidence copy is writable (mode {evidence_mode:04o}); expected no write bits"
        )

    for relative_path, expected_hash in record.get("outputs", {}).get("reports", {}).items():
        path = _path_from_root(relative_path, root)
        if not path.is_file():
            raise BaselineError(f"report is missing: {relative_path}")
        actual_hash = hash_file(path, "sha256")
        if actual_hash != expected_hash:
            raise BaselineError(f"report hash mismatch: {relative_path}")

    return {
        "status": "pass",
        "input_sha256": expected.get("sha256"),
        "size": expected.get("size"),
        "evidence_mode": f"{evidence_mode:04o}",
        "verified_reports": len(record.get("outputs", {}).get("reports", {})),
    }


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="repository root (default: parent of tools/)",
    )
    parser.add_argument(
        "--input",
        default=DEFAULT_INPUT.as_posix(),
        help=f"input image relative to --root (default: {DEFAULT_INPUT.as_posix()})",
    )
    parser.add_argument(
        "--verify",
        action="store_true",
        help="verify reports/baseline.json without creating or changing files",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    arguments = _parser().parse_args(argv)
    try:
        if arguments.verify:
            result = verify_baseline(arguments.root)
            print(
                "Baseline verification PASS: "
                f"{result['size']} bytes, SHA-256 {result['input_sha256']}, "
                f"evidence mode {result['evidence_mode']}, "
                f"{result['verified_reports']} reports verified."
            )
        else:
            result = establish_baseline(arguments.root, arguments.input)
            print(
                "Baseline established: "
                f"{result['input']['size']} bytes, SHA-256 {result['input_sha256']}."
            )
            print(f"Reports: {BASELINE_MD.as_posix()}, {HASHES_TXT.as_posix()}, {ANALYSIS_LOG.as_posix()}")
    except BaselineError as error:
        print(f"Baseline error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
