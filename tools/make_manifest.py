#!/usr/bin/env python3
"""PHASE 00 — traceability manifest and reproducible analysis log.

Closes the PHASE 00 loop required by ``PLAN.md``:

* "Every generated file can be traced to the input hash and a documented
  command/script."

It hashes every generated artifact in the case (reports, tools, tests, sealed
evidence metadata) together with the evidence hash, the tool versions and the
ledger summary, and writes:

* ``reports/manifest.json`` — machine-readable, suitable for CI diffing;
* ``reports/manifest.md``   — human-readable table;
* ``reports/analysis-log.md`` — the JSONL ledger rendered as a readable log.

The vendor artifact's own hash is included as the root of trust. The 12.7 MiB
binary itself is not copied into the manifest.

Usage
-----
    python3 tools/make_manifest.py
    python3 tools/make_manifest.py --check    # non-zero if manifest is stale
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from thdpl.clock import utc_now_iso
from thdpl.evidence import ARTIFACT_NAME, EvidenceError, describe_image, resolve_image
from thdpl.ledger import DEFAULT_LEDGER, Ledger, verify_ledger

MANIFEST_JSON = Path("reports") / "manifest.json"
MANIFEST_MD = Path("reports") / "manifest.md"
ANALYSIS_LOG_MD = Path("reports") / "analysis-log.md"

#: Directories whose *files* are listed in the manifest.
SCAN_DIRECTORIES = ("reports", "tools", "tests", "evidence")
#: Suffixes that are large opaque binaries and must be handled via hashes only.
SKIP_SUFFIXES = (".bin", ".pyc")
SKIP_NAMES = {"manifest.json", "manifest.md", "analysis-log.md"}
SKIP_DIR_NAMES = {"__pycache__", ".pytest_cache", ".mypy_cache"}


def collect_files(root: Path) -> list[Path]:
    files: list[Path] = []
    for relative in SCAN_DIRECTORIES:
        base = root / relative
        if not base.is_dir():
            continue
        for path in sorted(base.rglob("*")):
            if not path.is_file():
                continue
            if path.suffix in SKIP_SUFFIXES or path.name in SKIP_NAMES:
                continue
            if any(part in SKIP_DIR_NAMES for part in path.parts):
                continue
            files.append(path)
    return files


def _rel(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def build_manifest(root: Path) -> dict:
    from thdpl.evidence import md5_file, sha256_file

    image = resolve_image(root=root)
    info = describe_image(image)

    tool_versions = {}
    import verify_image

    tool_versions = verify_image.tool_versions()

    files = []
    for path in collect_files(root):
        files.append(
            {
                "path": _rel(path, root),
                "size": path.stat().st_size,
                "sha256": sha256_file(path),
                "md5": md5_file(path),
            }
        )

    ledger_path = root / DEFAULT_LEDGER
    ledger = Ledger(ledger_path, base=root)
    try:
        ledger_report = verify_ledger(ledger)
    except ValueError as exc:  # pragma: no cover - malformed ledger
        ledger_report = {"ok": False, "problems": [str(exc)], "entries": 0}

    manifest = {
        "generated_utc": utc_now_iso(),
        "phase": "00",
        "artifact": {
            "name": ARTIFACT_NAME,
            "analysed_path": _rel(info.path, root),
            "size": info.size,
            "size_hex": info.size_hex,
            "sha256": info.sha256,
            "md5": info.md5,
            "integrity_ok": info.integrity_ok,
            "baseline_match": info.matches_baseline(),
        },
        "tools": tool_versions,
        "ledger": {
            "path": _rel(ledger_path, root),
            "entries": ledger_report.get("entries", 0),
            "ok": bool(ledger_report.get("ok")),
            "checked_inputs": ledger_report.get("checked_inputs", 0),
        },
        "file_count": len(files),
        "files": files,
    }
    return manifest


def render_manifest_md(manifest: dict) -> str:
    art = manifest["artifact"]
    lines = [
        "# PHASE 00 — Traceability manifest",
        "",
        f"Generated: `{manifest['generated_utc']}`",
        "",
        "## Root of trust",
        "",
        "| Field | Value |",
        "|---|---|",
        f"| Artifact | `{art['name']}` |",
        f"| Analysed path | `{art['analysed_path']}` |",
        f"| Size | {art['size']} (`{art['size_hex']}`) |",
        f"| SHA-256 | `{art['sha256']}` |",
        f"| MD5 | `{art['md5']}` |",
        f"| Baseline match | {'yes' if art['integrity_ok'] else 'NO'} |",
        "",
        "Every file below is generated from, or documents, the artifact with this exact "
        "SHA-256. If the artifact hash changes, this manifest is void.",
        "",
        "## Ledger",
        "",
        f"* Ledger: `{manifest['ledger']['path']}`",
        f"* Entries: {manifest['ledger']['entries']}",
        f"* Integrity: {'OK' if manifest['ledger']['ok'] else 'PROBLEMS'}",
        f"* Input hashes re-checked: {manifest['ledger']['checked_inputs']}",
        "",
        "## Generated and tracked files",
        "",
        "| Path | Size | SHA-256 |",
        "|---|---|---|",
    ]
    for record in manifest["files"]:
        lines.append(f"| `{record['path']}` | {record['size']} | `{record['sha256']}` |")
    lines += [
        "",
        f"Total: {manifest['file_count']} file(s).",
        "",
        "## Tool versions",
        "",
        "| Tool | Version |",
        "|---|---|",
    ]
    for name, version in manifest["tools"].items():
        lines.append(f"| {name} | {str(version).replace('|', '/')} |")
    lines += [
        "",
        "## Reproduce",
        "",
        "```sh",
        "python3 tools/init_case.py",
        "python3 tools/seal_evidence.py",
        "python3 tools/verify_image.py",
        "python3 tools/make_manifest.py",
        "python3 tools/verify_evidence.py --strict-outputs",
        "python3 -m unittest -v tests.test_phase00",
        "```",
        "",
        "## Regeneration notes",
        "",
        "* `reports/baseline.md`, `reports/hashes.txt` and `reports/baseline.json` embed a "
        "generation timestamp, so regenerate them from a clean tree before comparing "
        "hashes. Set `THDPL_TIMESTAMP` (ISO-8601) to pin the timestamp for byte-identical "
        "output.",
        "* `evidence/TroyHDPlatinum_v1_3_0.bin` is always created from `bin/` by "
        "`tools/seal_evidence.py` and is never committed; only its hashes are tracked.",
        "",
    ]
    return "\n".join(lines)


def render_analysis_log_md(ledger: Ledger, root: Path) -> str:
    # md5/sha imports already available via helpers above
    from thdpl.evidence import sha256_file

    lines = [
        "# Analysis log — reproducible evidence ledger",
        "",
        "Every analysis step is appended to `reports/analysis-log.jsonl` (one JSON object "
        "per line) and rendered here. Each entry names the exact input hashes, the command "
        "that reproduces it, and the hashes of every file it produced. Entries are "
        "append-only with contiguous sequence numbers; `tools/verify_evidence.py` "
        "re-checks them.",
        "",
    ]
    entries = ledger.entries()
    if not entries:
        lines.append("_No entries yet._")
        return "\n".join(lines) + "\n"

    lines += [
        "## Summary",
        "",
        "| Seq | Phase | Tool | Confidence | Inputs | Outputs |",
        "|---|---|---|---|---|---|",
    ]
    for entry in entries:
        lines.append(
            f"| {entry.seq} | {entry.phase} | `{entry.tool}` | {entry.confidence} | "
            f"{len(entry.inputs)} | {len(entry.outputs)} |"
        )
    lines.append("")

    for entry in entries:
        lines += [
            f"## Step {entry.seq} — {entry.tool}",
            "",
            f"* Phase: {entry.phase}",
            f"* Timestamp: `{entry.timestamp_utc}`",
            f"* Confidence: **{entry.confidence}**",
            f"* Command: `{entry.command}`",
            f"* Reproduce: `{entry.reproduce}`",
            f"* Observation: {entry.observation}",
        ]
        if entry.hypothesis:
            lines.append(f"* Hypothesis: {entry.hypothesis}")
        if entry.inputs:
            lines += ["", "| Input | Size | SHA-256 |", "|---|---|---|"]
            for record in entry.inputs:
                lines.append(f"| `{record['path']}` | {record['size']} | `{record['sha256']}` |")
        if entry.outputs:
            lines += ["", "| Output | Size | SHA-256 |", "|---|---|---|"]
            for record in entry.outputs:
                lines.append(f"| `{record['path']}` | {record['size']} | `{record['sha256']}` |")
        if entry.notes:
            lines += ["", "```json", json.dumps(entry.notes, indent=2, sort_keys=True), "```"]
        lines.append("")

    lines += [
        "## How to extend",
        "",
        "Every future-phase tool must append to the same ledger with "
        "`thdpl.ledger.Ledger.append(...)`, providing: phase, tool, the exact command, a "
        "falsifiable observation, a confidence level (`confirmed`, `probable`, "
        "`unresolved`), and the input/output hashes. Never edit an existing entry; append "
        "a correction that refers to the superseded sequence number.",
        "",
    ]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Write the PHASE 00 traceability manifest.")
    parser.add_argument("--root", type=Path, default=Path("."), help="repository root")
    parser.add_argument(
        "--check",
        action="store_true",
        help="fail if the on-disk manifest does not match the current tree",
    )
    parser.add_argument("--quiet", action="store_true", help="suppress stdout summary")
    args = parser.parse_args(argv)

    root = args.root.resolve()
    try:
        manifest = build_manifest(root)
    except EvidenceError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    manifest_md = render_manifest_md(manifest)
    ledger = Ledger(root / DEFAULT_LEDGER, base=root)
    log_md = render_analysis_log_md(ledger, root)

    if args.check:
        stale = []
        for path, text in (
            (root / MANIFEST_MD, manifest_md),
            (root / ANALYSIS_LOG_MD, log_md),
        ):
            if not path.is_file() or path.read_text(encoding="utf-8") != text:
                stale.append(_rel(path, root))
        if stale:
            print("STALE: " + ", ".join(stale), file=sys.stderr)
            return 1
        if not args.quiet:
            print("manifest up to date")
        return 0

    (root / MANIFEST_JSON).write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    (root / MANIFEST_MD).write_text(manifest_md, encoding="utf-8")
    (root / ANALYSIS_LOG_MD).write_text(log_md, encoding="utf-8")

    if not args.quiet:
        art = manifest["artifact"]
        print(f"artifact : {art['name']} sha256={art['sha256']}")
        print(f"files    : {manifest['file_count']}")
        print(f"ledger   : {manifest['ledger']['entries']} entries, "
              f"ok={manifest['ledger']['ok']}")
        print("wrote    : reports/manifest.json, reports/manifest.md, reports/analysis-log.md")
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
