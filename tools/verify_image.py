#!/usr/bin/env python3
"""PHASE 00 — verify the artifact against the baseline and write reports.

Produces:

* ``reports/baseline.md``   — human-readable evidence baseline report
* ``reports/hashes.txt``    — machine-readable hash/size anchor
* ``reports/baseline.json`` — same data for later phases to consume
* a row in ``reports/analysis-log.jsonl`` via the evidence ledger

The tool is read-only. It exits non-zero when the artifact does not match the
baseline recorded in ``PLAN.md``.

Usage
-----
    python3 tools/verify_image.py
    python3 tools/verify_image.py --image bin/TroyHDPlatinum_v1_3_0.bin
    python3 tools/verify_image.py --quiet          # only the exit code matters
"""

from __future__ import annotations

import argparse
import json
import platform
import subprocess
import sys
from pathlib import Path

from thdpl.clock import utc_now_iso
from thdpl.evidence import (
    ARTIFACT_NAME,
    BASELINE_MD5,
    BASELINE_SHA256,
    BASELINE_SIZE,
    PROVENANCE_URL,
    EvidenceError,
    describe_image,
    resolve_image,
)
from thdpl.ledger import Ledger

REPORTS = Path("reports")


def tool_versions() -> dict[str, str]:
    """Collect versions of every tool used in PHASE 00 (best effort)."""
    versions: dict[str, str] = {
        "python": platform.python_version(),
        "implementation": platform.python_implementation(),
        "platform": platform.platform(),
        "machine": platform.machine(),
    }
    commands = {
        "sha256sum": ["sha256sum", "--version"],
        "md5sum": ["md5sum", "--version"],
        "strings": ["strings", "--version"],
        "git": ["git", "--version"],
        "gcc": ["gcc", "--version"],
    }
    for name, cmd in commands.items():
        try:
            out = subprocess.run(
                cmd, capture_output=True, text=True, timeout=10, check=False
            )
        except (OSError, subprocess.SubprocessError):
            versions[name] = "not available"
            continue
        combined = (out.stdout or out.stderr or "").strip().splitlines()
        versions[name] = combined[0].strip() if combined else "not available"
    return versions


def _status(match: bool) -> str:
    return "MATCH" if match else "**MISMATCH**"


def build_report(info, versions: dict[str, str], image_display: str) -> str:
    match = info.matches_baseline()
    verdict = "PASS" if all(match.values()) else "FAIL"
    lines = [
        "# PHASE 00 — Evidence baseline",
        "",
        f"**Verdict:** {verdict} — the supplied artifact matches the PLAN.md baseline "
        f"(size, SHA-256, MD5)." if verdict == "PASS"
        else "**Verdict:** FAIL — the supplied artifact does NOT match the documented "
        "baseline. Stop and investigate before any further analysis.",
        "",
        f"Generated: `{utc_now_iso()}`",
        "",
        "## Artifact identity",
        "",
        "| Property | Value |",
        "|---|---|",
        f"| File name | `{ARTIFACT_NAME}` |",
        f"| Analysed path | `{image_display}` |",
        f"| Size | {info.size} bytes (`{info.size_hex}`), {info.size_mib:.3f} MiB |",
        f"| SHA-256 | `{info.sha256}` |",
        f"| MD5 | `{info.md5}` |",
        f"| Modification time (UTC) | `{info.mtime_utc}` |",
        f"| Modification time (ns since epoch) | `{info.mtime_ns}` |",
        "",
        "Modification time is recorded **as supplied by the environment**. The mtime "
        "belongs to the checkout/drop event, not to the vendor build, so it is evidence "
        "provenance metadata and must never be used to date the firmware.",
        "",
        "## Baseline comparison",
        "",
        "| Check | Expected (PLAN.md) | Observed | Result |",
        "|---|---|---|---|",
        f"| Size | {BASELINE_SIZE} | {info.size} | {_status(match['size'])} |",
        f"| SHA-256 | `{BASELINE_SHA256}` | `{info.sha256}` | {_status(match['sha256'])} |",
        f"| MD5 | `{BASELINE_MD5}` | `{info.md5}` | {_status(match['md5'])} |",
        "",
        "## Provenance",
        "",
        "| Field | Value |",
        "|---|---|",
        "| Product / version | Troy HD Platinum v1.3.0 (Duosat) |",
        "| Repository drop point | `bin/TroyHDPlatinum_v1_3_0.bin` |",
        f"| Repository history | {PROVENANCE_URL} |",
        "| Public listing context | Troy HD Platinum v1.3.0, 12.73 MB, dated 2025-03-26 "
        "(PLAN.md references) |",
        "| Sealed evidence copy | `evidence/TroyHDPlatinum_v1_3_0.bin` (mode 0444, "
        "recreated by `tools/seal_evidence.py`) |",
        "| Integrity anchor | `evidence/SHA256SUMS` (tracked in Git) |",
        "",
        "The vendor artifact is the only ground truth. It is opened `rb`-only by every "
        "tool; no script in this repository writes to `bin/` or `evidence/`.",
        "",
        "## First and last bytes (sanity anchors)",
        "",
    ]
    with open(info.path, "rb") as handle:
        head = handle.read(16)
        handle.seek(max(0, info.size - 16))
        tail = handle.read(16)
    lines += [
        f"* First 16 bytes: `{' '.join(f'{b:02x}' for b in head)}`",
        f"* Last 16 bytes:  `{' '.join(f'{b:02x}' for b in tail)}`",
        "",
        "These anchors guard against a same-hash-length truncation or a one-byte edit "
        "slipping through an operator's ad-hoc check.",
        "",
        "## Tool and environment versions",
        "",
        "| Tool | Version |",
        "|---|---|",
    ]
    for name, version in versions.items():
        lines.append(f"| {name} | {version.replace('|', '/')} |")
    lines += [
        "",
        "No third-party Python packages are required in PHASE 00; the toolkit uses only "
        "the standard library, so results are reproducible offline.",
        "",
        "## Case directories",
        "",
        "Created by `tools/init_case.py` (empty directories are kept via `.gitkeep`):",
        "",
        "| Directory | Purpose |",
        "|---|---|",
        "| `evidence/` | Sealed, read-only copy of the vendor artifact and its hashes |",
        "| `reports/` | Phase reports, ledgers and machine-readable region maps |",
        "| `tools/` | Scanners, parsers, carvers, decoders and test helpers |",
        "| `segments/raw/` | Carved bytes exactly as they appear in the image |",
        "| `decoded/` | Validated outputs of decompression/decryption stages |",
        "| `analysis/` | Disassembler project, memory map, cross-references |",
        "| `disassembly/` | Instruction listings and address maps |",
        "| `decompilation/` | `auto/` raw tool output, `reviewed/` curated pseudocode |",
        "| `resources/` | Extracted assets, tables, UI strings, palettes |",
        "| `reconstruction/` | `src/` and `include/` of the source-level reconstruction |",
        "| `tests/` | Regression, parsing, decoder and round-trip tests |",
        "",
        "## Reproduce this report",
        "",
        "```sh",
        "python3 tools/init_case.py          # create the case directory skeleton",
        "python3 tools/seal_evidence.py      # seal a read-only evidence copy",
        "python3 tools/verify_image.py       # hash, compare, regenerate this report",
        "python3 -m unittest -v tests.test_phase00",
        "```",
        "",
        "Every generated file is traceable: `reports/analysis-log.jsonl` records the input "
        "hash, the command line, the tool, and the hashes of the outputs for each step, "
        "and `python3 tools/verify_evidence.py` re-checks all of it.",
        "",
    ]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify the firmware artifact and write the PHASE 00 baseline reports."
    )
    parser.add_argument("--image", type=Path, default=None, help="path to the firmware image")
    parser.add_argument("--root", type=Path, default=None, help="repository root")
    parser.add_argument("--quiet", action="store_true", help="suppress stdout summary")
    parser.add_argument("--no-ledger", action="store_true", help="do not append to the ledger")
    args = parser.parse_args(argv)

    root = Path.cwd() if args.root is None else args.root
    try:
        image = args.image if args.image is not None else resolve_image(root=root)
    except EvidenceError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    try:
        info = describe_image(image)
    except EvidenceError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    match = info.matches_baseline()
    reports = root / REPORTS
    reports.mkdir(parents=True, exist_ok=True)

    display = str(image)
    try:
        display = image.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        pass

    versions = tool_versions()
    baseline_md = build_report(info, versions, display)
    (reports / "baseline.md").write_text(baseline_md, encoding="utf-8")

    hashes_txt = (
        "# PHASE 00 integrity anchors — Troy HD Platinum v1.3.0\n"
        f"# artifact: {ARTIFACT_NAME}\n"
        f"# analysed: {display}\n"
        f"# generated: {utc_now_iso()}\n"
        f"# size_bytes_hex: {info.size_hex}\n"
        f"size {info.size}\n"
        f"sha256 {info.sha256}\n"
        f"md5 {info.md5}\n"
    )
    (reports / "hashes.txt").write_text(hashes_txt, encoding="utf-8")

    payload = {
        "generated_utc": utc_now_iso(),
        "artifact": ARTIFACT_NAME,
        "analysed_path": display,
        "size": info.size,
        "size_hex": info.size_hex,
        "size_mib": round(info.size_mib, 6),
        "sha256": info.sha256,
        "md5": info.md5,
        "mtime_utc": info.mtime_utc,
        "mtime_ns": info.mtime_ns,
        "baseline": {"size": BASELINE_SIZE, "sha256": BASELINE_SHA256, "md5": BASELINE_MD5},
        "baseline_match": match,
        "integrity_ok": info.integrity_ok,
        "tools": versions,
    }
    (reports / "baseline.json").write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )

    if not args.no_ledger:
        ledger = Ledger(base=root)
        ledger.append(
            phase="00",
            tool="tools/verify_image.py",
            observation=(
                f"Recomputed size/SHA-256/MD5 for {display}. "
                + ("All three match the PLAN.md baseline." if info.integrity_ok else
                   "MISMATCH against the PLAN.md baseline.")
            ),
            confidence="confirmed",
            inputs=[image],
            outputs=[
                reports / "baseline.md",
                reports / "hashes.txt",
                reports / "baseline.json",
            ],
            notes={"baseline_match": match},
        )

    if not args.quiet:
        print(f"file   : {display}")
        print(f"size   : {info.size} ({info.size_hex})")
        print(f"sha256 : {info.sha256}  [{_status(match['sha256'])}]")
        print(f"md5    : {info.md5}  [{_status(match['md5'])}]")
        print(f"verdict: {'PASS' if info.integrity_ok else 'FAIL'}")
        print("reports: reports/baseline.md, reports/hashes.txt, reports/baseline.json")

    return 0 if info.integrity_ok else 1


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
