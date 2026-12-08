#!/usr/bin/env python3
"""PHASE 00 — create the case directory skeleton.

Creates the directory layout defined in ``PLAN.md`` ("Suggested repository
layout"). Directories that must exist in Git while staying empty get a
``.gitkeep`` file. Running the tool twice is a no-op for existing directories.

Usage
-----
    python3 tools/init_case.py
    python3 tools/init_case.py --dry-run
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

#: directory -> purpose (mirrors PLAN.md)
CASE_DIRECTORIES: dict[str, str] = {
    "evidence": "immutable source copy and provenance",
    "tools": "scanners, parsers, carvers, decoders, test helpers",
    "reports": "all phase reports and coverage ledgers",
    "segments/raw": "carved bytes before transforms",
    "decoded": "validated decoded outputs",
    "analysis": "disassembler project, memory map, cross-references",
    "disassembly": "instruction listings and address maps",
    "decompilation/auto": "untouched tool output",
    "decompilation/reviewed": "manually reviewed pseudocode/source",
    "resources": "extracted assets and data tables",
    "reconstruction/src": "organized source-level reconstruction",
    "reconstruction/include": "reconstructed headers/types",
    "tests": "regression, parsing, decoder and round-trip tests",
}

#: directories whose emptiness must survive a Git checkout
KEEP_EMPTY = (
    "segments/raw",
    "decoded",
    "analysis",
    "disassembly",
    "decompilation/auto",
    "decompilation/reviewed",
    "resources",
    "reconstruction/src",
    "reconstruction/include",
)


def init_case(root: Path, dry_run: bool = False) -> list[str]:
    created: list[str] = []
    for relative in CASE_DIRECTORIES:
        directory = root / relative
        if not directory.is_dir():
            created.append(f"dir  {relative}/")
            if not dry_run:
                directory.mkdir(parents=True, exist_ok=True)
    for relative in KEEP_EMPTY:
        marker = root / relative / ".gitkeep"
        if not marker.is_file():
            created.append(f"file {relative}/.gitkeep")
            if not dry_run:
                marker.touch()
    return created


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Create the PHASE 00 case directory skeleton.")
    parser.add_argument("--root", type=Path, default=Path("."), help="repository root")
    parser.add_argument("--dry-run", action="store_true", help="print actions only")
    parser.add_argument("--quiet", action="store_true", help="only print the summary line")
    args = parser.parse_args(argv)

    root = args.root
    if not root.is_dir():
        print(f"ERROR: root {root} is not a directory", file=sys.stderr)
        return 2

    created = init_case(root, dry_run=args.dry_run)
    if not args.quiet:
        for line in created:
            print(("would create " if args.dry_run else "created ") + line)
    print(f"{len(created)} item(s) {'planned' if args.dry_run else 'created'}")
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
