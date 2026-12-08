#!/usr/bin/env python3
"""PHASE 01 scanner: create a byte-accurate region map without modifying input.

Usage from the repository root::

    python3 tools/scan_image.py
    python3 tools/scan_image.py --input /path/to/image.bin --output-dir reports

The default input is the repository's canonical image. Missing inputs are a
hard error; no fallback file is substituted.
"""

from __future__ import annotations

import argparse
import hashlib
import sys
from pathlib import Path

from thdpl.artifact import DEFAULT_INPUT, REPO_ROOT, display_path, resolve_input
from thdpl.container import json_text, render_csv, render_markdown, scan_file
from thdpl.provenance import append_log, git_snapshot, utc_now

PHASE = "01"
TOOL_VERSION = "1.0.0"


def _record(path: Path) -> dict[str, object]:
    data = path.read_bytes()
    return {"path": display_path(path), "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}


def run(input_arg: str | None, output_arg: str | None) -> int:
    try:
        input_path = resolve_input(input_arg)
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    output_dir = Path(output_arg).expanduser() if output_arg else REPO_ROOT / "reports"
    if not output_dir.is_absolute():
        output_dir = Path.cwd() / output_dir
    try:
        output_dir.mkdir(parents=True, exist_ok=True)
        scan = scan_file(input_path)
    except OSError as exc:
        print(f"ERROR: unable to read input or create output directory: {exc}", file=sys.stderr)
        return 2
    scan["input"]["path"] = display_path(input_path)

    outputs = {
        "region-map.json": json_text(scan),
        "region-map.csv": render_csv(scan),
        "container-format.md": render_markdown(scan),
    }
    output_paths: list[Path] = []
    try:
        for name, content in outputs.items():
            target = output_dir / name
            target.write_text(content, encoding="utf-8", newline="")
            output_paths.append(target)
    except OSError as exc:
        print(f"ERROR: unable to write scan report: {exc}", file=sys.stderr)
        return 2

    if output_dir.resolve() == (REPO_ROOT / "reports").resolve():
        log_path = REPO_ROOT / "reports" / "analysis-log.jsonl"
        entry = {
            "schema": "thdpl/analysis-log/v1",
            "timestamp_utc": utc_now(),
            "phase": PHASE,
            "action": "container-region-scan",
            "command": "python3 tools/scan_image.py" + (f" --input {input_arg}" if input_arg else ""),
            "tool": {"name": "tools/scan_image.py", "version": TOOL_VERSION},
            "environment": {"python_version": sys.version.split()[0], "commit": git_snapshot()["commit"]},
            "input": _record(input_path),
            "outputs": [_record(path) | {"path": path.relative_to(REPO_ROOT).as_posix()} for path in output_paths],
            "status": "ok",
            "notes": f"fill-run minimum={scan['scan_parameters']['fill_run_minimum_bytes']} bytes; input opened read-only",
        }
        append_log(log_path, entry)

    print(f"Scanned {display_path(input_path)} ({scan['input']['size_bytes']:,} bytes, sha256 {scan['input']['sha256']}).")
    for path in output_paths:
        print(f"wrote {display_path(path)}")
    print(f"Region coverage: {scan['coverage']['covered_bytes']:,}/{scan['coverage']['file_bytes']:,} bytes; gap-free={scan['coverage']['gap_free']}.")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", help=f"firmware input (default: {DEFAULT_INPUT.as_posix()})")
    parser.add_argument("--output-dir", help="report directory (default: reports/)")
    args = parser.parse_args(argv)
    return run(args.input, args.output_dir)


if __name__ == "__main__":
    raise SystemExit(main())
