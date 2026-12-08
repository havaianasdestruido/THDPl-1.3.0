#!/usr/bin/env python3
"""PHASE 01 of PLAN.md: parse the container and map every byte.

Usage
-----
    python3 tools/scan_image.py scan     # scan + write region maps + log
    python3 tools/scan_image.py verify   # re-check maps against the image
    python3 tools/scan_image.py status   # short human summary

The firmware image is never modified. All scanning is read-only; the
only writes are ``reports/region-map.{json,csv}`` and one appended
line in ``reports/analysis-log.jsonl``.

Exit codes
----------
    0  success / all checks passed
    1  scan/verification mismatch (wrong artifact, bad coverage, ...)
    2  firmware image missing (hard stop, no fallback)

The scanner derives every boundary from the bytes (marker search,
run search, header-fingerprint search) and tests -- never assumes --
the length-field, chain, metadata and trailer hypotheses. See
``tools/thdpl/container.py`` for the field-by-field tests and
``reports/container-format.md`` for the interpreted report.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from thdpl import __version__
from thdpl.artifact import (
    DEFAULT_INPUT,
    ArtifactError,
    compare_with_expectations,
    digests,
    display_path,
    load_expectations,
    resolve_input,
)
from thdpl.container import (
    chain_test,
    checksum_field_tests,
    compare_metadata_blocks,
    decode_inner_headers,
    decode_sphe_header,
    find_inner_headers,
    marker_inventory,
    section_padding_runs,
)
from thdpl.layout import default_layout
from thdpl.provenance import LOG_FILENAME, append_log, log_entry
from thdpl.regions import (
    build_regions,
    render_markdown_table,
    render_visual_map,
    validate_coverage,
)
from thdpl.scan import (
    alignment_report,
    entropy_windows,
    find_all,
    find_runs,
    most_common_blocks,
    printable_strings,
    repeated_block_runs,
    signature_sweep,
    utf16le_strings,
)

PHASE = "01"
TOOL_NAME = "tools/scan_image.py"

REGION_MAP_JSON = "region-map.json"
REGION_MAP_CSV = "region-map.csv"

#: Minimum run length reported for 0x00/0xFF (PLAN.md: "every long run").
MIN_RUN_LENGTH = 256

#: Entropy window for the coarse profile (4 KiB).
ENTROPY_WINDOW = 4096

#: Repeated-block geometry (measured: 16-byte blocks, >= 4 repeats).
REPEATED_BLOCK_SIZE = 16
REPEATED_MIN_REPEATS = 4


def echo(message: str = "") -> None:
    print(message)


def rel(path: Path) -> str:
    return display_path(path)


# --------------------------------------------------------------------------- #
# Scan pipeline (shared by scan + verify)
# --------------------------------------------------------------------------- #


def run_scan(data: bytes) -> dict[str, object]:
    """Run the full PHASE 01 scan over ``data`` and return the report.

    The report is JSON-ready and contains every observation the
    region map is built from, so ``verify`` can re-derive the maps
    and compare them byte-for-byte (modulo timestamps).
    """
    size = len(data)

    markers = marker_inventory(data)
    sphe_offsets = find_all(data, b"SPHE15")
    if len(sphe_offsets) != 1:
        raise ValueError(f"expected exactly one SPHE15 marker, found {len(sphe_offsets)}: {[hex(o) for o in sphe_offsets]}")
    sphe_offset = sphe_offsets[0]

    ff_runs = find_runs(data, 0xFF, min_length=MIN_RUN_LENGTH)
    zero_runs = find_runs(data, 0x00, min_length=MIN_RUN_LENGTH)

    header_offsets = find_inner_headers(data)
    inner_records = decode_inner_headers(data, header_offsets)
    chain = chain_test(header_offsets, inner_records)
    payload_starts = {record.offset: int(record.extra["payload_start_le"]) for record in inner_records}

    # Erase padding implied by each header's first-section length. The
    # measured >=256-byte inventory misses short runs (e.g. the 112-byte
    # run at 0x26390); the header-derived runs complete the picture.
    derived_padding = section_padding_runs(data, header_offsets)
    padding_runs = sorted(
        {run.start: run for run in [*ff_runs, *derived_padding]}.values(),
        key=lambda run: run.start,
    )

    # Metadata anchors: the 'K\x00tftp://' prefix of each copy.
    metadata_anchors = find_all(data, b"K\x00tftp://")
    if len(metadata_anchors) != 2:
        raise ValueError(f"expected exactly two metadata anchors, found {len(metadata_anchors)}: {[hex(o) for o in metadata_anchors]}")
    metadata_comparison = compare_metadata_blocks(data, metadata_anchors[0], metadata_anchors[1])
    metadata_spans = [
        (int(metadata_comparison["block_a"]["start"]), int(metadata_comparison["block_a"]["end"])),
        (int(metadata_comparison["block_b"]["start"]), int(metadata_comparison["block_b"]["end"])),
    ]

    # Outer header needs the derived block-3 start for its length test.
    block3_start = header_offsets[-1] if header_offsets else 0x80000
    sphe_record = decode_sphe_header(data, sphe_offset, block3_start=block3_start)

    from thdpl.container import decode_trailer

    trailer = decode_trailer(data)
    checksum_tests = checksum_field_tests(data, sphe_offset, header_offsets)
    signatures = signature_sweep(data)
    windows = entropy_windows(data, window=ENTROPY_WINDOW)
    # Only structurally notable windows (anything below ~7.9 bits/byte)
    # are stored individually; the uniform high-entropy payload does not
    # need 3,000+ identical rows. A summary keeps the profile auditable.
    notable_windows = [window for window in windows if window.entropy < 7.9]
    entropies = [window.entropy for window in windows] or [0.0]
    ascii_strings = printable_strings(data, min_length=6)
    utf16_strings = utf16le_strings(data, min_length=6)
    repeated = repeated_block_runs(data, block_size=REPEATED_BLOCK_SIZE, min_repeats=REPEATED_MIN_REPEATS)
    common_blocks = most_common_blocks(data, block_size=REPEATED_BLOCK_SIZE, limit=10)

    boundary_offsets = sorted(
        set(
            [0, size, sphe_offset, int(trailer["start"])]
            + header_offsets
            + list(payload_starts.values())
            + [run.start for run in padding_runs]
            + [run.end for run in padding_runs]
            + [run.start for run in zero_runs]
            + [run.end for run in zero_runs]
            + [start for start, _ in metadata_spans]
            + [end for _, end in metadata_spans]
        )
    )
    alignment = alignment_report(boundary_offsets, size)

    regions = build_regions(
        data,
        sphe_offset=sphe_offset,
        header_offsets=header_offsets,
        payload_starts=payload_starts,
        ff_runs=padding_runs,
        zero_runs=zero_runs,
        metadata_spans=metadata_spans,
        repeated_runs=[(run.start, run.end, run.block_hex, run.repeats) for run in repeated],
    )
    coverage = validate_coverage(regions, size)
    if not coverage["valid"]:
        raise ValueError(f"region coverage invalid: gaps={coverage['gaps']} overlaps={coverage['overlaps']}")

    return {
        "markers": markers,
        "sphe_offset": sphe_offset,
        "ff_runs": [run.as_dict() for run in ff_runs],
        "derived_padding_runs": [run.as_dict() for run in derived_padding],
        "zero_runs": [run.as_dict() for run in zero_runs],
        "header_offsets": header_offsets,
        "inner_headers": [record.as_dict() for record in inner_records],
        "chain": chain,
        "sphe_header": sphe_record.as_dict(),
        "metadata_comparison": metadata_comparison,
        "trailer": trailer,
        "checksum_tests": checksum_tests,
        "signatures": [item.as_dict() for item in signatures],
        "entropy_window_size": ENTROPY_WINDOW,
        "entropy_window_count": len(windows),
        "entropy_summary": {
            "min": round(min(entropies), 4),
            "max": round(max(entropies), 4),
            "mean": round(sum(entropies) / len(entropies), 4),
            "notable_threshold": 7.9,
        },
        "entropy_windows": [window.as_dict() for window in notable_windows],
        "printable_string_count": len(ascii_strings),
        "printable_strings_sample": [item.as_dict() for item in ascii_strings[:20]],
        "utf16_string_count": len(utf16_strings),
        "repeated_runs": [run.as_dict() for run in repeated],
        "most_common_blocks": [{"block_hex": block, "count": count} for block, count in common_blocks],
        "alignment": alignment,
        "regions": [region.as_dict() for region in regions],
        "coverage": coverage,
        "visual_map": render_visual_map(regions, size),
        "markdown_table": render_markdown_table(regions),
    }


def build_region_map_document(data: bytes, input_path: Path, command: str, scan: dict[str, object]) -> dict[str, object]:
    """Wrap a scan result with provenance metadata for region-map.json."""
    from datetime import datetime, timezone

    input_digests = digests(input_path)
    return {
        "schema": "thdpl/region-map/v1",
        "generated_by": command,
        "tool": {"name": TOOL_NAME, "version": __version__},
        "phase": PHASE,
        "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "input": {
            "path": rel(input_path),
            "size": len(data),
            "size_hex": f"0x{len(data):X}",
            "sha256": input_digests["sha256"],
            "md5": input_digests["md5"],
        },
        "scan": scan,
    }


# --------------------------------------------------------------------------- #
# scan
# --------------------------------------------------------------------------- #


def cmd_scan(args: argparse.Namespace) -> int:
    layout = default_layout()
    try:
        input_path = resolve_input(args.input)
        expectations = load_expectations()
    except ArtifactError as exc:
        echo(f"ERROR: {exc}")
        return 2

    input_digests = digests(input_path)
    problems = compare_with_expectations(
        {"size_bytes": input_path.stat().st_size, "size_hex": f"0x{input_path.stat().st_size:X}", "digests": input_digests},
        expectations,
    )
    if problems:
        echo("ERROR: the supplied image does not match the committed baseline record.")
        for problem in problems:
            echo(f"  - {problem}")
        echo("Refusing to scan an unexpected artifact. See tools/baseline.py for the policy.")
        return 1

    data = input_path.read_bytes()
    command = "python3 tools/scan_image.py scan" + (f" --input {args.input}" if args.input else "")
    try:
        scan = run_scan(data)
    except ValueError as exc:
        echo(f"ERROR: scan failed: {exc}")
        return 1

    document = build_region_map_document(data, input_path, command, scan)
    json_path = layout.reports_dir / REGION_MAP_JSON
    csv_path = layout.reports_dir / REGION_MAP_CSV
    json_path.parent.mkdir(parents=True, exist_ok=True)
    json_path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    csv_path.write_text(render_csv_from_document(document), encoding="utf-8")
    echo(f"wrote {rel(json_path)}")
    echo(f"wrote {rel(csv_path)}")

    coverage = scan["coverage"]
    echo("")
    echo(f"input sha256 {input_digests['sha256']}")
    echo(f"regions {coverage['region_count']} covering {coverage['bytes_covered']:,} bytes (valid={coverage['valid']})")
    echo(f"SPHE15 at {scan['sphe_header']['offset_hex']}; inner headers at {[hex(o) for o in scan['header_offsets']]}")
    echo(f"chain valid={scan['chain']['valid']}; trailer verified={scan['trailer']['verified']}")
    echo(f"metadata identical={scan['metadata_comparison']['identical']}")
    echo("")
    echo(str(scan["visual_map"]))

    if not args.no_log:
        outputs = [
            {"path": rel(json_path), "sha256": digests(json_path)["sha256"], "size": json_path.stat().st_size},
            {"path": rel(csv_path), "sha256": digests(csv_path)["sha256"], "size": csv_path.stat().st_size},
        ]
        written = append_log(
            layout.reports_dir / LOG_FILENAME,
            log_entry(
                phase=PHASE,
                action="container-scan",
                command=command,
                input_record={"path": rel(input_path), "sha256": input_digests["sha256"], "md5": input_digests["md5"], "size": len(data)},
                outputs=outputs,
                notes=f"{coverage['region_count']} regions, coverage valid={coverage['valid']}",
                tool_name=TOOL_NAME,
            ),
        )
        echo(f"{'appended' if written else 'unchanged'} {rel(layout.reports_dir / LOG_FILENAME)}")
    return 0


def render_csv_from_document(document: dict[str, object]) -> str:
    """Render CSV from a region-map document (avoids re-scanning)."""
    import csv as csv_module
    import io as io_module

    scan = document["scan"]
    regions = scan["regions"]  # type: ignore[index]
    buffer = io_module.StringIO()
    writer = csv_module.writer(buffer, lineterminator="\n")
    writer.writerow(["id", "start_hex", "end_hex", "length", "type", "confidence", "notes", "sha256"])
    for region in regions:  # type: ignore[union-attr]
        writer.writerow(
            [
                region["id"],
                region["start_hex"],
                region["end_hex"],
                region["length"],
                region["type"],
                region["confidence"],
                region["notes"],
                region["sha256"],
            ]
        )
    return buffer.getvalue()


# --------------------------------------------------------------------------- #
# verify
# --------------------------------------------------------------------------- #


def _check(checks: list[tuple[str, bool, str]], name: str, ok: bool, detail: str) -> bool:
    checks.append((name, ok, detail))
    return ok


def cmd_verify(args: argparse.Namespace) -> int:
    layout = default_layout()
    checks: list[tuple[str, bool, str]] = []

    try:
        expectations = load_expectations()
    except ArtifactError as exc:
        echo(f"ERROR: {exc}")
        return 1
    _check(checks, "expectations record", True, rel(Path("evidence/artifact-expectations.json")))

    try:
        input_path = resolve_input(args.input)
    except ArtifactError as exc:
        echo(f"ERROR: {exc}")
        return 2

    input_digests = digests(input_path)
    _check(checks, "artifact sha256 == baseline", input_digests["sha256"] == str(expectations["sha256"]).lower(), input_digests["sha256"])
    data = input_path.read_bytes()

    json_path = layout.reports_dir / REGION_MAP_JSON
    csv_path = layout.reports_dir / REGION_MAP_CSV
    document: dict[str, object] | None = None
    if _check(checks, "reports/region-map.json present", json_path.is_file(), rel(json_path)):
        try:
            document = json.loads(json_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            _check(checks, "region-map.json well-formed", False, str(exc))
            document = None
        if document is not None:
            _check(checks, "region-map.json schema", document.get("schema") == "thdpl/region-map/v1", str(document.get("schema")))
            recorded_sha = document.get("input", {}).get("sha256")
            _check(checks, "region-map.json input sha256 == artifact", recorded_sha == input_digests["sha256"], str(recorded_sha))
            scan = document.get("scan", {})
            coverage = scan.get("coverage", {})
            _check(checks, "region coverage valid", bool(coverage.get("valid")), f"{coverage.get('region_count')} regions")
            # Re-derive regions and compare hashes.
            try:
                fresh = run_scan(data)
            except ValueError as exc:
                _check(checks, "fresh scan succeeds", False, str(exc))
            else:
                _check(checks, "fresh scan succeeds", True, "re-derived from image bytes")
                recorded_regions = scan.get("regions", [])
                fresh_regions = fresh["regions"]
                _check(
                    checks,
                    "region count stable",
                    len(recorded_regions) == len(fresh_regions),
                    f"recorded {len(recorded_regions)}, fresh {len(fresh_regions)}",
                )
                hash_mismatch = [
                    region["id"]
                    for region, fresh_region in zip(recorded_regions, fresh_regions)
                    if region.get("sha256") != fresh_region.get("sha256")
                    or region.get("start") != fresh_region.get("start")
                    or region.get("end") != fresh_region.get("end")
                ]
                _check(checks, "region hashes match image", not hash_mismatch, "all match" if not hash_mismatch else f"mismatch: {hash_mismatch}")
                _check(checks, "trailer verified", bool(scan.get("trailer", {}).get("verified")), str(scan.get("trailer", {}).get("note", ""))[:80])
                _check(checks, "header chain valid", bool(scan.get("chain", {}).get("valid")), str(scan.get("chain", {}).get("note", "")))
                _check(checks, "metadata copies identical", bool(scan.get("metadata_comparison", {}).get("identical")), "77-byte blocks byte-identical")

    if _check(checks, "reports/region-map.csv present", csv_path.is_file(), rel(csv_path)):
        try:
            csv_text = csv_path.read_text(encoding="utf-8")
            rows = [line for line in csv_text.splitlines() if line.strip()]
            _check(checks, "region-map.csv parses", len(rows) >= 2, f"{len(rows) - 1} data rows")
            if document is not None:
                recorded_count = len(document.get("scan", {}).get("regions", []))
                _check(checks, "csv/json row counts agree", len(rows) - 1 == recorded_count, f"csv {len(rows) - 1}, json {recorded_count}")
        except OSError as exc:
            _check(checks, "region-map.csv parses", False, str(exc))

    failed = [item for item in checks if not item[1]]
    if args.json:
        echo(
            json.dumps(
                {
                    "phase": PHASE,
                    "artifact": {"path": rel(input_path), "size": len(data), "sha256": input_digests["sha256"]},
                    "checks": [{"name": name, "ok": ok, "detail": detail} for name, ok, detail in checks],
                    "passed": len(checks) - len(failed),
                    "failed": len(failed),
                    "status": "ok" if not failed else "failed",
                },
                indent=2,
            )
        )
    else:
        echo(f"PHASE {PHASE} region-map verification -- {rel(input_path)}")
        echo("")
        for name, ok, detail in checks:
            echo(f"  [{'PASS' if ok else 'FAIL'}] {name}: {detail}")
        echo("")
        echo(f"{len(checks) - len(failed)}/{len(checks)} checks passed")
    return 0 if not failed else 1


# --------------------------------------------------------------------------- #
# status
# --------------------------------------------------------------------------- #


def cmd_status(args: argparse.Namespace) -> int:
    layout = default_layout()
    try:
        input_path = resolve_input(args.input)
    except ArtifactError as exc:
        echo(f"artifact: MISSING -- {exc}")
        return 2
    input_digests = digests(input_path)
    echo("Troy HD Platinum v1.3.0 -- PHASE 01 status")
    echo("")
    echo(f"artifact     : {rel(input_path)} ({input_path.stat().st_size} bytes)")
    echo(f"               sha256 {input_digests['sha256']}")
    json_path = layout.reports_dir / REGION_MAP_JSON
    csv_path = layout.reports_dir / REGION_MAP_CSV
    echo(f"region-map.json: {'present' if json_path.is_file() else 'absent (run: python3 tools/scan_image.py scan)'}")
    echo(f"region-map.csv : {'present' if csv_path.is_file() else 'absent'}")
    if json_path.is_file():
        try:
            document = json.loads(json_path.read_text(encoding="utf-8"))
            scan = document.get("scan", {})
            coverage = scan.get("coverage", {})
            echo(f"regions       : {coverage.get('region_count')} (coverage valid={coverage.get('valid')})")
            echo(f"SPHE15        : {scan.get('sphe_header', {}).get('offset_hex')}")
            echo(f"inner headers : {[hex(o) for o in scan.get('header_offsets', [])]}")
            echo(f"trailer       : verified={scan.get('trailer', {}).get('verified')}")
        except (json.JSONDecodeError, AttributeError) as exc:
            echo(f"region-map.json unreadable: {exc}")
            return 1
    log_file = layout.reports_dir / LOG_FILENAME
    if log_file.is_file():
        entries = [json.loads(line) for line in log_file.read_text(encoding="utf-8").splitlines() if line.strip()]
        scans = [entry for entry in entries if entry.get("action") == "container-scan"]
        if scans:
            last = scans[-1]
            echo(f"last scan    : {last.get('timestamp_utc')} {last.get('action')} [{last.get('status')}]")
            echo(f"scan entries : {len(scans)}")
    return 0


# --------------------------------------------------------------------------- #
# Entry point
# --------------------------------------------------------------------------- #


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="scan_image.py",
        description="PLAN.md PHASE 01 -- container parse and byte-accurate region map.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "examples:\n"
            "  python3 tools/scan_image.py scan\n"
            "  python3 tools/scan_image.py verify --json\n"
            "  python3 tools/scan_image.py status\n"
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    def add_common(sub: argparse.ArgumentParser) -> None:
        sub.add_argument(
            "--input",
            metavar="PATH",
            help=f"firmware image path (default: $THDPL_INPUT or {DEFAULT_INPUT.as_posix()})",
        )

    scan_parser = subparsers.add_parser("scan", help="scan the image and write reports/region-map.{json,csv}")
    add_common(scan_parser)
    scan_parser.add_argument("--no-log", action="store_true", help="do not append to reports/analysis-log.jsonl")
    scan_parser.set_defaults(func=cmd_scan)

    verify_parser = subparsers.add_parser("verify", help="re-check the region maps against the image")
    add_common(verify_parser)
    verify_parser.add_argument("--json", action="store_true", help="emit machine-readable results")
    verify_parser.set_defaults(func=cmd_verify)

    status_parser = subparsers.add_parser("status", help="short summary of the case state")
    add_common(status_parser)
    status_parser.set_defaults(func=cmd_status)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except ArtifactError as exc:
        echo(f"ERROR: {exc}")
        return 2


if __name__ == "__main__":
    sys.exit(main())
