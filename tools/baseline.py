#!/usr/bin/env python3
"""PHASE 00 of PLAN.md: preserve the evidence and establish a baseline.

Usage
-----
    python3 tools/baseline.py init     # create case tree, evidence copy, reports
    python3 tools/baseline.py verify   # re-check every baseline invariant
    python3 tools/baseline.py tooling  # record analysis-tool versions
    python3 tools/baseline.py status   # short human summary of the case state

The firmware image is never modified. The only write against a firmware file is
the ``0444`` mode applied to the *evidence copy* under ``evidence/``.

Exit codes
----------
    0  success / all checks passed
    1  baseline mismatch or failed check
    2  firmware image missing (hard stop, no fallback)
    3  evidence copy exists with different content (refusing to overwrite)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import sys
from pathlib import Path

from thdpl import __version__
from thdpl.artifact import (
    DEFAULT_INPUT,
    ArtifactError,
    StatRecord,
    compare_with_expectations,
    digests,
    display_path,
    hexdump,
    load_expectations,
    make_readonly,
    resolve_input,
    sample_bytes,
)
from thdpl.layout import create_case_directories, default_layout
from thdpl.provenance import (
    HASHES_FILENAME,
    LOG_FILENAME,
    PROVENANCE_FILENAME,
    append_log,
    build_provenance,
    log_entry,
    parse_hashes,
    render_hashes,
    write_json,
)
from thdpl.tooling import collect_tooling, inventory_paths, render_tooling_markdown

PHASE = "00"
TOOL_NAME = "tools/baseline.py"

#: Bytes sampled from each end of the image for the provenance record.
BOUNDARY_BYTES = 64


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #


def rel(path: Path) -> str:
    """Repository-relative path when possible, absolute otherwise."""
    return display_path(path)


def short(digest: str, length: int = 16) -> str:
    return digest[:length]


def echo(message: str = "") -> None:
    print(message)


def evidence_copy_path(expectations: dict[str, object]) -> Path:
    return default_layout().evidence_dir / str(expectations["artifact"])


def measured(input_path: Path) -> tuple[StatRecord, dict[str, str]]:
    stat_record = StatRecord.of(input_path)
    return stat_record, digests(input_path)


# --------------------------------------------------------------------------- #
# init
# --------------------------------------------------------------------------- #


def cmd_init(args: argparse.Namespace) -> int:
    layout = default_layout()
    try:
        input_path = resolve_input(args.input)
        expectations = load_expectations()
    except ArtifactError as exc:
        echo(f"ERROR: {exc}")
        return 2

    command = "python3 tools/baseline.py init" + (f" --input {args.input}" if args.input else "")
    created = create_case_directories(layout)
    if created:
        echo(f"created {len(created)} case director{'y' if len(created) == 1 else 'ies'}")

    stat_record, input_digests = measured(input_path)
    problems = compare_with_expectations(
        {
            "size_bytes": stat_record.size,
            "size_hex": stat_record.size_hex,
            "digests": input_digests,
        },
        expectations,
    )
    if problems:
        echo("ERROR: the supplied image does not match the committed baseline record.")
        for problem in problems:
            echo(f"  - {problem}")
        echo(f"  expectations: {rel(Path('evidence/artifact-expectations.json'))}")
        echo(
            "Refusing to establish evidence for an unexpected artifact. If this image "
            "is a deliberately new sample, update the expectations record (and the "
            "PLAN.md findings table) in a dedicated commit first."
        )
        append_log(
            layout.reports_dir / LOG_FILENAME,
            log_entry(
                phase=PHASE,
                action="init-aborted-artifact-mismatch",
                command=command,
                input_record={
                    "path": rel(input_path),
                    "sha256": input_digests["sha256"],
                    "size": stat_record.size,
                },
                outputs=[],
                status="aborted",
                notes="; ".join(problems),
            ),
        )
        return 1

    # --- evidence copy ----------------------------------------------------- #
    target = evidence_copy_path(expectations)
    replaced = False
    created = False
    if target.exists():
        existing_digests = digests(target)
        if existing_digests["sha256"] == input_digests["sha256"] and target.stat().st_size == stat_record.size:
            echo(f"evidence copy already present and identical: {rel(target)}")
        elif not args.replace:
            echo(
                f"ERROR: {rel(target)} exists with different content "
                f"({existing_digests['sha256']}). Refusing to overwrite evidence."
            )
            echo("  Re-run with --replace only after recording why the old copy was wrong.")
            return 3
        else:
            echo(f"replacing divergent evidence copy: {rel(target)}")
            target.unlink()
            replaced = True
    if not target.exists():
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(input_path, target)
        created = True

    make_readonly(target)
    evidence_stat = StatRecord.of(target)
    evidence_digests = digests(target)
    if evidence_digests["sha256"] != input_digests["sha256"]:
        echo("ERROR: evidence copy digest does not match the input after copying.")
        return 1
    if evidence_stat.size != stat_record.size:
        echo("ERROR: evidence copy size does not match the input after copying.")
        return 1
    if not evidence_stat.readonly:
        echo("ERROR: evidence copy is not read-only; baseline requires mode 0444.")
        return 1

    # --- reports ----------------------------------------------------------- #
    header = [
        f"Troy HD Platinum v1.3.0 -- artifact digests (PHASE {PHASE})",
        f"generated by: {command}",
        f"canonical artifact: {rel(input_path)} ({stat_record.size} bytes, {stat_record.size_hex})",
        f"evidence copy: {rel(target)} (mode {evidence_stat.mode})",
        "verify each block with, e.g.:",
        "  awk '/^# --- sha256 ---/{getline; print}' reports/hashes.txt | sha256sum -c -",
    ]
    hashes_path = layout.reports_dir / HASHES_FILENAME
    hashes_text = render_hashes(
        [
            ("sha256", input_digests["sha256"], rel(input_path)),
            ("md5", input_digests["md5"], rel(input_path)),
            ("sha1", input_digests["sha1"], rel(input_path)),
            ("sha256", evidence_digests["sha256"], rel(target)),
            ("md5", evidence_digests["md5"], rel(target)),
        ],
        header,
    )
    hashes_path.write_text(hashes_text, encoding="utf-8")
    echo(f"wrote {rel(hashes_path)}")

    first_len = min(BOUNDARY_BYTES, stat_record.size)
    last_offset = max(stat_record.size - BOUNDARY_BYTES, 0)
    first_bytes = sample_bytes(input_path, 0, first_len)
    last_bytes = sample_bytes(input_path, last_offset, first_len)
    boundary = {
        "first": {
            "offset": 0,
            "length": first_len,
            "hex": first_bytes.hex(),
            "sha256": hashlib.sha256(first_bytes).hexdigest(),
            "rendered": hexdump(first_bytes, base=0),
        },
        "last": {
            "offset": last_offset,
            "length": first_len,
            "hex": last_bytes.hex(),
            "sha256": hashlib.sha256(last_bytes).hexdigest(),
            "rendered": hexdump(last_bytes, base=last_offset),
        },
    }

    provenance = build_provenance(
        command=command,
        tool_version=__version__,
        input_stat=stat_record,
        input_digests=input_digests,
        expectations=expectations,
        evidence_stat=evidence_stat,
        evidence_digests=evidence_digests,
        generated_by=f"{TOOL_NAME} (PHASE {PHASE})",
    )
    provenance["artifact"]["boundary_samples"] = boundary
    provenance_path = layout.reports_dir / PROVENANCE_FILENAME
    write_json(provenance_path, provenance)
    echo(f"wrote {rel(provenance_path)}")

    manifest = {
        "schema": "thdpl/evidence-manifest/v1",
        "generated_by": command,
        "input_sha256": input_digests["sha256"],
        "input_size": stat_record.size,
        "policy": "evidence copies are read-only (0444) and are never modified in place",
        "copies": [
            {
                "path": rel(target),
                "sha256": evidence_digests["sha256"],
                "md5": evidence_digests["md5"],
                "size": evidence_stat.size,
                "mode": evidence_stat.mode,
                "readonly": evidence_stat.readonly,
                "created_this_run": created,
                "replaced_this_run": replaced,
            }
        ],
    }
    manifest_path = layout.evidence_dir / "manifest.json"
    write_json(manifest_path, manifest)
    echo(f"wrote {rel(manifest_path)}")

    outputs = [
        (hashes_path, input_digests),
        (provenance_path, None),
        (manifest_path, None),
    ]
    log_outputs = [
        {
            "path": rel(path),
            "sha256": digests(path)["sha256"],
            "size": path.stat().st_size,
        }
        for path, _ in outputs
    ]
    written = append_log(
        layout.reports_dir / LOG_FILENAME,
        log_entry(
            phase=PHASE,
            action="evidence-baseline",
            command=command,
            input_record={
                "path": rel(input_path),
                "sha256": input_digests["sha256"],
                "md5": input_digests["md5"],
                "size": stat_record.size,
            },
            outputs=log_outputs,
        ),
    )
    echo(f"{'appended' if written else 'unchanged'} {rel(layout.reports_dir / LOG_FILENAME)}")
    echo("")
    echo(f"baseline established for sha256 {input_digests['sha256']}")
    echo(f"  size            {stat_record.size} bytes ({stat_record.size_hex})")
    echo(f"  evidence copy   {rel(target)} (mode {evidence_stat.mode}, readonly={evidence_stat.readonly})")
    echo("Next: python3 tools/baseline.py verify")
    return 0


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

    stat_record, input_digests = measured(input_path)
    _check(checks, "artifact present", True, f"{rel(input_path)} ({stat_record.size} bytes)")
    _check(
        checks,
        "artifact size",
        stat_record.size == int(expectations["size_bytes"]),
        f"measured {stat_record.size} ({stat_record.size_hex}), expected {expectations['size_bytes']}",
    )
    for algorithm in ("sha256", "md5", "sha1"):
        ok = input_digests[algorithm] == str(expectations[algorithm]).lower()
        _check(checks, f"artifact {algorithm}", ok, input_digests[algorithm])

    target = evidence_copy_path(expectations)
    if _check(checks, "evidence copy present", target.is_file(), rel(target)):
        evidence_stat = StatRecord.of(target)
        evidence_digests = digests(target)
        _check(checks, "evidence copy read-only", evidence_stat.readonly, f"mode {evidence_stat.mode}")
        _check(
            checks,
            "evidence copy size",
            evidence_stat.size == stat_record.size,
            f"{evidence_stat.size} bytes",
        )
        _check(
            checks,
            "evidence copy sha256 == artifact",
            evidence_digests["sha256"] == input_digests["sha256"],
            evidence_digests["sha256"],
        )

    hashes_path = layout.reports_dir / HASHES_FILENAME
    if _check(checks, "reports/hashes.txt present", hashes_path.is_file(), rel(hashes_path)):
        try:
            parsed = parse_hashes(hashes_path.read_text(encoding="utf-8"))
        except ValueError as exc:
            _check(checks, "reports/hashes.txt parses", False, str(exc))
        else:
            _check(checks, "reports/hashes.txt parses", True, f"{len(parsed)} digest records")
            recorded = {
                (algorithm, path): digest
                for algorithm, digest, path in parsed
                if path == rel(input_path)
            }
            _check(
                checks,
                "hashes.txt matches artifact (sha256)",
                recorded.get(("sha256", rel(input_path))) == input_digests["sha256"],
                recorded.get(("sha256", rel(input_path)), "missing"),
            )
            _check(
                checks,
                "hashes.txt matches artifact (md5)",
                recorded.get(("md5", rel(input_path))) == input_digests["md5"],
                recorded.get(("md5", rel(input_path)), "missing"),
            )

    provenance_path = layout.reports_dir / PROVENANCE_FILENAME
    if _check(checks, "reports/provenance.json present", provenance_path.is_file(), rel(provenance_path)):
        try:
            record = json.loads(provenance_path.read_text(encoding="utf-8"))
            recorded_sha = record["artifact"]["digests"]["sha256"]
            recorded_size = record["artifact"]["stat"]["size"]
        except (json.JSONDecodeError, KeyError, TypeError) as exc:
            _check(checks, "provenance.json well-formed", False, str(exc))
        else:
            _check(checks, "provenance.json well-formed", True, "schema thdpl/provenance/v1")
            _check(
                checks,
                "provenance.json sha256 == artifact",
                recorded_sha == input_digests["sha256"],
                recorded_sha,
            )
            _check(
                checks,
                "provenance.json size == artifact",
                recorded_size == stat_record.size,
                str(recorded_size),
            )

    manifest_path = layout.evidence_dir / "manifest.json"
    if _check(checks, "evidence/manifest.json present", manifest_path.is_file(), rel(manifest_path)):
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            manifest_sha = manifest["input_sha256"]
        except (json.JSONDecodeError, KeyError, TypeError) as exc:
            _check(checks, "evidence manifest well-formed", False, str(exc))
        else:
            _check(
                checks,
                "evidence manifest sha256 == artifact",
                manifest_sha == input_digests["sha256"],
                manifest_sha,
            )

    missing_dirs = [
        name for name in ("evidence", "reports", "segments/raw", "decoded", "analysis",
                          "disassembly", "decompilation/auto", "reconstruction/src", "tests")
        if not layout.path(name).is_dir()
    ]
    _check(
        checks,
        "case directory layout",
        not missing_dirs,
        "complete" if not missing_dirs else f"missing: {', '.join(missing_dirs)}",
    )

    failed = [item for item in checks if not item[1]]
    if args.json:
        echo(
            json.dumps(
                {
                    "phase": PHASE,
                    "artifact": {
                        "path": rel(input_path),
                        "size": stat_record.size,
                        "sha256": input_digests["sha256"],
                        "md5": input_digests["md5"],
                    },
                    "checks": [{"name": n, "ok": ok, "detail": d} for n, ok, d in checks],
                    "passed": len(checks) - len(failed),
                    "failed": len(failed),
                    "status": "ok" if not failed else "failed",
                },
                indent=2,
            )
        )
    else:
        echo(f"PHASE {PHASE} baseline verification -- {rel(input_path)}")
        echo("")
        for name, ok, detail in checks:
            echo(f"  [{'PASS' if ok else 'FAIL'}] {name}: {detail}")
        echo("")
        echo(f"{len(checks) - len(failed)}/{len(checks)} checks passed")
    return 0 if not failed else 1


# --------------------------------------------------------------------------- #
# tooling
# --------------------------------------------------------------------------- #


def cmd_tooling(args: argparse.Namespace) -> int:
    layout = default_layout()
    create_case_directories(layout)
    inventory = collect_tooling()

    try:
        expectations = load_expectations()
        input_path = resolve_input(args.input)
        input_digests = digests(input_path)
        reference = f"{rel(input_path)} sha256={input_digests['sha256']}"
        size = input_path.stat().st_size
    except ArtifactError:
        reference = "artifact not available (inventory recorded without an input digest)"
        size = None

    header = [
        "# Analysis toolchain inventory",
        "",
        "Generated by `python3 tools/baseline.py tooling` (PLAN.md PHASE 00).",
        "",
        f"- Input reference: `{reference}`",
        f"- Input size: {size if size is not None else 'n/a'}",
        f"- Tool version: `{TOOL_NAME}` {__version__}",
    ]
    json_path, md_path = inventory_paths(layout.reports_dir)
    write_json(json_path, {"schema": "thdpl/tooling/v1", "input": reference, **inventory})
    md_path.write_text(render_tooling_markdown(inventory, header), encoding="utf-8")
    echo(f"wrote {rel(json_path)}")
    echo(f"wrote {rel(md_path)}")

    available = sum(1 for tool in inventory["external_tools"] if tool["available"])  # type: ignore[index]
    total = len(inventory["external_tools"])  # type: ignore[arg-type]
    echo(f"{available}/{total} probed external tools available")
    if args.log:
        append_log(
            layout.reports_dir / LOG_FILENAME,
            log_entry(
                phase=PHASE,
                action="tooling-inventory",
                command="python3 tools/baseline.py tooling --log",
                input_record={"reference": reference},
                outputs=[
                    {"path": rel(json_path), "sha256": digests(json_path)["sha256"], "size": json_path.stat().st_size},
                    {"path": rel(md_path), "sha256": digests(md_path)["sha256"], "size": md_path.stat().st_size},
                ],
            ),
        )
    return 0


# --------------------------------------------------------------------------- #
# status
# --------------------------------------------------------------------------- #


def cmd_status(args: argparse.Namespace) -> int:
    layout = default_layout()
    try:
        expectations = load_expectations()
    except ArtifactError as exc:
        echo(f"expectations: MISSING ({exc})")
        return 1

    echo("Troy HD Platinum v1.3.0 -- case status")
    echo("")
    echo(f"expectations : evidence/artifact-expectations.json (sha256 {short(str(expectations['sha256']))}...)")
    try:
        input_path = resolve_input(args.input)
    except ArtifactError as exc:
        echo(f"artifact     : MISSING -- {exc}")
        return 2
    stat_record, input_digests = measured(input_path)
    echo(f"artifact     : {rel(input_path)} ({stat_record.size} bytes, {stat_record.size_hex})")
    echo(f"               sha256 {input_digests['sha256']}")
    match = not compare_with_expectations(
        {"size_bytes": stat_record.size, "size_hex": stat_record.size_hex, "digests": input_digests},
        expectations,
    )
    echo(f"               matches baseline: {'yes' if match else 'NO'}")

    target = evidence_copy_path(expectations)
    if target.is_file():
        evidence_stat = StatRecord.of(target)
        echo(f"evidence copy: {rel(target)} (mode {evidence_stat.mode}, readonly={evidence_stat.readonly})")
    else:
        echo("evidence copy: absent (run: python3 tools/baseline.py init)")

    for name in (HASHES_FILENAME, PROVENANCE_FILENAME, "baseline.md", "tooling.md", LOG_FILENAME):
        path = layout.reports_dir / name
        echo(f"reports/{name:<18}: {'present' if path.is_file() else 'absent'}")

    log_file = layout.reports_dir / LOG_FILENAME
    if log_file.is_file():
        entries = [json.loads(line) for line in log_file.read_text(encoding="utf-8").splitlines() if line.strip()]
        if entries:
            last = entries[-1]
            echo(f"last log     : {last.get('timestamp_utc')} {last.get('action')} [{last.get('status')}]")
            echo(f"log entries  : {len(entries)}")
    return 0


# --------------------------------------------------------------------------- #
# Entry point
# --------------------------------------------------------------------------- #


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="baseline.py",
        description="PLAN.md PHASE 00 -- evidence preservation and baseline verification.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "examples:\n"
            "  python3 tools/baseline.py init --replace\n"
            "  python3 tools/baseline.py verify --json\n"
            "  python3 tools/baseline.py tooling --log\n"
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    def add_common(sub: argparse.ArgumentParser) -> None:
        sub.add_argument(
            "--input",
            metavar="PATH",
            help=f"firmware image path (default: ${'THDPL_INPUT'} or {DEFAULT_INPUT.as_posix()})",
        )

    init_parser = subparsers.add_parser("init", help="create case tree, evidence copy and baseline reports")
    add_common(init_parser)
    init_parser.add_argument(
        "--replace",
        action="store_true",
        help="replace an existing evidence copy whose content differs (recorded in the log)",
    )
    init_parser.set_defaults(func=cmd_init)

    verify_parser = subparsers.add_parser("verify", help="re-check every PHASE 00 invariant")
    add_common(verify_parser)
    verify_parser.add_argument("--json", action="store_true", help="emit machine-readable results")
    verify_parser.set_defaults(func=cmd_verify)

    tooling_parser = subparsers.add_parser("tooling", help="record analysis tool versions")
    add_common(tooling_parser)
    tooling_parser.add_argument("--log", action="store_true", help="append the run to the analysis log")
    tooling_parser.set_defaults(func=cmd_tooling)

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
