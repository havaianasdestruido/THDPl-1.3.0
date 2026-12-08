#!/usr/bin/env python3
"""PHASE 00 — seal the supplied artifact as immutable evidence.

Copies ``bin/TroyHDPlatinum_v1_3_0.bin`` into ``evidence/``, verifies the copy
against the baseline hashes, then makes it read-only (``0444``). The sealed
binary is *not* committed to Git (it duplicates the 12.7 MiB vendor drop); only
``evidence/SHA256SUMS`` and ``evidence/PROVENANCE.md`` are tracked, so a fresh
clone can re-materialise a byte-identical evidence copy in one command.

Safety rules enforced here:

* the source must already match the PLAN.md baseline (size + SHA-256 + MD5);
* an existing evidence copy is never overwritten — if it differs from the
  source or the baseline the tool stops, because that would destroy evidence;
* file contents are copied and fsynced before the permissions are tightened.

Usage
-----
    python3 tools/seal_evidence.py                # seal from default location
    python3 tools/seal_evidence.py --source bin/TroyHDPlatinum_v1_3_0.bin
    python3 tools/seal_evidence.py --check        # verify only, never write
"""

from __future__ import annotations

import argparse
import os
import shutil
import stat
import sys
from pathlib import Path

from thdpl.evidence import (
    ARTIFACT_NAME,
    BASELINE_SIZE,
    BASELINE_SHA256,
    EvidenceError,
    describe_image,
    sha256_file,
)
from thdpl.ledger import Ledger, file_record

EVIDENCE_DIR = Path("evidence")
SEALED_PATH = EVIDENCE_DIR / ARTIFACT_NAME
SUMS_PATH = EVIDENCE_DIR / "SHA256SUMS"
PROVENANCE_PATH = EVIDENCE_DIR / "PROVENANCE.md"


def _baseline_ok(info) -> bool:
    match = info.matches_baseline()
    if not match["size"]:
        print(
            f"ERROR: size mismatch: {info.size} bytes ({info.size_hex}), "
            f"baseline {BASELINE_SIZE} bytes",
            file=sys.stderr,
        )
    if not match["sha256"]:
        print(
            f"ERROR: SHA-256 mismatch: {info.sha256}\n       baseline {BASELINE_SHA256}",
            file=sys.stderr,
        )
    if not match["md5"]:
        print(f"ERROR: MD5 mismatch: {info.md5}", file=sys.stderr)
    return all(match.values())


def _is_read_only(path: Path) -> bool:
    mode = path.stat().st_mode
    return not (mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH))


def _write_if_changed(path: Path, text: str, readonly: bool = False) -> bool:
    """Write ``text`` unless the file already holds it. Returns True if written."""
    if path.is_file():
        if path.read_text(encoding="utf-8") == text:
            return False
        path.chmod(0o644)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    if readonly:
        path.chmod(0o444)
    return True


def seal(source: Path, check_only: bool = False) -> dict:
    """Seal (or verify) the evidence copy. Returns a summary dict."""
    source_info = describe_image(source)
    if not _baseline_ok(source_info):
        raise EvidenceError(
            "refusing to seal: the supplied artifact does not match the documented baseline"
        )

    result = {
        "source": str(source),
        "sealed": str(SEALED_PATH),
        "source_sha256": source_info.sha256,
        "source_size": source_info.size,
        "created": False,
        "already_present": SEALED_PATH.is_file(),
    }

    if SEALED_PATH.is_file():
        sealed_info = describe_image(SEALED_PATH)
        if sealed_info.sha256 != source_info.sha256:
            raise EvidenceError(
                "EVIDENCE CONFLICT: sealed copy differs from the source artifact\n"
                f"  sealed: {SEALED_PATH}  sha256={sealed_info.sha256}\n"
                f"  source: {source}  sha256={source_info.sha256}\n"
                "Refusing to overwrite evidence. Archive it for investigation and "
                "restore the pristine copy deliberately."
            )
        result["verify_only"] = True
    elif check_only:
        result["verify_only"] = True
        result["missing"] = True
        return result
    else:
        SEALED_PATH.parent.mkdir(parents=True, exist_ok=True)
        # copy via a temporary sibling, fsync, then rename: never expose a
        # partially written evidence file
        tmp = SEALED_PATH.with_suffix(SEALED_PATH.suffix + ".partial")
        if tmp.exists():
            tmp.chmod(0o644)
            tmp.unlink()
        with open(source, "rb") as src, open(tmp, "wb") as dst:
            shutil.copyfileobj(src, dst, length=1 << 20)
            dst.flush()
            os.fsync(dst.fileno())
        if sha256_file(tmp) != source_info.sha256:
            tmp.unlink()
            raise EvidenceError("copy verification failed during sealing")
        os.replace(tmp, SEALED_PATH)
        SEALED_PATH.chmod(0o444)
        result["created"] = True

    if not _is_read_only(SEALED_PATH):
        if check_only:
            result["read_only"] = False
        else:
            SEALED_PATH.chmod(0o444)
            result["read_only"] = True
    else:
        result["read_only"] = True

    if not check_only:
        sums = (
            f"{source_info.sha256}  {ARTIFACT_NAME}\n"
            f"{source_info.md5}  {ARTIFACT_NAME}\n"
        )
        _write_if_changed(SUMS_PATH, sums)
        _write_if_changed(PROVENANCE_PATH, _provenance_text(source_info))

    return result


def _provenance_text(info) -> str:
    return (
        "# Evidence provenance\n\n"
        "| Field | Value |\n"
        "|---|---|\n"
        f"| Artifact | `{ARTIFACT_NAME}` |\n"
        f"| Size | {info.size} bytes (`{info.size_hex}`, {info.size_mib:.3f} MiB) |\n"
        f"| SHA-256 | `{info.sha256}` |\n"
        f"| MD5 | `{info.md5}` |\n"
        "| Product / version | Troy HD Platinum v1.3.0 (Duosat) |\n"
        "| Supplied location | `bin/TroyHDPlatinum_v1_3_0.bin` (repository drop point) |\n"
        "| Repository provenance | added in commit `605e024e3f38e0995cdcfea2c5c993c88420f141` "
        "(\"Add files via upload\") on branch `main` |\n"
        "| Vendor context | public update listing for Troy HD Platinum v1.3.0, "
        "12.73 MB, dated 2025-03-26 (see PLAN.md references) |\n"
        "| Working copy | `evidence/TroyHDPlatinum_v1_3_0.bin` (created locally, mode 0444, "
        "not tracked by Git) |\n\n"
        "The vendor artifact is treated as read-only evidence. It is never patched, "
        "flashed, or rewritten by any tool in this repository. All analysis operates on "
        "this copy or on derived files under `segments/`, `decoded/` and `resources/`.\n"
        "\n"
        "## Reproduce\n\n"
        "```sh\n"
        "# re-create the immutable evidence copy from the repository drop point\n"
        "python3 tools/seal_evidence.py\n"
        "\n"
        "# verify the sealed copy against the recorded baseline\n"
        "python3 tools/seal_evidence.py --check\n"
        "```\n"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Seal the firmware artifact as immutable evidence (PHASE 00).",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument(
        "--source",
        type=Path,
        default=None,
        help="supplied artifact (default: evidence/ copy if present, else bin/)",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="verify only; never create or modify the evidence copy",
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=None,
        help="repository root used to resolve relative default paths",
    )
    parser.add_argument(
        "--no-ledger",
        action="store_true",
        help="do not append to reports/analysis-log.jsonl",
    )
    args = parser.parse_args(argv)

    base = Path.cwd() if args.root is None else args.root

    # Prefer the original drop point when sealing; fall back to the sealed copy
    # only when the drop point is gone (e.g. a fresh clone that never had bin/).
    if args.source is not None:
        source = args.source
    else:
        source = base / "bin" / ARTIFACT_NAME
        if not source.is_file():
            source = base / "evidence" / ARTIFACT_NAME
    if not source.is_file():
        print(
            f"ERROR: firmware image not found (looked at {base / 'bin' / ARTIFACT_NAME} "
            f"and {base / 'evidence' / ARTIFACT_NAME}); pass --source <path>",
            file=sys.stderr,
        )
        return 2

    try:
        summary = seal(source, check_only=args.check)
    except EvidenceError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 3

    print(f"source : {summary['source']}")
    print(f"sealed : {summary['sealed']}"
          + (" (created)" if summary["created"] else " (already present, verified)"))
    print(f"sha256 : {summary['source_sha256']}")
    print(f"size   : {summary['source_size']} bytes")
    if summary.get("missing"):
        print("status : MISSING — run without --check to seal")
        return 1
    print(f"status : OK (read_only={summary.get('read_only')})")

    if not args.no_ledger and not summary.get("missing"):
        ledger = Ledger(base=base)
        outputs = [p for p in (SUMS_PATH, PROVENANCE_PATH) if (base / p).is_file()]
        ledger.append(
            phase="00",
            tool="tools/seal_evidence.py",
            observation=(
                "Sealed the supplied artifact as immutable evidence copy and verified it "
                "against the PLAN.md baseline (size, SHA-256, MD5)."
            ),
            confidence="confirmed",
            inputs=[source],
            outputs=outputs,
            notes={
                "sealed_path": str(SEALED_PATH),
                "sealed_read_only": summary.get("read_only"),
                "created": summary["created"],
                "check_only": args.check,
            },
        )
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
