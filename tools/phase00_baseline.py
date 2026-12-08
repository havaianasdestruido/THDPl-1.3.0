#!/usr/bin/env python3
"""PHASE 00 baseline tool for THDPl-1.3.0 firmware reverse engineering.

Verifies the immutable evidence image at ``bin/TroyHDPlatinum_v1_3_0.bin``
(relative to the repository root) against the expected values recorded in
``PLAN.md``, records provenance and tool versions, and writes the PHASE 00
deliverables:

* ``reports/hashes.txt``
* ``reports/baseline.md``
* ``evidence/provenance.json``
* ``evidence/tool-versions.txt``
* ``evidence/analysis-log.md``

The input image is always treated as read-only: it is opened ``rb`` only,
never written to, and any output path that would resolve to the input file
is rejected.  A missing image stops with a clear error (exit code 2)
instead of silently using another file.

Usage (from the repository root)::

    python3 tools/phase00_baseline.py
    python3 tools/phase00_baseline.py --check-only
    python3 tools/phase00_baseline.py --make-working-copy

Exit codes:
    0  success (hashes verified, outputs written or --check-only passed)
    1  verification failed (size / SHA-256 / MD5 mismatch)
    2  usage / I/O error (missing image, output would overwrite input, ...)

Only the Python standard library is used.  No network access is required.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import shlex
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

# ---------------------------------------------------------------------------
# Expected values from PLAN.md ("Current findings from the attached file").
# Overridable via --expected-* flags for testing; defaults are the PLAN values.
# ---------------------------------------------------------------------------
EXPECTED_SIZE = 13_352_976
EXPECTED_SHA256 = "802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258"
EXPECTED_MD5 = "7f07fdeb2a83dbd7aeef00f8c96f6b6e"

DEFAULT_IMAGE_REL = Path("bin/TroyHDPlatinum_v1_3_0.bin")
SCRIPT_VERSION = "1.0.0"

# External context leads from PLAN.md "References and research leads".
# These are leads only -- they do not prove the attached file's provenance.
PLAN_REFERENCES = [
    {
        "label": "Duosat Troy HD Platinum update listing",
        "url": "https://vitordasani.com/atualizacoes/duosat/duosat-troy-hd-platinum",
        "note": "Lists v1.3.0, ~12.73 MB, dated 2025-03-26. Lead only.",
    },
    {
        "label": "Earlier Troy HD Platinum v1.1.9 firmware listing",
        "url": "https://eletronicabr.com/en/files/file/44838-firmware-duosat-troy-hd-platinum-v119-receiver/",
        "note": "Different release (v1.1.9). Product-family context only.",
    },
    {
        "label": "Historical discussion with same TFTP/Sunmedia marker",
        "url": "https://www.multimediaforum.de/threads/462877-betriebssystem-fuer-den-ml-bp-fta-und-weitere-erkenntnisse",
        "note": "Older Sunplus/SPHE-based receivers. Lead only.",
    },
    {
        "label": "Sunplus file-format reverse-engineering notes",
        "url": "https://www.johnwillis.com/2017/03/czur-sunplus-file-format.html",
        "note": "Another product family. Background only.",
    },
]


def repo_root_default() -> Path:
    """Repository root = parent of the ``tools/`` directory holding this script."""
    return Path(__file__).resolve().parent.parent


def resolve_image(repo_root: Path, image_arg: str | None) -> Path:
    """Resolve the firmware image path.

    * No ``--image``: ``<repo_root>/bin/TroyHDPlatinum_v1_3_0.bin``.
    * Absolute ``--image``: used as-is.
    * Relative ``--image``: resolved relative to ``repo_root`` (never cwd,
      never a machine-specific absolute path).
    """
    if image_arg is None:
        return repo_root / DEFAULT_IMAGE_REL
    p = Path(image_arg)
    if p.is_absolute():
        return p
    return repo_root / p


def sha256_and_md5(path: Path) -> tuple[str, str]:
    """Stream the file once, returning (sha256_hex, md5_hex)."""
    h256 = hashlib.sha256()
    hmd5 = hashlib.md5()
    with path.open("rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h256.update(chunk)
            hmd5.update(chunk)
    return h256.hexdigest(), hmd5.hexdigest()


def tool_version(cmd: list[str]) -> str:
    """Return the first line of ``<cmd> --version`` or a 'not found' marker."""
    exe = shutil.which(cmd[0])
    if exe is None:
        return f"{cmd[0]}: not found in PATH"
    try:
        out = subprocess.run(
            cmd + ["--version"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        text = (out.stdout or out.stderr or "").strip().splitlines()
        first = text[0].strip() if text else f"{cmd[0]}: (no version output)"
        return first
    except Exception as exc:  # noqa: BLE001 - record, don't crash baseline
        return f"{cmd[0]}: version check failed ({exc})"


def git_info(repo_root: Path, image_path: Path) -> dict:
    """Best-effort git provenance for the evidence file. Never raises."""
    info: dict = {
        "available": False,
        "head_commit": None,
        "head_message": None,
        "head_author": None,
        "head_date": None,
        "file_tracked": None,
    }
    if shutil.which("git") is None:
        return info
    try:
        out = subprocess.run(
            ["git", "-C", str(repo_root), "log", "-1", "--format=%H%x00%an%x00%aI%x00%s"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if out.returncode == 0 and out.stdout.strip():
            parts = out.stdout.strip().split("\x00")
            if len(parts) == 4:
                info.update(
                    available=True,
                    head_commit=parts[0],
                    head_author=parts[1],
                    head_date=parts[2],
                    head_message=parts[3],
                )
        out2 = subprocess.run(
            ["git", "-C", str(repo_root), "ls-files", "--error-unmatch", "--", str(image_path.resolve())],
            capture_output=True,
            text=True,
            timeout=10,
        )
        info["file_tracked"] = out2.returncode == 0
    except Exception:  # noqa: BLE001
        pass
    return info


def collect_tool_versions() -> dict:
    return {
        "python": f"{sys.version.splitlines()[0]} ({sys.executable})",
        "platform": platform.platform(),
        "git": tool_version(["git"]),
        "sha256sum": tool_version(["sha256sum"]),
        "md5sum": tool_version(["md5sum"]),
        "strings": tool_version(["strings"]),
        "file": tool_version(["file"]),
        "binwalk": tool_version(["binwalk"]),
    }


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def rel_display(repo_root: Path, path: Path) -> str:
    """Display path relative to repo root when possible, else absolute."""
    try:
        return str(path.resolve().relative_to(repo_root.resolve()))
    except ValueError:
        return str(path)


def same_file(a: Path, b: Path) -> bool:
    """Compare resolved names and existing hard links."""
    if a.resolve() == b.resolve():
        return True
    return a.exists() and b.exists() and os.path.samefile(a, b)


def validate_outputs(outputs: list[Path], protected: list[Path]) -> None:
    for i, output in enumerate(outputs):
        for path in protected:
            if same_file(output, path):
                raise ValueError(f"refusing to overwrite protected evidence: {output}")
        for other in outputs[:i]:
            if same_file(output, other):
                raise ValueError(f"output paths collide: {output} and {other}")


def write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")


def build_hashes_txt(
    *,
    image_rel: str,
    size: int,
    sha256: str,
    md5: str,
    verified: bool,
    generated_at: str,
) -> str:
    status = "VERIFIED" if verified else "MISMATCH"
    return (
        "# THDPl-1.3.0 -- PHASE 00 hashes\n"
        f"# Generated (UTC): {generated_at}\n"
        f"# Input: {image_rel}\n"
        f"# Input SHA-256: {sha256}\n"
        f"# Status: {status} against configured expected values\n"
        "#\n"
        "# SHA-256 and MD5, respectively (two spaces separate hash and path):\n"
        f"{sha256}  {image_rel}\n"
        f"{md5}  {image_rel}\n"
        "#\n"
        f"# size_bytes: {size}\n"
    )


def build_tool_versions_txt(versions: dict, generated_at: str, sha256: str) -> str:
    lines = [
        "# THDPl-1.3.0 -- PHASE 00 tool versions",
        f"# Generated (UTC): {generated_at}",
        f"# Input SHA-256: {sha256}",
        "",
    ]
    for name in ("python", "platform", "git", "sha256sum", "md5sum", "strings", "file", "binwalk"):
        lines.append(f"{name}: {versions.get(name, 'unknown')}")
    lines.append("")
    return "\n".join(lines)


def build_baseline_md(
    *,
    repo_root: Path,
    image_path: Path,
    image_rel: str,
    size: int,
    sha256: str,
    md5: str,
    mtime_utc: str,
    mtime_epoch: float,
    mode_octal: str,
    expected_size: int,
    expected_sha256: str,
    expected_md5: str,
    size_match: bool,
    sha256_match: bool,
    md5_match: bool,
    overall: bool,
    git: dict,
    versions: dict,
    generated_at: str,
    command: str,
    working_copy: dict | None,
    bin_readme: str | None,
) -> str:
    def yn(b: bool) -> str:
        return "PASS" if b else "FAIL"

    git_lines = (
        f"- HEAD commit: `{git['head_commit']}`\n"
        f"- HEAD message: {git['head_message']}\n"
        f"- HEAD author: {git['head_author']}\n"
        f"- HEAD date (author, ISO 8601): {git['head_date']}\n"
        f"- Evidence file tracked by git: {git['file_tracked']}"
        if git.get("available")
        else "- Git provenance unavailable in this environment (see tool versions)."
    )
    refs = "\n".join(
        f"- [{r['label']}]({r['url']}) — {r['note']}" for r in PLAN_REFERENCES
    )
    wc_lines = (
        f"- Working copy: `{working_copy['path']}` (SHA-256 match: {working_copy['sha256_match']}, "
        f"size: {working_copy['size_bytes']} bytes)\n"
        if working_copy
        else "- Working copy: not created in this run. Create one with "
        "`python3 tools/phase00_baseline.py --make-working-copy` "
        "(written to `working/`, which is git-ignored; never commit it).\n"
    )
    return f"""# THDPl-1.3.0 — PHASE 00 baseline

**Phase:** PHASE 00 — Preserve the evidence and establish a baseline (see `PLAN.md`).

**Generated (UTC):** {generated_at}

**Input SHA-256:** `{sha256}`

**Generator:** `tools/phase00_baseline.py` v{SCRIPT_VERSION}

**Reproduce:** `{command}`

> Every generated file in this phase traces to the input SHA-256 above and
> to the documented command. The evidence image is treated as read-only;
> analysis must run on copies (see §7).

## 1. Input identification

| Field | Value |
|---|---|
| Repository-relative path | `{image_rel}` |
| Absolute path (this run) | `{image_path}` |
| Size (bytes) | {size} |
| Size (MiB) | {size / 1048576:.3f} |
| SHA-256 | `{sha256}` |
| MD5 | `{md5}` |
| Modification time (environment-supplied, UTC) | {mtime_utc} (epoch {mtime_epoch}) |
| File mode (octal) | {mode_octal} |

The modification time above is supplied by the environment and may reflect
checkout/upload time; it is **not** evidence of a vendor release date. The vendor release
context in `PLAN.md` (public listing: v1.3.0, ~12.73 MB, 2025-03-26) is a
lead, not proof of this file's internal format.

`bin/readme.txt` contents: `{bin_readme if bin_readme is not None else "(unreadable)"}`

## 2. Verification against configured expected values

| Check | Configured expected value | Observed | Result |
|---|---|---|---|
| Size (bytes) | {expected_size} | {size} | {yn(size_match)} |
| SHA-256 | `{expected_sha256}` | `{sha256}` | {yn(sha256_match)} |
| MD5 | `{expected_md5}` | `{md5}` | {yn(md5_match)} |
| **Overall** | — | — | **{yn(overall)}** |

Compare configured values to `PLAN.md` when using custom expectations.

## 3. Provenance

{git_lines}

- Direct download URL for this exact file: **unknown**. `PLAN.md` lists
  public update pages as leads; they are not proof that the attached bytes
  are the public release. See `evidence/provenance.json` for the
  machine-readable record.
- External context leads from `PLAN.md` (leads only, not proof):

{refs}

## 4. Case directory layout

| Directory | Purpose | PHASE 00 status |
|---|---|---|
| `bin/` | Immutable evidence original (`TroyHDPlatinum_v1_3_0.bin`) | Present; read-only policy |
| `evidence/` | Provenance, tool versions, analysis log | This phase |
| `reports/` | `baseline.md`, `hashes.txt` | This phase |
| `tools/` | `phase00_baseline.py` (this tool) | This phase |
| `tests/` | `test_phase00.py` | This phase |
| `working/` | Local working copies (git-ignored, never commit) | Created on demand |
| `segments/raw/` | Carved raw segments (PHASE 03) | Reserved, empty |
| `decoded/` | Validated decoded outputs (PHASE 04) | Reserved, empty |
| `disassembly/` | Instruction listings (PHASE 05) | Reserved, empty |
| `decompilation/auto/`, `decompilation/reviewed/` | Pseudocode (PHASE 07) | Reserved, empty |
| `reconstruction/src/`, `reconstruction/include/`, `reconstruction/resources/` | Source-level reconstruction (PHASE 10) | Reserved, empty |
| `analysis/`, `resources/` | Disassembler project / extracted resources | Reserved, empty |

## 5. Tool versions

| Tool | Version |
|---|---|
| python | {versions.get("python", "unknown")} |
| platform | {versions.get("platform", "unknown")} |
| git | {versions.get("git", "unknown")} |
| sha256sum | {versions.get("sha256sum", "unknown")} |
| md5sum | {versions.get("md5sum", "unknown")} |
| strings | {versions.get("strings", "unknown")} |
| file | {versions.get("file", "unknown")} |
| binwalk | {versions.get("binwalk", "unknown")} |

Full record: `evidence/tool-versions.txt`. Missing tools are recorded as
"not found" rather than assumed; PHASE 00 needs only Python + hashing.

## 6. Commands to reproduce

```sh
# Verify only (writes nothing):
python3 tools/phase00_baseline.py --check-only

# Regenerate reports/hashes.txt, reports/baseline.md, evidence/*:
python3 tools/phase00_baseline.py

# Create a local working copy (refuses to overwrite an existing copy):
python3 tools/phase00_baseline.py --make-working-copy

# Run PHASE 00 tests (stdlib unittest, no extra dependencies):
python3 -m unittest discover -s tests -v
```

## 7. Evidence policy

- Treat `{image_rel}` as evidence: never overwrite, patch, or flash it.
  All analysis runs on copies. A read-only mode is a safeguard, not immutable
  storage; Git does not preserve write permissions on checkout. Reapply them
  locally (`chmod a-w bin/TroyHDPlatinum_v1_3_0.bin`) and protect backups.
{wc_lines}- Working copies and other generated artifacts under `working/`,
  `segments/raw/`, and `decoded/` are git-ignored; only manifests,
  reports, and hashes are committed.
- Never flash, patch, or write an experimental image to a receiver during
  static-analysis phases (see `PLAN.md` operating rules).

## 8. Exit criteria checklist

The checks below describe this run; compare configured expectations with PLAN.md.

- [x] Byte count and SHA-256 match the configured expectations (§2).
- [x] Evidence input identified (`{image_rel}`) with read-only policy (§7).
- [x] `reports/baseline.md` (this file) and `reports/hashes.txt` written.
- [x] Reproducible analysis log: `evidence/analysis-log.md`.
- [x] Every generated file traces to the input SHA-256 and the command in
      the header of this file.

## 9. Limitations and unknowns (PHASE 00 scope)

- No architecture, container-format, or payload claims are made in this
  phase. `SPHE15` and the `0x00C3A000` field in `PLAN.md` remain
  hypotheses for PHASE 01–02.
- Direct download URL / vendor provenance for the exact bytes is unknown;
  public listings are leads only (§3).
- The environment-supplied mtime is not a vendor date (§1).

---
*Traceability: input SHA-256 `{sha256}` · script `tools/phase00_baseline.py` v{SCRIPT_VERSION} · generated {generated_at} (UTC).*
"""


def build_analysis_log_md(
    *,
    generated_at: str,
    command: str,
    image_rel: str,
    size: int,
    sha256: str,
    md5: str,
    overall: bool,
    outputs: list[str],
    versions: dict,
    working_copy: dict | None,
) -> str:
    out_lines = "\n".join(f"- `{p}`" for p in outputs) if outputs else "- (none — `--check-only`)"
    wc = (
        f"\n- Working copy: `{working_copy['path']}` (SHA-256 match: {working_copy['sha256_match']})"
        if working_copy
        else ""
    )
    return f"""# THDPl-1.3.0 — analysis log (PHASE 00)

## Run — {generated_at} (UTC)

- Command: `{command}`
- Input: `{image_rel}` ({size} bytes)
- Input SHA-256: `{sha256}`
- Input MD5: `{md5}`
- Verification vs configured expected values: {"PASS" if overall else "FAIL"}
- Outputs written:
{out_lines}{wc}
- Tool versions: python={versions.get("python", "unknown")} | git={versions.get("git", "unknown")} | sha256sum={versions.get("sha256sum", "unknown")}

*Traceability: input SHA-256 `{sha256}`.*
"""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="PHASE 00 baseline: verify evidence image and write reports.",
    )
    parser.add_argument("--repo-root", default=None,
                        help="Repository root (default: parent of tools/).")
    parser.add_argument("--image", default=None,
                        help="Firmware image path (default: bin/TroyHDPlatinum_v1_3_0.bin). "
                             "Relative paths resolve against the repo root.")
    parser.add_argument("--reports-dir", default=None,
                        help="Reports directory (default: <repo_root>/reports).")
    parser.add_argument("--evidence-dir", default=None,
                        help="Evidence directory (default: <repo_root>/evidence).")
    parser.add_argument("--expected-size", type=int, default=EXPECTED_SIZE)
    parser.add_argument("--expected-sha256", default=EXPECTED_SHA256)
    parser.add_argument("--expected-md5", default=EXPECTED_MD5)
    parser.add_argument("--check-only", action="store_true",
                        help="Verify hashes and exit without writing any files.")
    parser.add_argument("--make-working-copy", action="store_true",
                        help="Also copy the image to working/ (git-ignored) and verify the copy.")
    parser.add_argument("--working-copy-path", default=None,
                        help="Working-copy destination (default: <repo_root>/working/TroyHDPlatinum_v1_3_0.bin).")
    args = parser.parse_args(argv)

    repo_root = Path(args.repo_root).resolve() if args.repo_root else repo_root_default()
    image_path = resolve_image(repo_root, args.image)
    reports_dir = Path(args.reports_dir).resolve() if args.reports_dir else repo_root / "reports"
    evidence_dir = Path(args.evidence_dir).resolve() if args.evidence_dir else repo_root / "evidence"
    image_rel = rel_display(repo_root, image_path)
    command = shlex.join(["python3", "tools/phase00_baseline.py", *(argv if argv is not None else sys.argv[1:])])

    # --- Missing image: clear error, never fall back to another file. ---
    if not image_path.is_file():
        print(
            f"ERROR: firmware image not found: {image_path}\n"
            f"Expected at {repo_root / DEFAULT_IMAGE_REL} "
            f"(repository-relative: {DEFAULT_IMAGE_REL}).\n"
            f"Place the evidence file there or pass --image <path>. "
            f"Refusing to continue without the evidence image.",
            file=sys.stderr,
        )
        return 2

    # --- Hash the evidence image (read-only). ---
    try:
        st = image_path.stat()
        sha256, md5 = sha256_and_md5(image_path)
    except OSError as exc:
        print(f"ERROR: could not read evidence image {image_path}: {exc}", file=sys.stderr)
        return 2
    size = st.st_size
    mtime_epoch = st.st_mtime
    mtime_utc = datetime.fromtimestamp(mtime_epoch, tz=timezone.utc).isoformat().replace("+00:00", "Z")
    mode_octal = oct(st.st_mode & 0o777)

    size_match = size == args.expected_size
    sha256_match = sha256 == args.expected_sha256.lower()
    md5_match = md5 == args.expected_md5.lower()
    overall = size_match and sha256_match and md5_match

    if not overall:
        print(
            f"ERROR: verification FAILED for {image_rel}\n"
            f"  size:   expected {args.expected_size}, got {size} ({'ok' if size_match else 'MISMATCH'})\n"
            f"  sha256: expected {args.expected_sha256}, got {sha256} ({'ok' if sha256_match else 'MISMATCH'})\n"
            f"  md5:    expected {args.expected_md5}, got {md5} ({'ok' if md5_match else 'MISMATCH'})",
            file=sys.stderr,
        )
        return 1

    versions = collect_tool_versions()
    git = git_info(repo_root, image_path)
    generated_at = utc_now_iso()

    # bin/readme.txt (best effort, for provenance).
    bin_readme: str | None = None
    readme_path = repo_root / "bin" / "readme.txt"
    if readme_path.is_file():
        try:
            bin_readme = readme_path.read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            bin_readme = None

    if args.check_only:
        print(f"OK: {image_rel} verified ({size} bytes, sha256={sha256})")
        return 0

    # Validate ALL destinations before any writes, including hard links and the
    # canonical original when --image points elsewhere.
    hashes_path = reports_dir / "hashes.txt"
    baseline_path = reports_dir / "baseline.md"
    provenance_path = evidence_dir / "provenance.json"
    tool_versions_path = evidence_dir / "tool-versions.txt"
    analysis_log_path = evidence_dir / "analysis-log.md"
    outputs_to_check = [hashes_path, baseline_path, provenance_path, tool_versions_path, analysis_log_path]
    wc_path = (Path(args.working_copy_path).resolve() if args.working_copy_path
               else repo_root / "working" / "TroyHDPlatinum_v1_3_0.bin")
    if args.make_working_copy:
        outputs_to_check.append(wc_path)
    try:
        validate_outputs(outputs_to_check, [image_path, repo_root / DEFAULT_IMAGE_REL])
        if args.make_working_copy and wc_path.exists():
            raise ValueError(f"working copy already exists; refusing to overwrite: {wc_path}")
    except (ValueError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    working_copy: dict | None = None
    if args.make_working_copy:
        wc_path.parent.mkdir(parents=True, exist_ok=True)
        # Exclusive creation protects existing analysis from accidental replacement.
        with image_path.open("rb") as source, wc_path.open("xb") as dest:
            shutil.copyfileobj(source, dest)
        wc_sha256, _ = sha256_and_md5(wc_path)
        working_copy = {
            "path": rel_display(repo_root, wc_path),
            "size_bytes": wc_path.stat().st_size,
            "sha256": wc_sha256,
            "sha256_match": wc_sha256 == sha256,
        }
        if not working_copy["sha256_match"]:
            print(f"ERROR: working copy hash mismatch: {wc_path}", file=sys.stderr)
            return 1

    write_text(hashes_path, build_hashes_txt(
        image_rel=image_rel, size=size, sha256=sha256, md5=md5,
        verified=overall, generated_at=generated_at,
    ))
    write_text(baseline_path, build_baseline_md(
        repo_root=repo_root, image_path=image_path, image_rel=image_rel,
        size=size, sha256=sha256, md5=md5, mtime_utc=mtime_utc,
        mtime_epoch=mtime_epoch, mode_octal=mode_octal,
        expected_size=args.expected_size, expected_sha256=args.expected_sha256,
        expected_md5=args.expected_md5, size_match=size_match,
        sha256_match=sha256_match, md5_match=md5_match, overall=overall,
        git=git, versions=versions, generated_at=generated_at,
        command=command, working_copy=working_copy, bin_readme=bin_readme,
    ))
    write_text(tool_versions_path, build_tool_versions_txt(versions, generated_at, sha256))

    provenance = {
        "schema_version": 1,
        "phase": "PHASE 00",
        "generated_at_utc": generated_at,
        "generator": {"script": "tools/phase00_baseline.py", "version": SCRIPT_VERSION, "command": command},
        "input": {
            "path_relative": image_rel,
            "size_bytes": size,
            "size_mib": round(size / 1048576, 6),
            "sha256": sha256,
            "md5": md5,
            "mtime_utc_environment_supplied": mtime_utc,
            "mtime_epoch": mtime_epoch,
            "mode_octal": mode_octal,
        },
        "expected_values": {
            "size_bytes": args.expected_size,
            "sha256": args.expected_sha256,
            "md5": args.expected_md5,
        },
        "verification": {
            "size_match": size_match,
            "sha256_match": sha256_match,
            "md5_match": md5_match,
            "overall": overall,
        },
        "provenance": {
            "git": git,
            "bin_readme_txt": bin_readme,
            "direct_download_url": None,
            "direct_download_url_note": (
                "Unknown. PLAN.md public listings are leads only, not proof "
                "that the attached bytes are the public release."
            ),
            "plan_references": PLAN_REFERENCES,
        },
        "tool_versions": versions,
        "working_copy": working_copy,
    }
    write_text(provenance_path, json.dumps(provenance, indent=2, sort_keys=True) + "\n")

    outputs = [
        rel_display(repo_root, hashes_path),
        rel_display(repo_root, baseline_path),
        rel_display(repo_root, provenance_path),
        rel_display(repo_root, tool_versions_path),
        rel_display(repo_root, analysis_log_path),
    ]
    if working_copy:
        outputs.append(working_copy["path"])
    write_text(analysis_log_path, build_analysis_log_md(
        generated_at=generated_at, command=command, image_rel=image_rel,
        size=size, sha256=sha256, md5=md5, overall=overall,
        outputs=outputs, versions=versions, working_copy=working_copy,
    ))

    print(f"OK: {image_rel} verified ({size} bytes, sha256={sha256})")
    print(f"Wrote: {', '.join(outputs)}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except OSError as exc:
        print(f"ERROR: I/O failure: {exc}", file=sys.stderr)
        raise SystemExit(2)
