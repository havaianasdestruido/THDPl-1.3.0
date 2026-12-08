"""Probe and record the analysis toolchain (versions, availability, limits).

``PLAN.md`` PHASE 00 requires: "Record tool versions and commands for every
operation". This module produces a machine-readable and human-readable
inventory of what the analysis host actually provides, including a list of
tools that the plan references but that are *not* installed (so later phases do
not silently assume them).
"""

from __future__ import annotations

import importlib
import shutil
import subprocess
from pathlib import Path

#: External tools worth probing, with the flag used to extract a version.
TOOL_PROBES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("python3", ("--version",)),
    ("pip", ("--version",)),
    ("git", ("--version",)),
    ("strings", ("--version",)),
    ("od", ("--version",)),
    ("sha256sum", ("--version",)),
    ("md5sum", ("--version",)),
    ("file", ("--version",)),
    ("binwalk", ("--version",)),
    ("rizin", ("-v",)),
    ("radare2", ("-v",)),
    ("ghidra", ("-version",)),
    ("objdump", ("--version",)),
    ("readelf", ("--version",)),
    ("7z", ("i",)),
    ("unzip", ("-v",)),
    ("gzip", ("--version",)),
    ("bzip2", ("--help",)),
    ("xz", ("--version",)),
    ("zstd", ("--version",)),
    ("lz4", ("--version",)),
    ("openssl", ("version",)),
    ("gcc", ("--version",)),
    ("make", ("--version",)),
    ("jq", ("--version",)),
    ("curl", ("--version",)),
    ("wget", ("--version",)),
)

#: Python standard-library modules the later decode phases rely on.
MODULE_PROBES: tuple[str, ...] = (
    "hashlib",
    "zlib",
    "gzip",
    "bz2",
    "lzma",
    "struct",
    "binascii",
    "json",
    "csv",
    "unittest",
    "argparse",
    "dataclasses",
    "subprocess",
    "pathlib",
)

#: Third-party packages that would help but are optional.
OPTIONAL_PACKAGES: tuple[str, ...] = ("pytest", "capstone", "lief", "yara", "pillow")


def _first_line(text: str, limit: int = 160) -> str:
    for line in text.splitlines():
        line = line.strip()
        if line:
            return line[:limit]
    return ""


def probe_tool(name: str, args: tuple[str, ...]) -> dict[str, object]:
    """Return ``{name, path, available, version}`` for one external tool."""
    path = shutil.which(name)
    if path is None:
        return {"name": name, "path": None, "available": False, "version": None, "exit_status": None}
    try:
        completed = subprocess.run(
            [path, *args],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        output = _first_line(completed.stdout) or _first_line(completed.stderr)
        status = completed.returncode
    except (OSError, subprocess.SubprocessError) as exc:  # pragma: no cover - env specific
        output, status = f"probe failed: {exc}", None
    return {
        "name": name,
        "path": path,
        "available": True,
        "version": output,
        "exit_status": status,
    }


def probe_module(name: str) -> dict[str, object]:
    try:
        module = importlib.import_module(name)
    except Exception as exc:  # noqa: BLE001 - any import failure means "not usable"
        return {"name": name, "available": False, "version": None, "error": str(exc)}
    version = getattr(module, "__version__", None)
    return {
        "name": name,
        "available": True,
        "version": version or "stdlib",
        "origin": getattr(module, "__file__", None),
    }


def collect_tooling() -> dict[str, object]:
    """Probe the whole toolchain and return the inventory as plain data."""
    return {
        "external_tools": [probe_tool(name, args) for name, args in TOOL_PROBES],
        "stdlib_modules": [probe_module(name) for name in MODULE_PROBES],
        "optional_packages": [probe_module(name) for name in OPTIONAL_PACKAGES],
    }


def render_tooling_markdown(inventory: dict[str, object], header_lines: list[str]) -> str:
    """Render the inventory as Markdown tables."""
    tools = inventory["external_tools"]
    modules = inventory["stdlib_modules"]
    optional = inventory["optional_packages"]

    missing = [t["name"] for t in tools if not t["available"]]  # type: ignore[index]
    lines: list[str] = []
    lines.extend(header_lines)
    lines.append("")
    lines.append("## External tools")
    lines.append("")
    lines.append("| Tool | Status | Version / path |")
    lines.append("|---|---|---|")
    for tool in tools:  # type: ignore[assignment]
        if tool["available"]:
            status = "available"
            detail = tool["version"] or ""
            if tool["path"] and tool["path"] != tool["name"]:
                detail = f"{detail} (`{tool['path']}`)".strip()
        else:
            status = "**missing**"
            detail = "not found on `PATH`"
        lines.append(f"| `{tool['name']}` | {status} | {detail} |")
    lines.append("")
    lines.append("## Python standard-library modules")
    lines.append("")
    lines.append("| Module | Status | Version / origin |")
    lines.append("|---|---|---|")
    for module in modules:  # type: ignore[assignment]
        status = "available" if module["available"] else "**missing**"
        detail = module.get("version") or module.get("error") or ""
        lines.append(f"| `{module['name']}` | {status} | {detail} |")
    lines.append("")
    lines.append("## Optional third-party packages")
    lines.append("")
    lines.append("| Package | Status | Notes |")
    lines.append("|---|---|---|")
    for package in optional:  # type: ignore[assignment]
        status = "available" if package["available"] else "not installed"
        detail = package.get("version") or package.get("error") or ""
        lines.append(f"| `{package['name']}` | {status} | {str(detail)[:120]} |")
    lines.append("")
    lines.append("## Impact of missing tools")
    lines.append("")
    if missing:
        lines.append(
            "The following tools referenced by `PLAN.md` are not present on this "
            "host, so PHASE 00 does not depend on them: "
            + ", ".join(f"`{name}`" for name in missing)
            + "."
        )
        lines.append("")
        lines.append(
            "Consequences for later phases: no `binwalk` means signature scanning and "
            "carving must be implemented in `tools/` with the Python standard library "
            "(already feasible: `zlib`, `bz2`, `lzma`, `struct` are available); no "
            "`rizin`/`radare2`/`ghidra` means PHASE 05 and PHASE 07 cannot use a "
            "stock disassembler until one is installed or a minimal disassembler is "
            "written. This is recorded as a tooling gap, not worked around with "
            "unverified output."
        )
    else:
        lines.append("All probed tools are available.")
    lines.append("")
    return "\n".join(lines)


def inventory_paths(reports_dir: Path) -> tuple[Path, Path]:
    return reports_dir / "tooling.json", reports_dir / "tooling.md"
