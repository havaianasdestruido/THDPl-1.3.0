"""Artifact identity helpers: resolution, digests, stat records, hex dumps.

All functions are read-only with respect to the firmware image. The only
function that mutates anything on disk is :func:`make_readonly`, which is
applied exclusively to the *evidence copy*, never to the supplied image.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import stat as statmod
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Mapping

# --------------------------------------------------------------------------- #
# Constants
# --------------------------------------------------------------------------- #

#: Repository root (``<repo>/tools/thdpl/artifact.py`` -> ``<repo>``).
REPO_ROOT = Path(__file__).resolve().parents[2]

#: Default location of the supplied image, relative to the repository root.
DEFAULT_INPUT = Path("bin") / "TroyHDPlatinum_v1_3_0.bin"

#: Environment variable that can point the tooling at another copy.
ENV_INPUT = "THDPL_INPUT"

#: Stream chunk size used for hashing (1 MiB).
CHUNK_SIZE = 1 << 20

#: Digests recorded for every artifact (sha256 is canonical).
ALGORITHMS = ("sha256", "md5", "sha1")

#: Committed record of what the artifact is expected to be.
EXPECTATIONS_PATH = REPO_ROOT / "evidence" / "artifact-expectations.json"


class ArtifactError(RuntimeError):
    """Raised when the firmware image is missing, unreadable or unexpected.

    The plan requires a hard stop in that situation, so callers turn this into
    a non-zero exit status instead of continuing with a substitute file.
    """


# --------------------------------------------------------------------------- #
# Path resolution
# --------------------------------------------------------------------------- #


def resolve_input(explicit: str | os.PathLike[str] | None = None) -> Path:
    """Resolve the firmware image path without ever substituting another file.

    Resolution order: explicit argument, ``$THDPL_INPUT``, then
    ``bin/TroyHDPlatinum_v1_3_0.bin``. Relative paths are tried against the
    current working directory first and then against the repository root, so the
    tooling works from any subdirectory.

    Raises:
        ArtifactError: if nothing at the resolved location is a regular file.
    """
    raw = explicit or os.environ.get(ENV_INPUT) or DEFAULT_INPUT
    candidate = Path(raw).expanduser()
    tried: list[Path] = []

    if candidate.is_absolute():
        candidates = [candidate]
    else:
        candidates = [Path.cwd() / candidate, REPO_ROOT / candidate]

    for path in candidates:
        tried.append(path)
        if path.is_file():
            return path

    tried_txt = ", ".join(str(p) for p in tried)
    raise ArtifactError(
        f"firmware image not found (tried: {tried_txt}). "
        f"Place the supplied image at {DEFAULT_INPUT.as_posix()} relative to the "
        f"repository root, pass --input, or set ${ENV_INPUT}. Refusing to "
        f"continue with any other file."
    )


# --------------------------------------------------------------------------- #
# Hashing
# --------------------------------------------------------------------------- #


def digests(path: str | os.PathLike[str], algorithms: Iterable[str] = ALGORITHMS) -> dict[str, str]:
    """Stream ``path`` once and return ``{algorithm: hexdigest}``."""
    hashers = {name: hashlib.new(name) for name in algorithms}
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(CHUNK_SIZE)
            if not chunk:
                break
            for hasher in hashers.values():
                hasher.update(chunk)
    return {name: hasher.hexdigest() for name, hasher in hashers.items()}


def digest_bytes(data: bytes, algorithms: Iterable[str] = ALGORITHMS) -> dict[str, str]:
    """Return ``{algorithm: hexdigest}`` for an in-memory buffer."""
    return {name: hashlib.new(name, data).hexdigest() for name in algorithms}


# --------------------------------------------------------------------------- #
# Stat records
# --------------------------------------------------------------------------- #


def _iso_utc(timestamp: float) -> str:
    return datetime.fromtimestamp(timestamp, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def display_path(path: str | os.PathLike[str]) -> str:
    """Repository-relative display form of ``path`` (absolute if outside the repo).

    Reports must not embed machine-specific absolute paths, so every recorded
    location goes through here before it is written to disk.
    """
    try:
        return Path(path).resolve().relative_to(REPO_ROOT).as_posix()
    except ValueError:
        return str(path)


def is_readonly(path: str | os.PathLike[str]) -> bool:
    """True when no write permission bit is set for owner, group or other."""
    mode = statmod.S_IMODE(os.stat(path).st_mode)
    writable = statmod.S_IWUSR | statmod.S_IWGRP | statmod.S_IWOTH
    return not bool(mode & writable)


def make_readonly(path: str | os.PathLike[str]) -> None:
    """Drop all write permission bits (``0444``) from ``path``."""
    os.chmod(path, statmod.S_IRUSR | statmod.S_IRGRP | statmod.S_IROTH)


@dataclass(frozen=True)
class StatRecord:
    """Filesystem metadata recorded for provenance purposes."""

    path: str
    size: int
    size_hex: str
    mode: str
    readonly: bool
    mtime_utc: str
    ctime_utc: str

    @classmethod
    def of(cls, path: str | os.PathLike[str]) -> "StatRecord":
        st = os.stat(path)
        return cls(
            path=str(path),
            size=st.st_size,
            size_hex=f"0x{st.st_size:X}",
            mode=f"{statmod.S_IMODE(st.st_mode):04o}",
            readonly=is_readonly(path),
            mtime_utc=_iso_utc(st.st_mtime),
            ctime_utc=_iso_utc(st.st_ctime),
        )

    def as_dict(self, path: str | None = None) -> dict[str, object]:
        """Serialise the record; ``path`` overrides the stored (absolute) location."""
        return {
            "path": path if path is not None else self.path,
            "size": self.size,
            "size_hex": self.size_hex,
            "mode": self.mode,
            "readonly": self.readonly,
            "mtime_utc": self.mtime_utc,
            "ctime_utc": self.ctime_utc,
        }


# --------------------------------------------------------------------------- #
# Byte sampling and hex dumps
# --------------------------------------------------------------------------- #


def sample_bytes(path: str | os.PathLike[str], offset: int, length: int) -> bytes:
    """Read ``length`` bytes at ``offset`` from ``path``.

    Raises:
        ArtifactError: if the requested window is outside the file.
    """
    size = os.path.getsize(path)
    if offset < 0 or length < 0 or offset + length > size:
        raise ArtifactError(
            f"window [{offset:#x}, {offset + length:#x}) is outside {path} ({size:#x} bytes)"
        )
    with open(path, "rb") as handle:
        handle.seek(offset)
        return handle.read(length)


def hexdump(data: bytes, base: int = 0, width: int = 16) -> str:
    """Return an ``od -A x -t x1z``-style hex dump, implemented in pure Python.

    Keeping this in Python means the report rendering does not depend on
    coreutils being installed on the analysis host.
    """
    lines: list[str] = []
    for start in range(0, len(data), width):
        chunk = data[start : start + width]
        hex_part = " ".join(f"{byte:02x}" for byte in chunk)
        hex_part = hex_part.ljust(width * 3 - 1)
        text = "".join(chr(byte) if 32 <= byte < 127 else "." for byte in chunk)
        lines.append(f"{base + start:08x} {hex_part}  >{text}<")
    return "\n".join(lines)


# --------------------------------------------------------------------------- #
# Expectations
# --------------------------------------------------------------------------- #


REQUIRED_EXPECTATION_KEYS = (
    "artifact",
    "canonical_path",
    "size_bytes",
    "sha256",
    "md5",
    "sha1",
    "provenance",
    "recorded_by",
)


def load_expectations(path: str | os.PathLike[str] = EXPECTATIONS_PATH) -> dict[str, object]:
    """Load and validate the committed record of the expected artifact identity."""
    location = Path(path)
    if not location.is_file():
        raise ArtifactError(
            f"expectations record missing: {location}. This file is committed and "
            f"must not be deleted silently."
        )
    try:
        record = json.loads(location.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:  # pragma: no cover - defensive
        raise ArtifactError(f"expectations record is not valid JSON: {location}: {exc}") from exc
    missing = [key for key in REQUIRED_EXPECTATION_KEYS if key not in record]
    if missing:
        raise ArtifactError(
            f"expectations record {location} is missing keys: {', '.join(missing)}"
        )
    return record


def compare_with_expectations(
    actual: Mapping[str, object], expected: Mapping[str, object]
) -> list[str]:
    """Return human-readable mismatches between measured and expected identity."""
    problems: list[str] = []
    if int(actual["size_bytes"]) != int(expected["size_bytes"]):
        problems.append(
            f"size mismatch: measured {actual['size_bytes']} bytes "
            f"({actual['size_hex']}), expected {expected['size_bytes']} bytes"
        )
    for algorithm in ("sha256", "md5", "sha1"):
        measured = str(actual["digests"][algorithm]).lower()  # type: ignore[index]
        wanted = str(expected[algorithm]).lower()
        if measured != wanted:
            problems.append(f"{algorithm} mismatch: measured {measured}, expected {wanted}")
    return problems


# --------------------------------------------------------------------------- #
# Environment
# --------------------------------------------------------------------------- #


def environment_snapshot() -> dict[str, object]:
    """Capture a small, stable description of the analysis host."""
    info: dict[str, object] = {
        "python_version": platform.python_version(),
        "python_implementation": platform.python_implementation(),
        "platform": platform.platform(),
        "system": platform.system(),
        "machine": platform.machine(),
        "processor": platform.processor() or "unknown",
        "cpu_count": os.cpu_count(),
        "hostname": platform.node(),
    }
    try:
        meminfo = Path("/proc/meminfo").read_text(encoding="utf-8").splitlines()
        for line in meminfo:
            if line.startswith("MemTotal:"):
                info["mem_total"] = line.split(":", 1)[1].strip()
                break
    except OSError:  # pragma: no cover - non-Linux hosts
        pass
    return info


def git_snapshot() -> dict[str, object]:
    """Record HEAD, branch and dirty state of the analysis repository."""
    import subprocess

    def run(*args: str) -> str:
        try:
            completed = subprocess.run(
                ["git", *args],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                check=False,
                timeout=20,
            )
        except (OSError, subprocess.SubprocessError):  # pragma: no cover
            return ""
        return completed.stdout.strip()

    status = run("status", "--porcelain")
    return {
        "commit": run("rev-parse", "HEAD"),
        "branch": run("rev-parse", "--abbrev-ref", "HEAD"),
        "dirty": bool(status),
        "dirty_entries": len(status.splitlines()) if status else 0,
    }
