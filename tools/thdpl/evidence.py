"""Locating, hashing and describing the immutable firmware evidence.

Design rules encoded here (PHASE 00 of ``PLAN.md``):

* the firmware image is read-only input; helpers open it with ``rb`` only;
* a missing image is a hard error, never a silent fallback to another file;
* the path is configurable (``--image``) but defaults to a repository-relative
  location, so nothing depends on a machine-specific absolute path.
"""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

# ---------------------------------------------------------------------------
# Baseline values recorded in PLAN.md and corroborated against the artifact.
# These are the acceptance criteria of PHASE 00; changing them requires a
# documented reason in reports/baseline.md.
# ---------------------------------------------------------------------------
BASELINE_SIZE = 13_352_976
BASELINE_SHA256 = "802879fc27016158ef5d65dcc61fc279be6a2db4708dbeedac619b028513b258"
BASELINE_MD5 = "7f07fdeb2a83dbd7aeef00f8c96f6b6e"

#: File name of the artifact as supplied by the vendor/repository.
ARTIFACT_NAME = "TroyHDPlatinum_v1_3_0.bin"

#: Provenance: the file was added to the public repository in a single commit.
PROVENANCE_URL = "https://github.com/havaianasdestruido/THDPl-1.3.0/commits/main/bin/TroyHDPlatinum_v1_3_0.bin"

#: Locations searched, in order, when no explicit ``--image`` is given.
#: ``evidence/`` holds the sealed copy; ``bin/`` is the original drop point.
DEFAULT_SEARCH_PATHS = (
    Path("evidence") / ARTIFACT_NAME,
    Path("bin") / ARTIFACT_NAME,
)


class EvidenceError(RuntimeError):
    """Raised when the evidence image is missing or fails an integrity check."""


def sha256_file(path: os.PathLike[str] | str, chunk_size: int = 1 << 20) -> str:
    """Return the lowercase hex SHA-256 of ``path`` (streamed, read-only)."""
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(chunk_size), b""):
            digest.update(chunk)
    return digest.hexdigest()


def md5_file(path: os.PathLike[str] | str, chunk_size: int = 1 << 20) -> str:
    """Return the lowercase hex MD5 of ``path`` (legacy baseline hash)."""
    digest = hashlib.md5()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(chunk_size), b""):
            digest.update(chunk)
    return digest.hexdigest()


def resolve_image(
    explicit: os.PathLike[str] | str | None = None,
    root: os.PathLike[str] | str | None = None,
    search_paths: Iterable[os.PathLike[str] | str] = DEFAULT_SEARCH_PATHS,
) -> Path:
    """Resolve the firmware image path.

    ``explicit`` wins when provided. Otherwise the well-known relative
    locations are tried in order under ``root`` (default: current directory).

    Raises ``EvidenceError`` when nothing is found — never falls back silently
    to an unrelated ``.bin``.
    """
    if explicit is not None:
        candidate = Path(explicit)
        if not candidate.is_file():
            raise EvidenceError(
                f"firmware image not found at {candidate!s}; "
                "pass --image <path> or place the artifact in evidence/ or bin/"
            )
        return candidate

    base = Path(root) if root is not None else Path.cwd()
    tried: list[str] = []
    for relative in search_paths:
        candidate = base / relative
        tried.append(str(candidate))
        if candidate.is_file():
            return candidate

    raise EvidenceError(
        "firmware image not found; looked for:\n  " + "\n  ".join(tried) + "\n"
        "Provide --image <path> or restore the artifact."
    )


def utc_timestamp(ns: int) -> str:
    """Format a ``st_*_ns`` value as an ISO-8601 UTC string.

    ``datetime`` only carries microseconds, so the string is truncated to
    microsecond precision (the exact nanosecond value is stored alongside it as
    ``mtime_ns``).
    """
    return datetime.fromtimestamp(ns // 1_000_000_000, tz=timezone.utc).replace(
        microsecond=(ns // 1000) % 1_000_000
    ).isoformat(timespec="microseconds")


@dataclass(frozen=True)
class ImageInfo:
    """Everything PHASE 00 must record about the artifact."""

    path: Path
    size: int
    sha256: str
    md5: str
    mtime_utc: str
    mtime_ns: int
    readable: bool = True
    extra: dict = field(default_factory=dict)

    @property
    def size_hex(self) -> str:
        return f"0x{self.size:X}"

    @property
    def size_mib(self) -> float:
        return self.size / (1024 * 1024)

    def matches_baseline(self) -> dict[str, bool]:
        """Compare against the PLAN.md baseline values."""
        return {
            "size": self.size == BASELINE_SIZE,
            "sha256": self.sha256 == BASELINE_SHA256,
            "md5": self.md5 == BASELINE_MD5,
        }

    @property
    def integrity_ok(self) -> bool:
        return all(self.matches_baseline().values())

    def as_dict(self) -> dict:
        return {
            "path": str(self.path),
            "size": self.size,
            "size_hex": self.size_hex,
            "size_mib": round(self.size_mib, 6),
            "sha256": self.sha256,
            "md5": self.md5,
            "mtime_utc": self.mtime_utc,
            "mtime_ns": self.mtime_ns,
            "baseline": {
                "size": BASELINE_SIZE,
                "sha256": BASELINE_SHA256,
                "md5": BASELINE_MD5,
            },
            "baseline_match": self.matches_baseline(),
            "integrity_ok": self.integrity_ok,
        }


def describe_image(path: os.PathLike[str] | str) -> ImageInfo:
    """Hash and stat an image. Read-only; raises ``EvidenceError`` if unusable."""
    image = Path(path)
    if not image.is_file():
        raise EvidenceError(f"firmware image not found at {image!s}")
    stat = image.stat()
    return ImageInfo(
        path=image,
        size=stat.st_size,
        sha256=sha256_file(image),
        md5=md5_file(image),
        mtime_utc=utc_timestamp(stat.st_mtime_ns),
        mtime_ns=stat.st_mtime_ns,
    )
