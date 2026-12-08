"""THDPl firmware research toolkit.

Small, dependency-free helpers shared by the command-line tools in ``tools/``.

Every tool in this package is strictly read-only with respect to the firmware
image: the artifact under ``evidence/`` (or ``bin/`` before it is sealed) is
opened with ``rb`` only, and no tool ever writes to that path.
"""

from .evidence import (  # noqa: F401
    BASELINE_SIZE,
    BASELINE_SHA256,
    BASELINE_MD5,
    EvidenceError,
    ImageInfo,
    describe_image,
    resolve_image,
    sha256_file,
    md5_file,
)
from .ledger import Ledger, LedgerEntry  # noqa: F401

__all__ = [
    "BASELINE_SIZE",
    "BASELINE_SHA256",
    "BASELINE_MD5",
    "EvidenceError",
    "ImageInfo",
    "describe_image",
    "resolve_image",
    "sha256_file",
    "md5_file",
    "Ledger",
    "LedgerEntry",
]

__version__ = "0.1.0"
