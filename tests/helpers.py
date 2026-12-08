"""Shared test helpers.

Tests never touch ``bin/`` or ``evidence/`` destructively: they operate on
temporary copies, or read the real artifact read-only when it is present.
"""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
TOOLS_DIR = REPO_ROOT / "tools"
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

ARTIFACT = REPO_ROOT / "evidence" / "TroyHDPlatinum_v1_3_0.bin"
FALLBACK_ARTIFACT = REPO_ROOT / "bin" / "TroyHDPlatinum_v1_3_0.bin"


def artifact_path() -> Path:
    """Return the best available copy of the vendor artifact."""
    for candidate in (ARTIFACT, FALLBACK_ARTIFACT):
        if candidate.is_file():
            return candidate
    raise unittest.SkipTest("firmware artifact not present in evidence/ or bin/")


class TempDirTestCase(unittest.TestCase):
    """Test case with an isolated temporary working directory."""

    def setUp(self) -> None:  # noqa: D102
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self._old_cwd = Path.cwd()
        os.chdir(self.tmp)
        self.addCleanup(self._cleanup)

    def _cleanup(self) -> None:
        os.chdir(self._old_cwd)
        self._tmp.cleanup()
