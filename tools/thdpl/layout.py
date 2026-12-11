"""Case directory layout for the firmware research workspace.

The layout follows the ``Suggested repository layout`` block in ``PLAN.md``.
Directories that will only be populated in later phases are created eagerly and
kept in version control with a ``.gitkeep`` placeholder; bulky generated data
(``evidence/*.bin``, ``work/``) is deliberately excluded from Git.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from .artifact import REPO_ROOT

#: Directories that must exist for the analysis to be reproducible.
CASE_DIRECTORIES: tuple[str, ...] = (
    "evidence",
    "tools",
    "reports",
    "segments/raw",
    "decoded",
    "analysis",
    "disassembly",
    "disassembly/listings",
    "disassembly/prototype",
    "decompilation/auto",
    "decompilation/reviewed",
    "resources",
    "reconstruction/src",
    "reconstruction/include",
    "tests",
    "work",
)

#: Directories that hold generated data and are therefore git-ignored.
UNTRACKED_DIRECTORIES: tuple[str, ...] = ("work", "evidence")


@dataclass(frozen=True)
class CaseLayout:
    """Resolved, absolute view of the case directories."""

    root: Path

    def path(self, relative: str) -> Path:
        return self.root / relative

    @property
    def evidence_dir(self) -> Path:
        return self.path("evidence")

    @property
    def reports_dir(self) -> Path:
        return self.path("reports")

    @property
    def work_dir(self) -> Path:
        return self.path("work")

    def as_dict(self) -> dict[str, str]:
        return {name: str(self.path(name)) for name in CASE_DIRECTORIES}


def default_layout(root: Path | None = None) -> CaseLayout:
    return CaseLayout(root=Path(root) if root is not None else REPO_ROOT)


def create_case_directories(layout: CaseLayout) -> list[Path]:
    """Create every case directory; return the ones that were newly created.

    Empty directories outside the untracked set receive a ``.gitkeep`` file so
    that the structure survives a clone (Git does not track empty directories).
    """
    created: list[Path] = []
    for relative in CASE_DIRECTORIES:
        directory = layout.path(relative)
        if directory.is_dir():
            continue
        directory.mkdir(parents=True, exist_ok=True)
        created.append(directory)
        if not any(relative == untracked or relative.startswith(f"{untracked}/")
                   for untracked in UNTRACKED_DIRECTORIES):
            (directory / ".gitkeep").touch()
    return created
