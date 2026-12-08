"""THDPl (Troy HD Platinum v1.3.0) firmware research toolkit.

This package holds the reproducible, read-only tooling described in ``PLAN.md``.
Every module in here must obey the operating rules of the plan:

* the supplied firmware image is treated as immutable evidence,
* no tool may silently fall back to a different file,
* every derived artifact is traceable to an input digest and a documented command.

Phase 00 (``tools/baseline.py``) implements evidence preservation.
Phase 01 (``tools/scan_image.py``) adds container parsing and the
byte-accurate region map. Later phases add carving, decoding and
disassembly helpers.
"""

__version__ = "0.2.0"
__all__ = ["__version__"]
