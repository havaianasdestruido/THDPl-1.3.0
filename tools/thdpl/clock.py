"""Deterministic clock helper.

Report generation embeds timestamps. For byte-for-byte reproducible output the
timestamp can be pinned with the ``THDPL_TIMESTAMP`` environment variable (the
same spirit as ``SOURCE_DATE_EPOCH``). Tests use this to assert determinism.
"""

from __future__ import annotations

import os
from datetime import datetime, timezone

ENV_VAR = "THDPL_TIMESTAMP"


def utc_now() -> datetime:
    """Return the current UTC time, or the pinned value from the environment."""
    pinned = os.environ.get(ENV_VAR)
    if pinned:
        try:
            value = datetime.fromisoformat(pinned)
        except ValueError as exc:  # pragma: no cover - defensive
            raise ValueError(f"{ENV_VAR} is not a valid ISO-8601 timestamp: {pinned!r}") from exc
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)
    return datetime.now(timezone.utc)


def utc_now_iso() -> str:
    return utc_now().isoformat(timespec="seconds")
