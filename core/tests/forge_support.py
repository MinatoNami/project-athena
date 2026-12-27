from __future__ import annotations

from collections.abc import Iterable

from athena.remediation.upgrade import DIRECTORY, FILE


def kind_in(files: Iterable[str], path: str) -> str | None:
    """What `path` is in a commit that holds just these files."""
    if path in files:
        return FILE
    return DIRECTORY if any(name.startswith(f"{path}/") for name in files) else None
