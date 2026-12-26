from __future__ import annotations

import uuid


def executor_lock_parts(grant_id: uuid.UUID) -> tuple[int, int]:
    """The two halves pg_locks shows for the session lock an executor holds on a grant."""
    raw = grant_id.bytes
    return int.from_bytes(raw[:4], "big"), int.from_bytes(raw[4:8], "big")
