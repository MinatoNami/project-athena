from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import structlog

from athena.db.base import session_scope
from athena.nodes.fleet import sweep_statuses
from athena.queue.registry import handler

log = structlog.get_logger(__name__)

STATUS_SWEEP_KIND = "nodes.status_sweep"


@handler(STATUS_SWEEP_KIND)
def status_sweep(payload: dict[str, Any]) -> dict[str, Any]:
    with session_scope() as session:
        changed = sweep_statuses(session, datetime.now(UTC))
    if changed:
        log.info("nodes.status_changed", changes=changed)
    return {"status": "succeeded", "changed": changed}
