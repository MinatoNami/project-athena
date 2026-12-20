from __future__ import annotations

from typing import Any

import structlog

from athena.approvals.observations import record_observations
from athena.db.base import session_scope
from athena.queue.registry import handler

log = structlog.get_logger(__name__)

OBSERVATIONS_JOB = "connector.observations"


@handler(OBSERVATIONS_JOB)
def collect_observations(payload: dict[str, Any]) -> dict[str, Any]:
    with session_scope() as session:
        counts = record_observations(session)
    log.info("connector.observations", **counts)
    return counts
