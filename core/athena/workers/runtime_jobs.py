from __future__ import annotations

from typing import Any

import structlog

from athena.db.base import session_scope
from athena.queue.registry import handler
from athena.runtime.deployments import record_deployments

log = structlog.get_logger(__name__)

DEPLOYMENTS_JOB = "runtime.deployments"


@handler(DEPLOYMENTS_JOB)
def collect_deployments(payload: dict[str, Any]) -> dict[str, Any]:
    with session_scope() as session:
        counts = record_deployments(session)
    log.info("runtime.deployments", **counts)
    return counts
