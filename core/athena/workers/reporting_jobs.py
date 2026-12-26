from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import structlog

from athena.db.base import session_scope
from athena.queue.registry import handler
from athena.reporting import ReportingConfig, remind

log = structlog.get_logger(__name__)


@handler("reporting.remind")
def remind_deadlines(payload: dict[str, Any]) -> dict[str, Any]:
    with session_scope() as session:
        outcome = remind(session, config=ReportingConfig.from_settings(), now=datetime.now(UTC))
    if outcome["raised"]:
        log.info("reporting.reminded", **outcome)
    return outcome
