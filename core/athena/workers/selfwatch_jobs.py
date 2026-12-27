from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import structlog

from athena.db.base import session_scope
from athena.queue.registry import handler
from athena.selfwatch import WatchConfig, run

log = structlog.get_logger(__name__)


@handler("selfwatch.evaluate")
def evaluate(payload: dict[str, Any]) -> dict[str, Any]:
    with session_scope() as session:
        outcome = run(session, now=datetime.now(UTC), config=WatchConfig.from_settings())
    log.info("selfwatch.evaluated", **outcome)
    return outcome
