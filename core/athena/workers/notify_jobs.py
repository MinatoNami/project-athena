from __future__ import annotations

from typing import Any

import structlog

from athena.db.base import session_scope
from athena.notify import dispatch
from athena.notify.outbound import DELIVER_JOB, deliver
from athena.queue.registry import handler

log = structlog.get_logger(__name__)


@handler("notify.dispatch")
def dispatch_notifications(payload: dict[str, Any]) -> dict[str, Any]:
    with session_scope() as session:
        return dispatch(session)


@handler(DELIVER_JOB)
def deliver_notification(payload: dict[str, Any]) -> dict[str, Any]:
    return deliver(payload["delivery_id"])
