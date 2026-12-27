from __future__ import annotations

from typing import Any

from athena.db.base import session_scope
from athena.investigation.compromise import ASSESS_JOB, evaluate_compromise
from athena.queue.registry import handler


@handler(ASSESS_JOB)
def assess_compromise(payload: dict[str, Any]) -> dict[str, Any]:
    with session_scope() as session:
        return evaluate_compromise(session, payload["finding_id"])
