from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import text
from sqlalchemy.orm import Session

from athena.audit import record
from athena.notify.approvals import notify_change
from athena.notify.message import NEEDS_HUMAN_KIND, STUCK_KIND

ACTOR = "system:changes"
BATCH = 50

_LOCK_HELD = text(
    "SELECT EXISTS (SELECT 1 FROM pg_locks WHERE locktype = 'advisory' "
    "AND classid::bigint = :high AND objid::bigint = :low AND objsubid = 1 AND granted)"
)


def executor_lock_parts(grant_id: uuid.UUID) -> tuple[int, int]:
    raw = grant_id.bytes
    return int.from_bytes(raw[:4], "big"), int.from_bytes(raw[4:8], "big")


def executor_holds(session: Session, grant_id: uuid.UUID) -> bool:
    high, low = executor_lock_parts(grant_id)
    return bool(session.execute(_LOCK_HELD, {"high": high, "low": low}).scalar_one())


def escalate_needs_human(session: Session) -> list[str]:
    rows = session.execute(
        text(
            "SELECT id, action, claimed_by_grant FROM change_record "
            "WHERE state = 'needs_human' AND attention_notified_at IS NULL "
            "ORDER BY updated_at, id LIMIT :batch FOR UPDATE SKIP LOCKED"
        ),
        {"batch": BATCH},
    ).all()
    escalated = []
    for row in rows:
        reach = notify_change(session, change_record_id=row.id, kind=NEEDS_HUMAN_KIND)
        session.execute(
            text(
                "UPDATE change_record SET attention_notified_at = now() "
                "WHERE id = :id AND attention_notified_at IS NULL"
            ),
            {"id": row.id},
        )
        record(
            session,
            actor=ACTOR,
            action="CHANGE_ESCALATED",
            subject=f"change_record:{row.id}",
            detail={
                "state": "needs_human",
                "action": row.action,
                "grant_id": str(row.claimed_by_grant) if row.claimed_by_grant else None,
                "notification_id": str(reach.notification_id),
                "channels_queued": reach.channels_queued,
            },
        )
        escalated.append(str(row.id))
    return escalated


def stuck_applying(session: Session) -> list[dict[str, Any]]:
    rows = session.execute(
        text(
            "SELECT id, action, target, claimed_by_grant, updated_at FROM change_record "
            "WHERE state = 'applying' ORDER BY updated_at, id"
        )
    ).all()
    return [
        {
            "change_record_id": str(row.id),
            "action": row.action,
            "target": row.target,
            "grant_id": str(row.claimed_by_grant),
            "applying_since": row.updated_at.isoformat(),
        }
        for row in rows
        if not executor_holds(session, row.claimed_by_grant)
    ]


def reconcile_at_startup(session: Session) -> list[dict[str, Any]]:
    stuck = stuck_applying(session)
    for entry in stuck:
        record(
            session,
            actor=ACTOR,
            action="CHANGE_STUCK_APPLYING",
            subject=f"change_record:{entry['change_record_id']}",
            detail={
                "grant_id": entry["grant_id"],
                "action": entry["action"],
                "applying_since": entry["applying_since"],
            },
        )
        notify_change(session, change_record_id=entry["change_record_id"], kind=STUCK_KIND)
    return stuck
