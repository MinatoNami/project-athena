from __future__ import annotations

import uuid
from typing import Any, Literal, NoReturn

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import text
from sqlalchemy.orm import Session

from athena.api.deps import Principal, approve_with_step_up, can_read, db
from athena.approvals.attention import stuck_applying
from athena.approvals.records import get_change_record, list_change_records
from athena.approvals.verification import runs_for, runs_for_many
from athena.audit import record, record_isolated

router = APIRouter(tags=["changes"])

DENIED = "CHANGE_ROLLBACK_DENIED"


class RollbackRequest(BaseModel):
    reason: str = Field(min_length=1, max_length=2000)


def _deny(principal: Principal, subject: str, status_code: int, reason: str) -> NoReturn:
    record_isolated(
        actor=principal.actor,
        action=DENIED,
        subject=subject,
        detail={"status": status_code, "reason": reason},
    )
    raise HTTPException(status_code, reason)


ChangeState = Literal[
    "proposed",
    "approved",
    "applying",
    "verified",
    "rolled_back",
    "needs_human",
    "failed",
    "cancelled",
]


@router.get("/change-records")
def change_records(
    state: ChangeState | None = None,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0, le=100_000),
    _: Principal = Depends(can_read),
    session: Session = Depends(db),
) -> dict[str, Any]:
    rows, total = list_change_records(session, state=state, limit=limit, offset=offset)
    runs = runs_for_many(session, [r["id"] for r in rows])
    for row in rows:
        row["verifications"] = runs[row["id"]]
    return {"change_records": rows, "total": total, "limit": limit, "offset": offset}


@router.post("/change-records/{record_id}/rollback", status_code=status.HTTP_202_ACCEPTED)
def request_rollback(
    record_id: uuid.UUID,
    body: RollbackRequest,
    principal: Principal = Depends(approve_with_step_up),
    session: Session = Depends(db),
) -> dict[str, Any]:
    subject = f"change_record:{record_id}"
    change = session.execute(
        text(
            "SELECT state, health_state, rollback_requested_at, "
            "window_ends_at IS NOT NULL AND window_ends_at > now() AS in_window "
            "FROM change_record WHERE id = :id FOR UPDATE"
        ),
        {"id": record_id},
    ).first()
    if change is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Change record not found")
    if change.state != "verified":
        _deny(principal, subject, status.HTTP_409_CONFLICT, "only a verified change rolls back")
    if change.rollback_requested_at is not None:
        _deny(principal, subject, status.HTTP_409_CONFLICT, "a rollback is already requested")
    if not change.in_window or change.health_state not in ("watching", "passed"):
        _deny(
            principal,
            subject,
            status.HTTP_409_CONFLICT,
            "the change is outside its rollback window",
        )
    session.execute(
        text(
            "UPDATE change_record SET rollback_requested_at = now(), "
            "rollback_requested_by = :actor, rollback_reason = :reason WHERE id = :id"
        ),
        {"actor": principal.actor, "reason": body.reason, "id": record_id},
    )
    record(
        session,
        actor=principal.actor,
        action="CHANGE_ROLLBACK_REQUESTED",
        subject=subject,
        detail={"reason": body.reason},
    )
    found = get_change_record(session, record_id)
    found["verifications"] = runs_for(session, record_id)
    return found


@router.get("/executor/reconciliation")
def reconciliation(
    _: Principal = Depends(can_read),
    session: Session = Depends(db),
) -> dict[str, Any]:
    return {"stuck_applying": stuck_applying(session)}
