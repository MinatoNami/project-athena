from __future__ import annotations

import uuid
from collections.abc import Mapping
from datetime import datetime
from typing import Any

from sqlalchemy import text
from sqlalchemy.orm import Session

from athena.approvals.plans import IRREVERSIBLE_ACTIONS, canonical_json, dry_run
from athena.executor_credentials import pin_revisions

_INSERT = (
    "INSERT INTO change_record (action, target, parameters, finding_id, advisory_revision, "
    "dry_run_output, dry_run_digest, requester_id) VALUES (:action, :target, "
    "CAST(:parameters AS jsonb), :finding, :revision, CAST(:plan AS jsonb), :digest, "
    ":requester) RETURNING id, action, target, parameters, finding_id, advisory_revision, "
    "dry_run_output, dry_run_digest, requester_id, state, claimed_by_grant, created_at, "
    "updated_at, health_state, window_ends_at, rollback_requested_at, rollback_requested_by, "
    "rollback_reason"
)
_SELECT_FROM = (
    "SELECT id, action, target, parameters, finding_id, advisory_revision, dry_run_output, "
    "dry_run_digest, requester_id, state, claimed_by_grant, created_at, updated_at, "
    "health_state, window_ends_at, rollback_requested_at, rollback_requested_by, rollback_reason "
    "FROM change_record"
)
_SELECT = f"{_SELECT_FROM} WHERE id = :id"


def create_change_record(
    session: Session,
    *,
    action: str,
    target: str,
    parameters: Mapping[str, Any],
    requester_id: uuid.UUID,
    finding_id: uuid.UUID | None,
    advisory_revision: int | None,
) -> dict[str, Any]:
    if action in IRREVERSIBLE_ACTIONS:
        parameters = pin_revisions(session, parameters)
    plan, digest = dry_run(action, target, parameters)
    created = session.execute(
        text(_INSERT),
        {
            "action": action,
            "target": target,
            "parameters": canonical_json(dict(parameters)).decode(),
            "finding": finding_id,
            "revision": advisory_revision,
            "plan": canonical_json(plan).decode(),
            "digest": digest,
            "requester": requester_id,
        },
    ).one()
    return as_dict(created)


def get_change_record(session: Session, record_id: uuid.UUID) -> dict[str, Any] | None:
    row = session.execute(
        text(_SELECT),
        {"id": record_id},
    ).first()
    return as_dict(row) if row is not None else None


def load_change_record(session: Session, record_id: uuid.UUID) -> Any | None:
    return session.execute(text(_SELECT), {"id": record_id}).first()


def as_dict(row: Any) -> dict[str, Any]:
    return {
        "id": str(row.id),
        "action": row.action,
        "target": row.target,
        "parameters": row.parameters,
        "finding_id": str(row.finding_id) if row.finding_id else None,
        "advisory_revision": row.advisory_revision,
        "dry_run_output": row.dry_run_output,
        "dry_run_digest": row.dry_run_digest.strip(),
        "requester_id": str(row.requester_id),
        "state": row.state,
        "claimed_by_grant": str(row.claimed_by_grant) if row.claimed_by_grant else None,
        "created_at": row.created_at.isoformat(),
        "updated_at": row.updated_at.isoformat(),
        "health_state": row.health_state,
        "window_ends_at": _iso(row.window_ends_at),
        "rollback_requested_at": _iso(row.rollback_requested_at),
        "rollback_requested_by": row.rollback_requested_by,
        "rollback_reason": row.rollback_reason,
    }


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value is not None else None


def list_change_records(
    session: Session, *, state: str | None, limit: int, offset: int
) -> tuple[list[dict[str, Any]], int]:
    where = "WHERE state = :state " if state is not None else ""
    params = {"state": state, "limit": limit, "offset": offset}
    rows = session.execute(
        text(
            f"{_SELECT_FROM} {where}"  # noqa: S608
            "ORDER BY created_at DESC, id LIMIT :limit OFFSET :offset"
        ),
        params,
    ).all()
    total = session.execute(
        text(f"SELECT count(*) FROM change_record {where}"),  # noqa: S608
        params,
    ).scalar_one()
    return [as_dict(r) for r in rows], int(total)
