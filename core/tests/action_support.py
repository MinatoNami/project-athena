from __future__ import annotations

import secrets
import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import text

from athena.audit import record
from tests.signer_support import make_change_record, make_user


def requester(session) -> uuid.UUID:
    return make_user(session.connection(), "operator")


def applied_change(session, finding_id, user_id, *, state: str | None = None) -> uuid.UUID:
    change = make_change_record(
        session.connection(), user_id, finding_id=finding_id, advisory_revision=1
    )
    record(
        session,
        actor="executor",
        action="CHANGE_APPLIED",
        subject=f"change_record:{change}",
        detail={"record_state": "verified", "action": "noop"},
    )
    if state is not None:
        set_change_state(session, change, state)
    return change


def set_change_state(session, change, state: str) -> None:
    connection = session.connection()
    connection.execute(text("SET LOCAL session_replication_role = replica"))
    connection.execute(
        text("UPDATE change_record SET state = :state WHERE id = :id"),
        {"state": state, "id": change},
    )
    connection.execute(text("SET LOCAL session_replication_role = origin"))


def verification_run(
    session, change, finding_id, *, state: str = "resolved", at: datetime | None = None
) -> uuid.UUID:
    at = at or datetime.now(UTC)
    return (
        session.connection()
        .execute(
            text(
                "INSERT INTO verification_run (change_record_id, finding_id, prior_state, state, "
                "reason, deadline_at, created_at, completed_at) VALUES (:change, :finding, "
                "'discovered', :state, 'test', :deadline, :created, :completed) RETURNING id"
            ),
            {
                "change": change,
                "finding": finding_id,
                "state": state,
                "deadline": at + timedelta(hours=1),
                "created": at - timedelta(minutes=5),
                "completed": None if state == "scanning" else at,
            },
        )
        .scalar_one()
    )


def playbook_run(
    session, finding_id, user_id, *, kind: str = "executor", outcome: str = "success"
) -> uuid.UUID:
    connection = session.connection()
    version = connection.execute(
        text(
            "INSERT INTO playbook_version (playbook_id, version, name, document, sha256, "
            "origin, imported_by) VALUES (:pid, 1, 'Contain host', '{}'::jsonb, :sha, "
            "'shipped', 'test') RETURNING id"
        ),
        {"pid": f"playbook--{uuid.uuid4()}", "sha": secrets.token_hex(32)},
    ).scalar_one()
    run = connection.execute(
        text(
            "INSERT INTO playbook_run (playbook_version_id, finding_id, requester_id, "
            "started_by) VALUES (:version, :finding, :user, 'test') RETURNING id"
        ),
        {"version": version, "finding": finding_id, "user": user_id},
    ).scalar_one()
    connection.execute(
        text(
            "INSERT INTO playbook_step_state (run_id, step_id, step_type, kind, state, outcome) "
            "VALUES (:run, 'isolate', 'action', :kind, 'completed', :outcome)"
        ),
        {"run": run, "kind": kind, "outcome": outcome},
    )
    record(
        session,
        actor="system:playbook",
        action="PLAYBOOK_STEP_SETTLED",
        subject=f"playbook_run:{run}",
        detail={"playbook_id": "p", "step_id": "isolate", "outcome": outcome},
    )
    return run
