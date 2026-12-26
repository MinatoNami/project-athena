from __future__ import annotations

import uuid
from collections.abc import Mapping
from typing import Any

from sqlalchemy import text
from sqlalchemy.orm import Session
from sqlalchemy.orm.attributes import flag_modified

from athena.approvals.connector_plans import REVOKE, ROTATE, VALIDATE, finding_target
from athena.audit import record
from athena.db.models import CodeFinding, Finding

EXECUTOR_ACTOR = "executor"
OBSERVED = {
    VALIDATE: "secret_validation",
    REVOKE: "credential_revocation",
    ROTATE: "credential_revocation",
}
WINDOW = "2 days"
BATCH = 500

_APPLIED = text(
    "SELECT seq, subject, detail FROM audit_event WHERE action = 'CHANGE_APPLIED' "
    "AND actor = :actor AND at > now() - CAST(:window AS interval) "
    "AND detail ->> 'action' = ANY(:actions) AND detail ? 'observation' "
    "AND detail ->> 'result' = 'verified' ORDER BY seq LIMIT :n"
)

_VALIDATION_FIELDS = ("provider", "token_kind", "live", "status", "identity", "checked_at")
_REVOCATION_FIELDS = ("action", "provider", "token_kind", "old_credential_rejected", "revoked_at")


def _row(session: Session, target: str) -> Finding | CodeFinding | None:
    table, _, value = finding_target(target).partition(":")
    model = Finding if table == "finding" else CodeFinding
    return session.get(model, uuid.UUID(value))


def _clean(observation: Mapping[str, Any], fields: tuple[str, ...]) -> dict[str, Any] | None:
    out = {field: observation.get(field) for field in fields}
    if "live" in fields and not isinstance(out["live"], bool):
        return None
    if "old_credential_rejected" in fields and out["old_credential_rejected"] is not True:
        return None
    for field, value in out.items():
        if value is not None and not isinstance(value, (str, int, bool)):
            return None
        if isinstance(value, str) and len(value) > 200:
            out[field] = value[:200]
    return out


def record_observations(session: Session) -> dict[str, int]:
    counts = {"recorded": 0, "skipped": 0}
    rows = session.execute(
        _APPLIED,
        {"actor": EXECUTOR_ACTOR, "window": WINDOW, "actions": sorted(OBSERVED), "n": BATCH},
    ).all()
    for row in rows:
        detail = row.detail if isinstance(row.detail, Mapping) else {}
        observation = detail.get("observation")
        action = detail.get("action")
        key = OBSERVED.get(action)
        if key is None or not isinstance(observation, Mapping):
            counts["skipped"] += 1
            continue
        try:
            target = _row(session, str(observation.get("target")))
        except ValueError:
            target = None
        if target is None:
            counts["skipped"] += 1
            continue
        fields = _VALIDATION_FIELDS if action == VALIDATE else _REVOCATION_FIELDS
        cleaned = _clean(observation, fields)
        if cleaned is None:
            counts["skipped"] += 1
            continue
        current = (target.detail or {}).get(key)
        if isinstance(current, Mapping) and int(current.get("audit_seq") or 0) >= row.seq:
            continue
        cleaned |= {"audit_seq": row.seq, "change_record": row.subject}
        target.detail = {**(target.detail or {}), key: cleaned}
        flag_modified(target, "detail")
        record(
            session,
            actor="system:worker",
            action="SECRET_VALIDATION_RECORDED" if action == VALIDATE else "REVOCATION_RECORDED",
            subject=str(observation.get("target")),
            detail={key: cleaned},
        )
        counts["recorded"] += 1
    return counts
