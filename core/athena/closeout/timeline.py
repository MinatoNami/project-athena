from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sqlalchemy import and_, or_, select
from sqlalchemy.orm import Session

from athena.audit.chain import GENESIS, _canonical
from athena.db.models import AuditEvent, Finding, Suppression

MAX_EVENTS = 2000


@dataclass(frozen=True)
class Window:
    start: datetime
    end: datetime | None


def finding_subjects(session: Session, findings: list[Finding]) -> list[str]:
    subjects = {f"finding:{f.id}" for f in findings}
    ids = [f.id for f in findings]
    if ids:
        for sid in session.execute(
            select(Suppression.id).where(Suppression.created_from_finding_id.in_(ids))
        ).scalars():
            subjects.add(f"suppression:{sid}")
    return sorted(subjects)


def context_subjects(findings: list[Finding]) -> list[str]:
    subjects: set[str] = set()
    for f in findings:
        if f.asset_id is not None:
            subjects.add(f"asset:{f.asset_id}")
        if f.node_id is not None:
            subjects.add(f"node:{f.node_id}")
    return sorted(subjects)


def events(
    session: Session,
    findings: list[Finding],
    window: Window,
    *,
    limit: int = MAX_EVENTS,
) -> tuple[list[AuditEvent], bool]:
    direct = finding_subjects(session, findings)
    context = context_subjects(findings)
    if not direct:
        return [], False
    in_window = AuditEvent.at >= window.start
    if window.end is not None:
        in_window = and_(in_window, AuditEvent.at <= window.end)
    clauses = [AuditEvent.subject.in_(direct)]
    if context:
        clauses.append(and_(AuditEvent.subject.in_(context), in_window))
    rows = list(
        session.execute(
            select(AuditEvent).where(or_(*clauses)).order_by(AuditEvent.seq).limit(limit + 1)
        ).scalars()
    )
    return rows[:limit], len(rows) > limit


def event_dict(event: AuditEvent) -> dict[str, Any]:
    return {
        "seq": event.seq,
        "at": event.at.isoformat(),
        "actor": event.actor,
        "action": event.action,
        "subject": event.subject,
        "detail": event.detail if isinstance(event.detail, dict) else {},
        "hash": bytes(event.hash).hex(),
    }


def _digest(row: Any, prev: bytes) -> bytes:
    return hashlib.sha256(
        _canonical(
            at=row.at,
            actor=row.actor,
            action=row.action,
            subject=row.subject,
            detail=row.detail,
            prev=prev,
        )
    ).digest()


SCOPE_NOTE = (
    "Verified from the event before the first covered event to the last covered event, "
    "including unrelated events in between. Events before that anchor are not re-checked "
    "here; GET /audit/verify checks the whole chain."
)


def verify_range(session: Session, first_seq: int | None, last_seq: int | None) -> dict[str, Any]:
    if first_seq is None or last_seq is None:
        return {
            "status": "no_events",
            "intact": None,
            "checked": 0,
            "note": "No audit events cover this report, so there is nothing to verify.",
        }
    columns = (
        AuditEvent.seq,
        AuditEvent.at,
        AuditEvent.actor,
        AuditEvent.action,
        AuditEvent.subject,
        AuditEvent.detail,
        AuditEvent.prev_hash,
        AuditEvent.hash,
    )
    anchor = session.execute(
        select(*columns).where(AuditEvent.seq < first_seq).order_by(AuditEvent.seq.desc()).limit(1)
    ).first()
    base = {
        "first_seq": first_seq,
        "last_seq": last_seq,
        "anchor_seq": anchor.seq if anchor else None,
        "note": SCOPE_NOTE,
    }
    if anchor is not None:
        if bytes(anchor.hash) != _digest(anchor, bytes(anchor.prev_hash)):
            return {
                **base,
                "status": "broken",
                "intact": False,
                "checked": 1,
                "broken_at": anchor.seq,
                "reason": "hash mismatch",
            }
        prev = bytes(anchor.hash)
    else:
        prev = GENESIS
    rows = session.execute(
        select(*columns)
        .where(AuditEvent.seq >= first_seq, AuditEvent.seq <= last_seq)
        .order_by(AuditEvent.seq)
    ).all()
    checked = 0
    for r in rows:
        checked += 1
        if bytes(r.prev_hash) != prev:
            return {
                **base,
                "status": "broken",
                "intact": False,
                "checked": checked,
                "broken_at": r.seq,
                "reason": "prev_hash mismatch",
            }
        expected = _digest(r, prev)
        if bytes(r.hash) != expected:
            return {
                **base,
                "status": "broken",
                "intact": False,
                "checked": checked,
                "broken_at": r.seq,
                "reason": "hash mismatch",
            }
        prev = expected
    return {**base, "status": "intact", "intact": True, "checked": checked}
