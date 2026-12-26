from __future__ import annotations

import uuid
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import or_, select, text
from sqlalchemy.orm import Session

from athena.db.models import FINDING_STATES, AuditEvent, Finding

STATE_ACTIONS = {
    "FINDING_RESOLVED": "resolved",
    "FINDING_REGRESSED": "regressed",
    "FINDING_MITIGATED": "mitigated",
}
VERIFIED_RESOLUTION_ACTIONS = frozenset({"FINDING_RESOLVED"})
MITIGATING_STATES = frozenset({"mitigated", "resolved"})
DISMISSING_STATES = frozenset({"false_positive", "accepted_risk"})
REOPEN_STATES = frozenset(FINDING_STATES) - MITIGATING_STATES - DISMISSING_STATES
SUBJECT_PREFIX = "finding:"
CHANGE_APPLIED = "CHANGE_APPLIED"
PLAYBOOK_STEP_SUCCEEDED = "PLAYBOOK_STEP_SUCCEEDED"
VERIFICATION_PASSED = "VERIFICATION_PASSED"
UNDONE_CHANGE_STATES = ("rolled_back", "failed", "cancelled")

_CHANGE_MITIGATIONS = (
    "SELECT a.seq, a.at, c.finding_id FROM audit_event a "
    "JOIN change_record c ON a.subject = 'change_record:' || c.id::text "
    "WHERE a.action = 'CHANGE_APPLIED' AND a.detail->>'record_state' = 'verified' "
    "AND c.finding_id IS NOT NULL AND c.state <> ALL(:undone)"
)
_PLAYBOOK_MITIGATIONS = (
    "SELECT a.seq, a.at, r.finding_id FROM audit_event a "
    "JOIN playbook_run r ON a.subject = 'playbook_run:' || r.id::text "
    "JOIN playbook_step_state s ON s.run_id = r.id AND s.step_id = a.detail->>'step_id' "
    "WHERE a.action = 'PLAYBOOK_STEP_SETTLED' AND a.detail->>'outcome' = 'success' "
    "AND s.kind = 'executor'"
)
_VERIFIED_RESOLUTIONS = (
    "SELECT 0 AS seq, v.completed_at AS at, v.finding_id FROM verification_run v "
    "WHERE v.state = 'resolved'"
)


@dataclass(frozen=True)
class Transition:
    finding_id: uuid.UUID
    seq: int
    at: datetime
    action: str
    state: str
    verified: bool


@dataclass(frozen=True)
class Episode:
    finding_id: uuid.UUID
    opened_at: datetime
    mitigated_at: datetime | None
    resolved_at: datetime | None
    dismissed_at: datetime | None

    @property
    def open(self) -> bool:
        return self.resolved_at is None and self.dismissed_at is None


def _finding_id(subject: str) -> uuid.UUID | None:
    if not subject.startswith(SUBJECT_PREFIX):
        return None
    try:
        return uuid.UUID(subject[len(SUBJECT_PREFIX) :])
    except ValueError:
        return None


def _transition(event: AuditEvent) -> Transition | None:
    finding_id = _finding_id(event.subject)
    if finding_id is None:
        return None
    detail = event.detail if isinstance(event.detail, dict) else {}
    state = STATE_ACTIONS.get(event.action)
    to_state = detail.get("to_state")
    if state is None and isinstance(to_state, str) and to_state in FINDING_STATES:
        state = to_state
    if state is None:
        return None
    verified = event.action in VERIFIED_RESOLUTION_ACTIONS or (
        state == "resolved" and detail.get("verified") is True
    )
    return Transition(
        finding_id=finding_id,
        seq=event.seq,
        at=event.at,
        action=event.action,
        state=state,
        verified=verified,
    )


def transitions(
    session: Session, finding_ids: Iterable[uuid.UUID] | None = None
) -> dict[uuid.UUID, list[Transition]]:
    stmt = (
        select(AuditEvent)
        .where(
            AuditEvent.subject.startswith(SUBJECT_PREFIX),
            or_(
                AuditEvent.action.in_(tuple(STATE_ACTIONS)),
                AuditEvent.detail.has_key("to_state"),
            ),
        )
        .order_by(AuditEvent.seq)
    )
    if finding_ids is not None:
        subjects = sorted(f"{SUBJECT_PREFIX}{f}" for f in finding_ids)
        if not subjects:
            return {}
        stmt = stmt.where(AuditEvent.subject.in_(subjects))
    out: dict[uuid.UUID, list[Transition]] = {}
    for event in session.execute(stmt).scalars():
        t = _transition(event)
        if t is not None:
            out.setdefault(t.finding_id, []).append(t)
    touched: set[uuid.UUID] = set()
    for t in action_transitions(session, finding_ids):
        out.setdefault(t.finding_id, []).append(t)
        touched.add(t.finding_id)
    for finding_id in touched:
        out[finding_id].sort(key=lambda t: (t.at, t.seq))
    return out


def action_transitions(
    session: Session, finding_ids: Iterable[uuid.UUID] | None = None
) -> list[Transition]:
    ids = None if finding_ids is None else sorted(set(finding_ids), key=str)
    if ids is not None and not ids:
        return []
    out: list[Transition] = []
    for sql, column, action, state, verified in (
        (_CHANGE_MITIGATIONS, "c.finding_id", CHANGE_APPLIED, "mitigated", False),
        (_PLAYBOOK_MITIGATIONS, "r.finding_id", PLAYBOOK_STEP_SUCCEEDED, "mitigated", False),
        (_VERIFIED_RESOLUTIONS, "v.finding_id", VERIFICATION_PASSED, "resolved", True),
    ):
        params: dict = {"undone": list(UNDONE_CHANGE_STATES)} if ":undone" in sql else {}
        if ids is not None:
            sql = f"{sql} AND {column} = ANY(:ids)"
            params["ids"] = ids
        for row in session.execute(text(sql), params):
            out.append(
                Transition(
                    finding_id=row.finding_id,
                    seq=row.seq,
                    at=row.at,
                    action=action,
                    state=state,
                    verified=verified,
                )
            )
    return out


def episodes(
    first_seen: datetime, finding_id: uuid.UUID, history: list[Transition]
) -> list[Episode]:
    out: list[Episode] = []
    opened_at: datetime | None = first_seen
    mitigated_at: datetime | None = None
    for t in history:
        if opened_at is None:
            if t.state in REOPEN_STATES:
                opened_at, mitigated_at = t.at, None
            continue
        if t.state in MITIGATING_STATES and mitigated_at is None:
            mitigated_at = t.at
        if t.state == "resolved" and t.verified:
            out.append(Episode(finding_id, opened_at, mitigated_at, t.at, None))
            opened_at, mitigated_at = None, None
        elif t.state in DISMISSING_STATES:
            out.append(Episode(finding_id, opened_at, mitigated_at, None, t.at))
            opened_at, mitigated_at = None, None
    if opened_at is not None:
        out.append(Episode(finding_id, opened_at, mitigated_at, None, None))
    return out


def all_episodes(session: Session) -> list[Episode]:
    history = transitions(session)
    if not history:
        return []
    rows = session.execute(
        select(Finding.id, Finding.first_seen).where(Finding.id.in_(sorted(history)))
    ).all()
    out: list[Episode] = []
    for finding_id, first_seen in sorted(rows, key=lambda r: str(r[0])):
        out.extend(episodes(first_seen, finding_id, history[finding_id]))
    return out
