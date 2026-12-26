from __future__ import annotations

from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from athena.db.models import Finding
from athena.findings.kinds import (
    CLOSED_STATES,
    DETECTION,
    INCIDENT,
    SEVERITIES,
    FindingSpec,
    Subject,
    record_incident,
)

ACTOR = "system:incidents"
RELATED_KEY = "related_findings"
SEVERE_DETECTION = "severe_detection"
MULTIPLE_TACTICS = "multiple_tactics"
CONFIRMED_COMPROMISE = "confirmed_compromise"
SEVERE = frozenset({"high", "critical"})
TACTIC_WINDOW = timedelta(hours=24)
TACTIC_THRESHOLD = 3
MAX_RELATED = 200
MAX_RULES = 50
MAX_TITLE = 200


def subject_of(finding: Finding) -> Subject:
    return Subject(
        asset_id=finding.asset_id,
        node_id=finding.node_id,
        cloud_resource_ref=finding.cloud_resource_ref,
        identity_ref=finding.identity_ref,
    )


def _same_subject(subject: Subject) -> list[Any]:
    return [
        column.is_not_distinct_from(value)
        for column, value in (
            (Finding.asset_id, subject.asset_id),
            (Finding.node_id, subject.node_id),
            (Finding.cloud_resource_ref, subject.cloud_resource_ref),
            (Finding.identity_ref, subject.identity_ref),
        )
    ]


def _worse(a: str, b: str) -> str:
    return a if SEVERITIES.index(a) >= SEVERITIES.index(b) else b


def _suppressed(finding: Finding) -> bool:
    return bool((finding.detail or {}).get("suppressed_by"))


def _tactics(finding: Finding) -> set[str]:
    values = (finding.detail or {}).get("tactics")
    return {t for t in values if isinstance(t, str)} if isinstance(values, list) else set()


def evaluate_detection(
    session: Session, finding: Finding, *, now: datetime | None = None
) -> Finding | None:
    if finding.kind != DETECTION or finding.state in CLOSED_STATES or _suppressed(finding):
        return None
    now = now or datetime.now(UTC)
    subject = subject_of(finding)
    if subject.is_empty():
        return None
    rules: list[dict[str, Any]] = []
    related: list[Finding] = []
    if finding.severity in SEVERE:
        rules.append({"rule": SEVERE_DETECTION, "finding": str(finding.id)})
        related.append(finding)
    recent = [
        f
        for f in session.execute(
            select(Finding)
            .where(
                Finding.kind == DETECTION,
                Finding.state.notin_(CLOSED_STATES),
                Finding.last_evaluated_at >= now - TACTIC_WINDOW,
                *_same_subject(subject),
            )
            .order_by(Finding.first_seen, Finding.id)
        ).scalars()
        if not _suppressed(f) and _tactics(f)
    ]
    tactics = sorted(set().union(*(_tactics(f) for f in recent))) if recent else []
    if finding in recent and len(tactics) >= TACTIC_THRESHOLD:
        rules.append(
            {
                "rule": MULTIPLE_TACTICS,
                "tactics": tactics,
                "window_hours": int(TACTIC_WINDOW.total_seconds() // 3600),
            }
        )
        related.extend(recent)
    if not rules:
        return None
    severity = finding.severity
    for f in related:
        severity = _worse(severity, f.severity)
    return open_or_extend(
        session, subject, trigger=finding, related=related, rules=rules, severity=severity
    )


def evaluate_compromise(session: Session, finding: Finding, outcome: str) -> Finding | None:
    if outcome != "evidence_found":
        return None
    subject = subject_of(finding)
    if subject.is_empty():
        return None
    return open_or_extend(
        session,
        subject,
        trigger=finding,
        related=[finding],
        rules=[{"rule": CONFIRMED_COMPROMISE, "finding": str(finding.id)}],
        severity="critical",
    )


def _ids(values: Iterable[Any]) -> list[str]:
    return list(dict.fromkeys(str(v) for v in values))


def open_or_extend(
    session: Session,
    subject: Subject,
    *,
    trigger: Finding,
    related: list[Finding],
    rules: list[dict[str, Any]],
    severity: str,
) -> Finding:
    from athena.audit import record
    from athena.queue import publish

    wanted = _ids(f.id for f in related)
    existing = session.execute(
        select(Finding)
        .where(
            Finding.kind == INCIDENT,
            Finding.state.notin_(CLOSED_STATES),
            *_same_subject(subject),
        )
        .order_by(Finding.first_seen.desc(), Finding.id)
        .limit(1)
        .with_for_update()
    ).scalar_one_or_none()
    if existing is not None:
        detail = dict(existing.detail or {})
        have = _ids(detail.get(RELATED_KEY) or [])
        added = [i for i in wanted if i not in have]
        known = detail.get("rules") or []
        new_rules = [r for r in rules if r not in known]
        if not added and not new_rules:
            return existing
        detail[RELATED_KEY] = (have + added)[:MAX_RELATED]
        detail["rules"] = (known + new_rules)[-MAX_RULES:]
        existing.detail = detail
        existing.severity = _worse(existing.severity, severity)
        existing.last_evaluated_at = datetime.now(UTC)
        record(
            session,
            actor=ACTOR,
            action="INCIDENT_EXTENDED",
            subject=f"finding:{existing.id}",
            detail={
                "trigger": str(trigger.id),
                "added": added[:MAX_RELATED],
                "rules": [r["rule"] for r in new_rules],
                "severity": existing.severity,
            },
        )
        publish(session, topic="findings", subject_id=str(existing.id))
        return existing
    incident, _ = record_incident(
        session,
        FindingSpec(
            kind=INCIDENT,
            subject=subject,
            key=f"{trigger.id}:{datetime.now(UTC).isoformat()}",
            title=f"Possible incident: {trigger.title}"[:MAX_TITLE],
            severity=severity,
            detail={RELATED_KEY: wanted[:MAX_RELATED], "rules": rules[:MAX_RULES]},
        ),
    )
    record(
        session,
        actor=ACTOR,
        action="INCIDENT_OPENED",
        subject=f"finding:{incident.id}",
        detail={
            "trigger": str(trigger.id),
            "related": wanted[:MAX_RELATED],
            "rules": [r["rule"] for r in rules],
            "severity": severity,
        },
    )
    publish(session, topic="findings", subject_id=str(incident.id))
    return incident
