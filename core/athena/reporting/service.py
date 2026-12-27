from __future__ import annotations

import uuid
from datetime import datetime, timedelta
from typing import Any

import structlog
from sqlalchemy import select
from sqlalchemy.orm import Session

from athena.audit import record
from athena.db.models import (
    Asset,
    Component,
    Finding,
    RegulatoryEvent,
    RegulatoryReport,
    Vulnerability,
)
from athena.notify.service import URGENT, emit
from athena.reporting.drafts import draft_text
from athena.reporting.regimes import (
    CRA,
    EXPLOITED_VULNERABILITY,
    FINAL_REPORT,
    NOTIFICATION,
    REGIME_NAMES,
    STAGE_NAMES,
    STAGES,
    TRIGGERS,
    ReportingConfig,
    deadlines,
    final_report_basis,
    reminder_labels,
)

log = structlog.get_logger(__name__)

DRAFTER = "athena"
NOTIFY_KIND = "regulatory_deadline"
CLOCK_SKEW = timedelta(minutes=5)
MAX_TITLE = 300
MAX_SUMMARY = 20_000
MAX_DRAFT = 100_000
MAX_REFERENCE = 500


class ReportingError(ValueError):
    def __init__(self, message: str, *, kind: str = "invalid"):
        super().__init__(message)
        self.kind = kind


def _aware(moment: datetime, name: str) -> datetime:
    if moment.tzinfo is None:
        raise ReportingError(f"{name} needs a time zone")
    return moment


def finding_facts(session: Session, finding_id: uuid.UUID) -> dict[str, Any] | None:
    finding = session.get(Finding, finding_id)
    if finding is None:
        return None
    vulnerability = (
        session.get(Vulnerability, finding.vulnerability_id) if finding.vulnerability_id else None
    )
    asset = session.get(Asset, finding.asset_id) if finding.asset_id else None
    component = session.get(Component, finding.component_id) if finding.component_id else None
    return {
        "finding_id": str(finding.id),
        "kind": finding.kind,
        "title": finding.title,
        "vulnerability_id": finding.vulnerability_id,
        "aliases": sorted(vulnerability.aliases or []) if vulnerability else [],
        "severity": finding.severity or (vulnerability.severity if vulnerability else None),
        "cvss_score": vulnerability.cvss_score if vulnerability else None,
        "kev": bool(vulnerability and vulnerability.kev),
        "malicious": bool(vulnerability and vulnerability.malicious),
        "asset": asset.display_name if asset else None,
        "component": f"{component.name} {component.version}" if component else None,
        "fixed_version": finding.fixed_version,
        "state": finding.state,
        "first_seen": finding.first_seen,
    }


def _reports(session: Session, event: RegulatoryEvent) -> dict[str, RegulatoryReport]:
    rows = session.execute(
        select(RegulatoryReport).where(RegulatoryReport.event_id == event.id)
    ).scalars()
    return {r.stage: r for r in rows}


def _render(
    session: Session,
    event: RegulatoryEvent,
    stage: str,
    due_at: datetime | None,
    config: ReportingConfig,
) -> str:
    product = config.product(event.product_key)
    return draft_text(
        stage=stage,
        regime=event.regime,
        trigger=event.trigger_kind,
        title=event.title,
        summary=event.summary,
        aware_at=event.aware_at,
        due_at=due_at,
        product_name=product.name if product else event.product_key,
        destination=event.destination,
        corrective_measure_at=event.corrective_measure_at,
        finding=finding_facts(session, event.finding_id) if event.finding_id else None,
    )


def _schedule(event: RegulatoryEvent, reports: dict[str, RegulatoryReport]) -> dict:
    notification = reports.get(NOTIFICATION)
    return deadlines(
        trigger=event.trigger_kind,
        aware_at=event.aware_at,
        corrective_measure_at=event.corrective_measure_at,
        notification_submitted_at=(
            notification.submitted_at
            if notification is not None and notification.state == "submitted"
            else None
        ),
    )


def _refresh(
    session: Session, event: RegulatoryEvent, config: ReportingConfig, now: datetime
) -> None:
    reports = _reports(session, event)
    due = _schedule(event, reports)
    for stage, report in reports.items():
        if report.state == "submitted":
            continue
        report.due_at = due[stage]
        if report.state == "draft" and report.drafted_by == DRAFTER:
            report.draft = _render(session, event, stage, due[stage], config)
            report.drafted_at = now


def open_event(
    session: Session,
    *,
    config: ReportingConfig,
    regime: str,
    trigger: str,
    title: str,
    summary: str,
    aware_at: datetime,
    actor: str,
    now: datetime,
    product_key: str | None = None,
    finding_id: uuid.UUID | None = None,
) -> RegulatoryEvent:
    if regime not in TRIGGERS:
        raise ReportingError(f"Unknown regime {regime!r}")
    if not config.enabled(regime):
        raise ReportingError(
            f"{REGIME_NAMES[regime]} reporting is not enabled for this installation",
            kind="disabled",
        )
    if trigger not in TRIGGERS[regime]:
        raise ReportingError(f"{trigger!r} is not a trigger for {regime}")
    if regime == CRA:
        if config.product(product_key) is None:
            raise ReportingError(
                "CRA reporting applies only to a product you have declared yourself the "
                "manufacturer of",
                kind="disabled",
            )
    elif product_key is not None:
        raise ReportingError("Only CRA reports name a product")
    title = (title or "").strip()
    if not title or len(title) > MAX_TITLE:
        raise ReportingError(f"A title of 1 to {MAX_TITLE} characters is required")
    if len(summary or "") > MAX_SUMMARY:
        raise ReportingError("The summary is too long")
    aware_at = _aware(aware_at, "aware_at")
    if aware_at > now + CLOCK_SKEW:
        raise ReportingError("aware_at is in the future")
    if finding_id is not None and session.get(Finding, finding_id) is None:
        raise ReportingError("No such finding", kind="missing")

    event = RegulatoryEvent(
        regime=regime,
        trigger_kind=trigger,
        product_key=product_key,
        finding_id=finding_id,
        title=title,
        summary=(summary or "").strip(),
        aware_at=aware_at,
        destination=config.destinations.get(regime, ""),
        created_by=actor,
        created_at=now,
    )
    session.add(event)
    session.flush()
    due = deadlines(trigger=trigger, aware_at=aware_at)
    for stage in STAGES:
        session.add(
            RegulatoryReport(
                event_id=event.id,
                stage=stage,
                due_at=due[stage],
                state="draft",
                draft=_render(session, event, stage, due[stage], config),
                drafted_by=DRAFTER,
                drafted_at=now,
                reminders_sent=[],
            )
        )
    session.flush()
    record(
        session,
        actor=actor,
        action="REGULATORY_EVENT_OPENED",
        subject=f"regulatory_event:{event.id}",
        detail={
            "regime": regime,
            "trigger": trigger,
            "product_key": product_key,
            "finding_id": str(finding_id) if finding_id else None,
            "aware_at": aware_at.isoformat(),
            "deadlines": {k: v.isoformat() if v else None for k, v in due.items()},
        },
    )
    return event


def record_corrective_measure(
    session: Session,
    event: RegulatoryEvent,
    *,
    config: ReportingConfig,
    available_at: datetime,
    actor: str,
    now: datetime,
) -> None:
    if event.trigger_kind != EXPLOITED_VULNERABILITY:
        raise ReportingError(
            "Only an actively exploited vulnerability's final report runs from a corrective measure"
        )
    available_at = _aware(available_at, "available_at")
    if available_at > now + CLOCK_SKEW:
        raise ReportingError("available_at is in the future")
    final = _reports(session, event).get(FINAL_REPORT)
    if final is not None and final.state == "submitted":
        raise ReportingError("The final report was already submitted", kind="conflict")
    previous = event.corrective_measure_at
    event.corrective_measure_at = available_at
    _refresh(session, event, config, now)
    record(
        session,
        actor=actor,
        action="REGULATORY_CORRECTIVE_MEASURE_RECORDED",
        subject=f"regulatory_event:{event.id}",
        detail={
            "available_at": available_at.isoformat(),
            "previous": previous.isoformat() if previous else None,
            "final_report_due": final.due_at.isoformat() if final and final.due_at else None,
        },
    )


def _open_report(report: RegulatoryReport) -> None:
    if report.state == "submitted":
        raise ReportingError("This report was already submitted", kind="conflict")


def edit_draft(
    session: Session, report: RegulatoryReport, *, text: str, actor: str, now: datetime
) -> None:
    _open_report(report)
    text = text or ""
    if not text.strip() or len(text) > MAX_DRAFT:
        raise ReportingError(f"A draft of 1 to {MAX_DRAFT} characters is required")
    previous_state = report.state
    report.draft = text
    report.drafted_by = actor
    report.drafted_at = now
    report.state = "draft"
    report.ready_by = report.ready_at = None
    record(
        session,
        actor=actor,
        action="REGULATORY_REPORT_EDITED",
        subject=f"regulatory_report:{report.id}",
        detail={"stage": report.stage, "previous_state": previous_state, "length": len(text)},
    )


def regenerate_draft(
    session: Session,
    event: RegulatoryEvent,
    report: RegulatoryReport,
    *,
    config: ReportingConfig,
    actor: str,
    now: datetime,
) -> None:
    _open_report(report)
    report.draft = _render(session, event, report.stage, report.due_at, config)
    report.drafted_by = DRAFTER
    report.drafted_at = now
    report.state = "draft"
    report.ready_by = report.ready_at = None
    record(
        session,
        actor=actor,
        action="REGULATORY_REPORT_REDRAFTED",
        subject=f"regulatory_report:{report.id}",
        detail={"stage": report.stage},
    )


def mark_ready(session: Session, report: RegulatoryReport, *, actor: str, now: datetime) -> None:
    _open_report(report)
    if report.state == "ready":
        return
    report.state = "ready"
    report.ready_by = actor
    report.ready_at = now
    record(
        session,
        actor=actor,
        action="REGULATORY_REPORT_READY",
        subject=f"regulatory_report:{report.id}",
        detail={"stage": report.stage},
    )


def _require_final_deadline(event: RegulatoryEvent, reports: dict[str, RegulatoryReport]) -> None:
    if event.trigger_kind == EXPLOITED_VULNERABILITY:
        if event.corrective_measure_at is None:
            raise ReportingError(
                "Record when the corrective measure became available first: the final "
                "report's deadline runs from it",
                kind="conflict",
            )
        return
    notification = reports.get(NOTIFICATION)
    if notification is None or notification.state != "submitted":
        raise ReportingError(
            "Record the notification's submission first: the final report's deadline runs from it",
            kind="conflict",
        )


def mark_submitted(
    session: Session,
    event: RegulatoryEvent,
    report: RegulatoryReport,
    *,
    config: ReportingConfig,
    actor: str,
    reference: str,
    submitted_at: datetime,
    now: datetime,
) -> None:
    _open_report(report)
    if report.state != "ready":
        raise ReportingError(
            "Mark the report ready before recording its submission", kind="conflict"
        )
    reference = (reference or "").strip()
    if not reference or len(reference) > MAX_REFERENCE:
        raise ReportingError(
            f"A submission reference of 1 to {MAX_REFERENCE} characters is required"
        )
    submitted_at = _aware(submitted_at, "submitted_at")
    if submitted_at > now + CLOCK_SKEW:
        raise ReportingError("submitted_at is in the future")
    if submitted_at < event.aware_at:
        raise ReportingError("submitted_at is before the operator became aware")
    if report.stage == FINAL_REPORT:
        reports = _reports(session, event)
        _require_final_deadline(event, reports)
        report.due_at = _schedule(event, reports)[FINAL_REPORT]
    report.state = "submitted"
    report.submitted_by = actor
    report.submitted_at = submitted_at
    report.submission_reference = reference
    report.submission_recorded_at = now
    session.flush()
    if report.stage == NOTIFICATION:
        _refresh(session, event, config, now)
    late = report.due_at is not None and submitted_at > report.due_at
    record(
        session,
        actor=actor,
        action="REGULATORY_REPORT_SUBMITTED",
        subject=f"regulatory_report:{report.id}",
        detail={
            "event_id": str(event.id),
            "regime": event.regime,
            "stage": report.stage,
            "submitted_by": actor,
            "submitted_at": submitted_at.isoformat(),
            "reference": reference,
            "due_at": report.due_at.isoformat() if report.due_at else None,
            "late": late,
            "ready_by": report.ready_by,
            "destination": event.destination,
        },
    )


def remind(session: Session, *, config: ReportingConfig, now: datetime) -> dict[str, int]:
    rows = session.execute(
        select(RegulatoryReport, RegulatoryEvent)
        .join(RegulatoryEvent, RegulatoryEvent.id == RegulatoryReport.event_id)
        .where(RegulatoryReport.state != "submitted")
        .where(RegulatoryReport.due_at.is_not(None))
        .order_by(RegulatoryReport.due_at)
    ).all()
    labels = reminder_labels(config.reminder_hours)
    raised = 0
    for report, event in rows:
        stamp = report.due_at.isoformat()
        sent = set(report.reminders_sent or [])
        crossed = [
            (label, lead)
            for label, lead in labels
            if now >= report.due_at - lead and f"{label}@{stamp}" not in sent
        ]
        if not crossed:
            continue
        label, lead = crossed[-1]
        report.reminders_sent = sorted(sent | {f"{name}@{stamp}" for name, _ in crossed})
        emit(
            session,
            kind=NOTIFY_KIND,
            group_key=f"regulatory:{report.id}:{label}@{stamp}",
            title=_reminder_title(event, report, label),
            body=_reminder_body(event, report, now),
            subject=f"regulatory_report:{report.id}",
            urgency=URGENT,
        )
        raised += 1
    if raised:
        log.info("reporting.reminders", raised=raised)
    return {"open": len(rows), "raised": raised}


def _reminder_title(event: RegulatoryEvent, report: RegulatoryReport, label: str) -> str:
    stage = STAGE_NAMES[report.stage].lower()
    regime = "CRA" if event.regime == CRA else "NIS2"
    if label == "overdue":
        return f"Overdue: {regime} {stage} deadline has passed"
    return f"{regime} {stage} due soon"


def _reminder_body(event: RegulatoryEvent, report: RegulatoryReport, now: datetime) -> str:
    remaining = report.due_at - now
    if remaining.total_seconds() <= 0:
        timing = f"It was due at {report.due_at.isoformat(timespec='minutes')}."
    else:
        hours = remaining.total_seconds() / 3600
        timing = (
            f"It is due at {report.due_at.isoformat(timespec='minutes')}, "
            f"in about {hours:.0f} hours."
        )
    return (
        f"The {STAGE_NAMES[report.stage].lower()} for regulatory event {event.id} is "
        f"{report.state}. {timing} Athena does not submit reports: a person reviews the draft, "
        "submits it, and records the submission under Reports."
    )


def serialise_report(report: RegulatoryReport, event: RegulatoryEvent, now: datetime) -> dict:
    return {
        "id": str(report.id),
        "stage": report.stage,
        "stage_name": STAGE_NAMES[report.stage],
        "due_at": report.due_at,
        "due_basis": (
            final_report_basis(event.trigger_kind)
            if report.stage == FINAL_REPORT
            else "from when you became aware"
        ),
        "overdue": bool(report.due_at and report.state != "submitted" and now > report.due_at),
        "state": report.state,
        "draft": report.draft,
        "drafted_by": report.drafted_by,
        "drafted_at": report.drafted_at,
        "ready_by": report.ready_by,
        "ready_at": report.ready_at,
        "submitted_by": report.submitted_by,
        "submitted_at": report.submitted_at,
        "submission_reference": report.submission_reference,
        "submission_recorded_at": report.submission_recorded_at,
    }


def serialise_event(session: Session, event: RegulatoryEvent, now: datetime) -> dict:
    reports = _reports(session, event)
    return {
        "id": str(event.id),
        "regime": event.regime,
        "regime_name": REGIME_NAMES[event.regime],
        "trigger": event.trigger_kind,
        "product_key": event.product_key,
        "finding_id": str(event.finding_id) if event.finding_id else None,
        "title": event.title,
        "summary": event.summary,
        "aware_at": event.aware_at,
        "corrective_measure_at": event.corrective_measure_at,
        "destination": event.destination,
        "created_by": event.created_by,
        "created_at": event.created_at,
        "reports": [serialise_report(reports[s], event, now) for s in STAGES if s in reports],
    }


__all__ = [
    "DRAFTER",
    "NOTIFY_KIND",
    "ReportingError",
    "edit_draft",
    "finding_facts",
    "mark_ready",
    "mark_submitted",
    "open_event",
    "record_corrective_measure",
    "regenerate_draft",
    "remind",
    "serialise_event",
    "serialise_report",
]
