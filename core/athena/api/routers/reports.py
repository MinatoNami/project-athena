from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from athena.api.deps import Principal, approve_with_step_up, can_operate, can_read, db
from athena.db.models import RegulatoryEvent, RegulatoryReport
from athena.reporting import (
    ReportingConfig,
    ReportingConfigError,
    ReportingError,
    edit_draft,
    mark_ready,
    mark_submitted,
    open_event,
    record_corrective_measure,
    regenerate_draft,
    serialise_event,
)
from athena.reporting.regimes import STAGES

router = APIRouter(prefix="/reports", tags=["reports"])

ERROR_STATUS = {
    "invalid": status.HTTP_422_UNPROCESSABLE_CONTENT,
    "conflict": status.HTTP_409_CONFLICT,
    "disabled": status.HTTP_409_CONFLICT,
    "missing": status.HTTP_404_NOT_FOUND,
}


class EventCreate(BaseModel):
    regime: str = Field(pattern="^(cra|nis2)$")
    trigger: str = Field(min_length=1, max_length=32)
    title: str = Field(min_length=1, max_length=300)
    summary: str = Field(default="", max_length=20_000)
    aware_at: datetime | None = None
    product_key: str | None = Field(default=None, max_length=64)
    finding_id: uuid.UUID | None = None


class CorrectiveMeasure(BaseModel):
    available_at: datetime


class DraftEdit(BaseModel):
    text: str = Field(min_length=1, max_length=100_000)


class Submission(BaseModel):
    reference: str = Field(min_length=1, max_length=500)
    submitted_at: datetime | None = None


def _config() -> ReportingConfig:
    try:
        return ReportingConfig.from_settings()
    except ReportingConfigError as exc:
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE, f"Reporting is misconfigured: {exc}"
        ) from exc


def _raise(exc: ReportingError) -> None:
    raise HTTPException(ERROR_STATUS.get(exc.kind, 422), str(exc)) from exc


def _event(session: Session, event_id: str, *, lock: bool = False) -> RegulatoryEvent:
    try:
        key = uuid.UUID(event_id)
    except ValueError:
        key = None
    stmt = select(RegulatoryEvent).where(RegulatoryEvent.id == key)
    event = session.execute(stmt.with_for_update() if lock else stmt).scalar_one_or_none()
    if key is None or event is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such regulatory event")
    return event


def _report(session: Session, event: RegulatoryEvent, stage: str) -> RegulatoryReport:
    if stage not in STAGES:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such report stage")
    report = session.execute(
        select(RegulatoryReport)
        .where(RegulatoryReport.event_id == event.id, RegulatoryReport.stage == stage)
        .with_for_update()
    ).scalar_one_or_none()
    if report is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such report stage")
    return report


@router.get("/config")
def config(_: Principal = Depends(can_read)) -> dict[str, Any]:
    return _config().as_dict()


@router.get("")
def list_events(
    regime: str | None = Query(default=None, pattern="^(cra|nis2)$"),
    limit: int = Query(default=100, ge=1, le=500),
    _: Principal = Depends(can_read),
    session: Session = Depends(db),
) -> dict[str, Any]:
    stmt = select(RegulatoryEvent).order_by(RegulatoryEvent.created_at.desc()).limit(limit)
    if regime:
        stmt = stmt.where(RegulatoryEvent.regime == regime)
    now = datetime.now(UTC)
    return {"items": [serialise_event(session, e, now) for e in session.execute(stmt).scalars()]}


@router.get("/{event_id}")
def get_event(
    event_id: str, _: Principal = Depends(can_read), session: Session = Depends(db)
) -> dict[str, Any]:
    return serialise_event(session, _event(session, event_id), datetime.now(UTC))


@router.post("", status_code=status.HTTP_201_CREATED)
def create_event(
    body: EventCreate,
    principal: Principal = Depends(can_operate),
    session: Session = Depends(db),
) -> dict[str, Any]:
    now = datetime.now(UTC)
    try:
        event = open_event(
            session,
            config=_config(),
            regime=body.regime,
            trigger=body.trigger,
            title=body.title,
            summary=body.summary,
            aware_at=body.aware_at or now,
            product_key=body.product_key,
            finding_id=body.finding_id,
            actor=principal.actor,
            now=now,
        )
    except ReportingError as exc:
        _raise(exc)
    return serialise_event(session, event, now)


@router.post("/{event_id}/corrective-measure")
def corrective_measure(
    event_id: str,
    body: CorrectiveMeasure,
    principal: Principal = Depends(can_operate),
    session: Session = Depends(db),
) -> dict[str, Any]:
    now = datetime.now(UTC)
    event = _event(session, event_id, lock=True)
    try:
        record_corrective_measure(
            session,
            event,
            config=_config(),
            available_at=body.available_at,
            actor=principal.actor,
            now=now,
        )
    except ReportingError as exc:
        _raise(exc)
    return serialise_event(session, event, now)


@router.post("/{event_id}/stages/{stage}/draft")
def update_draft(
    event_id: str,
    stage: str,
    body: DraftEdit,
    principal: Principal = Depends(can_operate),
    session: Session = Depends(db),
) -> dict[str, Any]:
    now = datetime.now(UTC)
    event = _event(session, event_id, lock=True)
    try:
        edit_draft(
            session, _report(session, event, stage), text=body.text, actor=principal.actor, now=now
        )
    except ReportingError as exc:
        _raise(exc)
    return serialise_event(session, event, now)


@router.post("/{event_id}/stages/{stage}/regenerate")
def regenerate(
    event_id: str,
    stage: str,
    principal: Principal = Depends(can_operate),
    session: Session = Depends(db),
) -> dict[str, Any]:
    now = datetime.now(UTC)
    event = _event(session, event_id, lock=True)
    try:
        regenerate_draft(
            session,
            event,
            _report(session, event, stage),
            config=_config(),
            actor=principal.actor,
            now=now,
        )
    except ReportingError as exc:
        _raise(exc)
    return serialise_event(session, event, now)


@router.post("/{event_id}/stages/{stage}/ready")
def ready(
    event_id: str,
    stage: str,
    principal: Principal = Depends(can_operate),
    session: Session = Depends(db),
) -> dict[str, Any]:
    now = datetime.now(UTC)
    event = _event(session, event_id, lock=True)
    try:
        mark_ready(session, _report(session, event, stage), actor=principal.actor, now=now)
    except ReportingError as exc:
        _raise(exc)
    return serialise_event(session, event, now)


@router.post("/{event_id}/stages/{stage}/submitted")
def submitted(
    event_id: str,
    stage: str,
    body: Submission,
    principal: Principal = Depends(approve_with_step_up),
    session: Session = Depends(db),
) -> dict[str, Any]:
    now = datetime.now(UTC)
    event = _event(session, event_id, lock=True)
    try:
        mark_submitted(
            session,
            event,
            _report(session, event, stage),
            config=_config(),
            actor=principal.actor,
            reference=body.reference,
            submitted_at=body.submitted_at or now,
            now=now,
        )
    except ReportingError as exc:
        _raise(exc)
    return serialise_event(session, event, now)
