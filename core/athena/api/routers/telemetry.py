from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from athena.api.deps import Principal, can_operate, can_read, db
from athena.api.routers.nodes import authenticated_node
from athena.audit import record
from athena.config import get_settings
from athena.db.models import Node
from athena.telemetry import watermark
from athena.telemetry.normalise import DEFAULT_SENSOR, FORMATS
from athena.telemetry.service import (
    MAX_INVESTIGATION_EVENTS,
    NODE_SOURCE_PREFIX,
    TelemetryError,
    investigation_events,
    node_source_id,
    stage_batch,
)

router = APIRouter(prefix="/telemetry", tags=["telemetry"])

MAX_UPLOAD_BYTES = 16 * 1024 * 1024
DEFAULT_LOOKBACK = timedelta(hours=24)


class NodeBatch(BaseModel):
    model_config = ConfigDict(extra="forbid")

    format: str = Field(default=DEFAULT_SENSOR, max_length=16)
    hint: str | None = Field(default=None, max_length=32)
    records: list[Any] = Field(min_length=1)


class UploadBatch(NodeBatch):
    source_id: str = Field(min_length=1, max_length=128)


def _refuse(exc: TelemetryError) -> HTTPException:
    return HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc))


def _aware(value: datetime | None, default: datetime) -> datetime:
    if value is None:
        return default
    return value if value.tzinfo else value.replace(tzinfo=UTC)


@router.post("/batches", status_code=status.HTTP_202_ACCEPTED)
def upload_batch(
    body: UploadBatch,
    request: Request,
    principal: Principal = Depends(can_operate),
    session: Session = Depends(db),
) -> dict:
    declared = request.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > MAX_UPLOAD_BYTES:
        raise HTTPException(status.HTTP_413_CONTENT_TOO_LARGE, "Telemetry batch too large")
    if body.source_id.startswith(NODE_SOURCE_PREFIX):
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, "Node sources are written by their node only"
        )
    try:
        batch_id = stage_batch(
            session,
            source_id=body.source_id,
            fmt=body.format,
            hint=body.hint,
            records=body.records,
            received_by=principal.actor,
        )
    except TelemetryError as exc:
        raise _refuse(exc) from None
    record(
        session,
        actor=principal.actor,
        action="TELEMETRY_BATCH_UPLOADED",
        subject=f"telemetry_source:{body.source_id}",
        detail={"batch_id": str(batch_id), "format": body.format, "records": len(body.records)},
    )
    return {"batch_id": str(batch_id), "source_id": body.source_id, "records": len(body.records)}


@router.post("/node/batches", status_code=status.HTTP_202_ACCEPTED)
def push_node_batch(
    body: NodeBatch,
    node: Node = Depends(authenticated_node),
    session: Session = Depends(db),
) -> dict:
    source_id = node_source_id(node.id, body.format) if body.format in FORMATS else ""
    try:
        batch_id = stage_batch(
            session,
            source_id=source_id,
            fmt=body.format,
            hint=body.hint,
            records=body.records,
            received_by=f"node:{node.id}",
            node_id=node.id,
            asset_id=node.asset_id,
        )
    except TelemetryError as exc:
        raise _refuse(exc) from None
    return {"batch_id": str(batch_id), "source_id": source_id, "records": len(body.records)}


@router.get("/sources")
def list_sources(
    asset_id: uuid.UUID | None = None,
    since: datetime | None = None,
    _: Principal = Depends(can_read),
    session: Session = Depends(db),
) -> list[dict]:
    now = datetime.now(UTC)
    start = _aware(since, now - DEFAULT_LOOKBACK)
    listed = []
    for found in watermark.sources(session, asset_id=asset_id, now=now):
        gaps = watermark.gaps(session, found.source_id, start, now, now=now)
        listed.append(
            {
                "source": found.source_id,
                "kind": found.format,
                "last_event_at": found.last_event_at.isoformat() if found.last_event_at else None,
                "last_ingest_at": (
                    found.last_ingest_at.isoformat() if found.last_ingest_at else None
                ),
                "accepted": found.accepted,
                "rejected": found.rejected,
                "over_budget": found.over_budget,
                "gaps": [
                    {"start": g.start.isoformat(), "end": g.end.isoformat(), "reason": g.reason}
                    for g in gaps
                ],
                "state": found.state,
                "asset_id": str(found.asset_id) if found.asset_id else None,
                "complete": found.state == watermark.FRESH and not gaps,
            }
        )
    return listed


@router.get("/config")
def telemetry_config(_: Principal = Depends(can_read)) -> dict:
    return {
        "default_sensor": DEFAULT_SENSOR,
        "formats": list(FORMATS),
        "retention_days": get_settings().telemetry_retention_days,
        "bucket_seconds": watermark.bucket_seconds(),
        "daily_budget": get_settings().telemetry_source_daily_budget,
    }


@router.get("/sources/{source_id}/gaps")
def source_gaps(
    source_id: str,
    since: datetime | None = None,
    until: datetime | None = None,
    _: Principal = Depends(can_read),
    session: Session = Depends(db),
) -> dict:
    now = datetime.now(UTC)
    found = watermark.freshness(session, source_id, now=now)
    if found is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such telemetry source")
    start = _aware(since, now - DEFAULT_LOOKBACK)
    end = _aware(until, now)
    gaps = watermark.gaps(session, source_id, start, end, now=now)
    return {
        "source": found.as_dict(),
        "since": start.isoformat(),
        "until": min(end, now).isoformat(),
        "complete": found.state == watermark.FRESH and not gaps,
        "gaps": [g.as_dict() for g in gaps],
    }


@router.get("/coverage")
def asset_coverage(
    asset_id: uuid.UUID,
    since: datetime | None = None,
    until: datetime | None = None,
    _: Principal = Depends(can_read),
    session: Session = Depends(db),
) -> dict:
    now = datetime.now(UTC)
    report = watermark.coverage(
        session,
        asset_id=asset_id,
        since=_aware(since, now - DEFAULT_LOOKBACK),
        until=_aware(until, now),
        now=now,
    )
    return report.as_dict()


@router.get("/events")
def list_events(
    asset_id: uuid.UUID | None = None,
    hostname: str | None = Query(default=None, max_length=255),
    source_id: str | None = Query(default=None, max_length=160),
    class_uid: list[int] = Query(default_factory=list),
    since: datetime | None = None,
    until: datetime | None = None,
    limit: int = Query(default=100, ge=1, le=MAX_INVESTIGATION_EVENTS),
    _: Principal = Depends(can_read),
    session: Session = Depends(db),
) -> dict:
    now = datetime.now(UTC)
    end = _aware(until, now)
    start = _aware(since, end - DEFAULT_LOOKBACK)
    try:
        events = investigation_events(
            session,
            since=start,
            until=end,
            asset_id=asset_id,
            hostname=hostname,
            source_id=source_id,
            class_uids=class_uid,
            limit=limit,
        )
    except TelemetryError as exc:
        raise _refuse(exc) from None
    return {
        "since": start.isoformat(),
        "until": end.isoformat(),
        "untrusted": True,
        "events": [e.as_dict() for e in events],
    }
