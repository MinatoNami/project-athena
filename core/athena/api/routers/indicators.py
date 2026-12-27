from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from athena.api.deps import Principal, can_read, db
from athena.db.models import INDICATOR_TYPES, Indicator, IndicatorMatch
from athena.intel import attack, d3fend
from athena.intel.indicators import effective_confidence
from athena.intel.indicators import status as indicator_status

router = APIRouter(tags=["indicators"])

IndicatorState = Literal["active", "expired", "pending", "withdrawn"]


def _serialise(indicator: Indicator, now: datetime) -> dict[str, Any]:
    return {
        "id": indicator.id,
        "source": indicator.source,
        "source_ref": indicator.source_ref,
        "type": indicator.type,
        "value": indicator.value,
        "status": indicator_status(indicator, now),
        "confidence": indicator.confidence,
        "effective_confidence": effective_confidence(
            indicator.confidence, indicator.type, indicator.asserted_at, now
        ),
        "valid_from": indicator.valid_from,
        "valid_until": indicator.valid_until,
        "asserted_at": indicator.asserted_at,
        "attack_ids": list(indicator.attack_ids or []),
        "labels": list(indicator.labels or []),
        "revoked_at": indicator.revoked_at,
        "revoked_reason": indicator.revoked_reason,
        "first_seen": indicator.first_seen,
        "updated_at": indicator.updated_at,
    }


def _state_filter(stmt, state: str, now: datetime):
    if state == "withdrawn":
        return stmt.where(Indicator.revoked_at.is_not(None))
    stmt = stmt.where(Indicator.revoked_at.is_(None))
    if state == "pending":
        return stmt.where(Indicator.valid_from > now)
    if state == "expired":
        return stmt.where(Indicator.valid_until <= now)
    return stmt.where(Indicator.valid_from <= now, Indicator.valid_until > now)


@router.get("/indicators")
def list_indicators(
    type: str | None = Query(default=None, pattern="^[a-z0-9]{1,16}$"),
    source: str | None = Query(default=None, max_length=32),
    state: IndicatorState | None = None,
    value: str | None = Query(default=None, max_length=4096),
    limit: int = Query(default=100, ge=1, le=500),
    before: int | None = Query(default=None, ge=1),
    _: Principal = Depends(can_read),
    session: Session = Depends(db),
) -> dict[str, Any]:
    if type is not None and type not in INDICATOR_TYPES:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "unknown indicator type")
    now = datetime.now(UTC)
    stmt = select(Indicator)
    if type:
        stmt = stmt.where(Indicator.type == type)
    if source:
        stmt = stmt.where(Indicator.source == source)
    if value:
        stmt = stmt.where(Indicator.value == value.strip().lower())
    if state:
        stmt = _state_filter(stmt, state, now)
    if before:
        stmt = stmt.where(Indicator.id < before)
    rows = session.execute(stmt.order_by(Indicator.id.desc()).limit(limit + 1)).scalars().all()
    items = [_serialise(row, now) for row in rows[:limit]]
    return {"items": items, "next": items[-1]["id"] if len(rows) > limit else None}


@router.get("/indicators/{indicator_id}")
def get_indicator(
    indicator_id: int,
    _: Principal = Depends(can_read),
    session: Session = Depends(db),
) -> dict[str, Any]:
    indicator = session.get(Indicator, indicator_id)
    if indicator is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such indicator")
    now = datetime.now(UTC)
    matches = (
        session.execute(
            select(IndicatorMatch)
            .where(IndicatorMatch.indicator_id == indicator_id)
            .order_by(IndicatorMatch.matched_at.desc())
            .limit(200)
        )
        .scalars()
        .all()
    )
    techniques = []
    for technique_id in indicator.attack_ids or []:
        found = attack.technique(technique_id)
        techniques.append(
            {
                "id": technique_id,
                "name": found.name if found else None,
                "tactics": list(found.tactics) if found else [],
                "countermeasures": attack.countermeasures_for(technique_id),
            }
        )
    return {
        **_serialise(indicator, now),
        "techniques": techniques,
        "attack_version": attack.version(),
        "d3fend_version": d3fend.version(),
        "matches": [
            {
                "id": m.id,
                "evidence_ref": m.evidence_ref,
                "finding_id": str(m.finding_id) if m.finding_id else None,
                "raised_finding": m.raised_finding,
                "observable_type": m.observable_type,
                "observable_value": m.observable_value,
                "match_kind": m.match_kind,
                "confidence": m.confidence,
                "observed_at": m.observed_at,
                "matched_at": m.matched_at,
                "retracted_at": m.retracted_at,
                "retracted_reason": m.retracted_reason,
            }
            for m in matches
        ],
    }
