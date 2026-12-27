from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from athena.db.models import Finding, Indicator, IndicatorMatch
from athena.findings.kinds import CLOSED_STATES, DETECTION
from athena.intel.indicators import effective_confidence, is_live
from athena.telemetry.service import (
    MAX_INVESTIGATION_WINDOW,
    EventRef,
    investigation_events,
    referenced_events,
)
from athena.telemetry.watermark import coverage

INDICATOR_SOURCE = "intel.indicators"
EVENT_SOURCE = "telemetry"
MAX_SIGHTINGS = 50
MAX_LINKED_INDICATORS = 100
MAX_OBSERVED = 20
MAX_FLAGGED_FINDINGS = 50

NO_SIGHTING_IS_NOT_CLEAN = (
    "Indicators are matched against telemetry as it arrives and are not re-run over older "
    "events, so no sighting is not evidence that there is nothing to find."
)
INCOMPLETE_COVERAGE = (
    "Telemetry for this asset has gaps in the window, or no source reports it, so the "
    "absence of flagged events is not clean."
)


def _asset_uuid(asset_id: str) -> uuid.UUID | None:
    try:
        return uuid.UUID(str(asset_id))
    except ValueError:
        return None


class IntelIndicatorSource:
    name = INDICATOR_SOURCE

    def lookup(self, session: Session, *, asset_id: str, vulnerability_id: str) -> dict[str, Any]:
        now = datetime.now(UTC)
        asset = _asset_uuid(asset_id)
        sightings: list[dict[str, Any]] = []
        if asset is not None:
            rows = session.execute(
                select(IndicatorMatch, Indicator)
                .join(Indicator, Indicator.id == IndicatorMatch.indicator_id)
                .join(Finding, Finding.id == IndicatorMatch.finding_id)
                .where(
                    Finding.asset_id == asset,
                    IndicatorMatch.retracted_at.is_(None),
                    Indicator.revoked_at.is_(None),
                )
                .order_by(IndicatorMatch.observed_at.desc(), IndicatorMatch.id)
                .limit(MAX_SIGHTINGS)
            ).all()
            sightings = [
                {
                    "indicator_id": indicator.id,
                    "source": indicator.source,
                    "type": indicator.type,
                    "value": indicator.value,
                    "match_kind": match.match_kind,
                    "confidence": match.confidence,
                    "observed_at": match.observed_at.isoformat(),
                    "evidence_ref": match.evidence_ref,
                    "finding_id": str(match.finding_id),
                    "attack_ids": list(indicator.attack_ids or []),
                }
                for match, indicator in rows
                if is_live(indicator, match.observed_at)
            ]
        wanted = (vulnerability_id or "").strip().lower()
        linked = (
            session.execute(
                select(Indicator)
                .where(
                    Indicator.revoked_at.is_(None),
                    Indicator.valid_until > now,
                    func.lower(func.array_to_string(Indicator.labels, " ")).contains(
                        wanted, autoescape=True
                    ),
                )
                .order_by(Indicator.id)
                .limit(MAX_LINKED_INDICATORS * 2)
            )
            .scalars()
            .all()
            if wanted
            else []
        )
        indicators = [
            {
                "type": i.type,
                "value": i.value,
                "source": i.source,
                "confidence": effective_confidence(i.confidence, i.type, i.asserted_at, now),
            }
            for i in linked
            if is_live(i, now) and wanted in {label.strip().lower() for label in i.labels or []}
        ][:MAX_LINKED_INDICATORS]
        answer: dict[str, Any] = {
            "source": INDICATOR_SOURCE,
            "complete": bool(sightings),
            "sightings": sightings,
            "indicators": indicators,
        }
        if not sightings:
            answer["reason"] = NO_SIGHTING_IS_NOT_CLEAN
            answer["meaning"] = NO_SIGHTING_IS_NOT_CLEAN
        return answer


def _flagged_refs(session: Session, asset: uuid.UUID, since: datetime) -> list[EventRef]:
    details = session.execute(
        select(Finding.detail)
        .where(
            Finding.kind == DETECTION,
            Finding.asset_id == asset,
            Finding.state.notin_(CLOSED_STATES),
            Finding.last_evaluated_at >= since,
        )
        .order_by(Finding.last_evaluated_at.desc())
        .limit(MAX_FLAGGED_FINDINGS)
    ).scalars()
    refs: list[EventRef] = []
    for detail in details:
        if not isinstance(detail, dict) or detail.get("suppressed_by"):
            continue
        for item in detail.get("telemetry_events") or []:
            ref = EventRef.parse(item)
            if ref is not None and ref.time >= since:
                refs.append(ref)
    return refs


class TelemetryEventSource:
    name = EVENT_SOURCE

    def query(
        self, session: Session, *, asset_id: str, vulnerability_id: str | None, limit: int
    ) -> dict[str, Any]:
        asset = _asset_uuid(asset_id)
        until = datetime.now(UTC)
        since = until - MAX_INVESTIGATION_WINDOW
        if asset is None:
            return {"source": EVENT_SOURCE, "complete": False, "reason": "no such asset"}
        span = coverage(session, since=since, until=until, asset_id=asset, now=until)
        flagged, missing = referenced_events(session, _flagged_refs(session, asset, since))
        observed = investigation_events(
            session, since=since, until=until, asset_id=asset, limit=min(limit, MAX_OBSERVED)
        )
        complete = span.complete and not missing
        answer: dict[str, Any] = {
            "source": EVENT_SOURCE,
            "complete": complete or bool(flagged),
            "window": {"since": since.isoformat(), "until": until.isoformat()},
            "events": [e.as_dict() for e in flagged[:limit]],
            "observed": [e.as_dict() for e in observed],
            "coverage": span.as_dict(),
            "meaning": (
                "'events' are screened events a detection rule flagged on this asset in "
                "the window. 'observed' are recent screened events for context only."
            ),
        }
        if complete:
            answer["covers_from"] = since.isoformat()
        elif not flagged:
            answer["reason"] = INCOMPLETE_COVERAGE
        return answer
