from __future__ import annotations

from collections import Counter
from datetime import UTC, datetime
from typing import Any

import structlog
from sqlalchemy import select

from athena.db.base import session_scope
from athena.db.models import VULNERABILITY, Finding, InvestigationRecord
from athena.queue.registry import handler
from athena.risk import score

log = structlog.get_logger(__name__)

BATCH = 500


def rescore_all(*, dry_run: bool = False) -> dict[str, Any]:
    from athena.workers.investigate import _verdict_of, signals_for

    moved: Counter[str] = Counter()
    unchanged = 0
    examined = 0
    last_id = None

    while True:
        with session_scope() as session:
            query = (
                select(Finding)
                .where(Finding.kind == VULNERABILITY, Finding.investigation_id.is_not(None))
                .order_by(Finding.id)
                .limit(BATCH)
            )
            if last_id is not None:
                query = query.where(Finding.id > last_id)
            findings = session.execute(query).scalars().all()
            if not findings:
                break
            last_id = findings[-1].id

            for finding in findings:
                record = session.get(InvestigationRecord, finding.investigation_id)
                if record is None:
                    continue
                examined += 1
                before_band, before_score = finding.risk_band, finding.risk_score
                risk = score(signals_for(session, finding, _verdict_of(record)))
                if str(risk.band) == before_band and risk.value == before_score:
                    unchanged += 1
                    continue
                moved[f"{before_band} → {risk.band}"] += 1
                if not dry_run:
                    finding.risk_score = risk.value
                    finding.risk_band = str(risk.band)
                    finding.last_evaluated_at = datetime.now(UTC)

    summary = {
        "examined": examined,
        "unchanged": unchanged,
        "changed": sum(moved.values()),
        "movements": dict(moved.most_common()),
        "dry_run": dry_run,
    }
    log.info("rescore.done", **{k: v for k, v in summary.items() if k != "movements"})
    return summary


def baseline_unscored(*, limit: int = BATCH) -> dict[str, Any]:
    from athena.investigation.verdict import Verdict
    from athena.workers.investigate import signals_for

    neutral = Verdict(signals={}, verdict="uncertain", verdict_confidence=1.0, rationale="")
    bands: Counter[str] = Counter()
    with session_scope() as session:
        findings = (
            session.execute(
                select(Finding)
                .where(
                    Finding.kind == VULNERABILITY,
                    Finding.risk_band.is_(None),
                    Finding.investigation_id.is_(None),
                )
                .order_by(Finding.first_seen)
                .limit(limit)
                .with_for_update(skip_locked=True)
            )
            .scalars()
            .all()
        )
        for finding in findings:
            risk = score(signals_for(session, finding, neutral))
            finding.risk_score = risk.value
            finding.risk_band = str(risk.band)
            finding.last_evaluated_at = datetime.now(UTC)
            bands[str(risk.band)] += 1
    summary = {"scored": sum(bands.values()), "bands": dict(bands)}
    if summary["scored"]:
        log.info("rescore.baseline", **summary)
    return summary


@handler("rescore.baseline")
def rescore_baseline(payload: dict[str, Any]) -> dict[str, Any]:
    return baseline_unscored(limit=int(payload.get("limit") or BATCH))


@handler("rescore.findings")
def rescore_findings(payload: dict[str, Any]) -> dict[str, Any]:
    return rescore_all(dry_run=bool(payload.get("dry_run")))
