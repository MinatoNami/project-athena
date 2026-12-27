from __future__ import annotations

import uuid
from typing import Any

import structlog
from sqlalchemy import text
from sqlalchemy.orm import Session

from athena.audit import record
from athena.db.base import session_scope
from athena.detection.rules import sync_rules
from athena.detection.service import run_batch
from athena.queue import enqueue
from athena.queue.registry import handler

log = structlog.get_logger(__name__)

DETECT_KIND = "detect.batch"
SWEEP_LIMIT = 200


def queue_batch(session: Session, batch_id: uuid.UUID) -> None:
    enqueue(
        session,
        kind=DETECT_KIND,
        key=str(batch_id),
        payload={"batch_id": str(batch_id)},
        priority=4,
    )


@handler("detect.batch")
def detect_batch(payload: dict[str, Any]) -> dict[str, Any]:
    batch_id = uuid.UUID(str(payload["batch_id"]))
    with session_scope() as session:
        result = run_batch(session, batch_id)
        if result is None:
            return {"status": "skipped", "reason": "batch already evaluated"}
        summary = result.as_dict()
        if not result.complete:
            record(
                session,
                actor="system:detection",
                action="DETECTION_INCOMPLETE",
                subject=f"telemetry_batch:{batch_id}",
                detail={
                    "compile_errors": result.compile_errors,
                    "match_errors": result.match_errors,
                },
            )
    log.info(
        "detection.batch",
        batch=str(batch_id),
        events=summary["events"],
        hits=summary["hits"],
        created=summary["findings_created"],
        queued=summary["queued"],
        suppressed=summary["suppressed"],
        indicator_matches=summary["indicator_matches"],
        complete=summary["complete"],
    )
    return {"status": "ok" if result.complete else "partial", **summary}


@handler("detect.sync_rules")
def detect_sync_rules(payload: dict[str, Any]) -> dict[str, Any]:
    with session_scope() as session:
        outcome = sync_rules(session).as_dict()
    log.info("detection.rules_synced", **outcome)
    return {"status": "ok", **outcome}


@handler("detect.sweep")
def detect_sweep(payload: dict[str, Any]) -> dict[str, Any]:
    with session_scope() as session:
        rows = session.execute(
            text(
                "SELECT b.id FROM telemetry_batch b "
                "WHERE b.processed_at IS NOT NULL "
                "AND b.processed_at > now() - interval '1 day' "
                "AND NOT EXISTS (SELECT 1 FROM detection_batch d "
                "WHERE d.batch_id = b.id AND d.processed_at IS NOT NULL) "
                "ORDER BY b.processed_at LIMIT :limit"
            ),
            {"limit": SWEEP_LIMIT},
        ).all()
        for (batch_id,) in rows:
            queue_batch(session, batch_id)
    if rows:
        log.info("detection.sweep", queued=len(rows))
    return {"status": "ok", "queued": len(rows)}
