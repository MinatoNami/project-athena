from __future__ import annotations

import uuid
from typing import Any

import structlog

from athena.audit import record
from athena.db.base import session_scope
from athena.queue.registry import handler
from athena.telemetry.service import ingest_batch, sweep_retention

log = structlog.get_logger(__name__)


@handler("ingest.telemetry")
def ingest(payload: dict[str, Any]) -> dict[str, Any]:
    batch_id = uuid.UUID(str(payload["batch_id"]))
    with session_scope() as session:
        result = ingest_batch(session, batch_id)
        if result is None:
            return {"status": "skipped", "reason": "batch missing or already processed"}
        subject = f"telemetry_source:{result.source_id}"
        if result.flagged:
            record(
                session,
                actor="system:screen",
                action="UNTRUSTED_TEXT_FLAGGED",
                subject=subject,
                detail={
                    "source": "telemetry",
                    "batch_id": str(batch_id),
                    "events_flagged": result.flagged,
                    "rules": result.flagged_rules,
                },
            )
        if result.over_budget:
            record(
                session,
                actor="system:worker",
                action="TELEMETRY_OVER_BUDGET",
                subject=subject,
                detail={"batch_id": str(batch_id), "over_budget": result.over_budget},
            )
        if result.accepted:
            from athena.workers.detect import queue_batch

            queue_batch(session, result.batch_id)
        summary = result.as_dict()
    log.info(
        "telemetry.ingested",
        source=summary["source_id"],
        accepted=summary["accepted"],
        rejected=summary["rejected"],
        over_budget=summary["over_budget"],
        flagged=summary["flagged"],
    )
    return {"status": "ok", **summary}


@handler("telemetry.retention")
def retention(payload: dict[str, Any]) -> dict[str, Any]:
    with session_scope() as session:
        outcome = sweep_retention(session)
        if outcome["dropped_partitions"]:
            record(
                session,
                actor="system:worker",
                action="TELEMETRY_PARTITIONS_DROPPED",
                subject="telemetry_event",
                detail={
                    "partitions": outcome["dropped_partitions"],
                    "retention_days": outcome["retention_days"],
                    "kept_from": outcome["kept_from"],
                },
            )
    log.info("telemetry.retention", dropped=len(outcome["dropped_partitions"]))
    return {"status": "ok", **outcome}
