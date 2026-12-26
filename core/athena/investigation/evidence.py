from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

import structlog
from sqlalchemy import column, exists, func, select, table
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Session

from athena.audit import record, record_isolated
from athena.control import is_investigation_blocked
from athena.db.models import Evidence, EvidenceRequestRecord, Node, NodeTask
from athena.llm.policy import (
    CallLedger,
    EvidenceRequest,
    InvestigationScope,
    check_evidence_request,
)
from athena.llm.screen import screen
from athena.nodes.dispatch import enqueue_evidence_query
from athena.nodes.evidence_queries import EVIDENCE_QUERIES, UNAVAILABLE
from athena.queue import enqueue

log = structlog.get_logger(__name__)

investigation_hold = table("investigation_hold", column("finding_id", PG_UUID(as_uuid=True)))

EVIDENCE_KIND = "evidence_query_result"
MAX_EVIDENCE_REQUESTS = 2
MAX_EVIDENCE_REQUESTS_PER_FINDING = 6
MAX_STORED_ROWS = 200
MAX_CELL_CHARS = 500
MAX_KEY_CHARS = 64
MAX_COLUMNS = 32
MAX_RESULTS_FOR_MODEL = 5
MAX_RECORDED_CHARS = 200
OUTSTANDING = ("queued", "dispatched")
COMPROMISE_REQUESTER = "system:compromise"
COMPROMISE_JOB = "compromise.assess"


@dataclass(frozen=True)
class EvidenceRequestOutcome:
    request_id: str | None
    allowed: bool
    status: str
    rule: str
    reason: str
    duplicate: bool = False

    def as_observation(self, query_id: Any, asset_id: Any) -> str:
        if not self.allowed:
            return (
                f"Policy refused the evidence request for {str(query_id)[:64]!r} and did not "
                f"file it (rule {self.rule}): {self.reason}"
            )
        return (
            f"Evidence request {self.request_id} for {query_id} on asset {asset_id} is "
            f"{self.status}. Its result is not available in this investigation: it arrives as "
            "evidence in a later investigation of this finding. Continue with the tools you "
            "have, or produce the final verdict."
        )


def _bounded(value: Any) -> str:
    text = value if isinstance(value, str) else json.dumps(value, default=str)
    return text[:MAX_RECORDED_CHARS]


def node_for_asset(session: Session, asset_id: Any) -> Node | None:
    try:
        wanted = uuid.UUID(str(asset_id))
    except ValueError:
        return None
    return session.execute(
        select(Node)
        .where(Node.asset_id == wanted, Node.revoked_at.is_(None))
        .order_by(Node.enrolled_at.desc())
        .limit(1)
    ).scalar_one_or_none()


def evidence_allowance(node: Any | None, *, already_filed: int = 0) -> tuple[frozenset[str], int]:
    if node is None:
        return frozenset(), 0
    platform = getattr(node, "platform", None)
    ids = frozenset(
        query.id
        for query in EVIDENCE_QUERIES.values()
        if platform is None or platform in query.platforms
    )
    budget = min(MAX_EVIDENCE_REQUESTS, MAX_EVIDENCE_REQUESTS_PER_FINDING - already_filed)
    if not ids or budget <= 0:
        return frozenset(), 0
    return ids, budget


def evidence_scope(
    session: Session, *, asset_id: Any, finding_id: Any | None = None
) -> tuple[frozenset[str], int]:
    filed = 0
    if finding_id is not None:
        filed = session.execute(
            select(func.count())
            .select_from(EvidenceRequestRecord)
            .where(
                EvidenceRequestRecord.finding_id == uuid.UUID(str(finding_id)),
                EvidenceRequestRecord.status != "denied",
                EvidenceRequestRecord.requested_by != COMPROMISE_REQUESTER,
            )
        ).scalar_one()
    return evidence_allowance(node_for_asset(session, asset_id), already_filed=filed)


def _outstanding_ledger(session: Session, finding_id: uuid.UUID) -> CallLedger:
    count = session.execute(
        select(func.count())
        .select_from(EvidenceRequestRecord)
        .where(
            EvidenceRequestRecord.finding_id == finding_id,
            EvidenceRequestRecord.status.in_(OUTSTANDING),
            EvidenceRequestRecord.requested_by != COMPROMISE_REQUESTER,
        )
    ).scalar_one()
    return CallLedger(evidence_requests=count)


@dataclass(frozen=True)
class DeferredRequest:
    row: EvidenceRequestRecord
    detail: dict[str, Any]


def _file(session: Session, request: DeferredRequest) -> None:
    row = request.row
    session.add(row)
    session.flush()
    if row.status != "queued":
        return
    record(
        session,
        actor=row.requested_by,
        action="EVIDENCE_REQUEST_FILED",
        subject=f"finding:{row.finding_id}",
        detail=request.detail,
    )
    dispatch(session, row)


def file_deferred(session: Session, deferred: list[DeferredRequest]) -> None:
    for request in deferred:
        _file(session, request)


def file_evidence_request(
    session: Session,
    *,
    finding_id: Any,
    asset_id: Any,
    query_id: Any,
    requested_by: str,
    scope: InvestigationScope,
    ledger: CallLedger | None = None,
    step: int | None = None,
    deferred: list[DeferredRequest] | None = None,
) -> EvidenceRequestOutcome:
    finding_uuid = uuid.UUID(str(finding_id))
    ledger = ledger if ledger is not None else _outstanding_ledger(session, finding_uuid)
    decision = check_evidence_request(EvidenceRequest(query_id, asset_id), scope, ledger)
    subject = f"finding:{finding_uuid}"
    row = EvidenceRequestRecord(
        id=uuid.uuid4(),
        finding_id=finding_uuid,
        asset_id=_bounded(asset_id),
        query_id=_bounded(query_id),
        requested_by=requested_by[:MAX_RECORDED_CHARS],
        status="denied" if not decision.allowed else "queued",
        rule=decision.rule or None,
        reason=decision.reason or None,
        policy_version=decision.policy_version or None,
        policy_sha256=decision.policy_sha256 or None,
        mandate_id=scope.mandate_id,
    )
    detail = {
        "request_id": str(row.id),
        "query_id": row.query_id,
        "asset_id": row.asset_id,
        "step": step,
        "mandate_id": scope.mandate_id,
        "policy_version": decision.policy_version,
        "policy_sha256": decision.policy_sha256,
    }

    request = DeferredRequest(row, detail)

    if not decision.allowed:
        denial = {
            "actor": "system:policy",
            "action": "EVIDENCE_REQUEST_DENIED",
            "subject": subject,
            "detail": {**detail, "rule": decision.rule, "reason": decision.reason},
        }
        if deferred is None:
            _file(session, request)
            record(session, **denial)
        else:
            deferred.append(request)
            record_isolated(**denial)
        log.info("evidence.request_denied", rule=decision.rule)
        return EvidenceRequestOutcome(
            request_id=str(row.id),
            allowed=False,
            status="denied",
            rule=decision.rule,
            reason=decision.reason,
        )

    existing = (
        session.execute(
            select(EvidenceRequestRecord).where(
                EvidenceRequestRecord.finding_id == finding_uuid,
                EvidenceRequestRecord.asset_id == row.asset_id,
                EvidenceRequestRecord.query_id == row.query_id,
                EvidenceRequestRecord.status.in_(OUTSTANDING),
            )
        )
        .scalars()
        .first()
    ) or next(
        (
            d.row
            for d in deferred or ()
            if d.row.status == "queued"
            and (d.row.asset_id, d.row.query_id) == (row.asset_id, row.query_id)
        ),
        None,
    )
    if existing is not None:
        return EvidenceRequestOutcome(
            request_id=str(existing.id),
            allowed=True,
            status=existing.status,
            rule="",
            reason="an identical request is already outstanding",
            duplicate=True,
        )

    ledger.record_evidence_request()
    if deferred is None:
        _file(session, request)
    else:
        deferred.append(request)
    return EvidenceRequestOutcome(
        request_id=str(row.id),
        allowed=True,
        status=row.status,
        rule="",
        reason="",
    )


def dispatch(session: Session, row: EvidenceRequestRecord) -> bool:
    if row.status != "queued":
        return False
    if is_investigation_blocked(session, row.finding_id):
        log.info("evidence.request_held", request=str(row.id))
        return False
    node = node_for_asset(session, row.asset_id)
    if node is None:
        complete(
            session,
            row,
            data={"status": UNAVAILABLE, "reason": "no enrolled node owns this asset"},
            actor="system:evidence",
        )
        return False
    task = enqueue_evidence_query(session, node, row.query_id)
    row.node_id = node.id
    row.node_task_id = task.id
    row.status = "dispatched"
    row.dispatched_at = datetime.now(UTC)
    record(
        session,
        actor="system:evidence",
        action="EVIDENCE_REQUEST_DISPATCHED",
        subject=f"finding:{row.finding_id}",
        detail={
            "request_id": str(row.id),
            "query_id": row.query_id,
            "node_id": str(node.id),
            "task_id": str(task.id),
        },
    )
    return True


def _text(value: Any) -> str:
    return value if isinstance(value, str) else json.dumps(value, default=str)


def _cell(value: Any) -> str:
    return _text(value)[:MAX_CELL_CHARS]


def _normalise(data: Any) -> dict[str, Any]:
    if not isinstance(data, dict):
        return {"status": UNAVAILABLE, "reason": "the node returned no readable result"}
    status = data.get("status")
    if status != "ok":
        reason = data.get("reason") if isinstance(data.get("reason"), str) else None
        return {
            "status": UNAVAILABLE,
            "reason": _cell(reason or "the node could not run the query"),
        }
    rows = data.get("rows")
    if not isinstance(rows, list):
        return {"status": UNAVAILABLE, "reason": "the node returned rows in an unknown shape"}
    kept: list[dict[str, str]] = []
    malformed = 0
    shortened = False
    for raw in rows[:MAX_STORED_ROWS]:
        if not isinstance(raw, dict):
            malformed += 1
            continue
        shortened = (
            shortened
            or len(raw) > MAX_COLUMNS
            or any(
                len(_text(k)) > MAX_KEY_CHARS or len(_text(v)) > MAX_CELL_CHARS
                for k, v in raw.items()
            )
        )
        kept.append(
            {_text(k)[:MAX_KEY_CHARS]: _cell(v) for k, v in list(raw.items())[:MAX_COLUMNS]}
        )
    truncated = (
        bool(data.get("truncated")) or len(rows) > MAX_STORED_ROWS or malformed > 0 or shortened
    )
    return {
        "status": "incomplete" if truncated else "ok",
        "rows": kept,
        "row_count": len(kept),
        "truncated": truncated,
        **(
            {"reason": "the result was cut short; what is missing is not evidence of absence"}
            if truncated
            else {}
        ),
    }


def _claim(query_id: str, value: dict[str, Any]) -> str:
    if value["status"] == "ok":
        return f"Evidence query {query_id} returned {value['row_count']} row(s)"
    if value["status"] == "incomplete":
        return (
            f"Evidence query {query_id} returned a partial result of {value['row_count']} "
            "row(s); it is not complete"
        )
    return f"Evidence query {query_id} unavailable: {value.get('reason')}; not observed, not clean"


def complete(
    session: Session, row: EvidenceRequestRecord, *, data: Any, actor: str
) -> Evidence | None:
    if row.status == "completed":
        return None
    value = {
        "request_id": str(row.id),
        "query_id": row.query_id,
        "asset_id": row.asset_id,
        **_normalise(data),
    }
    screening = screen(value, source=f"evidence:{row.query_id}")
    value["screen"] = {
        "flagged": screening.flagged,
        "complete": screening.complete,
        "rules": screening.rule_ids(),
    }
    if screening.flagged:
        record(
            session,
            actor="system:screen",
            action="UNTRUSTED_TEXT_FLAGGED",
            subject=f"finding:{row.finding_id}",
            detail={
                "source": f"evidence:{row.query_id}",
                "request_id": str(row.id),
                "ruleset": screening.ruleset,
                "ruleset_version": screening.ruleset_version,
                "ruleset_sha256": screening.ruleset_sha256,
                "complete": screening.complete,
                "matches": [m.as_dict() for m in screening.matches],
            },
        )
    blob = json.dumps(value, sort_keys=True, default=str)
    evidence = Evidence(
        id=uuid.uuid4(),
        finding_id=row.finding_id,
        kind=EVIDENCE_KIND,
        claim=_claim(row.query_id, value),
        value=value,
        source_ref=f"node_task:{row.node_task_id}" if row.node_task_id else "evidence:none",
        content_hash=hashlib.sha256(blob.encode()).hexdigest(),
    )
    session.add(evidence)
    session.flush()

    row.status = "completed"
    row.outcome = value["status"]
    row.completed_at = datetime.now(UTC)
    row.evidence_id = evidence.id
    record(
        session,
        actor=actor,
        action="EVIDENCE_REQUEST_COMPLETED",
        subject=f"finding:{row.finding_id}",
        detail={
            "request_id": str(row.id),
            "query_id": row.query_id,
            "outcome": row.outcome,
            "rows": value.get("row_count", 0),
            "evidence_id": str(evidence.id),
            "screen_flagged": screening.flagged,
        },
    )
    enqueue(
        session,
        kind=COMPROMISE_JOB,
        key=f"{row.finding_id}:evidence:{row.id}",
        payload={"finding_id": str(row.finding_id), "evidence_request_id": str(row.id)},
        priority=4,
    )
    if row.requested_by != COMPROMISE_REQUESTER:
        enqueue(
            session,
            kind="investigate.finding",
            key=f"{row.finding_id}:evidence:{row.id}",
            payload={"finding_id": str(row.finding_id), "evidence_request_id": str(row.id)},
            priority=5,
        )
    log.info("evidence.request_completed", request=str(row.id), outcome=row.outcome)
    return evidence


def complete_from_task(session: Session, task: NodeTask) -> Evidence | None:
    row = session.execute(
        select(EvidenceRequestRecord)
        .where(EvidenceRequestRecord.node_task_id == task.id)
        .with_for_update()
    ).scalar_one_or_none()
    if row is None or row.status == "completed":
        return None
    if task.succeeded and task.result:
        data = task.result.get("data")
    else:
        data = {
            "status": UNAVAILABLE,
            "reason": f"the node did not run the query: {(task.error or 'no result')[:300]}",
        }
    return complete(session, row, data=data, actor=f"node:{task.node_id}")


def sweep(session: Session, *, limit: int = 50) -> dict[str, int]:
    now = datetime.now(UTC)
    dispatched = requeued = expired = 0

    stale = session.execute(
        select(EvidenceRequestRecord, NodeTask)
        .outerjoin(NodeTask, NodeTask.id == EvidenceRequestRecord.node_task_id)
        .where(EvidenceRequestRecord.status == "dispatched")
        .where(
            (NodeTask.id.is_(None))
            | (NodeTask.completed_at.is_(None) & (NodeTask.expires_at <= now))
        )
        .order_by(EvidenceRequestRecord.created_at)
        .limit(limit)
        .with_for_update(of=EvidenceRequestRecord, skip_locked=True)
    ).all()
    for row, task in stale:
        if task is not None and task.dispatched_at is None:
            row.status = "queued"
            row.node_task_id = None
            requeued += 1
            continue
        complete(
            session,
            row,
            data={
                "status": UNAVAILABLE,
                "reason": "the node did not report a result before the task expired",
            },
            actor="system:evidence",
        )
        expired += 1

    queued = (
        session.execute(
            select(EvidenceRequestRecord)
            .where(
                EvidenceRequestRecord.status == "queued",
                ~exists(
                    select(1)
                    .select_from(investigation_hold)
                    .where(investigation_hold.c.finding_id == EvidenceRequestRecord.finding_id)
                ),
            )
            .order_by(EvidenceRequestRecord.created_at)
            .limit(limit)
            .with_for_update(skip_locked=True)
        )
        .scalars()
        .all()
    )
    for row in queued:
        if dispatch(session, row):
            dispatched += 1
    return {"dispatched": dispatched, "requeued": requeued, "expired": expired}


def evidence_results_for(
    session: Session, finding_id: Any, *, request_id: Any = None
) -> list[dict[str, Any]]:
    asked_for = func.coalesce(Evidence.value["request_id"].astext == str(request_id), False)
    rows = (
        session.execute(
            select(Evidence)
            .where(
                Evidence.finding_id == uuid.UUID(str(finding_id)),
                Evidence.kind == EVIDENCE_KIND,
            )
            .order_by(asked_for.desc(), Evidence.observed_at.desc(), Evidence.id)
            .limit(MAX_RESULTS_FOR_MODEL)
        )
        .scalars()
        .all()
    )
    results = []
    for evidence in rows:
        value = evidence.value or {}
        results.append(
            {
                "evidence_id": str(evidence.id),
                "request_id": value.get("request_id"),
                "query_id": value.get("query_id"),
                "asset_id": value.get("asset_id"),
                "status": value.get("status", UNAVAILABLE),
                "reason": value.get("reason"),
                "row_count": value.get("row_count", 0),
                "truncated": bool(value.get("truncated")),
                "rows": value.get("rows", []),
                "observed_at": evidence.observed_at.isoformat() if evidence.observed_at else None,
                "content_hash": evidence.content_hash,
            }
        )
    return results
