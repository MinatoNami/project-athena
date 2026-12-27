from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from athena.api.deps import (
    Principal,
    administer_with_step_up,
    can_read,
    db,
    operate_with_step_up,
)
from athena.db.models import (
    DetectionRule,
    DetectionRuleVersion,
    DetectionSuppression,
    Finding,
)
from athena.detection.rules import RuleError, set_status
from athena.detection.service import coverage
from athena.intel import attack
from athena.suppression import (
    REASON_CODES,
    SuppressionError,
    create_detection_suppression,
    revoke_detection_suppression,
)
from athena.suppression.service import detection_active_predicate

router = APIRouter(prefix="/detection", tags=["detection"])


class StatusRequest(BaseModel):
    status: Literal["enabled", "disabled", "test"]


class DetectionSuppressRequest(BaseModel):
    reason_code: str
    reason: str = Field(min_length=8, max_length=2000)
    scope: Literal["subject", "everywhere"] = "subject"
    expires_at: datetime | None = None


def _rule(row: DetectionRule, *, full: bool = False) -> dict[str, Any]:
    out: dict[str, Any] = {
        "id": str(row.id),
        "title": row.title,
        "version": row.version,
        "content_hash": row.content_hash,
        "level": row.level,
        "status": row.status,
        "status_set_by": row.status_set_by,
        "status_changed_at": row.status_changed_at,
        "logsource": row.logsource,
        "attack": [
            {
                "id": tid,
                "name": t.name if (t := attack.technique(tid)) else None,
                "tactics": list(t.tactics) if t else [],
            }
            for tid in row.attack_ids
        ],
        "source_path": row.source_path,
        "retired": row.retired_at is not None,
        "updated_at": row.updated_at,
    }
    if full:
        out["yaml"] = row.yaml
    return out


def _suppression(s: DetectionSuppression) -> dict[str, Any]:
    now = datetime.now(UTC)
    expired = s.expires_at is not None and s.expires_at <= now
    return {
        "id": str(s.id),
        "rule_id": str(s.rule_id),
        "asset_id": str(s.asset_id) if s.asset_id else None,
        "node_id": str(s.node_id) if s.node_id else None,
        "subject_ref": s.subject_ref,
        "scope": "subject" if (s.asset_id or s.node_id or s.subject_ref) else "everywhere",
        "reason_code": s.reason_code,
        "reason": s.reason,
        "created_by": s.created_by,
        "created_at": s.created_at,
        "expires_at": s.expires_at,
        "revoked_at": s.revoked_at,
        "revoked_by": s.revoked_by,
        "active": s.revoked_at is None and not expired,
    }


def _uuid(value: str, what: str) -> uuid.UUID:
    try:
        return uuid.UUID(value)
    except ValueError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"No such {what}") from exc


@router.get("/coverage")
def detection_coverage(
    _: Principal = Depends(can_read), session: Session = Depends(db)
) -> dict[str, Any]:
    return coverage(session)


@router.get("/rules")
def list_rules(
    include_retired: bool = False,
    _: Principal = Depends(can_read),
    session: Session = Depends(db),
) -> dict[str, Any]:
    stmt = select(DetectionRule).order_by(DetectionRule.title, DetectionRule.id)
    if not include_retired:
        stmt = stmt.where(DetectionRule.retired_at.is_(None))
    return {"rules": [_rule(r) for r in session.execute(stmt).scalars()]}


@router.get("/rules/{rule_id}")
def get_rule(
    rule_id: str, _: Principal = Depends(can_read), session: Session = Depends(db)
) -> dict[str, Any]:
    row = session.get(DetectionRule, _uuid(rule_id, "detection rule"))
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such detection rule")
    versions = session.execute(
        select(DetectionRuleVersion)
        .where(DetectionRuleVersion.rule_id == row.id)
        .order_by(DetectionRuleVersion.version.desc())
    ).scalars()
    return {
        **_rule(row, full=True),
        "versions": [
            {"version": v.version, "content_hash": v.content_hash, "synced_at": v.synced_at}
            for v in versions
        ],
    }


@router.post("/rules/{rule_id}/status")
def set_rule_status(
    rule_id: str,
    body: StatusRequest,
    principal: Principal = Depends(administer_with_step_up),
    session: Session = Depends(db),
) -> dict[str, Any]:
    try:
        row = set_status(
            session,
            _uuid(rule_id, "detection rule"),
            body.status,
            actor=principal.actor,
        )
    except LookupError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such detection rule") from exc
    except RuleError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from exc
    return _rule(row)


@router.get("/suppressions")
def list_detection_suppressions(
    active_only: bool = True,
    limit: int = Query(default=100, ge=1, le=500),
    _: Principal = Depends(can_read),
    session: Session = Depends(db),
) -> dict[str, Any]:
    stmt = (
        select(DetectionSuppression).order_by(DetectionSuppression.created_at.desc()).limit(limit)
    )
    if active_only:
        stmt = stmt.where(detection_active_predicate())
    return {
        "suppressions": [_suppression(s) for s in session.execute(stmt).scalars()],
        "reason_codes": REASON_CODES,
    }


@router.post("/findings/{finding_id}/suppress", status_code=status.HTTP_201_CREATED)
def suppress_detection(
    finding_id: str,
    body: DetectionSuppressRequest,
    principal: Principal = Depends(operate_with_step_up),
    session: Session = Depends(db),
) -> dict[str, Any]:
    finding = session.get(Finding, _uuid(finding_id, "finding"))
    if finding is None or finding.kind != "detection":
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such detection finding")
    rule_id = (finding.detail or {}).get("rule_id")
    if not rule_id:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "Only rule detections can be suppressed; withdraw or expire the indicator instead",
        )
    try:
        suppression = create_detection_suppression(
            session,
            rule_id=uuid.UUID(str(rule_id)),
            reason_code=body.reason_code,
            reason=body.reason,
            actor=principal.actor,
            scope=body.scope,
            asset_id=finding.asset_id,
            node_id=finding.node_id,
            subject_ref=finding.identity_ref,
            expires_at=body.expires_at,
        )
    except SuppressionError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from exc
    return _suppression(suppression)


@router.post("/suppressions/{suppression_id}/revoke")
def revoke_detection(
    suppression_id: str,
    principal: Principal = Depends(operate_with_step_up),
    session: Session = Depends(db),
) -> dict[str, Any]:
    suppression = session.get(DetectionSuppression, _uuid(suppression_id, "suppression"))
    if suppression is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such suppression")
    try:
        revoke_detection_suppression(session, suppression=suppression, actor=principal.actor)
    except SuppressionError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    return _suppression(suppression)
