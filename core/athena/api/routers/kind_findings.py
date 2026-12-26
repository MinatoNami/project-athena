from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import case, func, or_, select
from sqlalchemy.orm import Session

from athena.api.deps import Principal, can_read, db
from athena.api.routers.exports import is_uuid
from athena.approvals.secret_validation import validation_request
from athena.codefindings import GUIDANCE
from athena.db.models import VULNERABILITY, Asset, AuditEvent, Finding, Node
from athena.findings.kinds import CLASS_UID, CLOSED_STATES, RECORDABLE_KINDS, SEVERITIES

router = APIRouter(tags=["findings"])

KINDS = tuple(sorted(RECORDABLE_KINDS))
STATES = ("open", "closed", "all")
_SEVERITY_RANK = {name: rank for rank, name in enumerate(reversed(SEVERITIES))}
HISTORY_ACTIONS = ("FINDING_RESOLVED", "FINDING_REGRESSED")


def _subject(asset: Asset | None, node: Node | None, finding: Finding) -> dict[str, Any]:
    return {
        "asset": (
            {"id": str(asset.id), "display_name": asset.display_name, "kind": asset.kind}
            if asset is not None
            else None
        ),
        "node": (
            {"id": str(node.id), "display_name": node.display_name} if node is not None else None
        ),
        "cloud_resource_ref": finding.cloud_resource_ref,
        "identity_ref": finding.identity_ref,
    }


def _guidance(finding: Finding) -> dict[str, Any] | None:
    code = (finding.detail or {}).get("code")
    if isinstance(code, dict) and code.get("scan_kind") in GUIDANCE:
        return GUIDANCE[code["scan_kind"]]
    return None


def _serialise(finding: Finding, asset: Asset | None, node: Node | None) -> dict[str, Any]:
    detail = dict(finding.detail or {})
    code = detail.pop("code", None)
    return {
        "id": str(finding.id),
        "kind": finding.kind,
        "class_uid": finding.class_uid,
        "title": finding.title,
        "severity": finding.severity,
        "state": finding.state,
        "open": finding.state not in CLOSED_STATES,
        "first_seen": finding.first_seen,
        "last_evaluated_at": finding.last_evaluated_at,
        "state_changed_at": finding.state_changed_at,
        "subject": _subject(asset, node, finding),
        "source": (
            {
                "scan_kind": code.get("scan_kind"),
                "tool": code.get("tool"),
                "tool_version": code.get("tool_version"),
                "rule_id": code.get("rule_id"),
                "path": code.get("path"),
                "line": code.get("line"),
            }
            if isinstance(code, dict)
            else {"origin": detail.get("source")}
        ),
        "detail": detail,
        "validation": validation_request(
            str(finding.id),
            finding.kind,
            code.get("rule_id") if isinstance(code, dict) else None,
            detail,
        ),
    }


def _base(asset_id: str | None):
    stmt = (
        select(Finding, Asset, Node)
        .outerjoin(Asset, Asset.id == Finding.asset_id)
        .outerjoin(Node, Node.id == Finding.node_id)
        .where(Finding.kind != VULNERABILITY, Asset.tombstoned_at.is_(None))
    )
    if asset_id:
        stmt = stmt.where(or_(Finding.asset_id == asset_id, Node.asset_id == asset_id))
    return stmt


@router.get("/kind-findings")
def list_kind_findings(
    kind: str | None = None,
    asset_id: str | None = None,
    state: str = "open",
    limit: int = Query(default=200, ge=1, le=1000),
    _: Principal = Depends(can_read),
    session: Session = Depends(db),
) -> dict[str, Any]:
    if kind is not None and kind not in KINDS:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, f"kind must be one of {', '.join(KINDS)}"
        )
    if state not in STATES:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, f"state must be one of {', '.join(STATES)}"
        )
    if asset_id is not None and not is_uuid(asset_id):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such asset")

    stmt = _base(asset_id)
    if kind:
        stmt = stmt.where(Finding.kind == kind)
    if state == "open":
        stmt = stmt.where(Finding.state.notin_(CLOSED_STATES))
    elif state == "closed":
        stmt = stmt.where(Finding.state.in_(CLOSED_STATES))
    total = session.execute(stmt.with_only_columns(func.count(Finding.id))).scalar_one()
    rows = session.execute(
        stmt.order_by(
            case((Finding.state.in_(CLOSED_STATES), 1), else_=0),
            case(_SEVERITY_RANK, value=Finding.severity, else_=len(SEVERITIES)),
            Finding.kind,
            func.coalesce(Finding.title, ""),
            Finding.id,
        ).limit(limit)
    ).all()

    open_rows = (
        _base(asset_id)
        .with_only_columns(Finding.kind, Finding.severity, func.count())
        .where(Finding.state.notin_(CLOSED_STATES))
        .group_by(Finding.kind, Finding.severity)
    )
    counts: dict[str, dict[str, int]] = {k: {} for k in KINDS}
    for finding_kind, severity, n in session.execute(open_rows).all():
        counts.setdefault(finding_kind, {})[severity] = n

    return {
        "findings": [_serialise(*row) for row in rows],
        "total": total,
        "open_counts": counts,
        "kinds": [{"kind": k, "class_uid": CLASS_UID[k]} for k in KINDS],
    }


@router.get("/kind-findings/{finding_id}")
def get_kind_finding(
    finding_id: str,
    _: Principal = Depends(can_read),
    session: Session = Depends(db),
) -> dict[str, Any]:
    if not is_uuid(finding_id):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such finding")
    row = session.execute(_base(None).where(Finding.id == finding_id)).first()
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such finding")
    finding, asset, node = row
    history = session.execute(
        select(AuditEvent.action, AuditEvent.actor, AuditEvent.at)
        .where(
            AuditEvent.subject == f"finding:{finding.id}",
            AuditEvent.action.in_(HISTORY_ACTIONS),
        )
        .order_by(AuditEvent.seq)
    ).all()
    return {
        **_serialise(finding, asset, node),
        "guidance": _guidance(finding),
        "history": [{"action": a, "actor": actor, "at": at} for a, actor, at in history],
    }
