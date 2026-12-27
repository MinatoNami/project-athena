from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from athena.aiassets.configs import ASSET_TYPES
from athena.aiassets.service import (
    HOST,
    INVENTORY_RUN_KIND,
    KIND,
    REPOSITORY,
    SCANNER_RUN_KIND,
)
from athena.api.deps import Principal, can_read, db
from athena.api.routers.exports import is_uuid
from athena.db.models import AiAsset, Asset, Finding, ScanRun
from athena.findings.kinds import CLOSED_STATES

router = APIRouter(tags=["ai-assets"])

SOURCES = (HOST, REPOSITORY)
_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}


def _serialise(row: AiAsset, asset: Asset, findings: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "asset": {"id": str(asset.id), "display_name": asset.display_name, "kind": asset.kind},
        "source": row.source,
        "config_path": row.config_path,
        "asset_type": row.asset_type,
        "name": row.name,
        "client": row.client,
        "transport": row.transport,
        "command": row.command,
        "args": row.args,
        "url": row.url,
        "package": row.package,
        "package_ecosystem": row.package_ecosystem,
        "package_version": row.package_version,
        "package_pinned": row.package_pinned,
        "env_keys": row.env_keys,
        "config_sha256": row.config_sha256,
        "detail": row.detail,
        "first_seen": row.first_seen,
        "observed_at": row.observed_at,
        "findings": findings,
    }


def _open_findings(session: Session, asset_ids: set) -> dict[tuple, list[dict[str, Any]]]:
    if not asset_ids:
        return {}
    out: dict[tuple, list[dict[str, Any]]] = {}
    for finding in session.execute(
        select(Finding).where(
            Finding.kind == KIND,
            Finding.asset_id.in_(asset_ids),
            Finding.state.notin_(CLOSED_STATES),
        )
    ).scalars():
        detail = finding.detail or {}
        key = (
            finding.asset_id,
            detail.get("config_path"),
            detail.get("asset_type"),
            detail.get("name"),
        )
        out.setdefault(key, []).append(
            {
                "id": str(finding.id),
                "rule": detail.get("rule"),
                "severity": finding.severity,
                "title": finding.title,
                "state": finding.state,
            }
        )
    for items in out.values():
        items.sort(key=lambda f: (_SEVERITY_RANK.get(f["severity"], 5), f["rule"] or ""))
    return out


def _scans(session: Session, asset_id: str | None) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for kind in (INVENTORY_RUN_KIND, SCANNER_RUN_KIND):
        latest = (
            select(
                ScanRun.status,
                func.row_number()
                .over(
                    partition_by=ScanRun.asset_id,
                    order_by=(ScanRun.finished_at.desc().nulls_last(), ScanRun.id.desc()),
                )
                .label("n"),
            )
            .join(Asset, Asset.id == ScanRun.asset_id)
            .where(ScanRun.kind == kind, Asset.tombstoned_at.is_(None))
        )
        if asset_id:
            latest = latest.where(ScanRun.asset_id == asset_id)
        latest = latest.subquery()
        counts = dict(
            session.execute(
                select(latest.c.status, func.count())
                .where(latest.c.n == 1)
                .group_by(latest.c.status)
            ).all()
        )
        out[kind] = counts
    return out


@router.get("/ai-assets")
def list_ai_assets(
    asset_id: str | None = None,
    asset_type: str | None = None,
    source: str | None = None,
    limit: int = Query(default=500, ge=1, le=2000),
    _: Principal = Depends(can_read),
    session: Session = Depends(db),
) -> dict[str, Any]:
    if asset_id is not None and not is_uuid(asset_id):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such asset")
    if asset_type is not None and asset_type not in ASSET_TYPES:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT,
            f"asset_type must be one of {', '.join(ASSET_TYPES)}",
        )
    if source is not None and source not in SOURCES:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, f"source must be one of {', '.join(SOURCES)}"
        )
    stmt = (
        select(AiAsset, Asset)
        .join(Asset, Asset.id == AiAsset.asset_id)
        .where(Asset.tombstoned_at.is_(None))
    )
    if asset_id:
        stmt = stmt.where(AiAsset.asset_id == asset_id)
    if asset_type:
        stmt = stmt.where(AiAsset.asset_type == asset_type)
    if source:
        stmt = stmt.where(AiAsset.source == source)
    total = session.execute(select(func.count()).select_from(stmt.subquery())).scalar_one()
    rows = session.execute(
        stmt.order_by(
            Asset.display_name, AiAsset.config_path, AiAsset.asset_type, AiAsset.name
        ).limit(limit)
    ).all()
    findings = _open_findings(session, {row.asset_id for row, _ in rows})
    counts = dict(
        session.execute(
            select(AiAsset.asset_type, func.count())
            .join(Asset, Asset.id == AiAsset.asset_id)
            .where(Asset.tombstoned_at.is_(None))
            .group_by(AiAsset.asset_type)
        ).all()
    )
    return {
        "items": [
            _serialise(
                row,
                asset,
                findings.get((row.asset_id, row.config_path, row.asset_type, row.name), []),
            )
            for row, asset in rows
        ],
        "total": total,
        "counts": {t: counts.get(t, 0) for t in ASSET_TYPES},
        "scans": _scans(session, asset_id),
        "scanner": {
            "name": "Cisco MCP Scanner",
            "mode": "YARA only, static, no network",
            "llm_analysis": "not enabled",
        },
    }
