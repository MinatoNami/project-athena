from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import Select, func, or_, select
from sqlalchemy.orm import Session

from athena.api.deps import Principal, can_read, db, operate_with_step_up
from athena.db.models import (
    HostAuthEvent,
    HostBinary,
    HostFile,
    HostProcess,
    HostService,
    Node,
    ScanRun,
)
from athena.nodes import fleet, health, integrity
from athena.nodes.host_state import (
    CATEGORY_AGENT_CONFIG,
    CATEGORY_INTEGRITY,
    CATEGORY_PTH,
    MAX_PATH_CHARS,
)

router = APIRouter(prefix="/nodes", tags=["host-state"])

DEFAULT_LIMIT = 100
MAX_LIMIT = 500
MAX_FILTER_CHARS = 256
FILE_CATEGORIES = (CATEGORY_INTEGRITY, CATEGORY_PTH, CATEGORY_AGENT_CONFIG)
AUTH_OUTCOMES = ("accepted", "failed", "invalid_user", "sudo", "session", "other")
BINARY_SOURCES = ("package", "process")
HOST_CAPABILITIES = {
    "processes": "list_processes",
    "services": "list_services",
    "files": "check_file_integrity",
    "pth": "list_pth_files",
    "agent_configs": "list_agent_configs",
    "binaries": "list_binaries",
    "auth_events": "list_auth_events",
}


def _limit():
    return Query(default=DEFAULT_LIMIT, ge=1, le=MAX_LIMIT)


def _offset():
    return Query(default=0, ge=0, le=1_000_000)


def _text():
    return Query(default=None, max_length=MAX_FILTER_CHARS)


def _node(session: Session, node_id: str) -> Node:
    try:
        key = uuid.UUID(node_id)
    except ValueError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such node") from None
    node = session.get(Node, key)
    if node is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such node")
    return node


def _like(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


def _page(session: Session, stmt: Select, *, limit: int, offset: int) -> tuple[list, int]:
    total = session.execute(select(func.count()).select_from(stmt.subquery())).scalar_one()
    rows = session.execute(stmt.limit(limit).offset(offset)).scalars().all()
    return list(rows), total


def _last_run(session: Session, asset_id: uuid.UUID | None, capability: str) -> dict | None:
    if asset_id is None:
        return None
    run = session.execute(
        select(ScanRun)
        .where(ScanRun.asset_id == asset_id, ScanRun.tool == f"athena-node/{capability}")
        .order_by(ScanRun.started_at.desc(), ScanRun.id.desc())
        .limit(1)
    ).scalar_one_or_none()
    if run is None:
        return None
    last_complete = session.execute(
        select(func.max(ScanRun.finished_at)).where(
            ScanRun.asset_id == asset_id,
            ScanRun.tool == f"athena-node/{capability}",
            ScanRun.status == "succeeded",
        )
    ).scalar_one()
    return {
        "status": run.status,
        "started_at": run.started_at,
        "finished_at": run.finished_at,
        "error": run.error,
        "last_complete_at": last_complete,
    }


def _envelope(
    session: Session, node: Node, view: str, items: list, total: int, limit: int, offset: int
) -> dict[str, Any]:
    return {
        "node_id": str(node.id),
        "items": items,
        "total": total,
        "limit": limit,
        "offset": offset,
        "collection": _last_run(session, node.asset_id, HOST_CAPABILITIES[view]),
    }


def _empty(session: Session, node: Node, view: str, limit: int, offset: int) -> dict[str, Any]:
    return _envelope(session, node, view, [], 0, limit, offset)


@router.get("/{node_id}/host-state")
def host_state_summary(
    node_id: str, _: Principal = Depends(can_read), session: Session = Depends(db)
) -> dict[str, Any]:
    node = _node(session, node_id)
    asset_id = node.asset_id
    counts: dict[str, int] = {}
    if asset_id is not None:
        for view, model in (
            ("processes", HostProcess),
            ("services", HostService),
            ("files", HostFile),
            ("binaries", HostBinary),
            ("auth_events", HostAuthEvent),
        ):
            counts[view] = session.execute(
                select(func.count()).select_from(model).where(model.asset_id == asset_id)
            ).scalar_one()
    now = datetime.now(UTC)
    return {
        "node": {
            "id": str(node.id),
            "display_name": node.display_name,
            "asset_id": str(asset_id) if asset_id else None,
            "platform": node.platform,
            "arch": node.arch,
            "agent_version": node.agent_version,
            "capabilities": node.capabilities,
            "user_paths": node.user_paths,
            "enrolled_at": node.enrolled_at,
            "last_seen_at": node.last_seen_at,
            "revoked": node.revoked_at is not None,
            "status": fleet.status_of(node, now),
            "status_changed_at": node.status_changed_at,
            "offline": fleet.status_of(node, now) in (health.OFFLINE, health.NEVER_REPORTED),
        },
        "counts": counts,
        "open_integrity_changes": (
            len(integrity.open_changes(session, asset_id=asset_id)) if asset_id else 0
        ),
        "collections": {
            view: _last_run(session, asset_id, capability)
            for view, capability in HOST_CAPABILITIES.items()
        },
    }


@router.get("/{node_id}/processes")
def list_processes(
    node_id: str,
    user: str | None = _text(),
    q: str | None = _text(),
    limit: int = _limit(),
    offset: int = _offset(),
    _: Principal = Depends(can_read),
    session: Session = Depends(db),
) -> dict[str, Any]:
    node = _node(session, node_id)
    if node.asset_id is None:
        return _empty(session, node, "processes", limit, offset)
    stmt = select(HostProcess).where(HostProcess.asset_id == node.asset_id)
    if user:
        stmt = stmt.where(HostProcess.user_name == user)
    if q:
        stmt = stmt.where(HostProcess.command.ilike(_like(q), escape="\\"))
    rows, total = _page(session, stmt.order_by(HostProcess.pid), limit=limit, offset=offset)
    items = [
        {
            "pid": r.pid,
            "user": r.user_name,
            "command": r.command,
            "observed_at": r.observed_at,
        }
        for r in rows
    ]
    return _envelope(session, node, "processes", items, total, limit, offset)


@router.get("/{node_id}/services")
def list_services(
    node_id: str,
    active: str | None = Query(default=None, max_length=32),
    q: str | None = _text(),
    limit: int = _limit(),
    offset: int = _offset(),
    _: Principal = Depends(can_read),
    session: Session = Depends(db),
) -> dict[str, Any]:
    node = _node(session, node_id)
    if node.asset_id is None:
        return _empty(session, node, "services", limit, offset)
    stmt = select(HostService).where(HostService.asset_id == node.asset_id)
    if active:
        stmt = stmt.where(HostService.active == active)
    if q:
        stmt = stmt.where(HostService.name.ilike(_like(q), escape="\\"))
    rows, total = _page(session, stmt.order_by(HostService.name), limit=limit, offset=offset)
    items = [
        {"name": r.name, "active": r.active, "sub": r.sub, "observed_at": r.observed_at}
        for r in rows
    ]
    return _envelope(session, node, "services", items, total, limit, offset)


def _change_of(finding, row: HostFile | None) -> dict[str, Any]:
    """`observed` is what the finding recorded; `current` is the path's state now, to review.

    `accept_blocked` says why the current state cannot be accepted, or is null when it can.
    """
    return {
        "finding_id": str(finding.id),
        "path": finding.detail.get("path"),
        "change": finding.detail.get("change"),
        "fields": finding.detail.get("fields", []),
        "observed": finding.detail.get("observed"),
        "current": integrity.state_of(row) if row is not None else dict(integrity.MISSING),
        "accept_blocked": integrity.unverified_content(row),
        "severity": finding.severity,
        "state": finding.state,
        "first_seen": finding.first_seen,
        "last_evaluated_at": finding.last_evaluated_at,
    }


@router.get("/{node_id}/files")
def list_files(
    node_id: str,
    category: str = Query(default=CATEGORY_INTEGRITY, max_length=24),
    changed: bool = False,
    q: str | None = _text(),
    limit: int = _limit(),
    offset: int = _offset(),
    _: Principal = Depends(can_read),
    session: Session = Depends(db),
) -> dict[str, Any]:
    if category not in FILE_CATEGORIES:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT,
            f"category must be one of {', '.join(FILE_CATEGORIES)}",
        )
    node = _node(session, node_id)
    view = {"integrity": "files", "pth": "pth", "agent_config": "agent_configs"}[category]
    if node.asset_id is None:
        return {**_empty(session, node, view, limit, offset), "open_changes": []}
    findings = integrity.open_changes(session, asset_id=node.asset_id)
    paths = [f.detail.get("path") for f in findings if isinstance(f.detail.get("path"), str)]
    present = {
        row.path: row
        for row in session.execute(
            select(HostFile).where(
                HostFile.asset_id == node.asset_id,
                HostFile.category == CATEGORY_INTEGRITY,
                HostFile.path.in_(paths),
            )
        ).scalars()
    }
    open_changes = [_change_of(f, present.get(f.detail.get("path"))) for f in findings]
    pending = {c["path"] for c in open_changes}
    stmt = select(HostFile).where(HostFile.asset_id == node.asset_id, HostFile.category == category)
    if changed and category == CATEGORY_INTEGRITY:
        stmt = stmt.where(HostFile.path.in_(sorted(pending)))
    elif changed:
        stmt = stmt.where(HostFile.changed_at.is_not(None))
    if q:
        stmt = stmt.where(HostFile.path.ilike(_like(q), escape="\\"))
    rows, total = _page(session, stmt.order_by(HostFile.path), limit=limit, offset=offset)
    items = [
        {
            "path": r.path,
            "category": r.category,
            "file_type": r.file_type,
            "sha256": r.sha256,
            "previous_sha256": r.previous_sha256,
            "size": r.size,
            "mode": r.mode,
            "uid": r.uid,
            "gid": r.gid,
            "mtime": r.mtime,
            "detail": r.detail,
            "baseline": r.baseline,
            "first_seen": r.first_seen,
            "observed_at": r.observed_at,
            "changed_at": r.changed_at,
            "pending_change": r.path in pending if category == CATEGORY_INTEGRITY else False,
        }
        for r in rows
    ]
    return {
        **_envelope(session, node, view, items, total, limit, offset),
        "open_changes": open_changes if category == CATEGORY_INTEGRITY else [],
    }


class ReviewedState(BaseModel):
    file_type: str | None = Field(default=None, max_length=16)
    sha256: str | None = Field(default=None, max_length=128)
    mode: int | None = None
    uid: int | None = None
    gid: int | None = None


class AcceptBaseline(BaseModel):
    path: str = Field(min_length=1, max_length=MAX_PATH_CHARS)
    reason: str = Field(min_length=3, max_length=500)
    reviewed: ReviewedState | None = None


@router.post("/{node_id}/files/accept")
def accept_file_baseline(
    node_id: str,
    body: AcceptBaseline,
    principal: Principal = Depends(operate_with_step_up),
    session: Session = Depends(db),
) -> dict[str, Any]:
    node = _node(session, node_id)
    if node.asset_id is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "This node has no host state")
    outcome = integrity.accept_baseline(
        session,
        asset_id=node.asset_id,
        path=body.path,
        actor=principal.actor,
        reason=body.reason.strip(),
        reviewed=body.reviewed.model_dump(exclude_none=True) if body.reviewed else None,
    )
    if reason := outcome.get("unverified"):
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "The last collection could not hash this file, so its content cannot be accepted: "
            f"{reason}",
        )
    if outcome.get("conflict"):
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "The file changed after it was reviewed; reload and review it again",
        )
    if not outcome["accepted"]:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No watched path or open change there")
    return outcome


@router.get("/{node_id}/binaries")
def list_binaries(
    node_id: str,
    build_id: str | None = Query(default=None, max_length=128, pattern="^[0-9a-f]+$"),
    source: str | None = Query(default=None, max_length=16),
    missing_build_id: bool = False,
    q: str | None = _text(),
    limit: int = _limit(),
    offset: int = _offset(),
    _: Principal = Depends(can_read),
    session: Session = Depends(db),
) -> dict[str, Any]:
    if source is not None and source not in BINARY_SOURCES:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT,
            f"source must be one of {', '.join(BINARY_SOURCES)}",
        )
    node = _node(session, node_id)
    if node.asset_id is None:
        return _empty(session, node, "binaries", limit, offset)
    stmt = select(HostBinary).where(HostBinary.asset_id == node.asset_id)
    if build_id:
        stmt = stmt.where(HostBinary.build_id == build_id)
    if missing_build_id:
        stmt = stmt.where(HostBinary.build_id.is_(None))
    if source:
        stmt = stmt.where(HostBinary.source == source)
    if q:
        pattern = _like(q)
        stmt = stmt.where(
            or_(
                HostBinary.path.ilike(pattern, escape="\\"),
                HostBinary.package.ilike(pattern, escape="\\"),
            )
        )
    rows, total = _page(session, stmt.order_by(HostBinary.path), limit=limit, offset=offset)
    items = [
        {
            "path": r.path,
            "build_id": r.build_id,
            "size": r.size,
            "source": r.source,
            "package": r.package,
            "observed_at": r.observed_at,
        }
        for r in rows
    ]
    return _envelope(session, node, "binaries", items, total, limit, offset)


@router.get("/{node_id}/auth-events")
def list_auth_events(
    node_id: str,
    outcome: str | None = Query(default=None, max_length=16),
    user: str | None = _text(),
    remote: str | None = Query(default=None, max_length=128),
    since: datetime | None = None,
    limit: int = _limit(),
    offset: int = _offset(),
    _: Principal = Depends(can_read),
    session: Session = Depends(db),
) -> dict[str, Any]:
    if outcome is not None and outcome not in AUTH_OUTCOMES:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT,
            f"outcome must be one of {', '.join(AUTH_OUTCOMES)}",
        )
    node = _node(session, node_id)
    if node.asset_id is None:
        return {**_empty(session, node, "auth_events", limit, offset), "outcomes": {}}
    window = [HostAuthEvent.asset_id == node.asset_id]
    if since is not None:
        window.append(HostAuthEvent.occurred_at >= since)
    stmt = select(HostAuthEvent).where(*window)
    if outcome:
        stmt = stmt.where(HostAuthEvent.outcome == outcome)
    if user:
        stmt = stmt.where(HostAuthEvent.user_name == user)
    if remote:
        stmt = stmt.where(HostAuthEvent.remote == remote)
    rows, total = _page(
        session,
        stmt.order_by(HostAuthEvent.occurred_at.desc(), HostAuthEvent.event_key),
        limit=limit,
        offset=offset,
    )
    outcomes = dict(
        session.execute(
            select(HostAuthEvent.outcome, func.count())
            .where(*window)
            .group_by(HostAuthEvent.outcome)
        ).all()
    )
    items = [
        {
            "event_key": r.event_key,
            "occurred_at": r.occurred_at,
            "outcome": r.outcome,
            "user": r.user_name,
            "remote": r.remote,
            "identifier": r.identifier,
            "pid": r.pid,
            "message": r.message,
        }
        for r in rows
    ]
    return {
        **_envelope(session, node, "auth_events", items, total, limit, offset),
        "outcomes": outcomes,
    }
