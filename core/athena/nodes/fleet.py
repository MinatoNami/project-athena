from __future__ import annotations

import uuid
from collections import defaultdict
from collections.abc import Sequence
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from athena.audit import record
from athena.config import get_settings
from athena.db.models import Asset, Finding, Node
from athena.findings.kinds import CLOSED_STATES
from athena.nodes import health
from athena.nodes.dispatch import COLLECTION_ORDER, collection_args
from athena.nodes.protocol import EVIDENCE_CAPABILITY
from athena.queue import publish

NODES_TOPIC = "nodes"
STATUS_CHANGED = "NODE_STATUS_CHANGED"

INGEST_KIND = "ingest.node_observation"
NEVER_INGESTED = "the result was uploaded but never ingested"

# An upload completes the task; the inventory only changes once the queued ingestion has run
# and linked its scan run. Until then the task has no outcome, and earlier ones still stand.
# When no scan run is linked and no job is left to make one, the collection failed.
# Both fragments expect ``node_task t LEFT JOIN scan_run s ON s.id = t.scan_run_id``.
INGEST_PENDING = (
    "(t.succeeded IS NOT FALSE AND t.scan_run_id IS NULL AND EXISTS ("  # noqa: S608
    f"SELECT 1 FROM job j WHERE j.kind = '{INGEST_KIND}' AND j.key = CAST(t.id AS text) "
    "AND j.finished_at IS NULL))"
)
OUTCOME_FAILED = (
    "(t.succeeded IS FALSE OR t.scan_run_id IS NULL OR s.status IS NOT DISTINCT FROM 'failed')"
)

LATEST_OUTCOMES = text(
    "SELECT DISTINCT ON (t.node_id, t.capability) "  # noqa: S608
    "t.node_id, t.capability, t.completed_at, "
    "t.succeeded, t.error, s.status AS scan_status, s.error AS scan_error, "
    "(t.succeeded IS NOT FALSE AND t.scan_run_id IS NULL) AS never_ingested "
    "FROM node_task t LEFT JOIN scan_run s ON s.id = t.scan_run_id "
    "WHERE t.completed_at IS NOT NULL AND t.capability <> :evidence "
    "AND t.node_id = ANY(:ids) "
    f"AND NOT {INGEST_PENDING} "
    "ORDER BY t.node_id, t.capability, t.completed_at DESC"
)


def thresholds() -> health.Thresholds:
    settings = get_settings()
    return health.Thresholds(
        late_after=timedelta(seconds=settings.node_late_after_seconds),
        offline_after=timedelta(seconds=settings.node_offline_after_seconds),
        collector_stale_after=timedelta(hours=settings.node_collector_stale_after_hours),
    )


def status_of(node: Node, now: datetime, limits: health.Thresholds | None = None) -> str:
    return health.node_status(
        last_seen_at=node.last_seen_at,
        revoked_at=node.revoked_at,
        now=now,
        thresholds=limits or thresholds(),
    )


def latest_outcomes(
    session: Session, node_ids: Sequence[uuid.UUID]
) -> dict[uuid.UUID, dict[str, health.TaskOutcome]]:
    out: dict[uuid.UUID, dict[str, health.TaskOutcome]] = defaultdict(dict)
    if not node_ids:
        return out
    rows = session.execute(
        LATEST_OUTCOMES, {"ids": list(node_ids), "evidence": EVIDENCE_CAPABILITY}
    ).mappings()
    for row in rows:
        out[row["node_id"]][row["capability"]] = health.TaskOutcome(
            completed_at=row["completed_at"],
            succeeded=row["succeeded"],
            scan_status="failed" if row["never_ingested"] else row["scan_status"],
            error=(
                row["error"]
                or row["scan_error"]
                or (NEVER_INGESTED if row["never_ingested"] else None)
            ),
        )
    return out


def requested(node: Node) -> dict[str, bool]:
    return {cap: collection_args(cap, node) is not None for cap in COLLECTION_ORDER}


def _inventory_nodes(
    session: Session, asset_ids: Sequence[uuid.UUID]
) -> dict[uuid.UUID, list[uuid.UUID]]:
    """The nodes whose host inventory each asset's own findings describe.

    Re-enrolling a host adds a node row on the same asset. Those findings belong to every
    active node on it or, when all are revoked, to the last one enrolled, so that what is
    still open stays visible.
    """
    active: dict[uuid.UUID, list[uuid.UUID]] = defaultdict(list)
    last: dict[uuid.UUID, uuid.UUID] = {}
    rows = session.execute(
        select(Node.id, Node.asset_id, Node.revoked_at)
        .where(Node.asset_id.in_(asset_ids))
        .order_by(Node.enrolled_at.desc(), Node.id)
    )
    for node_id, asset_id, revoked_at in rows:
        last.setdefault(asset_id, node_id)
        if revoked_at is None:
            active[asset_id].append(node_id)
    return {asset_id: active.get(asset_id) or [node_id] for asset_id, node_id in last.items()}


def open_findings(session: Session, nodes: Sequence[Node]) -> dict[uuid.UUID, dict[str, int]]:
    """Open findings per node by severity. Active nodes sharing an asset each carry its
    findings, so these counts must not be added up across nodes."""
    out: dict[uuid.UUID, dict[str, int]] = {n.id: {} for n in nodes}
    if not out:
        return out
    owners = _inventory_nodes(session, list({n.asset_id for n in nodes if n.asset_id is not None}))
    band = func.coalesce(Finding.risk_band, Finding.severity, "unknown")
    rows = session.execute(
        select(Finding.node_id, Finding.asset_id, band, func.count())
        .where(
            Finding.state.notin_(CLOSED_STATES),
            Finding.node_id.in_(list(out))
            | (Finding.node_id.is_(None) & Finding.asset_id.in_(list(owners))),
        )
        .group_by(Finding.node_id, Finding.asset_id, band)
    ).all()
    for node_id, asset_id, level, count in rows:
        for target in [node_id] if node_id is not None else owners[asset_id]:
            if target in out:
                out[target][level] = out[target].get(level, 0) + count
    return out


def tiers(session: Session, nodes: Sequence[Node]) -> dict[uuid.UUID, str]:
    asset_ids = [n.asset_id for n in nodes if n.asset_id is not None]
    if not asset_ids:
        return {}
    rows = session.execute(select(Asset.id, Asset.tier).where(Asset.id.in_(asset_ids))).all()
    by_asset = dict(rows)
    return {n.id: by_asset[n.asset_id] for n in nodes if n.asset_id in by_asset}


def describe(session: Session, nodes: Sequence[Node], now: datetime) -> list[dict[str, Any]]:
    limits = thresholds()
    outcomes = latest_outcomes(session, [n.id for n in nodes])
    findings = open_findings(session, nodes)
    tier = tiers(session, nodes)
    newest = health.newest_version(n.agent_version for n in nodes if n.revoked_at is None)
    described = []
    for n in nodes:
        status = status_of(n, now, limits)
        described.append(
            {
                "id": str(n.id),
                "display_name": n.display_name,
                "asset_id": str(n.asset_id) if n.asset_id else None,
                "tier": tier.get(n.id, "unknown"),
                "platform": n.platform,
                "arch": n.arch,
                "agent_version": n.agent_version,
                "agent_version_behind": health.version_behind(n.agent_version, newest),
                "capabilities": n.capabilities,
                "user_paths": n.user_paths,
                "enrolled_at": n.enrolled_at,
                "last_seen_at": n.last_seen_at,
                "status": status,
                "status_changed_at": n.status_changed_at,
                "revoked": status == health.REVOKED,
                "offline": status in (health.OFFLINE, health.NEVER_REPORTED),
                "collection": None
                if status == health.REVOKED
                else health.collection_health(
                    outcomes.get(n.id, {}),
                    expected=COLLECTION_ORDER,
                    requested=requested(n),
                    now=now,
                    thresholds=limits,
                ),
                "open_findings": findings.get(n.id, {}),
            }
        )
    return described


def thresholds_payload() -> dict[str, int]:
    limits = thresholds()
    return {
        "late_after_seconds": int(limits.late_after.total_seconds()),
        "offline_after_seconds": int(limits.offline_after.total_seconds()),
        "collector_stale_after_seconds": int(limits.collector_stale_after.total_seconds()),
    }


def has_active_node(session: Session, asset_id: uuid.UUID) -> bool:
    """Whether any node that is not revoked reports for the asset. The answer holds until
    commit only while the caller has the asset row locked."""
    return session.execute(
        select(Node.id).where(Node.asset_id == asset_id, Node.revoked_at.is_(None)).limit(1)
    ).first() is not None


def set_status(
    session: Session, node: Node, status: str, *, actor: str, now: datetime, audit: bool = True
) -> bool:
    if node.status == status:
        return False
    previous = node.status
    node.status = status
    node.status_changed_at = now
    publish(session, topic=NODES_TOPIC, subject_id=str(node.id))
    if audit and previous is not None:
        record(
            session,
            actor=actor,
            action=STATUS_CHANGED,
            subject=f"node:{node.id}",
            detail={
                "from": previous,
                "to": status,
                "last_seen_at": node.last_seen_at.isoformat() if node.last_seen_at else None,
            },
        )
    return True


def sweep_statuses(session: Session, now: datetime) -> list[dict[str, Any]]:
    limits = thresholds()
    changed = []
    nodes = session.execute(select(Node).order_by(Node.id).with_for_update(skip_locked=True))
    for node in nodes.scalars():
        previous = node.status
        status = status_of(node, now, limits)
        if set_status(session, node, status, actor="system", now=now):
            changed.append({"node_id": str(node.id), "from": previous, "to": status})
    return changed
