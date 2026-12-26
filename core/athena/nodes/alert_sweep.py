"""Raise fleet alerts as notifications.

Runs in the ``nodes.status_sweep`` worker job, in the same transaction as the status sweep.
Each node row is locked ``FOR UPDATE SKIP LOCKED`` while its alerts are decided, so two
sweeps never decide for the same node at once, and every alert's dedupe key is stored as the
notification's ``group_key``: a key that already exists in any state is never sent again.
Delivery is left to the notify dispatcher, so the alerts reach the existing channels and the
digest like every other notification.
"""

from __future__ import annotations

import uuid
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from athena.config import get_settings
from athena.db.models import Node
from athena.nodes import alerts, fleet
from athena.nodes.protocol import EVIDENCE_CAPABILITY
from athena.notify.message import (
    KIND_HEADLINES,
    NODE_BACK_ONLINE_KIND,
    NODE_COLLECTION_FAILING_KIND,
    NODE_OFFLINE_KIND,
)
from athena.notify.service import ROUTINE, URGENT, emit

URGENCY = {
    NODE_OFFLINE_KIND: URGENT,
    NODE_BACK_ONLINE_KIND: ROUTINE,
    NODE_COLLECTION_FAILING_KIND: ROUTINE,
}

MAX_NAME = 80

UNANSWERED_OFFLINE = text(
    "SELECT o.group_key FROM notification o "
    "WHERE o.kind = :offline AND o.group_key LIKE ANY(:prefixes) "
    "AND NOT EXISTS (SELECT 1 FROM notification b WHERE b.kind = :back "
    "AND b.group_key = :back || substr(o.group_key, length(:offline) + 1))"
)

STREAK_OUTCOMES = text(
    "WITH outcome AS ("  # noqa: S608
    " SELECT t.node_id, t.capability, t.completed_at,"
    f" {fleet.OUTCOME_FAILED} AS failed"
    " FROM node_task t LEFT JOIN scan_run s ON s.id = t.scan_run_id"
    " WHERE t.completed_at IS NOT NULL AND t.capability <> :evidence"
    " AND t.node_id = ANY(:ids)"
    f" AND NOT {fleet.INGEST_PENDING}"
    "), last_ok AS ("
    " SELECT node_id, capability, max(completed_at) AS ok_at FROM outcome"
    " WHERE NOT failed GROUP BY node_id, capability"
    ") "
    "SELECT o.node_id, o.capability, o.completed_at, o.failed FROM outcome o "
    "LEFT JOIN last_ok l ON l.node_id = o.node_id AND l.capability = o.capability "
    "WHERE l.ok_at IS NULL OR o.completed_at >= l.ok_at"
)

SENT_KEYS = text("SELECT group_key FROM notification WHERE group_key = ANY(:keys)")


def alert_after() -> timedelta:
    return timedelta(seconds=get_settings().node_alert_after_seconds)


def _state(node: Node) -> alerts.NodeState:
    return alerts.NodeState(
        node_id=node.id,
        status=node.status,
        status_changed_at=node.status_changed_at,
        last_seen_at=node.last_seen_at,
    )


def _unanswered_offline(session: Session, node_ids: list[uuid.UUID]) -> list[str]:
    if not node_ids:
        return []
    prefixes = [f"{NODE_OFFLINE_KIND}:{node_id}:%" for node_id in node_ids]
    return list(
        session.execute(
            UNANSWERED_OFFLINE,
            {"offline": NODE_OFFLINE_KIND, "back": NODE_BACK_ONLINE_KIND, "prefixes": prefixes},
        ).scalars()
    )


def _streaks(session: Session, node_ids: list[uuid.UUID]) -> list[alerts.FailureStreak]:
    if not node_ids:
        return []
    grouped: dict[tuple[uuid.UUID, str], list[tuple[datetime, bool]]] = defaultdict(list)
    rows = session.execute(
        STREAK_OUTCOMES, {"ids": node_ids, "evidence": EVIDENCE_CAPABILITY}
    ).mappings()
    for row in rows:
        grouped[(row["node_id"], row["capability"])].append(
            (row["completed_at"], bool(row["failed"]))
        )
    streaks = []
    for (node_id, capability), outcomes in sorted(grouped.items(), key=lambda i: str(i[0])):
        streak = alerts.failure_streak(node_id, capability, outcomes)
        if streak is not None:
            streaks.append(streak)
    return streaks


def _body(alert: alerts.Alert, node: Node) -> str:
    name = (node.display_name or "")[:MAX_NAME] or str(node.id)
    seen = node.last_seen_at.isoformat() if node.last_seen_at else "never"
    if alert.kind == NODE_OFFLINE_KIND:
        return f"Node {name} ({node.id}) has not reported since {seen}."
    if alert.kind == NODE_BACK_ONLINE_KIND:
        return f"Node {name} ({node.id}) is reporting again; last seen {seen}."
    return (
        f"Collector {alert.capability} on node {name} ({node.id}) failed "
        f"{alerts.FAILURE_STREAK} or more times in a row."
    )


def sweep_alerts(session: Session, now: datetime) -> list[dict[str, Any]]:
    nodes = {
        node.id: node
        for node in session.execute(
            select(Node)
            .where(Node.revoked_at.is_(None))
            .order_by(Node.id)
            .with_for_update(skip_locked=True)
        ).scalars()
    }
    if not nodes:
        return []
    ids = list(nodes)
    after = alert_after()

    due: list[alerts.Alert] = []
    unanswered: dict[uuid.UUID, list[str]] = defaultdict(list)
    for key in _unanswered_offline(session, ids):
        unanswered[alerts.node_of_offline_key(key)].append(key)
    for node in nodes.values():
        state = _state(node)
        offline = alerts.offline_alert(state, now=now, alert_after=after)
        if offline is not None:
            due.append(offline)
        due.extend(alerts.back_online_alerts(state, unanswered.get(node.id, [])))
    for streak in _streaks(session, ids):
        failing = alerts.failing_alert(streak)
        if failing is not None:
            due.append(failing)

    if not due:
        return []
    sent = session.execute(SENT_KEYS, {"keys": [a.key for a in due]}).scalars()
    raised = []
    for alert in alerts.unsent(due, sent):
        node = nodes[alert.node_id]
        notification = emit(
            session,
            kind=alert.kind,
            group_key=alert.key,
            title=KIND_HEADLINES[alert.kind],
            body=_body(alert, node),
            subject=f"node:{node.id}",
            urgency=URGENCY[alert.kind],
        )
        raised.append(
            {
                "kind": alert.kind,
                "node_id": str(node.id),
                "capability": alert.capability,
                "notification_id": str(notification.id),
            }
        )
    session.flush()
    return raised
