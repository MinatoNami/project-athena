"""Prometheus text exposition for the fleet.

The operational ``/metrics`` route on the api process serves this. It carries node names,
so it belongs on the internal network only; see docs/TECHNICAL_DESIGN.md §17.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from athena.db.models import Node
from athena.nodes import fleet, health
from athena.nodes.protocol import EVIDENCE_CAPABILITY

CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"

COLLECTOR_FAILURES = text(
    "SELECT t.capability, count(*) AS failures "  # noqa: S608
    "FROM node_task t LEFT JOIN scan_run s ON s.id = t.scan_run_id "
    "WHERE t.completed_at IS NOT NULL AND t.capability <> :evidence "
    f"AND {fleet.OUTCOME_FAILED} AND NOT {fleet.INGEST_PENDING} "
    "GROUP BY t.capability ORDER BY t.capability"
)


@dataclass(frozen=True)
class NodeSample:
    node_id: str
    name: str
    last_seen_at: datetime | None


def escape_label(value: str) -> str:
    return value.replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def _labels(pairs: Mapping[str, str]) -> str:
    return ",".join(f'{key}="{escape_label(value)}"' for key, value in pairs.items())


def render(
    *,
    nodes: Iterable[NodeSample],
    statuses: Mapping[str, int],
    collector_failures: Mapping[str, int],
) -> str:
    lines = [
        "# HELP athena_node_last_seen_seconds Unix time a node last made a signed request.",
        "# TYPE athena_node_last_seen_seconds gauge",
    ]
    for node in sorted(nodes, key=lambda n: (n.name, n.node_id)):
        if node.last_seen_at is None:
            continue
        labels = _labels({"node": node.name, "node_id": node.node_id})
        seen = node.last_seen_at.timestamp()
        lines.append(f"athena_node_last_seen_seconds{{{labels}}} {seen:.3f}")
    lines += [
        "# HELP athena_nodes Enrolled nodes by fleet status.",
        "# TYPE athena_nodes gauge",
    ]
    for status in health.NODE_STATUSES:
        lines.append(f"athena_nodes{{{_labels({'status': status})}}} {statuses.get(status, 0)}")
    lines += [
        "# HELP athena_node_collector_failures_total Failed collector runs across the fleet.",
        "# TYPE athena_node_collector_failures_total counter",
    ]
    for capability in sorted(collector_failures):
        labels = _labels({"capability": capability})
        lines.append(
            f"athena_node_collector_failures_total{{{labels}}} {collector_failures[capability]}"
        )
    return "\n".join(lines) + "\n"


def exposition(session: Session, now: datetime) -> str:
    limits = fleet.thresholds()
    rows = session.execute(select(Node).order_by(Node.id)).scalars().all()
    statuses = health.fleet_summary(fleet.status_of(n, now, limits) for n in rows)
    samples = [
        NodeSample(node_id=str(n.id), name=n.display_name or str(n.id), last_seen_at=n.last_seen_at)
        for n in rows
        if n.revoked_at is None
    ]
    failures = {
        row.capability: int(row.failures)
        for row in session.execute(COLLECTOR_FAILURES, {"evidence": EVIDENCE_CAPABILITY})
    }
    return render(nodes=samples, statuses=statuses, collector_failures=failures)
