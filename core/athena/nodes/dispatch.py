from __future__ import annotations

import secrets
from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from athena.config import get_settings
from athena.db.models import Node, NodeTask
from athena.nodes.evidence_queries import EVIDENCE_QUERIES
from athena.nodes.protocol import CAPABILITIES, EVIDENCE_CAPABILITY, TASK_TTL

COLLECTION_ORDER = [
    "get_system_info",
    "list_packages",
    "list_ports",
    "list_services",
    "list_processes",
    "inspect_docker",
    "check_file_integrity",
    "list_pth_files",
    "list_agent_configs",
    "list_binaries",
    "list_auth_events",
]

COLLECTION_INTERVAL = timedelta(hours=6)


def collection_args(capability: str, node: Node | None = None) -> dict | None:
    if capability == EVIDENCE_CAPABILITY:
        return None
    if capability == "check_file_integrity":
        paths = get_settings().node_integrity_paths
        return {"paths": list(paths)} if paths else None
    if capability == "list_agent_configs" and node is not None and node.user_paths:
        return {"user_paths": list(node.user_paths)}
    return {}


def enqueue_collection(
    session: Session, node: Node, *, capabilities: list[str] | None = None
) -> int:
    wanted = capabilities or COLLECTION_ORDER
    now = datetime.now(UTC)

    pending = {
        row.capability
        for row in session.execute(
            select(NodeTask).where(
                NodeTask.node_id == node.id,
                NodeTask.completed_at.is_(None),
                NodeTask.expires_at > now,
            )
        ).scalars()
    }

    created = 0
    for capability in wanted:
        if capability not in CAPABILITIES:
            continue
        if capability in pending:
            continue
        args = collection_args(capability, node)
        if args is None:
            continue
        session.add(
            NodeTask(
                node_id=node.id,
                capability=capability,
                args=args,
                issued_at=now,
                expires_at=now + TASK_TTL,
                nonce=secrets.token_hex(16),
            )
        )
        created += 1
    return created


def enqueue_evidence_query(session: Session, node: Node, query_id: str) -> NodeTask:
    if query_id not in EVIDENCE_QUERIES:
        raise ValueError(f"{query_id!r} is not an allowlisted evidence query")
    now = datetime.now(UTC)
    task = NodeTask(
        node_id=node.id,
        capability=EVIDENCE_CAPABILITY,
        args={"query_id": query_id},
        issued_at=now,
        expires_at=now + TASK_TTL,
        nonce=secrets.token_hex(16),
    )
    session.add(task)
    session.flush()
    return task


def nodes_due(session: Session) -> list[Node]:
    now = datetime.now(UTC)
    cutoff = now - COLLECTION_INTERVAL

    live_task_nodes = {
        row.node_id
        for row in session.execute(
            select(NodeTask.node_id).where(
                NodeTask.completed_at.is_(None),
                NodeTask.expires_at > now,
                NodeTask.capability != EVIDENCE_CAPABILITY,
            )
        )
    }

    due: list[Node] = []
    for node in session.execute(select(Node).where(Node.revoked_at.is_(None))).scalars():
        if node.id in live_task_nodes:
            continue
        last = session.execute(
            select(NodeTask.issued_at)
            .where(NodeTask.node_id == node.id, NodeTask.capability != EVIDENCE_CAPABILITY)
            .order_by(NodeTask.issued_at.desc())
            .limit(1)
        ).scalar_one_or_none()
        if last is None or last < cutoff:
            due.append(node)
    return due
