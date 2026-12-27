from __future__ import annotations

import hashlib
import json
import secrets
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, Response, status
from pydantic import BaseModel, Field
from sqlalchemy import column, delete, exists, select, table, text
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Session

from athena.api.deps import (
    Principal,
    administer_with_step_up,
    can_administer,
    can_operate,
    can_read,
    db,
)
from athena.api.idempotency import withhold_from_replay
from athena.api.ratelimit import client_ip, node_enrol_rate_limit
from athena.audit import record, record_isolated
from athena.db.models import (
    Asset,
    EvidenceRequestRecord,
    Node,
    NodeEnrolmentToken,
    NodeNonce,
    NodeTask,
)
from athena.nodes import fleet, health
from athena.nodes.integrity import lock_asset
from athena.nodes.keys import task_signing_key, task_signing_public_key
from athena.nodes.paths import MAX_USER_PATHS, validate_user_paths
from athena.nodes.protocol import (
    CAPABILITIES,
    EVIDENCE_CAPABILITY,
    HELPER_CAPABILITY,
    MAX_CLOCK_SKEW,
    ProtocolError,
    b64,
    build_task_envelope,
    sign_envelope,
    unb64,
    verify_node_signature,
)
from athena.queue import publish

router = APIRouter(prefix="/nodes", tags=["nodes"])

investigation_hold = table("investigation_hold", column("finding_id", PG_UUID(as_uuid=True)))

ENROLMENT_TTL = timedelta(minutes=15)
MAX_NODE_REQUEST_BYTES = 32 * 1024 * 1024
OBSERVE_CAPABILITIES = sorted(CAPABILITIES)
MAX_GRANT_RESULT_BYTES = 1024 * 1024
REVOCATION_LOOKBACK = timedelta(hours=1)

# A poll response can be lost after core commits the dispatch, so an unfinished
# delivery is leased, not final. The node answers a repeat without applying twice.
GRANT_DELIVERY_LEASE = timedelta(seconds=60)
HELPER_UNAVAILABLE = "unavailable"

PENDING_GRANT_TASKS = text(
    "SELECT id, grant_id, op, grant_payload, grant_signature, nonce, dispatched_at "
    "FROM node_grant_task WHERE node_id = :node "
    "AND (dispatched_at IS NULL OR dispatched_at <= :lease_cutoff) "
    "AND completed_at IS NULL AND expires_at > :now AND NOT (op = 'apply' AND :halted) "
    "ORDER BY created_at, id LIMIT 10 FOR UPDATE SKIP LOCKED"
)
MARK_GRANT_DISPATCHED = text("UPDATE node_grant_task SET dispatched_at = :now WHERE id = ANY(:ids)")
GRANT_TASK_ROW = text(
    "SELECT id, grant_id, node_id, op, dispatched_at, completed_at FROM node_grant_task "
    "WHERE id = :id FOR UPDATE"
)
COMPLETE_GRANT_TASK = text(
    "UPDATE node_grant_task SET completed_at = :now, result_payload = :payload, "
    "result_signature = :signature WHERE id = :id AND completed_at IS NULL"
)
REVOKED_GRANTS = text(
    "SELECT g.id FROM approval_grant g WHERE g.target = :target AND g.expires_at > :since "
    "AND (g.state = 'revoked' OR (g.state IN ('consumed', 'expired') AND NOT EXISTS ("
    "SELECT 1 FROM node_grant_task t WHERE t.grant_id = g.id AND t.op = 'apply'))) "
    "ORDER BY g.id"
)


def _hash(token: str) -> bytes:
    return hashlib.sha256(token.encode("utf-8")).digest()


class EnrolTokenRequest(BaseModel):
    tier: str = "unknown"


class EnrolRequest(BaseModel):
    token: str
    public_key: str = Field(description="base64 Ed25519 public key, generated on the node")
    hostname: str = Field(max_length=255)
    machine_id: str | None = None
    hardware_uuid: str | None = None
    platform: str | None = None
    arch: str | None = None
    agent_version: str | None = None
    user_paths: list[str] = Field(default_factory=list, max_length=MAX_USER_PATHS)


@router.post("/enrol-token", status_code=status.HTTP_201_CREATED)
def mint_enrol_token(
    body: EnrolTokenRequest,
    response: Response,
    principal: Principal = Depends(administer_with_step_up),
    session: Session = Depends(db),
) -> dict[str, Any]:
    withhold_from_replay(response)
    token = secrets.token_urlsafe(32)
    expires = datetime.now(UTC) + ENROLMENT_TTL
    row = NodeEnrolmentToken(
        token_hash=_hash(token),
        tier=body.tier,
        created_by=principal.actor,
        expires_at=expires,
    )
    session.add(row)
    session.flush()
    record(
        session,
        actor=principal.actor,
        action="NODE_ENROLMENT_TOKEN_MINTED",
        subject="nodes",
        detail={"tier": body.tier, "ttl_minutes": int(ENROLMENT_TTL.total_seconds() // 60)},
    )
    return {"id": str(row.id), "token": token, "expires_at": expires}


@router.get("/enrol-token/{token_id}")
def enrol_token_status(
    token_id: uuid.UUID,
    _: Principal = Depends(can_administer),
    session: Session = Depends(db),
) -> dict[str, Any]:
    """Which node, if any, one minted token enrolled. Looked up by row id, never by the
    token, and carries neither the token nor its hash."""
    row = session.get(NodeEnrolmentToken, token_id)
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such enrolment token")
    node = session.get(Node, row.consumed_by_node) if row.consumed_by_node else None
    return {
        "id": str(row.id),
        "expires_at": row.expires_at,
        "consumed_at": row.consumed_at,
        "consumed_by_node": {"id": str(node.id), "display_name": node.display_name}
        if node is not None
        else None,
    }


@router.post(
    "/enrol", status_code=status.HTTP_201_CREATED, dependencies=[Depends(node_enrol_rate_limit)]
)
def enrol(body: EnrolRequest, request: Request, session: Session = Depends(db)) -> dict[str, Any]:
    # Locked before any other row, so a second submission of the token waits here and then
    # sees it consumed. Nothing else locks token rows, so no lock cycle can include one.
    # The order from here is the host's asset, then node rows, then the audit chain.
    row = session.execute(
        select(NodeEnrolmentToken)
        .where(NodeEnrolmentToken.token_hash == _hash(body.token))
        .with_for_update()
    ).scalar_one_or_none()

    now = datetime.now(UTC)
    if row is None or row.consumed_at is not None or row.expires_at < now:
        # The audit write below needs a second connection. Give this one and the row lock
        # back first, or queued submissions of one token could hold the whole pool.
        session.rollback()
        record_isolated(
            actor="anonymous",
            action="NODE_ENROLMENT_REJECTED",
            subject="nodes",
            detail={
                "hostname": body.hostname[:100],
                "reason": "invalid, expired, or already used token",
                "ip": client_ip(request),
            },
        )
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Invalid or expired enrolment token")

    try:
        public_key = unb64(body.public_key)
    except ProtocolError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from exc
    if len(public_key) != 32:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "Expected an Ed25519 public key")
    try:
        user_paths = validate_user_paths(body.user_paths)
    except ValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from exc

    from athena.inventory.identity import AssetKind, IdentityError, host_identity
    from athena.inventory.service import register_asset

    try:
        identity = host_identity(
            machine_id=body.machine_id,
            hardware_uuid=body.hardware_uuid,
            node_key=b64(public_key),
        )
    except IdentityError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from exc

    # A revocation of the asset's last node decides under this lock whether to hide it. Taking
    # it before reading the asset means a tombstone from that revocation is seen, and cleared.
    session.execute(
        select(Asset.id)
        .where(Asset.kind == str(AssetKind.HOST), Asset.identity_key == identity)
        .with_for_update(key_share=True)
    )
    asset, created = register_asset(
        session,
        kind=AssetKind.HOST,
        identity_key=identity,
        display_name=body.hostname,
        attributes={"platform": body.platform, "arch": body.arch},
        tier=row.tier,
    )

    node = Node(
        asset_id=asset.id,
        display_name=body.hostname,
        public_key=public_key,
        agent_version=body.agent_version,
        platform=body.platform,
        arch=body.arch,
        capabilities=OBSERVE_CAPABILITIES,
        user_paths=user_paths,
    )
    session.add(node)
    session.flush()

    row.consumed_at = now
    row.consumed_by_node = node.id
    fleet.set_status(session, node, health.NEVER_REPORTED, actor=f"node:{node.id}", now=now)

    _flag_possible_duplicates(session, node=node, asset=asset, machine_id=body.machine_id)

    record(
        session,
        actor=f"node:{node.id}",
        action="NODE_ENROLLED",
        subject=f"node:{node.id}",
        detail={
            "hostname": body.hostname,
            "asset_id": str(asset.id),
            "new_asset": created,
            "capabilities": OBSERVE_CAPABILITIES,
            "user_paths": user_paths,
        },
    )
    if user_paths:
        record(
            session,
            actor=f"node:{node.id}",
            action="NODE_READ_SCOPE_WIDENED",
            subject=f"node:{node.id}",
            detail={"user_paths": user_paths, "enrolment_token": str(row.id)},
        )

    return {
        "node_id": str(node.id),
        "asset_id": str(asset.id),
        "capabilities": OBSERVE_CAPABILITIES,
        "user_paths": user_paths,
        "core_public_key": b64(task_signing_public_key()),
    }


def _flag_possible_duplicates(
    session: Session, *, node: Node, asset, machine_id: str | None
) -> None:
    from athena.inventory.service import flag_merge_candidate

    others = session.execute(
        select(Asset).where(
            Asset.kind == "host",
            Asset.id != asset.id,
            Asset.tombstoned_at.is_(None),
            Asset.display_name == node.display_name,
        )
    ).scalars().all()
    for other in others:
        flag_merge_candidate(
            session,
            asset=asset,
            other=other,
            reason=(
                f"another host asset shares the hostname {node.display_name!r}; "
                "possibly the same machine re-imaged or re-enrolled"
            ),
            confidence=0.6 if machine_id else 0.4,
        )


async def authenticated_node(
    request: Request,
    session: Session = Depends(db),
    x_athena_node: str = Header(...),
    x_athena_timestamp: str = Header(...),
    x_athena_nonce: str = Header(...),
    x_athena_signature: str = Header(...),
) -> Node:
    try:
        node_uuid = uuid.UUID(x_athena_node)
    except ValueError as exc:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Unknown node") from exc

    node = session.get(Node, node_uuid)
    if node is None or node.revoked_at is not None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Unknown or revoked node")

    declared = request.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > MAX_NODE_REQUEST_BYTES:
        raise HTTPException(status.HTTP_413_CONTENT_TOO_LARGE, "Node request too large")
    body = await request.body()
    if len(body) > MAX_NODE_REQUEST_BYTES:
        raise HTTPException(status.HTTP_413_CONTENT_TOO_LARGE, "Node request too large")
    try:
        verify_node_signature(
            public_key=node.public_key,
            signature=x_athena_signature,
            method=request.method,
            path=request.url.path,
            timestamp=x_athena_timestamp,
            nonce=x_athena_nonce,
            body=body,
        )
    except ProtocolError as exc:
        record_isolated(
            actor=f"node:{node.id}",
            action="NODE_REQUEST_REJECTED",
            subject=f"node:{node.id}",
            detail={"reason": str(exc), "path": request.url.path},
        )
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, str(exc)) from exc

    inserted = session.execute(
        text(
            "INSERT INTO node_nonce (node_id, nonce) VALUES (:node, :nonce) "
            "ON CONFLICT DO NOTHING RETURNING nonce"
        ),
        {"node": node.id, "nonce": x_athena_nonce},
    ).first()
    if inserted is None:
        record_isolated(
            actor=f"node:{node.id}",
            action="NODE_REPLAY_REJECTED",
            subject=f"node:{node.id}",
            detail={"path": request.url.path},
        )
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Replayed request")

    now = datetime.now(UTC)
    node.last_seen_at = now
    if node.status != health.REPORTING:
        fleet.set_status(session, node, health.REPORTING, actor=f"node:{node.id}", now=now)
    return node


@router.get("/tasks")
def poll_tasks(node: Node = Depends(authenticated_node), session: Session = Depends(db)) -> dict:
    now = datetime.now(UTC)
    from athena.control import is_halted, lock_controls

    lock_controls(session, exclusive=False)
    query = select(NodeTask).where(
        NodeTask.node_id == node.id,
        NodeTask.completed_at.is_(None),
        NodeTask.expires_at > now,
    )
    if is_halted(session):
        query = query.where(NodeTask.capability != EVIDENCE_CAPABILITY)
    else:
        query = query.where(
            ~exists(
                select(1)
                .select_from(EvidenceRequestRecord)
                .join(
                    investigation_hold,
                    investigation_hold.c.finding_id == EvidenceRequestRecord.finding_id,
                )
                .where(EvidenceRequestRecord.node_task_id == NodeTask.id)
            )
        )
    pending = session.execute(query.order_by(NodeTask.issued_at).limit(10)).scalars().all()

    key = task_signing_key()
    envelopes = _grant_envelopes(session, node, now, key)
    for task in pending:
        task.dispatched_at = now
        envelopes.append(
            sign_envelope(
                build_task_envelope(
                    task_id=str(task.id),
                    capability=task.capability,
                    args=task.args,
                    nonce=task.nonce,
                    issued_at=task.issued_at,
                ),
                key,
            )
        )
    return {"tasks": envelopes}


def _grant_envelopes(session: Session, node: Node, now: datetime, key) -> list[dict[str, Any]]:
    from athena.control import is_halted

    rows = session.execute(
        PENDING_GRANT_TASKS,
        {
            "node": node.id,
            "now": now,
            "lease_cutoff": now - GRANT_DELIVERY_LEASE,
            "halted": is_halted(session),
        },
    ).all()
    if not rows:
        return []
    session.execute(MARK_GRANT_DISPATCHED, {"now": now, "ids": [row.id for row in rows]})
    envelopes = []
    for row in rows:
        envelopes.append(
            sign_envelope(
                build_task_envelope(
                    task_id=str(row.id),
                    capability=HELPER_CAPABILITY,
                    args={
                        "op": row.op,
                        "grant_id": str(row.grant_id),
                        "grant_payload": row.grant_payload,
                        "grant_signature": row.grant_signature,
                    },
                    nonce=row.nonce.strip(),
                    issued_at=now,
                ),
                key,
            )
        )
        record(
            session,
            actor=f"node:{node.id}",
            action="NODE_GRANT_DELIVERED",
            subject=f"node:{node.id}",
            detail={
                "task_id": str(row.id),
                "grant_id": str(row.grant_id),
                "op": row.op,
                "redelivery": row.dispatched_at is not None,
            },
        )
    return envelopes


class GrantResult(BaseModel):
    task_id: uuid.UUID
    payload: str = Field(max_length=MAX_GRANT_RESULT_BYTES)
    signature: str = Field(max_length=256)


@router.post("/grant-results")
def submit_grant_result(
    body: GrantResult, node: Node = Depends(authenticated_node), session: Session = Depends(db)
) -> dict:
    row = session.execute(GRANT_TASK_ROW, {"id": body.task_id}).first()
    if row is None or row.node_id != node.id or row.dispatched_at is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such grant task for this node")
    if row.completed_at is not None:
        return {"accepted": False, "reason": "already completed"}
    try:
        Ed25519PublicKey.from_public_bytes(node.public_key).verify(
            unb64(body.signature), body.payload.encode("utf-8")
        )
        result = json.loads(body.payload)
    except (InvalidSignature, ProtocolError, ValueError) as exc:
        record_isolated(
            actor=f"node:{node.id}",
            action="NODE_GRANT_RESULT_REJECTED",
            subject=f"node:{node.id}",
            detail={"task_id": str(row.id), "reason": type(exc).__name__},
        )
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, "The grant result is not signed by this node"
        ) from exc
    bound = (
        isinstance(result, dict)
        and result.get("task_id") == str(row.id)
        and result.get("node_id") == str(node.id)
        and result.get("grant_id") == str(row.grant_id)
        and result.get("op") == row.op
        and isinstance(result.get("helper"), dict)
    )
    if not bound:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, "The grant result names another task"
        )
    helper = result["helper"]
    detail = {
        "task_id": str(row.id),
        "grant_id": str(row.grant_id),
        "op": row.op,
        "status": str(helper.get("status"))[:64],
        "reason": str(helper.get("reason") or "")[:500] or None,
    }
    # Older agents submit this when they got no answer from the helper. It says
    # nothing about the host, so the task stays open for the next delivery.
    if helper.get("status") == HELPER_UNAVAILABLE:
        record(
            session,
            actor=f"node:{node.id}",
            action="NODE_GRANT_UNAVAILABLE",
            subject=f"node:{node.id}",
            detail=detail,
        )
        return {"accepted": False, "reason": "the helper gave no outcome; the task stays open"}
    session.execute(
        COMPLETE_GRANT_TASK,
        {
            "now": datetime.now(UTC),
            "payload": body.payload,
            "signature": body.signature,
            "id": row.id,
        },
    )
    record(
        session,
        actor=f"node:{node.id}",
        action="NODE_GRANT_RESULT",
        subject=f"node:{node.id}",
        detail=detail,
    )
    return {"accepted": True}


@router.get("/grant-revocations")
def grant_revocations(
    node: Node = Depends(authenticated_node), session: Session = Depends(db)
) -> dict:
    since = datetime.now(UTC) - REVOCATION_LOOKBACK
    revoked = session.execute(
        REVOKED_GRANTS, {"target": f"node:{node.id}", "since": since}
    ).scalars()
    return {"revoked": [str(grant_id) for grant_id in revoked]}


class TaskResult(BaseModel):
    task_id: str
    succeeded: bool
    result: dict[str, Any] | None = None
    error: str | None = None


@router.post("/results")
def submit_result(
    body: TaskResult, node: Node = Depends(authenticated_node), session: Session = Depends(db)
) -> dict:
    task = session.get(NodeTask, uuid.UUID(body.task_id))
    if task is None or task.node_id != node.id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such task for this node")
    if task.completed_at is not None:
        return {"accepted": False, "reason": "already completed"}

    task.completed_at = datetime.now(UTC)
    task.succeeded = body.succeeded
    task.result = body.result
    task.error = body.error
    publish(session, topic=fleet.NODES_TOPIC, subject_id=str(node.id))

    if (body.succeeded and body.result is not None) or task.capability == EVIDENCE_CAPABILITY:
        from athena.queue import enqueue

        enqueue(
            session,
            kind=fleet.INGEST_KIND,
            key=str(task.id),
            payload={"task_id": str(task.id)},
            priority=4,
        )
    return {"accepted": True}


@router.get("")
def list_nodes(
    status_filter: str | None = Query(default=None, alias="status"),
    platform: str | None = Query(default=None, max_length=64),
    q: str | None = Query(default=None, max_length=255),
    _: Principal = Depends(can_read),
    session: Session = Depends(db),
) -> dict[str, Any]:
    if status_filter is not None and status_filter not in health.NODE_STATUSES:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "Unknown node status")
    nodes = session.execute(select(Node).order_by(Node.display_name, Node.id)).scalars().all()
    now = datetime.now(UTC)
    described = fleet.describe(session, nodes, now)
    summary = health.fleet_summary(n["status"] for n in described)
    versions: dict[str, int] = {}
    for n in described:
        if not n["revoked"]:
            key = n["agent_version"] or "unknown"
            versions[key] = versions.get(key, 0) + 1
    platforms = sorted({n["platform"] for n in described if n["platform"]})

    def keep(n: dict[str, Any]) -> bool:
        if status_filter is not None and n["status"] != status_filter:
            return False
        if platform is not None and n["platform"] != platform:
            return False
        return not (q and q.strip().lower() not in n["display_name"].lower())

    return {
        "nodes": [n for n in described if keep(n)],
        "summary": summary,
        "agent_versions": versions,
        "newest_agent_version": health.newest_version(versions),
        "platforms": platforms,
        "thresholds": fleet.thresholds_payload(),
        "as_of": now,
    }


@router.get("/{node_id}/tasks")
def node_tasks(
    node_id: str,
    limit: int = Query(default=20, ge=1, le=100),
    _: Principal = Depends(can_read),
    session: Session = Depends(db),
) -> dict[str, Any]:
    node = _node_or_404(session, node_id)
    rows = session.execute(
        select(NodeTask)
        .where(NodeTask.node_id == node.id)
        .order_by(NodeTask.issued_at.desc(), NodeTask.id)
        .limit(limit)
    ).scalars().all()
    now = datetime.now(UTC)

    def state(t: NodeTask) -> str:
        if t.completed_at is not None:
            return "succeeded" if t.succeeded else "failed"
        if t.expires_at <= now:
            return "expired"
        return "dispatched" if t.dispatched_at is not None else "queued"

    return {
        "tasks": [
            {
                "id": str(t.id),
                "capability": t.capability,
                "state": state(t),
                "issued_at": t.issued_at,
                "dispatched_at": t.dispatched_at,
                "completed_at": t.completed_at,
                "expires_at": t.expires_at,
                "error": t.error,
                "scan_run_id": str(t.scan_run_id) if t.scan_run_id else None,
            }
            for t in rows
        ]
    }


def _node_or_404(session: Session, node_id: str) -> Node:
    try:
        key = uuid.UUID(node_id)
    except ValueError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such node") from None
    node = session.get(Node, key)
    if node is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such node")
    return node


@router.post("/{node_id}/collect", status_code=status.HTTP_202_ACCEPTED)
def collect_now(
    node_id: str,
    principal: Principal = Depends(can_operate),
    session: Session = Depends(db),
) -> dict:
    from athena.nodes.dispatch import enqueue_collection

    node = _node_or_404(session, node_id)
    if node.revoked_at is not None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such node")

    created = enqueue_collection(session, node)
    publish(session, topic=fleet.NODES_TOPIC, subject_id=str(node.id))
    record(
        session,
        actor=principal.actor,
        action="NODE_COLLECTION_REQUESTED",
        subject=f"node:{node.id}",
        detail={"tasks": created},
    )
    return {"queued": created}


@router.delete("/{node_id}")
def revoke_node(
    node_id: str,
    principal: Principal = Depends(administer_with_step_up),
    session: Session = Depends(db),
) -> dict:
    node = _node_or_404(session, node_id)
    # Before the node changes: enrolment and ingestion take the asset first as well.
    if node.asset_id is not None:
        lock_asset(session, node.asset_id)

    node.revoked_at = datetime.now(UTC)
    fleet.set_status(
        session, node, health.REVOKED, actor=principal.actor, now=node.revoked_at, audit=False
    )
    hidden = False
    if node.asset_id is not None and not fleet.has_active_node(session, node.asset_id):
        from athena.inventory.service import tombstone_asset

        asset = session.get(Asset, node.asset_id)
        if asset is not None:
            tombstone_asset(session, asset)
            hidden = True

    record(
        session,
        actor=principal.actor,
        action="NODE_REVOKED",
        subject=f"node:{node.id}",
        detail={"display_name": node.display_name, "asset_tombstoned": hidden},
    )
    return {"revoked": True}


@router.delete("/{node_id}/user-paths")
def narrow_read_scope(
    node_id: str,
    principal: Principal = Depends(administer_with_step_up),
    session: Session = Depends(db),
) -> dict:
    try:
        key = uuid.UUID(node_id)
    except ValueError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such node") from None
    node = session.get(Node, key)
    if node is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such node")
    removed = list(node.user_paths or [])
    node.user_paths = []
    record(
        session,
        actor=principal.actor,
        action="NODE_READ_SCOPE_NARROWED",
        subject=f"node:{node.id}",
        detail={"removed": removed},
    )
    return {"user_paths": [], "removed": removed}


def sweep_nonces(session: Session) -> int:
    cutoff = datetime.now(UTC) - MAX_CLOCK_SKEW * 2
    result = session.execute(delete(NodeNonce).where(NodeNonce.seen_at < cutoff))
    return result.rowcount or 0
