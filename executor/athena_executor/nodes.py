from __future__ import annotations

import base64
import binascii
import json
import re
import secrets
import time
import uuid
from collections.abc import Callable, Mapping
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from sqlalchemy import Engine, text

from athena_executor.canonical import canonical_json
from athena_executor.grants import VerifiedGrant

OPS = ("apply", "verify", "rollback")
NODE_TARGET = re.compile(
    r"^node:([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$"
)

NODE_ROW = text("SELECT id, public_key, revoked_at FROM node WHERE id = :id")
INSERT_TASK = text(
    "INSERT INTO node_grant_task (id, grant_id, node_id, op, grant_payload, grant_signature, "
    "nonce, expires_at) VALUES (:id, :grant, :node, :op, :payload, :signature, :nonce, :expires)"
)
TASK_RESULT = text(
    "SELECT completed_at, result_payload, result_signature FROM node_grant_task WHERE id = :id"
)


class NodeUnavailable(Exception):
    pass


class NodeResultRejected(Exception):
    pass


class NodeExchange(Protocol):
    def exchange(self, grant: VerifiedGrant, op: str) -> Mapping[str, Any]: ...

    def probe(self, grant: VerifiedGrant) -> Mapping[str, Any]: ...


def node_of(target: str) -> uuid.UUID:
    match = NODE_TARGET.fullmatch(target or "")
    if match is None:
        raise NodeUnavailable("a host action targets node:<uuid>")
    return uuid.UUID(match.group(1))


def signed_payload(grant: VerifiedGrant) -> str:
    return canonical_json(dict(grant.payload)).decode("utf-8")


def _utc_now() -> datetime:
    return datetime.now(UTC)


class NodeChannel:
    def __init__(
        self,
        engine: Engine,
        *,
        timeout: timedelta,
        probe_timeout: timedelta = timedelta(seconds=60),
        poll_interval: float = 1.0,
        clock: Callable[[], datetime] = _utc_now,
        sleep: Callable[[float], None] = time.sleep,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        if timeout <= timedelta(0) or probe_timeout <= timedelta(0):
            raise ValueError("the node result timeout must be positive")
        self._engine = engine
        self._timeout = timeout
        self._probe_timeout = probe_timeout
        self._poll = poll_interval
        self._clock = clock
        self._sleep = sleep
        self._monotonic = monotonic

    def exchange(self, grant: VerifiedGrant, op: str) -> Mapping[str, Any]:
        if op not in OPS:
            raise ValueError(f"unknown helper operation {op}")
        expires = self._clock() + self._timeout
        return self._send(grant, op, self._timeout, max(grant.expires_at, expires))

    def probe(self, grant: VerifiedGrant) -> Mapping[str, Any]:
        return self._send(
            grant, "verify", self._probe_timeout, self._clock() + self._probe_timeout
        )

    def _send(
        self, grant: VerifiedGrant, op: str, timeout: timedelta, expires: datetime
    ) -> Mapping[str, Any]:
        if not isinstance(grant, VerifiedGrant) or not grant.signature:
            raise TypeError(
                "only an authenticated grant with its signature can go to a node"
            )
        node_id = node_of(grant.target)
        grant_id = str(grant.payload.get("grant_id", ""))
        task_id = uuid.uuid4()
        with self._engine.begin() as connection:
            node = connection.execute(NODE_ROW, {"id": node_id}).one_or_none()
            if node is None or node.revoked_at is not None:
                raise NodeUnavailable(f"node {node_id} is unknown or revoked")
            public_key = bytes(node.public_key)
            connection.execute(
                INSERT_TASK,
                {
                    "id": task_id,
                    "grant": grant_id,
                    "node": node_id,
                    "op": op,
                    "payload": signed_payload(grant),
                    "signature": base64.b64encode(grant.signature).decode("ascii"),
                    "nonce": secrets.token_hex(16),
                    "expires": expires,
                },
            )
        row = self._await(task_id, timeout)
        return _verified_result(
            public_key,
            row.result_payload,
            row.result_signature,
            task_id=str(task_id),
            node_id=str(node_id),
            grant_id=grant_id,
            op=op,
        )

    def _await(self, task_id: uuid.UUID, timeout: timedelta) -> Any:
        deadline = self._monotonic() + timeout.total_seconds()
        while True:
            with self._engine.connect() as connection:
                row = connection.execute(TASK_RESULT, {"id": task_id}).one()
            if row.completed_at is not None:
                return row
            if self._monotonic() >= deadline:
                raise NodeUnavailable(
                    f"node task {task_id} has no result within the timeout"
                )
            self._sleep(self._poll)


def _verified_result(
    public_key: bytes,
    payload: str,
    signature: str,
    *,
    task_id: str,
    node_id: str,
    grant_id: str,
    op: str,
) -> Mapping[str, Any]:
    try:
        raw = base64.b64decode(signature, validate=True)
        Ed25519PublicKey.from_public_bytes(public_key).verify(
            raw, payload.encode("utf-8")
        )
    except (InvalidSignature, ValueError, binascii.Error):
        raise NodeResultRejected(
            "the node result is not signed by the enrolled node key"
        ) from None
    try:
        body = json.loads(payload)
    except ValueError:
        raise NodeResultRejected("the node result is not JSON") from None
    expected = {"task_id": task_id, "node_id": node_id, "grant_id": grant_id, "op": op}
    if not isinstance(body, dict) or any(body.get(k) != v for k, v in expected.items()):
        raise NodeResultRejected("the node result is bound to another task")
    helper = body.get("helper")
    if not isinstance(helper, dict) or not isinstance(helper.get("status"), str):
        raise NodeResultRejected("the node result has no helper status")
    if helper.get("grant_id") not in (None, grant_id):
        raise NodeResultRejected("the helper answered for another grant")
    return helper
