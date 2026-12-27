from __future__ import annotations

import hashlib
import json
from datetime import timedelta
from typing import Any

from fastapi import Request
from fastapi.responses import JSONResponse, Response
from sqlalchemy import text
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from athena.api.auth import SESSION_COOKIE, resolve_session
from athena.api.deps import STEP_UP_HEADER
from athena.db.base import session_scope

IDEMPOTENCY_HEADER = "Idempotency-Key"
REPLAYED_HEADER = "Idempotent-Replayed"
MAX_KEY_LENGTH = 128
KEY_LIFETIME = timedelta(hours=24)
MUTATING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
API_PREFIX = "/api/v1/"
REPLAY_WITHHELD_HEADER = "X-Athena-Secret-Response"
EXCLUDED_PREFIXES = ("/api/v1/auth/login", "/api/v1/auth/bootstrap")
AGENT_PATHS = frozenset(
    {
        "/api/v1/nodes/enrol",
        "/api/v1/nodes/tasks",
        "/api/v1/nodes/results",
        "/api/v1/telemetry/node/batches",
        "/api/v1/nodes/grant-results",
        "/api/v1/nodes/grant-revocations",
    }
)


def applies_to(request: Request) -> bool:
    path = request.url.path
    return (
        request.method in MUTATING_METHODS
        and path.startswith(API_PREFIX)
        and not path.startswith(EXCLUDED_PREFIXES)
        and path not in AGENT_PATHS
        and request.headers.get(IDEMPOTENCY_HEADER) is not None
    )


def _problem(status_code: int, title: str) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content={"type": "about:blank", "title": title, "status": status_code},
    )


def _principal_user_id(token: str | None):
    with session_scope() as session:
        resolved = resolve_session(session, token)
        return None if resolved is None else resolved[0].id


def _reserve(user_id, key: str, method: str, path: str, digest: str) -> bool:
    with session_scope() as session:
        return (
            session.execute(
                text(
                    "INSERT INTO idempotency_key (user_id, key, method, path, body_sha256)"
                    " VALUES (:user_id, :key, :method, :path, :digest)"
                    " ON CONFLICT (user_id, key) DO UPDATE SET"
                    " method = EXCLUDED.method, path = EXCLUDED.path,"
                    " body_sha256 = EXCLUDED.body_sha256, response_status = NULL,"
                    " response_body = NULL, response_withheld = false, created_at = now()"
                    " WHERE idempotency_key.created_at <= now() - make_interval(secs => :lifetime)"
                    " RETURNING 1"
                ),
                {
                    "user_id": user_id,
                    "key": key,
                    "method": method,
                    "path": path,
                    "digest": digest,
                    "lifetime": KEY_LIFETIME.total_seconds(),
                },
            ).first()
            is not None
        )


def _lookup(user_id, key: str):
    with session_scope() as session:
        return session.execute(
            text(
                "SELECT method, path, body_sha256, response_status, response_body,"
                " response_withheld"
                " FROM idempotency_key WHERE user_id = :user_id AND key = :key"
            ),
            {"user_id": user_id, "key": key},
        ).one_or_none()


def _complete(user_id, key: str, status_code: int, body, withheld: bool) -> None:
    with session_scope() as session:
        session.execute(
            text(
                "UPDATE idempotency_key SET response_status = :status,"
                " response_body = CAST(:body AS jsonb), response_withheld = :withheld"
                " WHERE user_id = :user_id AND key = :key"
            ),
            {
                "user_id": user_id,
                "key": key,
                "status": status_code,
                "body": None if body is None or withheld else json.dumps(body),
                "withheld": withheld,
            },
        )


def _release(user_id, key: str) -> None:
    with session_scope() as session:
        session.execute(
            text(
                "DELETE FROM idempotency_key"
                " WHERE user_id = :user_id AND key = :key AND response_status IS NULL"
            ),
            {"user_id": user_id, "key": key},
        )


def sweep_idempotency_keys(session: Session) -> int:
    result = session.execute(
        text(
            "DELETE FROM idempotency_key"
            " WHERE created_at <= now() - make_interval(secs => :lifetime)"
        ),
        {"lifetime": KEY_LIFETIME.total_seconds()},
    )
    return result.rowcount or 0


def _replay(status_code: int, body: Any) -> Response:
    headers = {REPLAYED_HEADER: "true"}
    if body is None:
        return Response(status_code=status_code, headers=headers)
    return JSONResponse(status_code=status_code, content=body, headers=headers)


def _decode(raw: bytes) -> tuple[bool, Any]:
    if not raw:
        return True, None
    try:
        return True, json.loads(raw)
    except ValueError:
        return False, None


def _fingerprint(body: bytes, query: str) -> str:
    digest = hashlib.sha256()
    digest.update(body)
    digest.update(b"\0")
    digest.update(query.encode("utf-8"))
    return digest.hexdigest()


def withhold_from_replay(response: Response) -> None:
    response.headers[REPLAY_WITHHELD_HEADER] = "true"


async def idempotent(request: Request, call_next):
    if not applies_to(request):
        return await call_next(request)

    key = request.headers[IDEMPOTENCY_HEADER]
    if not key or len(key) > MAX_KEY_LENGTH:
        return _problem(422, "Invalid Idempotency-Key")

    user_id = await run_in_threadpool(_principal_user_id, request.cookies.get(SESSION_COOKIE))
    if user_id is None:
        return await call_next(request)

    digest = _fingerprint(await request.body(), request.url.query)
    method = request.method
    path = request.url.path

    reserved = await run_in_threadpool(_reserve, user_id, key, method, path, digest)
    if not reserved:
        existing = await run_in_threadpool(_lookup, user_id, key)
        if existing is None:
            return _problem(409, "Idempotency-Key is being reused concurrently; retry")
        if (existing.method, existing.path, existing.body_sha256) != (method, path, digest):
            return _problem(422, "Idempotency-Key reused with a different request")
        if existing.response_status is None:
            return _problem(409, "A request with this Idempotency-Key is already in progress")
        if existing.response_withheld:
            return _problem(
                409,
                "This Idempotency-Key was already used and its response held a credential"
                " that is not stored; use a new key",
            )
        return _replay(existing.response_status, existing.response_body)

    response = await call_next(request)
    withheld = response.headers.get(REPLAY_WITHHELD_HEADER) is not None
    if response.status_code >= 500 or response.headers.get(STEP_UP_HEADER) is not None:
        await run_in_threadpool(_release, user_id, key)
        return response

    raw = b"".join([chunk async for chunk in response.body_iterator])
    storable, body = _decode(raw)
    if storable:
        await run_in_threadpool(_complete, user_id, key, response.status_code, body, withheld)
    else:
        await run_in_threadpool(_release, user_id, key)
    buffered = Response(content=raw, status_code=response.status_code)
    buffered.raw_headers = [
        (name, value)
        for name, value in response.raw_headers
        if name.lower() != REPLAY_WITHHELD_HEADER.lower().encode("latin-1")
    ]
    return buffered
