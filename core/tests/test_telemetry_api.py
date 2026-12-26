from __future__ import annotations

import base64
import json
import secrets
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi.testclient import TestClient
from sqlalchemy import delete, text
from sqlalchemy.orm import Session

from athena.api.app import create_app
from athena.api.auth import SESSION_COOKIE, hash_token
from athena.db.models import Asset, Node, Session_, User
from athena.nodes.protocol import canonical_request
from athena.telemetry.service import ingest_batch, node_source_id

NODE_PATH = "/api/v1/telemetry/node/batches"


def _exec(when: datetime, pid: int, cmd: str = "-s https://example.test") -> dict:
    return {
        "process_exec": {
            "process": {
                "exec_id": f"e{pid}",
                "pid": pid,
                "binary": "/usr/bin/curl",
                "arguments": cmd,
            }
        },
        "node_name": "web-01",
        "time": when.isoformat(),
    }


@pytest.fixture
def people(engine):
    made: dict[str, tuple[uuid.UUID, str]] = {}
    with Session(engine) as s:
        for role in ("admin", "operator", "viewer", "unassigned"):
            user = User(
                email=f"tele-{role}-{uuid.uuid4().hex[:8]}@example.test",
                password_hash=secrets.token_hex(16),
                role=role,
            )
            s.add(user)
            s.flush()
            token = secrets.token_urlsafe(32)
            s.add(
                Session_(
                    user_id=user.id,
                    token_hash=hash_token(token),
                    expires_at=datetime.now(UTC) + timedelta(hours=1),
                )
            )
            made[role] = (user.id, token)
        s.commit()
    yield made
    with Session(engine) as s:
        s.execute(delete(User).where(User.id.in_([u for u, _ in made.values()])))
        s.commit()


def _client(token: str | None = None) -> TestClient:
    return TestClient(create_app(), cookies={SESSION_COOKIE: token} if token else None)


def _process(engine, batch_id: str) -> dict:
    with Session(engine) as s:
        result = ingest_batch(s, uuid.UUID(batch_id))
        s.commit()
    return result.as_dict()


def test_an_operator_uploads_a_batch_that_is_audited_and_queued(engine, people):
    user_id, token = people["operator"]
    source = f"upload.{uuid.uuid4().hex[:8]}"
    now = datetime.now(UTC) - timedelta(minutes=10)
    response = _client(token).post(
        "/api/v1/telemetry/batches",
        json={"source_id": source, "format": "tetragon", "records": [_exec(now, 1), "junk"]},
    )
    assert response.status_code == 202, response.text
    batch_id = response.json()["batch_id"]
    with Session(engine) as s:
        queued = s.execute(
            text("SELECT kind FROM job WHERE key = :k"), {"k": batch_id}
        ).scalar_one()
        audited = s.execute(
            text(
                "SELECT count(*) FROM audit_event WHERE action = 'TELEMETRY_BATCH_UPLOADED' "
                "AND actor = :actor"
            ),
            {"actor": f"user:{user_id}"},
        ).scalar_one()
    assert queued == "ingest.telemetry" and audited == 1
    assert _process(engine, batch_id)["accepted"] == 1

    listed = _client(people["viewer"][1]).get("/api/v1/telemetry/sources")
    assert listed.status_code == 200
    entry = next(s for s in listed.json() if s["source"] == source)
    assert set(entry) >= {
        "source",
        "kind",
        "last_event_at",
        "last_ingest_at",
        "accepted",
        "rejected",
        "over_budget",
        "gaps",
    }
    assert (entry["kind"], entry["accepted"], entry["rejected"]) == ("tetragon", 1, 1)
    assert all({"start", "end"} <= set(g) for g in entry["gaps"])

    gaps = _client(people["viewer"][1]).get(f"/api/v1/telemetry/sources/{source}/gaps")
    assert gaps.status_code == 200
    assert gaps.json()["complete"] is False
    assert gaps.json()["gaps"][0]["reason"] == "unobserved"

    events = _client(people["viewer"][1]).get(
        "/api/v1/telemetry/events",
        params={"source_id": source, "since": (now - timedelta(minutes=1)).isoformat()},
    )
    assert events.status_code == 200, events.text
    body = events.json()
    assert body["untrusted"] is True
    assert len(body["events"]) == 1
    assert "raw" not in body["events"][0]
    assert body["events"][0]["screen"]["flagged"] is False


@pytest.mark.parametrize("role", ["viewer", "unassigned"])
def test_only_operators_may_upload(people, role):
    response = _client(people[role][1]).post(
        "/api/v1/telemetry/batches",
        json={"source_id": "upload.denied", "records": [{}]},
    )
    assert response.status_code == 403


def test_uploads_cannot_write_into_a_node_source(people):
    response = _client(people["operator"][1]).post(
        "/api/v1/telemetry/batches",
        json={"source_id": f"node.{uuid.uuid4()}.tetragon", "records": [{}]},
    )
    assert response.status_code == 422


@pytest.mark.parametrize(
    "body",
    [
        {"source_id": "Upper Case", "records": [{}]},
        {"source_id": "upload.x", "format": "syslog", "records": [{}]},
        {"source_id": "upload.x", "records": []},
        {"source_id": "upload.x", "records": [{}], "command": "rm"},
    ],
)
def test_bad_uploads_are_refused(people, body):
    response = _client(people["operator"][1]).post("/api/v1/telemetry/batches", json=body)
    assert response.status_code == 422


def test_event_reads_must_be_scoped(people):
    client = _client(people["viewer"][1])
    assert client.get("/api/v1/telemetry/events").status_code == 422
    now = datetime.now(UTC)
    wide = client.get(
        "/api/v1/telemetry/events",
        params={"hostname": "web-01", "since": (now - timedelta(days=3)).isoformat()},
    )
    assert wide.status_code == 422
    assert (
        client.get("/api/v1/telemetry/events", params={"hostname": "x", "limit": 5000}).status_code
        == 422
    )


@pytest.mark.parametrize(
    "path",
    [
        "/api/v1/telemetry/sources",
        "/api/v1/telemetry/config",
        "/api/v1/telemetry/events?hostname=web-01",
        f"/api/v1/telemetry/coverage?asset_id={uuid.uuid4()}",
        "/api/v1/telemetry/sources/x/gaps",
    ],
)
def test_reads_need_a_role(people, path):
    assert _client().get(path).status_code == 401
    assert _client(people["unassigned"][1]).get(path).status_code == 403


def test_an_unknown_source_has_no_gaps(people):
    assert (
        _client(people["viewer"][1]).get("/api/v1/telemetry/sources/nope/gaps").status_code == 404
    )


def test_coverage_for_an_unobserved_asset_is_not_complete(people):
    report = (
        _client(people["viewer"][1])
        .get("/api/v1/telemetry/coverage", params={"asset_id": str(uuid.uuid4())})
        .json()
    )
    assert (report["observed"], report["complete"]) == (False, False)


@pytest.fixture
def node(engine):
    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    with Session(engine) as s:
        asset = Asset(kind="host", identity_key=f"tele-node-{uuid.uuid4().hex}", display_name="n")
        s.add(asset)
        s.flush()
        row = Node(display_name="tele-node", public_key=public, asset_id=asset.id)
        s.add(row)
        s.commit()
        ids = (row.id, asset.id)
    yield ids[0], ids[1], key
    with Session(engine) as s:
        s.execute(delete(Node).where(Node.id == ids[0]))
        s.execute(delete(Asset).where(Asset.id == ids[1]))
        s.commit()


def _signed(node_id: uuid.UUID, key: Ed25519PrivateKey, body: bytes) -> dict[str, str]:
    stamp = datetime.now(UTC).isoformat()
    nonce = secrets.token_hex(16)
    message = canonical_request(
        method="POST", path=NODE_PATH, timestamp=stamp, nonce=nonce, body=body
    )
    return {
        "X-Athena-Node": str(node_id),
        "X-Athena-Timestamp": stamp,
        "X-Athena-Nonce": nonce,
        "X-Athena-Signature": base64.b64encode(key.sign(message)).decode("ascii"),
        "Content-Type": "application/json",
    }


def test_a_node_pushes_sensor_output_into_its_own_source(engine, node):
    node_id, asset_id, key = node
    now = datetime.now(UTC) - timedelta(minutes=10)
    body = json.dumps({"format": "tetragon", "records": [_exec(now, 7)]}).encode()
    response = _client().post(NODE_PATH, content=body, headers=_signed(node_id, key, body))
    assert response.status_code == 202, response.text
    payload = response.json()
    assert payload["source_id"] == node_source_id(node_id, "tetragon")
    _process(engine, payload["batch_id"])
    with Session(engine) as s:
        row = s.execute(
            text("SELECT asset_id, node_id FROM telemetry_source WHERE source_id = :s"),
            {"s": payload["source_id"]},
        ).one()
        stored = s.execute(
            text("SELECT asset_id FROM telemetry_event WHERE source_id = :s"),
            {"s": payload["source_id"]},
        ).scalar_one()
    assert (row.asset_id, row.node_id, stored) == (asset_id, node_id, asset_id)


def test_an_unsigned_or_tampered_node_push_is_refused(engine, node):
    node_id, _, key = node
    body = json.dumps({"records": [{}]}).encode()
    assert _client().post(NODE_PATH, content=body).status_code == 422
    headers = _signed(node_id, key, body)
    tampered = json.dumps({"records": [{"x": 1}]}).encode()
    assert _client().post(NODE_PATH, content=tampered, headers=headers).status_code == 401
    replay = _client()
    assert replay.post(NODE_PATH, content=body, headers=headers).status_code == 202
    assert replay.post(NODE_PATH, content=body, headers=headers).status_code == 401


UPLOAD_PATH = "/api/v1/telemetry/batches"


@pytest.fixture
def small_limit(monkeypatch):
    from athena.api.routers import telemetry

    for path in telemetry.BODY_LIMITS:
        monkeypatch.setitem(telemetry.BODY_LIMITS, path, 4096)
    return 4096


def _oversized_record() -> bytes:
    record = _exec(datetime.now(UTC), 40, cmd="x" * 5000)
    return json.dumps({"source_id": "upload.big", "records": [record]}).encode()


def _pieces(body: bytes, size: int = 1000):
    for start in range(0, len(body), size):
        yield body[start : start + size]


def test_both_telemetry_routes_have_a_body_limit():
    from athena.api.routers.telemetry import BODY_LIMITS

    routes = create_app().openapi()["paths"]
    assert set(BODY_LIMITS) == {UPLOAD_PATH, NODE_PATH}
    assert all("post" in routes[path] for path in BODY_LIMITS)


@pytest.mark.parametrize("idempotent", [False, True])
def test_an_oversized_record_is_refused_with_or_without_a_declared_length(
    people, small_limit, idempotent
):
    body = _oversized_record()
    headers = {"Content-Type": "application/json"}
    if idempotent:
        headers["Idempotency-Key"] = uuid.uuid4().hex
    client = _client(people["operator"][1])
    declared = client.post(UPLOAD_PATH, content=body, headers=headers)
    chunked = client.post(UPLOAD_PATH, content=_pieces(body), headers=headers)
    assert "content-length" not in chunked.request.headers
    assert (declared.status_code, chunked.status_code) == (413, 413)

    small = {"source_id": "upload.small", "records": [_exec(datetime.now(UTC), 41)]}
    allowed = client.post(UPLOAD_PATH, content=_pieces(json.dumps(small).encode()), headers=headers)
    assert allowed.status_code == 202, allowed.text


def test_an_oversized_signed_node_batch_is_refused(node, small_limit):
    node_id, _, key = node
    record = _exec(datetime.now(UTC), 42, cmd="x" * 5000)
    body = json.dumps({"records": [record]}).encode()
    for content in (body, _pieces(body)):
        response = _client().post(NODE_PATH, content=content, headers=_signed(node_id, key, body))
        assert response.status_code == 413


@pytest.mark.parametrize("path", [UPLOAD_PATH, NODE_PATH])
def test_an_endless_upload_is_cut_off_at_the_limit(small_limit, path):
    import asyncio

    read = 0
    sent = []

    async def receive():
        nonlocal read
        read += 1000
        assert read <= small_limit + 1000, "kept reading past the limit"
        return {"type": "http.request", "body": b"x" * 1000, "more_body": True}

    async def send(message):
        sent.append(message)

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": path,
        "raw_path": path.encode(),
        "root_path": "",
        "query_string": b"",
        "headers": [(b"content-type", b"application/json")],
        "client": ("127.0.0.1", 1),
        "server": ("testserver", 80),
    }
    asyncio.run(create_app()(scope, receive, send))
    assert sent[0]["status"] == 413
