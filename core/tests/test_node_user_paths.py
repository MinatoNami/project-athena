from __future__ import annotations

import base64
import hashlib
import os
import secrets
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select

from athena.api import auth as A
from athena.db.models import AuditEvent, HostFile, Node, NodeEnrolmentToken, User
from athena.nodes import host_state
from athena.nodes.dispatch import collection_args
from athena.nodes.paths import validate_user_path, validate_user_paths

PASSWORD = "correct-horse-battery"  # noqa: S105

pytestmark = pytest.mark.usefixtures("engine")


@pytest.mark.parametrize(
    "path",
    [
        "/home/alice/.claude.json",
        "/home/alice/.cursor/mcp.json",
        "/home/bob.smith/.codex/config.toml",
        "/root/.claude.json",
    ],
)
def test_listed_per_user_agent_configs_are_accepted(path):
    assert validate_user_path(path) == path


@pytest.mark.parametrize(
    "path",
    [
        "/home/alice",
        "/home/alice/.bashrc",
        "/home/alice/../../etc/shadow.json",
        "/home/alice//x.json",
        "/home/alice/./x.json",
        "/home/alice/my config.json",
        "/home/alice/a.json -/etc/shadow",
        "/home/alice/a:/etc/x.json",
        "/home/alice/%h.json",
        "/etc/claude-code/settings.json",
        "/run/user/1000/x.json",
        "relative/x.json",
        "/home/alice/x.json\n",
        "/home/" + "a" * 600 + "/x.json",
        7,
    ],
)
def test_anything_else_is_refused(path):
    with pytest.raises(ValueError):
        validate_user_path(path)


def test_the_list_is_bounded_and_deduplicated():
    assert validate_user_paths(["/root/b.json", "/root/a.json", "/root/a.json"]) == [
        "/root/a.json",
        "/root/b.json",
    ]
    with pytest.raises(ValueError):
        validate_user_paths([f"/root/{i}.json" for i in range(65)])


@pytest.fixture(autouse=True)
def signing_key(tmp_path, monkeypatch):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import (
        Encoding,
        NoEncryption,
        PrivateFormat,
    )

    from athena.config import get_settings

    path = tmp_path / "node-signing.pem"
    path.write_bytes(
        Ed25519PrivateKey.generate().private_bytes(
            Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()
        )
    )
    monkeypatch.setattr(get_settings(), "node_signing_key_file", str(path))


@pytest.fixture
def app(engine):
    from athena.api.app import create_app

    return create_app()


def _client(app):
    from fastapi.testclient import TestClient

    return TestClient(app, base_url="https://testserver")


def _token(session) -> str:
    token = secrets.token_urlsafe(32)
    session.add(
        NodeEnrolmentToken(
            token_hash=hashlib.sha256(token.encode()).digest(),
            created_by="user:test",
            expires_at=datetime.now(UTC) + timedelta(minutes=10),
        )
    )
    session.commit()
    return token


def _enrol(app, session, user_paths):
    return _client(app).post(
        "/api/v1/nodes/enrol",
        json={
            "token": _token(session),
            "public_key": base64.b64encode(os.urandom(32)).decode(),
            "hostname": f"box-{uuid.uuid4().hex[:8]}",
            "machine_id": uuid.uuid4().hex,
            "user_paths": user_paths,
        },
    )


def test_enrolment_records_the_widened_read_scope_and_audits_it(app, session):
    response = _enrol(app, session, ["/home/alice/.claude.json", "/root/.claude.json"])
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["user_paths"] == ["/home/alice/.claude.json", "/root/.claude.json"]

    session.expire_all()
    node = session.get(Node, uuid.UUID(body["node_id"]))
    assert node.user_paths == body["user_paths"]
    (widened,) = session.execute(
        select(AuditEvent).where(
            AuditEvent.action == "NODE_READ_SCOPE_WIDENED", AuditEvent.subject == f"node:{node.id}"
        )
    ).scalars()
    assert widened.detail["user_paths"] == body["user_paths"]
    assert collection_args("list_agent_configs", node) == {"user_paths": body["user_paths"]}


def test_enrolment_without_per_user_paths_widens_nothing(app, session):
    response = _enrol(app, session, [])
    node = session.get(Node, uuid.UUID(response.json()["node_id"]))
    assert node.user_paths == []
    assert collection_args("list_agent_configs", node) == {}
    assert not session.execute(
        select(AuditEvent).where(
            AuditEvent.action == "NODE_READ_SCOPE_WIDENED", AuditEvent.subject == f"node:{node.id}"
        )
    ).first()


def test_enrolment_with_an_invalid_path_is_refused_and_keeps_the_token(app, session):
    token = _token(session)
    response = _client(app).post(
        "/api/v1/nodes/enrol",
        json={
            "token": token,
            "public_key": base64.b64encode(os.urandom(32)).decode(),
            "hostname": "box",
            "machine_id": uuid.uuid4().hex,
            "user_paths": ["/home/alice/.ssh/id_ed25519"],
        },
    )
    assert response.status_code == 422
    session.expire_all()
    row = session.execute(
        select(NodeEnrolmentToken).where(
            NodeEnrolmentToken.token_hash == hashlib.sha256(token.encode()).digest()
        )
    ).scalar_one()
    assert row.consumed_at is None


def _signed_in(app, session, role, *, step_up=True):
    user = User(
        email=f"{role}-{uuid.uuid4().hex[:12]}@example.com",
        password_hash=A.hash_password(PASSWORD),
        role=role,
    )
    session.add(user)
    session.commit()
    client = _client(app)
    body = {"email": user.email, "password": PASSWORD}
    assert client.post("/api/v1/auth/login", json=body).status_code == 200
    if step_up:
        assert client.post("/api/v1/auth/step-up", json=body).status_code == 200
    return client


def test_an_admin_with_step_up_can_narrow_the_scope(app, session):
    node_id = _enrol(app, session, ["/home/alice/.claude.json"]).json()["node_id"]
    url = f"/api/v1/nodes/{node_id}/user-paths"
    assert _signed_in(app, session, "operator").delete(url).status_code == 403
    assert _signed_in(app, session, "admin", step_up=False).delete(url).status_code == 403
    narrowed = _signed_in(app, session, "admin").delete(url)
    assert narrowed.status_code == 200
    assert narrowed.json()["removed"] == ["/home/alice/.claude.json"]
    session.expire_all()
    node = session.get(Node, uuid.UUID(node_id))
    assert node.user_paths == []
    assert collection_args("list_agent_configs", node) == {}


def _host(session):
    from athena.inventory.identity import AssetKind
    from athena.inventory.service import register_asset

    host, _ = register_asset(
        session, kind=AssetKind.HOST, identity_key=f"host:{uuid.uuid4()}", display_name="box"
    )
    session.flush()
    return host


def _run(session, host):
    from athena.inventory.service import start_scan

    return start_scan(session, asset=host, kind="host", tool="athena-node/list_agent_configs")


def _config(path):
    return {"path": path, "sha256": "a" * 64, "size": 2, "format": "json", "server_names": ["x"]}


def _report(*configs):
    return {"dirs": [], "configs": list(configs), "errors": [], "truncated": False}


def test_only_listed_per_user_configs_are_stored(session):
    host = _host(session)
    outcome = host_state.agent_configs(
        session,
        asset=host,
        run=_run(session, host),
        data=_report(_config("/etc/mcp/servers.json"), _config("/home/alice/.claude.json")),
        user_paths=["/home/alice/.claude.json"],
    )
    session.flush()
    assert outcome["complete"] and outcome["user_configs"] == 1
    scopes = {
        r.path: r.detail["scope"]
        for r in session.execute(select(HostFile).where(HostFile.asset_id == host.id)).scalars()
    }
    assert scopes == {"/etc/mcp/servers.json": "system", "/home/alice/.claude.json": "user"}


def test_an_unlisted_per_user_config_is_refused_and_the_run_is_partial(session):
    host = _host(session)
    outcome = host_state.agent_configs(
        session,
        asset=host,
        run=_run(session, host),
        data=_report(
            _config("/etc/mcp/servers.json"),
            _config("/home/mallory/.claude.json"),
            _config("/proc/self/environ"),
        ),
        user_paths=["/home/alice/.claude.json"],
    )
    session.flush()
    assert not outcome["complete"]
    assert outcome["out_of_scope"] == ["/home/mallory/.claude.json", "/proc/self/environ"]
    paths = session.execute(select(HostFile.path).where(HostFile.asset_id == host.id)).scalars()
    assert list(paths) == ["/etc/mcp/servers.json"]
