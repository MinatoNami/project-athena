from __future__ import annotations

import base64
import hashlib
import os
import secrets
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)
from pydantic import ValidationError
from sqlalchemy import select

from athena.api import auth as A
from athena.api.ratelimit import CLIENT_IP_HEADER
from athena.config import Settings, get_settings
from athena.db.models import AuditEvent, NodeEnrolmentToken, User

PASSWORD = "correct-horse-battery"  # noqa: S105
PROXY = "10.20.0.7"

pytestmark = pytest.mark.usefixtures("engine")


@pytest.fixture(autouse=True)
def signing_key(tmp_path, monkeypatch):
    path = tmp_path / "node-signing.pem"
    path.write_bytes(
        Ed25519PrivateKey.generate().private_bytes(
            Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()
        )
    )
    monkeypatch.setattr(get_settings(), "node_signing_key_file", str(path))


def _client(
    monkeypatch,
    *,
    enrol_attempts: int,
    auth_attempts: int = 20,
    trusted: str = "",
    peer: str = "testclient",
):
    from fastapi.testclient import TestClient

    from athena.api.app import create_app

    settings = get_settings()
    monkeypatch.setattr(settings, "master_key", base64.b64encode(os.urandom(32)).decode())
    monkeypatch.setattr(settings, "auth_rate_limit_attempts", auth_attempts)
    monkeypatch.setattr(settings, "node_enrol_rate_limit_attempts", enrol_attempts)
    monkeypatch.setattr(settings, "node_enrol_rate_limit_window_seconds", 300)
    monkeypatch.setattr(settings, "trusted_proxies", trusted)
    return TestClient(create_app(), base_url="https://testserver", client=(peer, 50000))


def _peer() -> str:
    return f"198.51.100.{uuid.uuid4().int % 250 + 1}"


def _mint(session) -> tuple[str, NodeEnrolmentToken]:
    token = secrets.token_urlsafe(32)
    row = NodeEnrolmentToken(
        token_hash=hashlib.sha256(token.encode()).digest(),
        tier="production",
        created_by="user:test",
        expires_at=datetime.now(UTC) + timedelta(minutes=10),
    )
    session.add(row)
    session.commit()
    return token, row


def _enrol(client, token: str, headers=None):
    public = (
        Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    )
    return client.post(
        "/api/v1/nodes/enrol",
        json={
            "token": token,
            "public_key": base64.b64encode(public).decode(),
            "hostname": f"rl-{uuid.uuid4().hex[:10]}",
            "machine_id": uuid.uuid4().hex,
            "platform": "linux",
            "arch": "amd64",
            "agent_version": "0.1.0",
        },
        headers=headers,
    )


def _events(session, action, subject):
    session.expire_all()
    return (
        session.execute(
            select(AuditEvent)
            .where(AuditEvent.action == action, AuditEvent.subject == subject)
            .order_by(AuditEvent.seq)
        )
        .scalars()
        .all()
    )


def test_enrol_limits_must_be_positive() -> None:
    with pytest.raises(ValidationError):
        Settings(node_enrol_rate_limit_attempts=0)
    with pytest.raises(ValidationError):
        Settings(node_enrol_rate_limit_window_seconds=0)


def test_enrol_is_refused_with_429_once_an_address_exceeds_its_limit(session, monkeypatch):
    peer = _peer()
    client = _client(monkeypatch, enrol_attempts=3, peer=peer)
    for _ in range(3):
        assert _enrol(client, "guessed-token").status_code == 403

    refused = _enrol(client, "guessed-token")
    assert refused.status_code == 429
    assert 0 < int(refused.headers["retry-after"]) <= 300
    assert "enrolment" in refused.json()["detail"]
    assert _enrol(client, "guessed-token").status_code == 429

    events = _events(session, "NODE_ENROL_RATE_LIMITED", f"ip:{peer}")
    assert len(events) == 1
    assert events[0].detail["route"] == "/api/v1/nodes/enrol"
    assert events[0].detail["ip"] == peer
    assert len(_events(session, "AUTH_RATE_LIMITED", f"ip:{peer}")) == 0


def test_a_refused_enrol_does_not_consume_the_token(session, monkeypatch):
    client = _client(monkeypatch, enrol_attempts=1, peer=_peer())
    assert _enrol(client, "guessed-token").status_code == 403

    token, row = _mint(session)
    assert _enrol(client, token).status_code == 429
    session.refresh(row)
    assert row.consumed_at is None

    retry = _client(monkeypatch, enrol_attempts=1, peer=_peer())
    assert _enrol(retry, token).status_code == 201
    session.refresh(row)
    assert row.consumed_at is not None


def test_a_trusted_gateway_gets_a_bucket_per_forwarded_agent(session, monkeypatch):
    client = _client(monkeypatch, enrol_attempts=1, trusted="10.20.0.0/16", peer=PROXY)
    first = {CLIENT_IP_HEADER: "192.0.2.20"}
    second = {CLIENT_IP_HEADER: "192.0.2.21"}
    assert _enrol(client, "guessed-token", headers=first).status_code == 403
    assert _enrol(client, "guessed-token", headers=first).status_code == 429

    token, _ = _mint(session)
    assert _enrol(client, token, headers=second).status_code == 201

    rejected = _events(session, "NODE_ENROLMENT_REJECTED", "nodes")
    assert rejected[-1].detail["ip"] == "192.0.2.20"
    assert len(_events(session, "NODE_ENROL_RATE_LIMITED", "ip:192.0.2.20")) == 1


def test_a_spoofed_client_header_from_an_untrusted_peer_does_not_escape_the_limit(
    monkeypatch,
):
    client = _client(monkeypatch, enrol_attempts=1, peer="198.51.100.210")
    assert _enrol(client, "x", headers={CLIENT_IP_HEADER: "192.0.2.30"}).status_code == 403
    assert _enrol(client, "x", headers={CLIENT_IP_HEADER: "192.0.2.31"}).status_code == 429


def test_enrol_and_sign_in_have_separate_budgets(session, monkeypatch):
    user = User(
        email=f"rl-{uuid.uuid4().hex[:12]}@example.com",
        password_hash=A.hash_password(PASSWORD),
        role="admin",
    )
    session.add(user)
    session.commit()

    client = _client(monkeypatch, enrol_attempts=1, auth_attempts=1, peer=_peer())
    assert _enrol(client, "guessed-token").status_code == 403
    assert _enrol(client, "guessed-token").status_code == 429
    login = {"email": user.email, "password": PASSWORD}
    assert client.post("/api/v1/auth/login", json=login).status_code == 200
    assert client.post("/api/v1/auth/login", json=login).status_code == 429
