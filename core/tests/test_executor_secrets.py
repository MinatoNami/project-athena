from __future__ import annotations

import asyncio
import base64
import hashlib
import io
import json
import secrets
import threading
import time
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from athena_executor.actions.base import Action, ActionRequest
from athena_executor.credentials import SealedCredentialStore, context_factory
from athena_executor.registry import ActionRegistry
from athena_executor.sealed import SealedCredentialError, open_sealed, public_bytes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from sqlalchemy import text
from sqlalchemy.orm import Session, sessionmaker

from athena.db.roles import API, EXECUTOR, EXECUTOR_EGRESS, WORKER
from athena.executor_credentials import (
    HEADER_BYTES,
    SealingError,
    check_sealed,
    key_id,
    parse_public_key,
    seal,
    store_sealed,
)
from tests import test_executor_service as service
from tests.signer_support import NOOP_TARGET, noop_plan
from tests.test_db_roles import _allowed, _denied

_approve = service._approve
_executor = service._executor
approver = service.approver
clock = service.clock
grant_key = service.grant_key
people = service.people
signer = service.signer

VENDOR_HOST = "api.vendor.test"
SECRET_VALUE = b"vendor-secret-" + secrets.token_hex(8).encode()


@pytest.fixture
def executor_key() -> X25519PrivateKey:
    return X25519PrivateKey.generate()


@pytest.fixture
def executor_public(executor_key) -> bytes:
    return public_bytes(executor_key.public_key())


@pytest.fixture
def clean_credentials(engine):
    with engine.begin() as connection:
        connection.execute(text("DELETE FROM executor_credential"))
        connection.execute(text("DELETE FROM executor_egress_connection"))
    yield
    with engine.begin() as connection:
        connection.execute(text("DELETE FROM executor_credential"))
        connection.execute(text("DELETE FROM executor_egress_connection"))


def test_core_seals_and_only_the_executor_key_opens(executor_key, executor_public):
    sealed = seal(executor_public, "vendor-token", b"value")
    assert b"value" not in sealed
    assert open_sealed(executor_key, "vendor-token", sealed) == b"value"
    with pytest.raises(SealedCredentialError):
        open_sealed(X25519PrivateKey.generate(), "vendor-token", sealed)


def test_core_has_no_way_to_open_a_sealed_credential():
    import athena.executor_credentials as module

    exported = {name.lower() for name in dir(module)}
    assert not {name for name in exported if "open" in name or "decrypt" in name}


@pytest.mark.parametrize("position", [0, 3, HEADER_BYTES - 2, HEADER_BYTES + 1, -2])
def test_a_tampered_core_seal_is_refused_by_the_executor(executor_key, executor_public, position):
    sealed = bytearray(seal(executor_public, "vendor-token", b"value"))
    sealed[position] ^= 0x80
    with pytest.raises(SealedCredentialError):
        open_sealed(executor_key, "vendor-token", bytes(sealed))


def test_core_checks_the_envelope_before_storing(executor_public):
    sealed = seal(executor_public, "vendor-token", b"value")
    assert check_sealed(sealed, executor_public) == key_id(executor_public).hex()
    stranger = public_bytes(X25519PrivateKey.generate().public_key())
    with pytest.raises(SealingError, match="current key"):
        check_sealed(sealed, stranger)
    with pytest.raises(SealingError, match="length"):
        check_sealed(sealed[:HEADER_BYTES], executor_public)
    with pytest.raises(SealingError, match="version"):
        check_sealed(b"\x02" + sealed[1:], executor_public)
    with pytest.raises(SealingError):
        seal(executor_public, "Not A Name", b"value")


def test_public_keys_parse_from_raw_base64_and_pem(executor_key, executor_public):
    from cryptography.hazmat.primitives import serialization

    pem = executor_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    assert parse_public_key(executor_public) == executor_public
    assert parse_public_key(base64.b64encode(executor_public) + b"\n") == executor_public
    assert parse_public_key(pem) == executor_public
    with pytest.raises(SealingError):
        parse_public_key(b"short")


def test_the_cli_seals_from_stdin_for_the_executor(
    executor_key, executor_public, tmp_path, monkeypatch, capsys
):
    from athena import cli

    key_file = tmp_path / "executor_public_key"
    key_file.write_bytes(executor_public)
    stdin = io.TextIOWrapper(io.BytesIO(SECRET_VALUE + b"\n"))
    monkeypatch.setattr("sys.stdin", stdin)

    code = cli.main(
        ["seal-credential", "--name", "vendor-token", "--public-key-file", str(key_file)]
    )

    assert code == 0
    out = capsys.readouterr().out
    assert SECRET_VALUE.decode() not in out
    body = json.loads(out)
    assert body["key_id"] == key_id(executor_public).hex()
    sealed = base64.b64decode(body["sealed"])
    assert open_sealed(executor_key, "vendor-token", sealed) == SECRET_VALUE


def test_the_cli_refuses_a_bad_public_key(tmp_path, capsys):
    from athena import cli

    key_file = tmp_path / "bad"
    key_file.write_bytes(b"nope")
    secret_file = tmp_path / "secret"
    secret_file.write_bytes(b"x")
    assert (
        cli.main(
            [
                "seal-credential",
                "--name",
                "vendor-token",
                "--public-key-file",
                str(key_file),
                "--secret-file",
                str(secret_file),
            ]
        )
        == 2
    )


def test_api_inserts_but_never_reads_sealed_credentials(
    role_engines, executor_public, clean_credentials, engine
):
    with Session(role_engines[API]) as session:
        store_sealed(
            session,
            name="vendor-token",
            sealed=seal(executor_public, "vendor-token", b"value"),
            recipient_public_key=executor_public,
            submitted_by=uuid.uuid4(),
        )
        session.commit()
    _denied(role_engines[API], "SELECT sealed FROM executor_credential")
    _denied(role_engines[API], "UPDATE executor_credential SET name = name")
    _denied(role_engines[API], "DELETE FROM executor_credential")
    _denied(role_engines[WORKER], "SELECT sealed FROM executor_credential")
    _denied(role_engines[EXECUTOR_EGRESS], "SELECT sealed FROM executor_credential")
    _denied(
        role_engines[EXECUTOR],
        "INSERT INTO executor_credential (name, key_id, sealed, submitted_by) "
        "VALUES ('x', '0000000000000000', '\\x00', gen_random_uuid())",
    )
    _denied(role_engines[EXECUTOR], "UPDATE executor_credential SET name = name")
    assert len(_allowed(role_engines[EXECUTOR], "SELECT sealed FROM executor_credential")) == 1


@pytest.mark.parametrize(
    "statement",
    [
        "SELECT payload FROM approval_grant LIMIT 1",
        "SELECT signature FROM approval_grant LIMIT 1",
        "UPDATE approval_grant SET state = state",
        "SELECT 1 FROM change_record LIMIT 1",
        "SELECT 1 FROM secret LIMIT 1",
        "SELECT 1 FROM sandbox_run LIMIT 1",
        "DELETE FROM executor_egress_connection",
        "INSERT INTO audit_event (actor, action, subject) VALUES ('x', 'x', 'x')",
    ],
)
def test_the_executor_egress_role_reads_only_grant_allowlists(role_engines, statement):
    _denied(role_engines[EXECUTOR_EGRESS], statement)


def test_the_executor_egress_role_reads_grant_state_and_parameters(role_engines):
    _allowed(role_engines[EXECUTOR_EGRESS], "SELECT id, state, parameters FROM approval_grant")


def test_the_store_opens_the_latest_submission(
    engine, role_engines, executor_key, executor_public, clean_credentials
):
    with Session(role_engines[API]) as session:
        for value in (b"old", b"new"):
            store_sealed(
                session,
                name="vendor-token",
                sealed=seal(executor_public, "vendor-token", value),
                recipient_public_key=executor_public,
                submitted_by=uuid.uuid4(),
            )
        session.commit()
    store = SealedCredentialStore(role_engines[EXECUTOR], executor_key)
    assert store.open("vendor-token") == b"new"


def test_a_revocation_is_pinned_to_the_value_sealed_when_it_was_requested(
    engine, role_engines, executor_key, executor_public, clean_credentials
):
    from athena_executor.credentials import CredentialUnavailable

    from athena.executor_credentials import SealingError, pin_revisions

    def submit(value: bytes) -> None:
        with Session(role_engines[API]) as session:
            store_sealed(
                session,
                name="vendor-token",
                sealed=seal(executor_public, "vendor-token", value),
                recipient_public_key=executor_public,
                submitted_by=uuid.uuid4(),
            )
            session.commit()

    submit(b"leaked")
    with Session(role_engines[API]) as session:
        pinned = pin_revisions(session, {"credentials": ["vendor-token"]})
        assert pin_revisions(session, pinned) == pinned
        with pytest.raises(SealingError, match="no credential named"):
            pin_revisions(session, {"credentials": ["other"]})
        with pytest.raises(SealingError, match="no such revision"):
            pin_revisions(session, {**pinned, "credential_revisions": {"vendor-token": "f" * 64}})
    revision = pinned["credential_revisions"]["vendor-token"]
    submit(b"replacement")

    store = SealedCredentialStore(role_engines[EXECUTOR], executor_key)
    assert store.open("vendor-token") == b"replacement"
    assert store.open("vendor-token", revision) == b"leaked"
    with pytest.raises(CredentialUnavailable, match="approved revision"):
        store.open("vendor-token", "f" * 64)


def test_a_credential_tampered_in_the_database_is_refused(
    engine, role_engines, executor_key, executor_public, clean_credentials
):
    from athena_executor.credentials import CredentialUnavailable

    with Session(role_engines[API]) as session:
        store_sealed(
            session,
            name="vendor-token",
            sealed=seal(executor_public, "vendor-token", b"value"),
            recipient_public_key=executor_public,
            submitted_by=uuid.uuid4(),
        )
        session.commit()
    with engine.begin() as connection:
        connection.execute(
            text(
                "UPDATE executor_credential SET sealed = overlay(sealed placing "
                "decode('ff', 'hex') from length(sealed) for 1)"
            )
        )
    store = SealedCredentialStore(role_engines[EXECUTOR], executor_key)
    with pytest.raises(CredentialUnavailable, match="authentication"):
        store.open("vendor-token")
    with pytest.raises(CredentialUnavailable, match="no credential"):
        store.open("missing-token")


@pytest.fixture
def admin_session(engine):
    from athena.api.auth import hash_token

    user_id = uuid.uuid4()
    token = secrets.token_urlsafe(32)
    with engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO app_user (id, email, password_hash, role) "
                "VALUES (:id, :email, 'x', 'admin')"
            ),
            {"id": user_id, "email": f"admin-{user_id.hex[:8]}@example.test"},
        )
    yield user_id, token, hash_token(token)
    with engine.begin() as connection:
        connection.execute(text("DELETE FROM app_session WHERE user_id = :id"), {"id": user_id})
        connection.execute(text("DELETE FROM app_user WHERE id = :id"), {"id": user_id})


def _client(engine, admin_session, public_key: bytes | None, *, step_up: bool = True):
    from fastapi.testclient import TestClient

    from athena.api.app import create_app
    from athena.api.auth import SESSION_COOKIE
    from athena.api.routers.executor import executor_public_key

    user_id, token, token_hash = admin_session
    with engine.begin() as connection:
        connection.execute(text("DELETE FROM app_session WHERE user_id = :id"), {"id": user_id})
        connection.execute(
            text(
                "INSERT INTO app_session (id, user_id, token_hash, expires_at, step_up_at) "
                "VALUES (gen_random_uuid(), :user, :hash, :expires, :step_up)"
            ),
            {
                "user": user_id,
                "hash": token_hash,
                "expires": datetime.now(UTC) + timedelta(hours=1),
                "step_up": datetime.now(UTC) if step_up else None,
            },
        )
    app = create_app()
    app.dependency_overrides[executor_public_key] = lambda: public_key
    return TestClient(app, cookies={SESSION_COOKIE: token})


def test_an_admin_submits_a_sealed_credential_and_it_is_audited(
    engine, admin_session, executor_key, executor_public, clean_credentials
):
    client = _client(engine, admin_session, executor_public)
    published = client.get("/api/v1/executor/public-key").json()
    assert base64.b64decode(published["public_key"]) == executor_public

    sealed = seal(base64.b64decode(published["public_key"]), "vendor-token", SECRET_VALUE)
    response = client.post(
        "/api/v1/executor/credentials",
        json={"name": "vendor-token", "sealed": base64.b64encode(sealed).decode()},
    )
    assert response.status_code == 201, response.text
    assert response.json() == {
        "name": "vendor-token",
        "key_id": key_id(executor_public).hex(),
        "revision": hashlib.sha256(sealed).hexdigest(),
    }

    with engine.connect() as connection:
        stored = connection.execute(
            text("SELECT sealed, submitted_by FROM executor_credential")
        ).one()
        audit = connection.execute(
            text(
                "SELECT detail::text FROM audit_event WHERE action = "
                "'EXECUTOR_CREDENTIAL_SUBMITTED' AND subject = 'executor_credential:vendor-token' "
                "ORDER BY seq DESC LIMIT 1"
            )
        ).scalar_one()
    assert open_sealed(executor_key, "vendor-token", bytes(stored.sealed)) == SECRET_VALUE
    assert stored.submitted_by == admin_session[0]
    assert SECRET_VALUE.decode() not in audit
    assert body_free_of(audit, sealed)


def body_free_of(audit: str, sealed: bytes) -> bool:
    return base64.b64encode(sealed).decode() not in audit and sealed.hex() not in audit


def test_a_submission_sealed_to_another_key_is_refused(
    engine, admin_session, executor_public, clean_credentials
):
    client = _client(engine, admin_session, executor_public)
    stranger = public_bytes(X25519PrivateKey.generate().public_key())
    sealed = seal(stranger, "vendor-token", b"value")
    response = client.post(
        "/api/v1/executor/credentials",
        json={"name": "vendor-token", "sealed": base64.b64encode(sealed).decode()},
    )
    assert response.status_code == 422
    garbage = client.post(
        "/api/v1/executor/credentials", json={"name": "vendor-token", "sealed": "!!!"}
    )
    assert garbage.status_code == 422
    with engine.connect() as connection:
        assert connection.execute(text("SELECT count(*) FROM executor_credential")).scalar() == 0


def test_submission_needs_step_up_and_a_configured_key(
    engine, admin_session, executor_public, clean_credentials
):
    sealed = base64.b64encode(seal(executor_public, "vendor-token", b"value")).decode()
    body = {"name": "vendor-token", "sealed": sealed}
    stale = _client(engine, admin_session, executor_public, step_up=False)
    assert stale.post("/api/v1/executor/credentials", json=body).status_code == 403
    unconfigured = _client(engine, admin_session, None)
    assert unconfigured.post("/api/v1/executor/credentials", json=body).status_code == 503
    assert unconfigured.get("/api/v1/executor/public-key").status_code == 503


class VendorCall(Action):
    name = "noop"

    def __init__(self, probe) -> None:
        self.probe = probe
        self.seen: dict[str, Any] = {}

    def plan(self, request: ActionRequest) -> Any:
        self.seen["plan_context"] = request.context
        return noop_plan(request.target)

    def apply(self, request: ActionRequest, plan: Any) -> Any:
        assert request.context is not None
        token = request.context.credential("vendor-token")
        self.seen["token"] = token.reveal()
        self.seen["proxy"] = request.context.egress_proxy_url()
        self.seen["egress"] = self.probe()
        return {"changed": 0}

    def verify(self, request: ActionRequest, plan: Any, applied: Any) -> bool:
        return True

    def rollback(self, request: ActionRequest, plan: Any, applied: Any) -> None:
        return None


def _vendor_change(engine, requester, parameters: dict) -> uuid.UUID:
    from athena_executor.canonical import sha256_hex

    plan = noop_plan(NOOP_TARGET)
    with engine.begin() as connection:
        return connection.execute(
            text(
                "INSERT INTO change_record (action, target, parameters, dry_run_output, "
                "dry_run_digest, requester_id) VALUES ('noop', :target, "
                "CAST(:parameters AS jsonb), CAST(:plan AS jsonb), :digest, :requester) "
                "RETURNING id"
            ),
            {
                "target": NOOP_TARGET,
                "parameters": json.dumps(parameters),
                "plan": json.dumps(plan),
                "digest": sha256_hex(plan),
                "requester": requester,
            },
        ).scalar_one()


class _Upstream:
    def __init__(self) -> None:
        self.received = b""

    async def handle(self, reader, writer):
        self.received += await reader.read(4096)
        writer.write(b"vendor-ok")
        await writer.drain()
        writer.close()


def _through_proxy(grant_id: uuid.UUID, port: int, hosts: list[str]) -> tuple[list[bytes], Any]:
    from athena.scanners.executor_egress import executor_egress_proxy

    upstream = _Upstream()
    token = base64.b64encode(f"{grant_id}:".encode()).decode()

    async def scenario() -> list[bytes]:
        upstream_server = await asyncio.start_server(upstream.handle, "127.0.0.1", port)

        async def resolver(_host, _port):
            return ["127.0.0.1"]

        proxy = executor_egress_proxy(
            resolver=resolver, address_check=lambda address, internal: True
        )
        proxy_server = await proxy.start("127.0.0.1", 0)
        proxy_port = proxy_server.sockets[0].getsockname()[1]
        responses = []
        async with upstream_server, proxy_server:
            for host in hosts:
                target = f"{host}:{port}"
                reader, writer = await asyncio.open_connection("127.0.0.1", proxy_port)
                writer.write(
                    f"CONNECT {target} HTTP/1.1\r\nProxy-Authorization: Basic {token}\r\n\r\n"
                    "ping".encode()
                )
                await writer.drain()
                responses.append(await asyncio.wait_for(reader.read(), 5))
                writer.close()
            await asyncio.sleep(0.05)
        return responses

    return asyncio.run(scenario()), upstream


@pytest.fixture
def egress_as_its_role(role_engines, monkeypatch):
    import athena.db.base as base

    made = role_engines[EXECUTOR_EGRESS]
    monkeypatch.setattr(base, "_engine", made)
    monkeypatch.setattr(
        base, "_factory", sessionmaker(bind=made, expire_on_commit=False, future=True)
    )


def _connections(engine) -> list[Any]:
    with engine.connect() as connection:
        return connection.execute(
            text(
                "SELECT grant_id, host, allowed, reason, closed_at FROM "
                "executor_egress_connection ORDER BY id"
            )
        ).all()


def _free_port() -> int:
    import socket

    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


@pytest.fixture
def submitted(role_engines, executor_public, people, clean_credentials):
    with Session(role_engines[API]) as session:
        store_sealed(
            session,
            name="vendor-token",
            sealed=seal(executor_public, "vendor-token", SECRET_VALUE),
            recipient_public_key=executor_public,
            submitted_by=people["admin"],
        )
        session.commit()


def _vendor_executor(role_engines, grant_key, executor_key, action):
    store = SealedCredentialStore(role_engines[EXECUTOR], executor_key)
    return _executor(
        role_engines,
        grant_key,
        ActionRegistry([action]),
        contexts=context_factory(store, "executor-egress:3129"),
    )


def test_the_executor_opens_credentials_and_reaches_only_granted_hosts_while_applying(
    engine,
    role_engines,
    grant_key,
    signer,
    people,
    approver,
    executor_key,
    submitted,
    egress_as_its_role,
):
    port = _free_port()
    change = _vendor_change(
        engine,
        people["requester"],
        {"credentials": ["vendor-token"], "egress": [f"{VENDOR_HOST}:{port}"]},
    )
    grant = _approve(signer, people, approver, change)

    before, _ = _through_proxy(grant, port, [VENDOR_HOST])
    assert before[0].startswith(b"HTTP/1.1 403")

    seen_upstream: list[bytes] = []

    def probe():
        responses, upstream = _through_proxy(grant, port, [VENDOR_HOST, "elsewhere.test"])
        seen_upstream.append(upstream.received)
        return responses

    action = VendorCall(probe)
    outcome = _vendor_executor(role_engines, grant_key, executor_key, action).run_once()

    assert outcome.record_state == "verified", outcome
    assert action.seen["plan_context"] is None
    assert action.seen["token"] == SECRET_VALUE
    assert action.seen["proxy"] == f"http://{grant}:@executor-egress:3129"
    allowed, refused = action.seen["egress"]
    assert allowed.startswith(b"HTTP/1.1 200") and allowed.endswith(b"vendor-ok")
    assert refused.startswith(b"HTTP/1.1 403")
    assert seen_upstream == [b"ping"]

    after, _ = _through_proxy(grant, port, [VENDOR_HOST])
    assert after[0].startswith(b"HTTP/1.1 403")

    logged = _connections(engine)
    assert [(row.grant_id, row.host, row.allowed) for row in logged] == [
        (None, VENDOR_HOST, False),
        (grant, VENDOR_HOST, True),
        (grant, "elsewhere.test", False),
        (None, VENDOR_HOST, False),
    ]
    assert all(row.closed_at is not None for row in logged)
    assert "allowlist" in logged[2].reason

    with engine.connect() as connection:
        detail = connection.execute(
            text("SELECT detail FROM audit_event WHERE action = 'CHANGE_APPLIED' AND subject = :s"),
            {"s": f"change_record:{change}"},
        ).scalar_one()
        everything = connection.execute(
            text("SELECT string_agg(detail::text, '') FROM audit_event")
        ).scalar_one()
    assert detail["credentials"] == ["vendor-token"]
    assert SECRET_VALUE.decode() not in everything


def test_an_open_tunnel_is_cut_when_its_grant_stops_applying(
    engine, signer, people, approver, submitted, egress_as_its_role
):
    from athena.scanners.executor_egress import executor_egress_proxy

    port = _free_port()
    change = _vendor_change(engine, people["requester"], {"egress": [f"{VENDOR_HOST}:{port}"]})
    grant = _approve(signer, people, approver, change)

    def move(state: str) -> None:
        with engine.begin() as connection:
            connection.execute(
                text("UPDATE approval_grant SET state = :state WHERE id = :id"),
                {"state": state, "id": grant},
            )

    async def scenario() -> None:
        async def silent(reader, writer):
            await reader.read()
            writer.close()

        async def resolver(_host, _port):
            return ["127.0.0.1"]

        proxy = executor_egress_proxy(
            resolver=resolver,
            address_check=lambda address, internal: True,
            grant_poll_interval=0.05,
        )
        upstream = await asyncio.start_server(silent, "127.0.0.1", port)
        server = await proxy.start("127.0.0.1", 0)
        async with upstream, server:
            reader, writer = await asyncio.open_connection(*server.sockets[0].getsockname())
            token = base64.b64encode(f"{grant}:".encode()).decode()
            writer.write(
                f"CONNECT {VENDOR_HOST}:{port} HTTP/1.1\r\n"
                f"Proxy-Authorization: Basic {token}\r\n\r\n".encode()
            )
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5)
            assert head.startswith(b"HTTP/1.1 200")
            with pytest.raises(TimeoutError):
                await asyncio.wait_for(reader.read(1), 0.3)
            await asyncio.to_thread(move, "consumed")
            try:
                assert await asyncio.wait_for(reader.read(), 5) == b""
            except ConnectionResetError:
                pass
            writer.close()

    move("applying")
    asyncio.run(scenario())


@pytest.mark.parametrize("outage", ["raises", "hangs"])
def test_an_open_tunnel_outlives_its_lease_only_while_the_ledger_confirms_the_grant(
    engine, signer, people, approver, submitted, egress_as_its_role, outage
):
    from athena.scanners.executor_egress import GRANT_LEASE, executor_egress_proxy

    assert 0 < executor_egress_proxy().grant_lease == GRANT_LEASE <= 60
    lease = 1.0
    port = _free_port()
    change = _vendor_change(engine, people["requester"], {"egress": [f"{VENDOR_HOST}:{port}"]})
    grant = _approve(signer, people, approver, change)
    with engine.begin() as connection:
        connection.execute(
            text("UPDATE approval_grant SET state = 'applying' WHERE id = :id"), {"id": grant}
        )
    down = threading.Event()
    asked_while_down = threading.Event()
    recovered = threading.Event()

    async def echo(reader, writer):
        while data := await reader.read(1024):
            writer.write(data)
            await writer.drain()
        writer.close()

    async def resolver(_host, _port):
        return ["127.0.0.1"]

    async def scenario() -> None:
        proxy = executor_egress_proxy(
            resolver=resolver,
            address_check=lambda address, internal: True,
            grant_poll_interval=0.05,
            grant_lease=lease,
        )
        confirmed = proxy.ledger.active_grant

        def active_grant(run_id):
            if down.is_set():
                asked_while_down.set()
                if outage == "raises":
                    raise ConnectionError("ledger unavailable")
                recovered.wait(30)
            return confirmed(run_id)

        proxy.ledger.active_grant = active_grant
        upstream = await asyncio.start_server(echo, "127.0.0.1", port)
        server = await proxy.start("127.0.0.1", 0)
        async with upstream, server:
            reader, writer = await asyncio.open_connection(*server.sockets[0].getsockname())
            try:
                token = base64.b64encode(f"{grant}:".encode()).decode()
                writer.write(
                    f"CONNECT {VENDOR_HOST}:{port} HTTP/1.1\r\n"
                    f"Proxy-Authorization: Basic {token}\r\n\r\n".encode()
                )
                head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5)
                assert head.startswith(b"HTTP/1.1 200")

                await asyncio.sleep(2.5 * lease)
                writer.write(b"ping")
                assert await asyncio.wait_for(reader.readexactly(4), 5) == b"ping"

                down.set()
                failed_at = time.monotonic()
                try:
                    assert await asyncio.wait_for(reader.read(), lease + 5) == b""
                except ConnectionResetError:
                    pass
                assert asked_while_down.is_set()
                assert time.monotonic() - failed_at < lease + 2
            finally:
                recovered.set()
                writer.close()

    asyncio.run(scenario())


def test_a_grant_that_names_no_allowlist_gets_no_egress_and_the_attempt_is_logged(
    engine,
    role_engines,
    grant_key,
    signer,
    people,
    approver,
    executor_key,
    submitted,
    egress_as_its_role,
):
    from athena_executor.credentials import EgressUnavailable

    port = _free_port()
    change = _vendor_change(engine, people["requester"], {"credentials": ["vendor-token"]})
    grant = _approve(signer, people, approver, change)
    attempts: list[Any] = []

    def probe():
        responses, _ = _through_proxy(grant, port, [VENDOR_HOST])
        attempts.append(responses)
        return responses

    class NoAllowlist(VendorCall):
        def apply(self, request: ActionRequest, plan: Any) -> Any:
            assert request.context is not None
            with pytest.raises(EgressUnavailable):
                request.context.egress_proxy_url()
            self.seen["egress"] = self.probe()
            return {"changed": 0}

    outcome = _vendor_executor(role_engines, grant_key, executor_key, NoAllowlist(probe)).run_once()

    assert outcome.record_state == "verified"
    assert attempts[0][0].startswith(b"HTTP/1.1 403")
    logged = _connections(engine)
    assert [(row.grant_id, row.allowed) for row in logged] == [(grant, False)]
    assert "allowlist" in logged[0].reason


def test_a_credential_the_grant_does_not_name_stays_sealed(
    engine,
    role_engines,
    grant_key,
    signer,
    people,
    approver,
    executor_key,
    submitted,
):
    change = _vendor_change(engine, people["requester"], {"credentials": ["other-token"]})
    _approve(signer, people, approver, change)
    action = VendorCall(lambda: [])

    outcome = _vendor_executor(role_engines, grant_key, executor_key, action).run_once()

    assert outcome.record_state == "rolled_back"
    assert "token" not in action.seen
    assert "CredentialUnavailable" in outcome.reason


def test_grant_allowlists_parse_exact_hosts_only():
    from athena.scanners.executor_egress import grant_destinations

    parsed = grant_destinations({"egress": ["API.Vendor.test", "files.vendor.test:8443"]})
    assert [(d.host, d.port, d.internal) for d in parsed] == [
        ("api.vendor.test", 443, False),
        ("files.vendor.test", 8443, False),
    ]
    for refused in (
        {},
        {"egress": "api.vendor.test"},
        {"egress": ["*.vendor.test"]},
        {"egress": ["api.vendor.test", 7]},
        {"egress": ["bad host"]},
        None,
    ):
        assert grant_destinations(refused) == ()
