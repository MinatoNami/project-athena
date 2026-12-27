from __future__ import annotations

import base64
import json
import secrets
import time
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from athena_executor.actions.host import NodeHostActions
from athena_executor.actions.host import host_plan as executor_host_plan
from athena_executor.credentials import context_factory
from athena_executor.grants import GrantVerifier
from athena_executor.nodes import NodeChannel
from athena_executor.registry import default_registry
from athena_executor.service import Executor
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError, ProgrammingError
from sqlalchemy.orm import Session, sessionmaker

from athena.api import auth as A
from athena.approvals.controls import configure_autonomy
from athena.approvals.helper_plans import helper_plan as core_host_plan
from athena.approvals.records import create_change_record
from athena.audit import verify_chain
from athena.db.roles import API, EXECUTOR, SIGNER
from athena.nodes.protocol import canonical_envelope, canonical_request
from athena_signer.keys import GrantKey
from athena_signer.service import SignerService
from athena_signer.webauthn import EDDSA, ES256
from tests.signer_support import (
    RELYING_PARTY,
    FakeAuthenticator,
    MovableClock,
    make_user,
    wipe_signer_state,
)

PASSWORD = "correct-horse-battery"  # noqa: S105
SERVICE_STOP = {"unit": "nginx.service", "disable": True}


def raw(public_key) -> bytes:
    return public_key.public_bytes(Encoding.Raw, PublicFormat.Raw)


@pytest.fixture
def task_key(tmp_path, monkeypatch):
    from athena.config import get_settings
    from athena.nodes import keys

    key = Ed25519PrivateKey.generate()
    path = tmp_path / "node-task.pem"
    path.write_bytes(key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    monkeypatch.setattr(get_settings(), "node_signing_key_file", str(path))
    keys.task_signing_key.cache_clear()
    yield key
    keys.task_signing_key.cache_clear()


@pytest.fixture
def api(role_engines, monkeypatch, task_key):
    import athena.db.base as base
    from athena.api.app import create_app

    api_engine = role_engines[API]
    monkeypatch.setattr(base, "_engine", api_engine)
    monkeypatch.setattr(
        base, "_factory", sessionmaker(bind=api_engine, expire_on_commit=False, future=True)
    )
    return TestClient(create_app())


ENABLED_ACTIONS = ("host.service_stop", "indicator.block")


@pytest.fixture
def people(engine):
    with engine.begin() as connection:
        wipe_signer_state(connection)
        made = {
            "requester": make_user(connection, "operator"),
            "approver": make_user(connection, "approver"),
            "admin": make_user(connection, "admin"),
        }
        for action in ENABLED_ACTIONS:
            connection.execute(
                text(
                    "INSERT INTO action_autonomy (action_class, level, updated_by) "
                    "VALUES (:a, 1, 'test') ON CONFLICT (action_class) DO NOTHING"
                ),
                {"a": action},
            )
    yield made
    with engine.begin() as connection:
        connection.execute(
            text("DELETE FROM action_autonomy WHERE action_class = ANY(:a)"),
            {"a": list(ENABLED_ACTIONS)},
        )
        wipe_signer_state(connection)
        connection.execute(
            text("DELETE FROM app_user WHERE id = ANY(:ids)"), {"ids": list(made.values())}
        )
        connection.execute(text("UPDATE control_state SET halted = false, reason = NULL"))


@pytest.fixture
def node(engine):
    key = Ed25519PrivateKey.generate()
    node_id = uuid.uuid4()
    with engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO node (id, display_name, public_key, capabilities) "
                "VALUES (:id, 'helper-host', :key, '[]'::jsonb)"
            ),
            {"id": node_id, "key": raw(key.public_key())},
        )
    yield node_id, key
    with engine.begin() as connection:
        connection.execute(text("DELETE FROM node WHERE id = :id"), {"id": node_id})


@pytest.fixture
def grant_key():
    return GrantKey(Ed25519PrivateKey.generate())


@pytest.fixture
def signer(role_engines, grant_key):
    return SignerService(
        key=grant_key,
        relying_party=RELYING_PARTY,
        session_factory=sessionmaker(bind=role_engines[SIGNER], expire_on_commit=False),
        clock=MovableClock(),
        challenge_ttl=timedelta(minutes=2),
        grant_ttl=timedelta(minutes=5),
    )


@pytest.fixture
def approver(signer, people):
    admin = FakeAuthenticator(EDDSA)
    signer.enroll_first_admin(people["admin"], admin.registration())
    key = FakeAuthenticator(ES256)
    issued = signer.request_enrolment_challenge(
        admin_id=people["admin"],
        user_id=people["approver"],
        role="approver",
        registration=key.registration(),
    )
    signer.submit_enrolment(uuid.UUID(issued["challenge_id"]), admin.assertion(issued["challenge"]))
    return key


def _change(engine, people, node_id, action="host.service_stop", parameters=None) -> uuid.UUID:
    with Session(engine) as session:
        created = create_change_record(
            session,
            action=action,
            target=f"node:{node_id}",
            parameters=parameters or SERVICE_STOP,
            requester_id=people["requester"],
            finding_id=None,
            advisory_revision=None,
        )
        session.commit()
    return uuid.UUID(created["id"])


def _approve(signer, people, approver, change) -> uuid.UUID:
    issued = signer.request_approval_challenge(change, people["approver"])
    granted = signer.submit_approval(
        uuid.UUID(issued["challenge_id"]), change, approver.assertion(issued["challenge"])
    )
    return uuid.UUID(granted["grant_id"])


@pytest.fixture
def granted(engine, signer, people, approver, node):
    change = _change(engine, people, node[0])
    return _approve(signer, people, approver, change), change


def _node_headers(node_id, key, method, path, body=b""):
    timestamp = datetime.now(UTC).isoformat()
    nonce = secrets.token_hex(16)
    message = canonical_request(
        method=method, path=path, timestamp=timestamp, nonce=nonce, body=body
    )
    return {
        "Content-Type": "application/json",
        "X-Athena-Node": str(node_id),
        "X-Athena-Timestamp": timestamp,
        "X-Athena-Nonce": nonce,
        "X-Athena-Signature": base64.b64encode(key.sign(message)).decode(),
    }


def _poll(api, node_id, key) -> list[dict[str, Any]]:
    path = "/api/v1/nodes/tasks"
    response = api.get(path, headers=_node_headers(node_id, key, "GET", path))
    assert response.status_code == 200, response.text
    return response.json()["tasks"]


def _post(api, node_id, key, path, body: dict[str, Any]):
    raw_body = json.dumps(body).encode()
    return api.post(
        path, content=raw_body, headers=_node_headers(node_id, key, "POST", path, raw_body)
    )


def _result_body(envelope, node_id, helper) -> str:
    return json.dumps(
        {
            "task_id": envelope["task_id"],
            "node_id": str(node_id),
            "op": envelope["args"]["op"],
            "grant_id": envelope["args"]["grant_id"],
            "helper": helper,
        },
        sort_keys=True,
        separators=(",", ":"),
    )


def _answer(api, node_id, key, envelope, helper, *, signing_key=None):
    payload = _result_body(envelope, node_id, helper)
    signature = (signing_key or key).sign(payload.encode())
    return _post(
        api,
        node_id,
        key,
        "/api/v1/nodes/grant-results",
        {
            "task_id": envelope["task_id"],
            "payload": payload,
            "signature": base64.b64encode(signature).decode(),
        },
    )


HELPER_DOWN = None  # a current agent submits nothing
OLD_AGENT_HELPER_DOWN = {"status": "unavailable", "reason": "helper unreachable"}


class FakeNode:
    """Answers each delivery in turn. Each poll takes one second of the executor's wait."""

    def __init__(self, api, node, answers):
        self.elapsed = 0.0
        self.api = api
        self.node_id, self.key = node
        self.answers = list(answers)
        self.envelopes: list[dict[str, Any]] = []

    def monotonic(self) -> float:
        return self.elapsed

    def __call__(self, _seconds: float) -> None:
        self.elapsed += 1
        for envelope in _poll(self.api, self.node_id, self.key):
            if envelope["capability"] != "helper_grant":
                continue
            self.envelopes.append(envelope)
            helper = self.answers.pop(0)
            helper = helper(envelope) if callable(helper) else helper
            if helper is HELPER_DOWN:
                continue
            response = _answer(self.api, self.node_id, self.key, envelope, helper)
            assert response.status_code == 200, response.text


def _executor(role_engines, grant_key, fake_node, **registry) -> Executor:
    channel = NodeChannel(
        role_engines[EXECUTOR],
        timeout=timedelta(seconds=30),
        poll_interval=0,
        sleep=fake_node,
        monotonic=getattr(fake_node, "monotonic", time.monotonic),
    )
    return Executor(
        role_engines[EXECUTOR],
        GrantVerifier(grant_key.public_key),
        default_registry(**registry),
        contexts=context_factory(nodes=channel),
    )


def _states(engine, grant_id, change_id):
    with engine.connect() as connection:
        grant = connection.execute(
            text("SELECT state FROM approval_grant WHERE id = :id"), {"id": grant_id}
        ).scalar_one()
        record = connection.execute(
            text("SELECT state FROM change_record WHERE id = :id"), {"id": change_id}
        ).scalar_one()
    return grant, record


def _audit(engine, node_id) -> list[str]:
    with engine.connect() as connection:
        return list(
            connection.execute(
                text("SELECT action FROM audit_event WHERE subject = :s ORDER BY seq"),
                {"s": f"node:{node_id}"},
            ).scalars()
        )


def test_a_host_grant_reaches_the_node_verbatim_and_returns_signed(
    engine, role_engines, api, task_key, grant_key, granted, node
):
    grant_id, change = granted
    fake = FakeNode(api, node, [{"status": "verified", "grant_id": str(grant_id)}])

    outcome = _executor(role_engines, grant_key, fake).run_once()

    assert outcome.record_state == "verified", outcome
    assert _states(engine, grant_id, change) == ("consumed", "verified")
    [envelope] = fake.envelopes
    with engine.connect() as connection:
        stored = connection.execute(
            text("SELECT payload, signature FROM approval_grant WHERE id = :id"), {"id": grant_id}
        ).one()
    assert envelope["args"]["grant_payload"] == stored.payload
    assert envelope["args"]["grant_signature"] == stored.signature
    assert envelope["args"]["op"] == "apply"
    Ed25519PublicKey.from_public_bytes(grant_key.public_key).verify(
        base64.b64decode(stored.signature), envelope["args"]["grant_payload"].encode()
    )
    task_key.public_key().verify(
        base64.b64decode(envelope["signature"]), canonical_envelope(envelope)
    )
    assert _audit(engine, node[0]) == ["NODE_GRANT_DELIVERED", "NODE_GRANT_RESULT"]
    with Session(engine) as session:
        assert verify_chain(session)["intact"] is True
    assert _poll(api, *node) == []


def test_a_helper_rollback_is_reported_and_needs_no_second_trip(
    engine, role_engines, api, grant_key, granted, node
):
    grant_id, change = granted
    fake = FakeNode(api, node, [{"status": "rolled_back", "reason": "verify failed"}])

    outcome = _executor(role_engines, grant_key, fake).run_once()

    assert outcome.record_state == "rolled_back"
    assert [e["args"]["op"] for e in fake.envelopes] == ["apply"]


@pytest.mark.parametrize("down", [HELPER_DOWN, OLD_AGENT_HELPER_DOWN])
def test_an_unreachable_helper_is_followed_by_a_rollback_task(
    engine, role_engines, api, grant_key, granted, node, down
):
    grant_id, change = granted
    fake = FakeNode(api, node, [down, {"status": "nothing_applied"}])

    outcome = _executor(role_engines, grant_key, fake).run_once()

    assert outcome.record_state == "rolled_back"
    assert [e["args"]["op"] for e in fake.envelopes] == ["apply", "rollback"]


def test_core_cannot_forge_a_node_result(engine, role_engines, api, grant_key, granted, node):
    grant_id, change = granted
    impostor = Ed25519PrivateKey.generate()

    def forge(_seconds):
        with engine.begin() as connection:
            for row in connection.execute(
                text(
                    "SELECT id, op FROM node_grant_task WHERE grant_id = :g "
                    "AND completed_at IS NULL"
                ),
                {"g": grant_id},
            ).all():
                payload = json.dumps(
                    {
                        "task_id": str(row.id),
                        "node_id": str(node[0]),
                        "op": row.op,
                        "grant_id": str(grant_id),
                        "helper": {"status": "verified"},
                    }
                )
                connection.execute(
                    text(
                        "UPDATE node_grant_task SET dispatched_at = now(), completed_at = now(), "
                        "result_payload = :p, result_signature = :s WHERE id = :id"
                    ),
                    {
                        "p": payload,
                        "s": base64.b64encode(impostor.sign(payload.encode())).decode(),
                        "id": row.id,
                    },
                )

    outcome = _executor(role_engines, grant_key, forge).run_once()

    assert outcome.record_state == "needs_human"
    assert "rollback failed" in outcome.reason


def test_the_api_refuses_a_result_the_node_did_not_sign(
    engine, role_engines, api, grant_key, granted, node
):
    grant_id, _ = granted
    stranger = Ed25519PrivateKey.generate()
    seen = []

    def answer_badly(_seconds):
        for envelope in _poll(api, *node):
            seen.append(_answer(api, *node, envelope, {"status": "verified"}, signing_key=stranger))
            other = dict(envelope, task_id=str(uuid.uuid4()))
            seen.append(_answer(api, *node, other, {"status": "verified"}))
        raise TimeoutError("stop")

    outcome = _executor(role_engines, grant_key, answer_badly).run_once()

    assert outcome.record_state == "needs_human"
    assert [response.status_code for response in seen] == [422, 404, 422, 404]
    assert "NODE_GRANT_RESULT" not in _audit(engine, node[0])


def test_a_halt_withholds_apply_but_still_delivers_rollback(
    engine, role_engines, api, granted, node
):
    grant_id, _ = granted
    with engine.begin() as connection:
        payload, signature = connection.execute(
            text("SELECT payload, signature FROM approval_grant WHERE id = :id"), {"id": grant_id}
        ).one()
        for op in ("apply", "rollback"):
            connection.execute(
                text(
                    "INSERT INTO node_grant_task (id, grant_id, node_id, op, grant_payload, "
                    "grant_signature, nonce, expires_at) VALUES (:id, :g, :n, :op, :p, :s, "
                    ":nonce, now() + interval '5 minutes')"
                ),
                {
                    "id": uuid.uuid4(),
                    "g": grant_id,
                    "n": node[0],
                    "op": op,
                    "p": payload,
                    "s": signature,
                    "nonce": secrets.token_hex(16),
                },
            )
        connection.execute(text("UPDATE control_state SET halted = true, reason = 'drill'"))

    delivered = [e["args"]["op"] for e in _poll(api, *node) if e["capability"] == "helper_grant"]
    assert delivered == ["rollback"]
    assert _poll(api, *node) == []

    with engine.begin() as connection:
        connection.execute(text("UPDATE control_state SET halted = false, reason = NULL"))
    delivered = [e["args"]["op"] for e in _poll(api, *node) if e["capability"] == "helper_grant"]
    assert delivered == ["apply"]


def test_revocations_list_grants_for_this_node_that_were_never_handed_over(
    engine, api, signer, people, approver, node
):
    revoked = _approve(signer, people, approver, _change(engine, people, node[0]))
    signer.revoke_grant(revoked, people["approver"], "wrong host")
    rejected = _approve(signer, people, approver, _change(engine, people, node[0]))
    live = _approve(signer, people, approver, _change(engine, people, node[0]))
    with engine.begin() as connection:
        connection.execute(
            text("UPDATE approval_grant SET state = 'consumed' WHERE id = :id"), {"id": rejected}
        )

    path = "/api/v1/nodes/grant-revocations"
    response = api.get(path, headers=_node_headers(*node, "GET", path))

    assert response.status_code == 200
    listed = set(response.json()["revoked"])
    assert {str(revoked), str(rejected)} <= listed
    assert str(live) not in listed


@pytest.mark.parametrize(
    ("role", "statement"),
    [
        (
            API,
            "INSERT INTO node_grant_task (id, grant_id, node_id, op, grant_payload, "
            "grant_signature, nonce, expires_at) SELECT gen_random_uuid(), id, gen_random_uuid(), "
            "'apply', payload, signature, md5(random()::text), now() + interval '1 minute' "
            "FROM approval_grant LIMIT 1",
        ),
        (API, "UPDATE node_grant_task SET grant_payload = '{}'"),
        (API, "UPDATE node_grant_task SET op = 'rollback'"),
        (API, "DELETE FROM node_grant_task"),
        (EXECUTOR, "UPDATE node_grant_task SET result_payload = '{}'"),
        (EXECUTOR, "UPDATE node SET public_key = public_key"),
    ],
)
def test_only_the_executor_writes_grant_tasks_and_only_the_api_completes_them(
    role_engines, role, statement
):
    with role_engines[role].connect() as connection, pytest.raises(ProgrammingError):
        connection.execute(text(statement))


def test_a_delivered_grant_and_a_completed_result_are_immutable(engine, granted, node):
    grant_id, _ = granted
    task_id = uuid.uuid4()
    with engine.begin() as connection:
        payload, signature = connection.execute(
            text("SELECT payload, signature FROM approval_grant WHERE id = :id"), {"id": grant_id}
        ).one()
        connection.execute(
            text(
                "INSERT INTO node_grant_task (id, grant_id, node_id, op, grant_payload, "
                "grant_signature, nonce, expires_at) VALUES (:id, :g, :n, 'apply', :p, :s, "
                ":nonce, now() + interval '5 minutes')"
            ),
            {
                "id": task_id,
                "g": grant_id,
                "n": node[0],
                "p": payload,
                "s": signature,
                "nonce": secrets.token_hex(16),
            },
        )
    for statement in (
        "UPDATE node_grant_task SET grant_payload = '{}' WHERE id = :id",
        "UPDATE node_grant_task SET op = 'rollback' WHERE id = :id",
    ):
        with engine.begin() as connection, pytest.raises(DBAPIError, match="immutable"):
            connection.execute(text(statement), {"id": task_id})
    with engine.begin() as connection:
        connection.execute(
            text(
                "UPDATE node_grant_task SET completed_at = now(), result_payload = '{}', "
                "result_signature = 'x' WHERE id = :id"
            ),
            {"id": task_id},
        )
    with engine.begin() as connection, pytest.raises(DBAPIError, match="completed"):
        connection.execute(
            text("UPDATE node_grant_task SET result_payload = '[]' WHERE id = :id"),
            {"id": task_id},
        )


def test_the_node_task_key_cannot_sign_a_grant(task_key, grant_key):
    now = datetime.now(UTC)
    body = {
        "grant_id": str(uuid.uuid4()),
        "change_record_id": str(uuid.uuid4()),
        "action": "host.service_stop",
        "target": f"node:{uuid.uuid4()}",
        "parameters": SERVICE_STOP,
        "approver": f"user:{uuid.uuid4()}",
        "dry_run_hash": "a" * 64,
        "issued_at": now.isoformat(),
        "expires_at": (now + timedelta(minutes=5)).isoformat(),
        "nonce": secrets.token_hex(16),
        "key_id": grant_key.key_id,
    }
    message = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
    forged = task_key.sign(message)

    verifier = GrantVerifier(grant_key.public_key)
    assert verifier.verify(body, forged) is False
    assert verifier.verify(body, grant_key.sign_bytes(message)) is True
    assert GrantKey(task_key).key_id != grant_key.key_id


@pytest.mark.parametrize(
    ("action", "parameters"),
    [
        ("host.firewall_block", {"cidr": "203.0.113.7", "direction": "inbound"}),
        ("host.firewall_block", {"cidr": "2001:db8::1/48", "direction": "outbound"}),
        ("host.service_stop", {"unit": "nginx.service", "disable": False}),
        ("host.container_isolate", {"container": "web-1"}),
        (
            "host.package_pin",
            {"package": "openssl", "version": "3.0.2-0ubuntu1.10", "reinstall_previous": False},
        ),
    ],
)
def test_core_and_the_executor_plan_host_actions_identically(action, parameters):
    target = f"node:{uuid.uuid4()}"
    assert core_host_plan(action, target, parameters) == executor_host_plan(
        action, target, parameters
    )


@pytest.mark.parametrize(
    ("action", "parameters"),
    [
        ("host.firewall_block", {"cidr": "0.0.0.0/0", "direction": "inbound"}),
        ("host.firewall_block", {"cidr": "127.0.0.1", "direction": "inbound"}),
        ("host.firewall_block", {"cidr": "203.0.113.7", "direction": "sideways"}),
        ("host.firewall_block", {"cidr": "203.0.113.7", "direction": "inbound", "port": 22}),
        ("host.service_stop", {"unit": "--now sshd.service", "disable": False}),
        ("host.service_stop", {"unit": "nginx.service", "disable": "yes"}),
        ("host.container_isolate", {"container": "-v"}),
        ("host.package_pin", {"package": "openssl", "version": "1;reboot"}),
    ],
)
def test_both_planners_refuse_malformed_host_parameters(action, parameters):
    target = f"node:{uuid.uuid4()}"
    with pytest.raises(ValueError):
        core_host_plan(action, target, parameters)
    with pytest.raises(ValueError):
        executor_host_plan(action, target, parameters)


def test_isolation_is_capped_at_one_click_approval(session):
    with pytest.raises(ValueError, match="decision 6.3"):
        configure_autonomy(
            session,
            action_class="host.container_isolate",
            level=2,
            max_concurrent=None,
            requires_window=False,
            actor="user:test",
        )
    configured = configure_autonomy(
        session,
        action_class="host.container_isolate",
        level=1,
        max_concurrent=None,
        requires_window=False,
        actor="user:test",
    )
    assert configured.level == 1


def test_an_indicator_block_dispatches_through_the_helper_end_to_end(
    engine, role_engines, api, grant_key, signer, people, approver, node
):
    change = _change(
        engine,
        people,
        node[0],
        action="indicator.block",
        parameters={"indicator": "8.8.8.0/24", "direction": "both"},
    )
    grant_id = _approve(signer, people, approver, change)
    fake = FakeNode(api, node, [{"status": "verified", "grant_id": str(grant_id)}])

    outcome = _executor(role_engines, grant_key, fake, host=NodeHostActions()).run_once()

    assert outcome.record_state == "verified", outcome
    [envelope] = fake.envelopes
    assert envelope["args"]["op"] == "apply"
    assert json.loads(envelope["args"]["grant_payload"])["action"] == "indicator.block"


def test_a_failed_indicator_block_is_unblocked_through_the_helper(
    engine, role_engines, api, grant_key, signer, people, approver, node
):
    change = _change(
        engine,
        people,
        node[0],
        action="indicator.block",
        parameters={"indicator": "8.8.8.8", "direction": "inbound"},
    )
    _approve(signer, people, approver, change)
    fake = FakeNode(api, node, [{"status": "refused"}, {"status": "nothing_applied"}])

    outcome = _executor(role_engines, grant_key, fake, host=NodeHostActions()).run_once()

    assert outcome.record_state == "rolled_back"
    assert [e["args"]["op"] for e in fake.envelopes] == ["apply", "rollback"]


def test_the_helper_planners_are_byte_identical_copies():
    import pathlib

    from athena.approvals import helper_plans

    root = pathlib.Path(__file__).resolve().parents[2]
    executor = root / "executor" / "athena_executor" / "actions" / "helper_plans.py"
    assert pathlib.Path(helper_plans.__file__).read_bytes() == executor.read_bytes()


class StatefulHelper:
    """Keeps what the helper's journal would: whether each grant is on the host."""

    def __init__(self) -> None:
        self.on_host = False
        self.ops: list[str] = []

    def __call__(self, envelope) -> dict[str, Any]:
        op = envelope["args"]["op"]
        self.ops.append(op)
        if op == "apply":
            self.on_host = True
        elif op == "rollback":
            self.on_host = False
            return {"status": "rolled_back"}
        return {"status": "verified" if self.on_host else "drifted"}


def _approver_client(api, engine, people) -> TestClient:
    with engine.begin() as connection:
        email = connection.execute(
            text("UPDATE app_user SET password_hash = :h WHERE id = :id RETURNING email"),
            {"h": A.hash_password(PASSWORD), "id": people["approver"]},
        ).scalar_one()
    client = TestClient(api.app, base_url="https://testserver")
    body = {"email": email, "password": PASSWORD}
    for path in ("login", "step-up"):
        assert client.post(f"/api/v1/auth/{path}", json=body).status_code == 200
    return client


@pytest.fixture
def no_sessions_left(engine, people):
    yield
    with engine.begin() as connection:
        connection.execute(
            text("DELETE FROM app_session WHERE user_id = :id"), {"id": people["approver"]}
        )


def _health(engine, change) -> tuple[str, str]:
    with engine.connect() as connection:
        return tuple(
            connection.execute(
                text("SELECT state, health_state FROM change_record WHERE id = :id"),
                {"id": change},
            ).one()
        )


HOST_CHANGES = [
    ("host.service_stop", SERVICE_STOP),
    ("indicator.block", {"indicator": "8.8.8.8", "direction": "inbound"}),
]


@pytest.mark.usefixtures("no_sessions_left")
@pytest.mark.parametrize(("action", "parameters"), HOST_CHANGES)
def test_an_approver_rolls_back_a_verified_host_change(
    engine, role_engines, api, grant_key, signer, people, approver, node, action, parameters
):
    change = _change(engine, people, node[0], action=action, parameters=parameters)
    _approve(signer, people, approver, change)
    helper = StatefulHelper()
    fake = FakeNode(api, node, [helper] * 3)
    executor = _executor(role_engines, grant_key, fake, host=NodeHostActions())
    assert executor.run_once().record_state == "verified"
    assert executor.watch() == []
    assert _health(engine, change) == ("verified", "watching")
    assert helper.on_host is True

    response = _approver_client(api, engine, people).post(
        f"/api/v1/change-records/{change}/rollback", json={"reason": "wrong host"}
    )
    assert response.status_code == 202, response.text
    [outcome] = executor.watch()

    assert outcome.record_state == "rolled_back", outcome
    assert helper.ops == ["apply", "verify", "rollback"]
    assert helper.on_host is False
    assert _health(engine, change) == ("rolled_back", "cancelled")


@pytest.mark.usefixtures("no_sessions_left")
def test_a_rollback_requested_during_a_health_check_is_carried_out(
    engine, role_engines, api, grant_key, granted, people, node
):
    _, change = granted
    helper = StatefulHelper()
    client = _approver_client(api, engine, people)

    def request_then_verify(envelope):
        response = client.post(
            f"/api/v1/change-records/{change}/rollback", json={"reason": "wrong host"}
        )
        assert response.status_code == 202, response.text
        return helper(envelope)

    fake = FakeNode(api, node, [helper, request_then_verify, helper])
    executor = _executor(role_engines, grant_key, fake)
    executor.run_once()

    [outcome] = executor.watch()

    assert outcome.record_state == "rolled_back"
    assert helper.ops == ["apply", "verify", "rollback"]
    assert _health(engine, change) == ("rolled_back", "cancelled")


def test_a_host_that_drifts_inside_the_window_is_rolled_back(
    engine, role_engines, api, grant_key, granted, node
):
    _, change = granted
    helper = StatefulHelper()
    executor = _executor(role_engines, grant_key, FakeNode(api, node, [helper] * 3))
    executor.run_once()
    helper.on_host = False

    [outcome] = executor.watch()

    assert outcome.record_state == "rolled_back"
    assert _health(engine, change) == ("rolled_back", "failed")


@pytest.fixture
def no_lease(monkeypatch):
    from athena.api.routers import nodes

    monkeypatch.setattr(nodes, "GRANT_DELIVERY_LEASE", timedelta(0))


@pytest.mark.usefixtures("no_lease")
@pytest.mark.parametrize("down", [HELPER_DOWN, OLD_AGENT_HELPER_DOWN])
def test_a_brief_helper_outage_does_not_fail_a_rollback(
    engine, role_engines, api, grant_key, granted, node, down
):
    _, change = granted
    helper = StatefulHelper()

    def drifted(_envelope):
        return {"status": "drifted"}

    fake = FakeNode(api, node, [helper, drifted, down, down, helper])
    executor = _executor(role_engines, grant_key, fake)
    executor.run_once()
    assert helper.on_host is True

    [outcome] = executor.watch()

    assert outcome.record_state == "rolled_back", outcome
    assert helper.ops == ["apply", "rollback"]
    assert helper.on_host is False
    deliveries = [e["task_id"] for e in fake.envelopes if e["args"]["op"] == "rollback"]
    assert len(deliveries) == 3 and len(set(deliveries)) == 1
    assert _audit(engine, node[0]).count("NODE_GRANT_UNAVAILABLE") == (2 if down else 0)


@pytest.mark.usefixtures("no_lease")
@pytest.mark.parametrize("down", [HELPER_DOWN, OLD_AGENT_HELPER_DOWN])
def test_a_helper_still_down_when_the_wait_ends_leaves_the_rollback_to_a_person(
    engine, role_engines, api, grant_key, granted, node, down
):
    _, change = granted
    helper = StatefulHelper()
    fake = FakeNode(api, node, [helper, {"status": "drifted"}, *[down] * 100])
    executor = _executor(role_engines, grant_key, fake)
    executor.run_once()
    before = fake.elapsed

    [outcome] = executor.watch()

    assert outcome.record_state == "needs_human"
    assert "rollback failed: NodeUnavailable" in outcome.reason
    assert 30 <= fake.elapsed - before <= 33
    assert len(fake.envelopes) > 10
    with engine.connect() as connection:
        completed = connection.execute(
            text("SELECT completed_at FROM node_grant_task WHERE id = :id"),
            {"id": fake.envelopes[-1]["task_id"]},
        ).scalar_one()
    assert completed is None


def test_a_node_that_never_answers_leaves_the_change_to_a_person(
    engine, role_engines, api, grant_key, granted, node, monkeypatch
):
    from athena_executor import service

    _, change = granted
    helper = StatefulHelper()
    silent = {"status": "unavailable"}
    executor = _executor(
        role_engines,
        grant_key,
        FakeNode(api, node, [helper, silent, silent]),
        host_health_window=timedelta(milliseconds=1),
    )
    executor.run_once()

    assert executor.watch() == []
    assert _health(engine, change) == ("verified", "watching")
    monkeypatch.setattr(service, "HEALTH_ANSWER_GRACE", timedelta(0))
    executor._health_checked.clear()
    [outcome] = executor.watch()

    assert outcome.record_state == "needs_human"
    assert "no health check got an answer" in outcome.reason
    assert helper.ops == ["apply"]
    assert helper.on_host is True
    assert _health(engine, change) == ("needs_human", "failed")


def _insert_task(engine, node_id, grant_id, op) -> uuid.UUID:
    task_id = uuid.uuid4()
    with engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO node_grant_task (id, grant_id, node_id, op, grant_payload, "
                "grant_signature, nonce, expires_at) SELECT :id, id, :n, :op, payload, "
                "signature, :nonce, now() + interval '15 minutes' FROM approval_grant "
                "WHERE id = :g"
            ),
            {
                "id": task_id,
                "g": grant_id,
                "n": node_id,
                "op": op,
                "nonce": secrets.token_hex(16),
            },
        )
    return task_id


def _age_delivery(engine, task_id, seconds) -> None:
    with engine.begin() as connection:
        connection.execute(
            text(
                "UPDATE node_grant_task SET dispatched_at = now() - make_interval(secs => :s) "
                "WHERE id = :id"
            ),
            {"s": seconds, "id": task_id},
        )


def test_a_dropped_poll_response_does_not_lose_the_rollback(engine, api, task_key, granted, node):
    grant_id, _ = granted
    task_id = _insert_task(engine, node[0], grant_id, "rollback")
    [lost] = _poll(api, *node)

    assert _poll(api, *node) == []
    _age_delivery(engine, task_id, 30)
    assert _poll(api, *node) == []
    _age_delivery(engine, task_id, 61)
    [again] = _poll(api, *node)

    assert again["task_id"] == lost["task_id"] == str(task_id)
    assert again["args"] == lost["args"]
    assert datetime.fromisoformat(again["issued_at"]) > datetime.fromisoformat(lost["issued_at"])
    task_key.public_key().verify(base64.b64decode(again["signature"]), canonical_envelope(again))
    assert _poll(api, *node) == []

    assert _answer(api, *node, again, {"status": "rolled_back"}).status_code == 200
    assert _answer(api, *node, lost, {"status": "rolled_back"}).status_code in (200, 404, 409)
    assert _poll(api, *node) == []
    with engine.connect() as connection:
        redelivered = connection.execute(
            text(
                "SELECT detail->>'redelivery' FROM audit_event WHERE subject = :s "
                "AND action = 'NODE_GRANT_DELIVERED' ORDER BY seq"
            ),
            {"s": f"node:{node[0]}"},
        ).scalars()
        assert list(redelivered) == ["false", "true"]
