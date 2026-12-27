from __future__ import annotations

import base64
import json
import uuid
from datetime import timedelta

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy import text
from sqlalchemy.orm import sessionmaker

from athena.api import auth as A
from athena.db.roles import API, EXECUTOR, SIGNER
from athena_signer.keys import GrantKey, MandateKey
from athena_signer.service import SignerService
from athena_signer.webauthn import EDDSA, ES256
from tests.signer_support import (
    API_SECRET,
    RELYING_PARTY,
    WORKER_SECRET,
    FakeAuthenticator,
    caller_authenticator,
    drop_finding,
    make_change_record,
    make_finding,
    wipe_signer_state,
)

PASSWORD = "correct-horse-battery"  # noqa: S105


@pytest.fixture
def grant_key():
    return GrantKey(Ed25519PrivateKey.generate())


@pytest.fixture
def mandate_key():
    return MandateKey(Ed25519PrivateKey.generate())


@pytest.fixture
def signer_service(role_engines, grant_key, mandate_key):
    return SignerService(
        key=grant_key,
        mandate_key=mandate_key,
        relying_party=RELYING_PARTY,
        session_factory=sessionmaker(bind=role_engines[SIGNER], expire_on_commit=False),
        challenge_ttl=timedelta(minutes=2),
        grant_ttl=timedelta(minutes=5),
    )


@pytest.fixture
def signer_http(signer_service):
    from fastapi.testclient import TestClient

    from athena_signer.app import create_app as create_signer_app

    return TestClient(
        create_signer_app(signer_service, caller_authenticator()), base_url="http://signer"
    )


@pytest.fixture
def api(role_engines, monkeypatch, signer_http):
    import athena.db.base as base
    from athena.api.app import create_app
    from athena.api.routers.approvals import signer_client
    from athena.signing.client import SignerClient

    api_engine = role_engines[API]
    monkeypatch.setattr(base, "_engine", api_engine)
    monkeypatch.setattr(
        base, "_factory", sessionmaker(bind=api_engine, expire_on_commit=False, future=True)
    )
    app = create_app()
    app.dependency_overrides[signer_client] = lambda: SignerClient(
        signer_http, caller="api", secret=API_SECRET
    )
    return app


@pytest.fixture
def users(engine):
    made: dict[str, tuple[uuid.UUID, str]] = {}
    with engine.begin() as connection:
        wipe_signer_state(connection)
        for role in ("operator", "approver", "admin", "viewer"):
            user_id = uuid.uuid4()
            email = f"{role}-{user_id.hex[:10]}@example.test"
            connection.execute(
                text(
                    "INSERT INTO app_user (id, email, password_hash, role) "
                    "VALUES (:id, :email, :hash, :role)"
                ),
                {"id": user_id, "email": email, "hash": A.hash_password(PASSWORD), "role": role},
            )
            made[role] = (user_id, email)
    yield made
    with engine.begin() as connection:
        wipe_signer_state(connection)
        ids = [user_id for user_id, _ in made.values()]
        connection.execute(text("DELETE FROM app_session WHERE user_id = ANY(:ids)"), {"ids": ids})
        connection.execute(text("DELETE FROM app_user WHERE id = ANY(:ids)"), {"ids": ids})
        connection.execute(text("UPDATE control_state SET halted = false, reason = NULL"))


def _client(api, users, role, *, step_up=True):
    from fastapi.testclient import TestClient

    client = TestClient(api, base_url="https://testserver")
    body = {"email": users[role][1], "password": PASSWORD}
    assert client.post("/api/v1/auth/login", json=body).status_code == 200
    if step_up:
        assert client.post("/api/v1/auth/step-up", json=body).status_code == 200
    return client


@pytest.fixture
def authenticators(signer_service, users):
    admin = FakeAuthenticator(EDDSA)
    signer_service.enroll_first_admin(users["admin"][0], admin.registration())
    approver = FakeAuthenticator(ES256)
    issued = signer_service.request_enrolment_challenge(
        admin_id=users["admin"][0],
        user_id=users["approver"][0],
        role="approver",
        registration=approver.registration(),
    )
    signer_service.submit_enrolment(
        uuid.UUID(issued["challenge_id"]), admin.assertion(issued["challenge"])
    )
    return {"admin": admin, "approver": approver}


def _audited(engine, action, subject):
    with engine.connect() as connection:
        return connection.execute(
            text("SELECT count(*) FROM audit_event WHERE action = :a AND subject = :s"),
            {"a": action, "s": subject},
        ).scalar_one()


def test_a_change_is_requested_approved_and_granted_end_to_end(
    engine, api, users, authenticators, grant_key
):
    from athena_executor.actions.base import ActionRequest
    from athena_executor.grants import GrantVerifier
    from athena_executor.registry import default_registry
    from athena_executor.runner import Runner, RunStatus

    operator = _client(api, users, "operator")
    created = operator.post(
        "/api/v1/change-records", json={"action": "noop", "target": "asset:fixture"}
    )
    assert created.status_code == 201, created.text
    record = created.json()
    assert record["state"] == "proposed"
    assert record["requester_id"] == str(users["operator"][0])
    planned = Runner(default_registry()).dry_run("noop", ActionRequest(target="asset:fixture"))
    assert record["dry_run_digest"] == planned.digest
    assert record["dry_run_output"] == planned.plan
    assert _audited(engine, "CHANGE_RECORD_CREATED", f"change_record:{record['id']}") == 1

    approver = _client(api, users, "approver")
    issued = approver.post(f"/api/v1/change-records/{record['id']}/approval-challenge")
    assert issued.status_code == 200, issued.text
    challenge = issued.json()
    assert challenge["allow_credentials"] == [authenticators["approver"].credential_id]

    granted = approver.post(
        f"/api/v1/change-records/{record['id']}/approvals",
        json={
            "challenge_id": challenge["challenge_id"],
            "credential": authenticators["approver"].assertion(challenge["challenge"]),
        },
    )
    assert granted.status_code == 200, granted.text
    grant_id = granted.json()["grant_id"]

    with engine.connect() as connection:
        row = connection.execute(
            text("SELECT payload, signature FROM approval_grant WHERE id = :id"),
            {"id": uuid.UUID(grant_id)},
        ).one()
    verified = GrantVerifier(grant_key.public_key).admit(
        json.loads(row.payload), base64.b64decode(row.signature)
    )
    assert Runner(default_registry()).run(verified).status is RunStatus.VERIFIED
    assert operator.get(f"/api/v1/change-records/{record['id']}").json()["state"] == "approved"
    assert _audited(engine, "APPROVAL_SUBMITTED", f"change_record:{record['id']}") == 1


def test_the_executor_runs_an_approved_noop_end_to_end_and_the_chain_verifies(
    engine, role_engines, api, users, authenticators, grant_key
):
    from athena_executor.grants import GrantVerifier
    from athena_executor.registry import default_registry
    from athena_executor.service import Executor

    operator = _client(api, users, "operator")
    record = operator.post(
        "/api/v1/change-records", json={"action": "noop", "target": "asset:fixture"}
    ).json()
    approver = _client(api, users, "approver")
    challenge = approver.post(f"/api/v1/change-records/{record['id']}/approval-challenge").json()
    granted = approver.post(
        f"/api/v1/change-records/{record['id']}/approvals",
        json={
            "challenge_id": challenge["challenge_id"],
            "credential": authenticators["approver"].assertion(challenge["challenge"]),
        },
    )
    assert granted.status_code == 200, granted.text

    executor = Executor(
        role_engines[EXECUTOR], GrantVerifier(grant_key.public_key), default_registry()
    )
    assert executor.recover() == []
    outcome = executor.run_once()

    assert str(outcome.grant_id) == granted.json()["grant_id"]
    assert outcome.record_state == "verified"
    assert operator.get(f"/api/v1/change-records/{record['id']}").json()["state"] == "verified"
    subject = f"change_record:{record['id']}"
    for action in ("CHANGE_RECORD_CREATED", "APPROVAL_SUBMITTED"):
        assert _audited(engine, action, subject) == 1
    for action in ("GRANT_CLAIMED", "CHANGE_APPLIED"):
        assert _audited(engine, action, subject) == 1
    verified = operator.get("/api/v1/audit/verify")
    assert verified.status_code == 200
    assert verified.json()["intact"] is True


def test_only_operators_with_step_up_create_change_records(api, users):
    body = {"action": "noop", "target": "asset:fixture"}
    viewer = _client(api, users, "viewer")
    assert viewer.post("/api/v1/change-records", json=body).status_code == 403
    stale = _client(api, users, "operator", step_up=False)
    assert stale.post("/api/v1/change-records", json=body).status_code == 403


def test_an_action_without_a_deterministic_dry_run_is_refused(api, users):
    operator = _client(api, users, "operator")
    refused = operator.post(
        "/api/v1/change-records", json={"action": "firewall.block", "target": "asset:fixture"}
    )
    assert refused.status_code == 422
    noisy = operator.post(
        "/api/v1/change-records",
        json={"action": "noop", "target": "asset:fixture", "parameters": {"x": 1}},
    )
    assert noisy.status_code == 422


def test_operators_cannot_approve_and_requesters_cannot_approve_themselves(
    engine, api, users, authenticators
):
    admin = _client(api, users, "admin")
    record = admin.post(
        "/api/v1/change-records", json={"action": "noop", "target": "asset:fixture"}
    ).json()
    operator = _client(api, users, "operator")
    assert (
        operator.post(f"/api/v1/change-records/{record['id']}/approval-challenge").status_code
        == 403
    )
    own = admin.post(f"/api/v1/change-records/{record['id']}/approval-challenge")
    assert own.status_code == 403
    assert "own change" in own.json()["detail"]
    assert _audited(engine, "APPROVAL_CHALLENGE_DENIED", f"change_record:{record['id']}") == 1


def test_an_unreachable_signer_is_a_bad_gateway(engine, api, users):
    from athena.api.routers.approvals import signer_client
    from athena.signing.client import SignerClient

    def down(request):
        raise httpx.ConnectError("refused", request=request)

    api.dependency_overrides[signer_client] = lambda: SignerClient(
        httpx.Client(base_url="http://signer", transport=httpx.MockTransport(down)),
        caller="api",
        secret=API_SECRET,
    )
    with engine.begin() as connection:
        record_id = make_change_record(connection, users["operator"][0])
    approver = _client(api, users, "approver")
    answer = approver.post(f"/api/v1/change-records/{record_id}/approval-challenge")
    assert answer.status_code == 502
    assert _audited(engine, "APPROVAL_CHALLENGE_DENIED", f"change_record:{record_id}") == 1


def test_an_admin_enrols_an_approver_with_an_admin_proof(engine, api, users, authenticators):
    newcomer = FakeAuthenticator(ES256)
    admin = _client(api, users, "admin")
    issued = admin.post(
        "/api/v1/signer/enrolments/challenge",
        json={
            "user_id": str(users["operator"][0]),
            "role": "approver",
            "registration": newcomer.registration(),
        },
    )
    assert issued.status_code == 200, issued.text
    challenge = issued.json()
    forged = admin.post(
        "/api/v1/signer/enrolments",
        json={
            "challenge_id": challenge["challenge_id"],
            "credential": FakeAuthenticator(EDDSA).assertion(challenge["challenge"]),
        },
    )
    assert forged.status_code == 403
    enrolled = admin.post(
        "/api/v1/signer/enrolments",
        json={
            "challenge_id": challenge["challenge_id"],
            "credential": authenticators["admin"].assertion(challenge["challenge"]),
        },
    )
    assert enrolled.status_code == 200, enrolled.text
    assert enrolled.json()["user_id"] == str(users["operator"][0])
    operator = _client(api, users, "approver")
    assert (
        operator.post(
            "/api/v1/signer/enrolments/challenge",
            json={
                "user_id": str(users["viewer"][0]),
                "role": "approver",
                "registration": FakeAuthenticator().registration(),
            },
        ).status_code
        == 403
    )


def _mandate_body(engine, key_id, finding_id, asset_id, component_id, **changes):
    from datetime import UTC, datetime

    with engine.connect() as connection:
        vulnerability_id = connection.execute(
            text("SELECT vulnerability_id FROM finding WHERE id = :id"), {"id": finding_id}
        ).scalar_one()
    now = datetime.now(UTC)
    body = {
        "mandate_id": str(uuid.uuid4()),
        "finding_id": str(finding_id),
        "asset_ids": [str(asset_id)],
        "component_ids": [str(component_id)],
        "vulnerability_ids": [vulnerability_id],
        "allowed_tools": ["get_advisory", "get_asset"],
        "evidence_ids": [],
        "max_calls": 4,
        "max_calls_per_tool": 2,
        "max_evidence_requests": 0,
        "issued_at": now.isoformat(),
        "expires_at": (now + timedelta(minutes=10)).isoformat(),
        "parent_mandate_id": None,
        "key_id": key_id,
    }
    body.update(changes)
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode(), body


def test_the_mandate_signer_signs_through_the_signer_and_verifies(
    engine, users, signer_http, mandate_key, grant_key
):
    made = make_finding(engine)
    try:
        _sign_mandates(engine, signer_http, mandate_key, grant_key, *made)
    finally:
        drop_finding(engine, made)


def _sign_mandates(engine, signer_http, mandate_key, grant_key, finding_id, asset_id, component_id):
    from athena.signing.client import MandateSigner, SignerClient, SignerError

    def fresh():
        return _mandate_body(engine, mandate_key.key_id, finding_id, asset_id, component_id)[0]

    body, parsed = _mandate_body(engine, mandate_key.key_id, finding_id, asset_id, component_id)
    worker = SignerClient(signer_http, caller="worker", secret=WORKER_SECRET)
    signer = MandateSigner(worker, public_key=mandate_key.public_key)
    signature, key_id = signer.sign(body)
    assert key_id == mandate_key.key_id
    assert key_id != grant_key.key_id
    mandate_key._private_key.public_key().verify(signature, body)
    with engine.connect() as connection:
        detail = connection.execute(
            text(
                "SELECT detail FROM audit_event WHERE action = 'MANDATE_SIGNED' "
                "ORDER BY seq DESC LIMIT 1"
            )
        ).scalar_one()
    assert detail["mandate_id"] == parsed["mandate_id"]
    assert detail["key_id"] == key_id
    assert detail["caller"] == "worker"

    with pytest.raises(SignerError) as caught:
        signer.sign(b'{"b":1, "a":2}')
    assert caught.value.status == 400

    untrusting = MandateSigner(
        worker, public_key=Ed25519PrivateKey.generate().public_key().public_bytes_raw()
    )
    with pytest.raises(SignerError, match="does not trust"):
        untrusting.sign(fresh())

    api_caller = MandateSigner(
        SignerClient(signer_http, caller="api", secret=API_SECRET),
        public_key=mandate_key.public_key,
    )
    with pytest.raises(SignerError) as forbidden:
        api_caller.sign(fresh())
    assert forbidden.value.status == 403

    with engine.begin() as connection:
        connection.execute(text("UPDATE control_state SET halted = true, reason = 'drill'"))
    with pytest.raises(SignerError) as halted:
        signer.sign(fresh())
    assert halted.value.status == 423
    with engine.connect() as connection:
        refused = connection.execute(
            text("SELECT count(*) FROM audit_event WHERE action = 'MANDATE_REFUSED'")
        ).scalar_one()
    assert refused >= 1


def test_the_signer_needs_a_distinct_mandate_key(grant_key, role_engines):
    from athena_signer.keys import SigningKeyError

    same = MandateKey(grant_key._private_key)
    with pytest.raises(SigningKeyError):
        SignerService(
            key=grant_key,
            mandate_key=same,
            relying_party=RELYING_PARTY,
            session_factory=sessionmaker(bind=role_engines[SIGNER]),
        )


def test_an_approver_with_step_up_revokes_a_grant_through_the_signer(
    engine, api, users, authenticators
):
    operator = _client(api, users, "operator")
    record = operator.post(
        "/api/v1/change-records", json={"action": "noop", "target": "asset:fixture"}
    ).json()
    approver = _client(api, users, "approver")
    challenge = approver.post(f"/api/v1/change-records/{record['id']}/approval-challenge").json()
    grant_id = approver.post(
        f"/api/v1/change-records/{record['id']}/approvals",
        json={
            "challenge_id": challenge["challenge_id"],
            "credential": authenticators["approver"].assertion(challenge["challenge"]),
        },
    ).json()["grant_id"]
    path = f"/api/v1/grants/{grant_id}/revoke"

    assert _client(api, users, "viewer").post(path, json={"reason": "x"}).status_code == 403
    assert operator.post(path, json={"reason": "x"}).status_code == 403
    stale = _client(api, users, "approver", step_up=False)
    assert stale.post(path, json={"reason": "x"}).status_code == 403

    revoked = approver.post(path, json={"reason": "target retired"})
    assert revoked.status_code == 200, revoked.text
    assert revoked.json()["state"] == "revoked"
    with engine.connect() as connection:
        state = connection.execute(
            text("SELECT state FROM approval_grant WHERE id = :id"), {"id": uuid.UUID(grant_id)}
        ).scalar_one()
    assert state == "revoked"
    assert _audited(engine, "GRANT_REVOCATION_REQUESTED", f"approval_grant:{grant_id}") == 1
    assert _audited(engine, "GRANT_REVOKED", f"change_record:{record['id']}") == 1

    again = approver.post(path, json={"reason": "twice"})
    assert again.status_code == 409
    assert _audited(engine, "GRANT_REVOCATION_DENIED", f"approval_grant:{grant_id}") == 1
