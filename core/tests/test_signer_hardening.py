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

from athena.db.roles import SIGNER
from athena.scanners.runner_auth import sign_request
from athena.signing.client import SignerClient, SignerError
from athena.signing.wire import CALLER_HEADER, RESPONSE_SIGNATURE_HEADER
from athena_signer.auth import CallerAuthenticator
from athena_signer.keys import GrantKey, MandateKey
from athena_signer.mandates import MandatePolicy
from athena_signer.service import SignerRefusal, SignerService
from athena_signer.webauthn import EDDSA, ES256
from tests.signer_support import (
    API_SECRET,
    RELYING_PARTY,
    WORKER_SECRET,
    FakeAuthenticator,
    MovableClock,
    caller_authenticator,
    drop_finding,
    make_change_record,
    make_finding,
    make_user,
    wipe_signer_state,
)

POLICY = MandatePolicy(
    allowed_tools=frozenset({"get_asset", "get_advisory", "get_component"}),
    evidence_ids=frozenset({"osquery.listening_ports", "osquery.processes"}),
    max_calls=8,
    max_calls_per_tool=3,
    max_ttl=timedelta(hours=1),
)


@pytest.fixture
def clock():
    return MovableClock()


@pytest.fixture
def mandate_key():
    return MandateKey(Ed25519PrivateKey.generate())


@pytest.fixture
def service(engine, role_engines, clock, mandate_key):
    with engine.begin() as connection:
        wipe_signer_state(connection)
    yield SignerService(
        key=GrantKey(Ed25519PrivateKey.generate()),
        mandate_key=mandate_key,
        mandate_policy=POLICY,
        relying_party=RELYING_PARTY,
        session_factory=sessionmaker(bind=role_engines[SIGNER], expire_on_commit=False),
        clock=clock,
    )
    with engine.begin() as connection:
        wipe_signer_state(connection)
        connection.execute(text("UPDATE control_state SET halted = false, reason = NULL"))


@pytest.fixture
def http(service):
    from fastapi.testclient import TestClient

    from athena_signer.app import create_app

    return TestClient(create_app(service, caller_authenticator()), base_url="http://signer")


@pytest.fixture
def findings(engine):
    made = []

    def make():
        finding_id, asset_id, component_id = make_finding(engine)
        with engine.connect() as connection:
            vulnerability_id = connection.execute(
                text("SELECT vulnerability_id FROM finding WHERE id = :id"), {"id": finding_id}
            ).scalar_one()
        made.append((finding_id, asset_id, component_id, vulnerability_id))
        return made[-1]

    yield make
    for each in made:
        drop_finding(engine, each[:3])


@pytest.fixture
def finding(findings):
    return findings()


def _mandate(key, finding, clock, **changes) -> dict:
    finding_id, asset_id, component_id, vulnerability_id = finding
    body = {
        "mandate_id": str(uuid.uuid4()),
        "finding_id": str(finding_id),
        "asset_ids": [str(asset_id)],
        "component_ids": [str(component_id)],
        "vulnerability_ids": [vulnerability_id],
        "allowed_tools": ["get_advisory", "get_asset"],
        "evidence_ids": ["osquery.listening_ports"],
        "max_calls": 6,
        "max_calls_per_tool": 2,
        "max_evidence_requests": 1,
        "issued_at": clock().isoformat(),
        "expires_at": (clock() + timedelta(minutes=30)).isoformat(),
        "parent_mandate_id": None,
        "key_id": key.key_id,
    }
    body.update(changes)
    return body


def _raw(body: dict) -> bytes:
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode()


def _last_audit(engine, action: str) -> dict | None:
    with engine.connect() as connection:
        return connection.execute(
            text(
                "SELECT actor, subject, detail FROM audit_event WHERE action = :a "
                "ORDER BY seq DESC LIMIT 1"
            ),
            {"a": action},
        ).first()


def _signed_post(http, caller: str, secret: bytes, path: str, body: dict, **header_changes):
    raw = _raw(body)
    headers = sign_request(secret, "POST", path, raw)
    headers[CALLER_HEADER] = caller
    headers["Content-Type"] = "application/json"
    headers.update(header_changes)
    return http.post(path, content=raw, headers=headers), headers


def _rejections(engine) -> int:
    with engine.connect() as connection:
        return connection.execute(
            text("SELECT count(*) FROM audit_event WHERE action = 'SIGNER_CALL_REJECTED'")
        ).scalar_one()


def test_an_unsigned_call_is_refused_without_growing_the_audit_chain(engine, http):
    before = _rejections(engine)
    answer = http.post("/v1/mandates/sign", json={"body": "e30="})
    assert answer.status_code == 401
    assert answer.json()["detail"] == "the request names no caller"
    assert RESPONSE_SIGNATURE_HEADER not in answer.headers
    assert _rejections(engine) == before


def test_an_unknown_caller_or_a_wrong_secret_is_refused(http):
    body = {"body": "e30="}
    unknown, _ = _signed_post(http, "scheduler", WORKER_SECRET, "/v1/mandates/sign", body)
    assert unknown.status_code == 401
    forged, _ = _signed_post(http, "worker", API_SECRET, "/v1/mandates/sign", body)
    assert forged.status_code == 401
    assert "does not match" in forged.json()["detail"]


def test_a_replayed_or_stale_call_is_refused(http, service, finding, clock, mandate_key):
    path = "/v1/mandates/sign"
    body = {"body": base64.b64encode(_raw(_mandate(mandate_key, finding, clock))).decode()}
    first, headers = _signed_post(http, "worker", WORKER_SECRET, path, body)
    assert first.status_code == 200, first.text
    replay = http.post(path, content=_raw(body), headers=headers)
    assert replay.status_code == 401
    assert "nonce" in replay.json()["detail"]

    raw = _raw(body)
    stale = sign_request(WORKER_SECRET, "POST", path, raw, now=lambda: 1_000_000)
    stale[CALLER_HEADER] = "worker"
    old = http.post(path, content=raw, headers=stale)
    assert old.status_code == 401
    assert "window" in old.json()["detail"]


def test_a_tampered_body_does_not_verify(http, finding, clock, mandate_key):
    path = "/v1/mandates/sign"
    body = {"body": base64.b64encode(_raw(_mandate(mandate_key, finding, clock))).decode()}
    headers = sign_request(WORKER_SECRET, "POST", path, _raw(body))
    headers[CALLER_HEADER] = "worker"
    other = {"body": base64.b64encode(_raw(_mandate(mandate_key, finding, clock))).decode()}
    assert http.post(path, content=_raw(other), headers=headers).status_code == 401


@pytest.mark.parametrize(
    ("caller", "secret", "path"),
    [
        ("worker", WORKER_SECRET, "/v1/approvals/challenge"),
        ("worker", WORKER_SECRET, "/v1/enrolments"),
        ("worker", WORKER_SECRET, "/v1/grants/revoke"),
        ("api", API_SECRET, "/v1/mandates/sign"),
    ],
)
def test_each_caller_reaches_only_its_own_endpoints(engine, http, caller, secret, path):
    answer, headers = _signed_post(http, caller, secret, path, {"x": 1})
    assert answer.status_code == 403
    from athena.scanners.runner_auth import verify_response

    verify_response(
        secret,
        headers["X-Athena-Nonce"],
        403,
        answer.content,
        answer.headers[RESPONSE_SIGNATURE_HEADER],
    )
    audited = _last_audit(engine, "SIGNER_CALL_REJECTED")
    assert audited.actor == f"service:{caller}"


def test_health_needs_no_credential(http):
    assert http.get("/healthz").status_code == 200


def test_the_client_refuses_an_unsigned_or_forged_answer():
    def unsigned(request):
        return httpx.Response(200, json={"challenge_id": "x"})

    def forged(request):
        return httpx.Response(
            200, json={"challenge_id": "x"}, headers={RESPONSE_SIGNATURE_HEADER: "0" * 64}
        )

    for handler in (unsigned, forged):
        client = SignerClient(
            httpx.Client(base_url="http://signer", transport=httpx.MockTransport(handler)),
            caller="api",
            secret=API_SECRET,
        )
        with pytest.raises(SignerError, match="not authentic") as caught:
            client.request_approval_challenge(uuid.uuid4(), uuid.uuid4())
        assert caught.value.status == 502


def test_the_client_needs_a_credential():
    client = SignerClient(
        httpx.Client(base_url="http://signer", transport=httpx.MockTransport(lambda r: None)),
        caller="",
        secret=b"",
    )
    with pytest.raises(SignerError) as caught:
        client.sign_mandate(b"{}")
    assert caught.value.status == 503


def test_callers_need_distinct_secrets_and_known_routes():
    with pytest.raises(ValueError, match="own secret"):
        CallerAuthenticator({"api": API_SECRET, "worker": API_SECRET})
    with pytest.raises(ValueError, match="no signer routes"):
        CallerAuthenticator({"scheduler": API_SECRET})
    with pytest.raises(ValueError, match="at least one"):
        CallerAuthenticator({})


def test_settings_load_caller_secrets_from_files(tmp_path):
    from athena_signer.config import SignerSettings

    api = tmp_path / "api"
    api.write_bytes(API_SECRET)
    worker = tmp_path / "worker"
    worker.write_bytes(b"short")
    settings = SignerSettings(api_secret_file=str(api), worker_secret_file=str(tmp_path / "none"))
    assert settings.caller_authenticator().callers == {"api"}
    with pytest.raises(ValueError, match="at least"):
        SignerSettings(
            api_secret_file=str(api), worker_secret_file=str(worker)
        ).caller_authenticator()
    with pytest.raises(ValueError, match="trust no one"):
        SignerSettings(api_secret_file=None, worker_secret_file=None).caller_authenticator()


def test_the_default_policy_names_exactly_the_registry_tools():
    from athena.investigation.tools import TOOLS
    from athena_signer.config import SignerSettings
    from athena_signer.service import DEFAULT_MANDATE_POLICY

    assert DEFAULT_MANDATE_POLICY.allowed_tools == set(TOOLS)
    assert SignerSettings().mandate_policy.allowed_tools == set(TOOLS)


def test_the_default_policy_allows_exactly_the_evidence_allowlist_and_budgets():
    from athena.investigation.evidence import MAX_EVIDENCE_REQUESTS
    from athena.investigation.loop import MAX_CALLS_PER_TOOL, MAX_TOOL_CALLS
    from athena.nodes.evidence_queries import EVIDENCE_QUERIES
    from athena_signer.config import SignerSettings
    from athena_signer.service import DEFAULT_MANDATE_POLICY

    for policy in (DEFAULT_MANDATE_POLICY, SignerSettings().mandate_policy):
        assert policy.evidence_ids == set(EVIDENCE_QUERIES)
        assert (policy.max_calls, policy.max_calls_per_tool, policy.max_evidence_requests) == (
            MAX_TOOL_CALLS,
            MAX_CALLS_PER_TOOL,
            MAX_EVIDENCE_REQUESTS,
        )


def test_a_policy_override_may_only_narrow_the_registry_and_allowlist():
    from athena_signer.config import SignerSettings

    narrowed = SignerSettings(mandate_tools="get_asset", mandate_evidence_ids="").mandate_policy
    assert narrowed.allowed_tools == {"get_asset"}
    assert narrowed.evidence_ids == frozenset()
    with pytest.raises(ValueError, match="outside the registry"):
        _ = SignerSettings(mandate_tools="get_asset,run_shell").mandate_policy
    with pytest.raises(ValueError, match="outside the allowlist"):
        _ = SignerSettings(mandate_evidence_ids="shadow_file").mandate_policy


def test_a_mandate_within_scope_and_policy_is_signed_and_recorded(
    engine, service, finding, clock, mandate_key
):
    body = _mandate(mandate_key, finding, clock)
    signed = service.sign_mandate(_raw(body), caller="worker")
    mandate_key._private_key.public_key().verify(base64.b64decode(signed["signature"]), _raw(body))
    with engine.connect() as connection:
        row = connection.execute(
            text("SELECT finding_id, caller, body FROM signed_mandate WHERE id = :id"),
            {"id": uuid.UUID(body["mandate_id"])},
        ).one()
    assert row.finding_id == finding[0]
    assert row.caller == "worker"
    assert row.body == _raw(body).decode()
    audited = _last_audit(engine, "MANDATE_SIGNED")
    assert audited.subject == f"finding:{finding[0]}"
    assert audited.detail["allowed_tools"] == ["get_advisory", "get_asset"]


def _refused(service, body: dict, status: int, match: str) -> None:
    with pytest.raises(SignerRefusal, match=match) as caught:
        service.sign_mandate(_raw(body), caller="worker")
    assert caught.value.status == status


@pytest.mark.parametrize(
    ("changes", "status", "match"),
    [
        ({"finding_id": str(uuid.uuid4())}, 404, "does not exist"),
        ({"allowed_tools": ["get_asset", "run_shell"]}, 403, "tools outside"),
        ({"evidence_ids": ["velociraptor.collect_all"]}, 403, "evidence ids outside"),
        ({"max_calls": 9}, 403, "max_calls exceeds"),
        ({"max_calls": 8, "max_calls_per_tool": 4}, 403, "per_tool exceeds"),
        ({"max_calls": 2, "max_calls_per_tool": 3}, 400, "exceeds max_calls"),
        ({"max_calls": True}, 400, "positive integer"),
        ({"max_evidence_requests": 3}, 403, "max_evidence_requests exceeds"),
        ({"max_evidence_requests": -1}, 400, "non-negative integer"),
        ({"expires_at": "2000-01-01T00:00:00+00:00"}, 400, "expires before it is issued"),
        ({"expires_at": "2999-01-01T00:00:00"}, 400, "time zone"),
        (
            {"issued_at": "2999-01-01T00:00:00+00:00", "expires_at": "2999-01-01T00:10:00+00:00"},
            403,
            "issued in the future",
        ),
        ({"issued_at": "2000-01-01T00:00:00+00:00"}, 403, "too long ago"),
        ({"mandate_id": "m-1"}, 400, "UUID"),
        ({"extra": 1}, 400, "unknown fields"),
        ({"allowed_tools": ["get_asset", "get_asset"]}, 400, "repeats"),
        ({"allowed_tools": ["get_asset", "get_advisory"]}, 400, "sorted"),
        ({"key_id": "someone-else"}, 403, "key other than"),
        ({"vulnerability_ids": ["CVE-1999-0001"]}, 403, "vulnerability scope differs"),
        ({"vulnerability_ids": []}, 403, "vulnerability scope differs"),
        ({"parent_mandate_id": str(uuid.uuid4())}, 403, "not signed by this signer"),
    ],
)
def test_a_mandate_outside_policy_or_scope_is_refused_and_audited(
    engine, service, finding, clock, changes, status, match, mandate_key
):
    body = _mandate(mandate_key, finding, clock, **changes)
    _refused(service, body, status, match)
    audited = _last_audit(engine, "MANDATE_REFUSED")
    assert audited.actor == "service:worker"
    with engine.connect() as connection:
        assert connection.execute(text("SELECT count(*) FROM signed_mandate")).scalar_one() == 0


def test_a_mandate_longer_than_the_maximum_is_refused(service, finding, clock, mandate_key):
    body = _mandate(
        mandate_key, finding, clock, expires_at=(clock() + timedelta(hours=2)).isoformat()
    )
    _refused(service, body, 403, "seconds ahead")


def test_the_asset_scope_must_equal_the_findings_own_ids(
    service, finding, findings, clock, mandate_key
):
    _, asset_id, component_id, _ = findings()
    wider = {
        "asset_ids": sorted([str(finding[1]), str(asset_id)]),
        "component_ids": [str(finding[2])],
    }
    other = {"asset_ids": [str(asset_id)], "component_ids": [str(component_id)]}
    empty = {"asset_ids": [], "component_ids": []}
    for scope in (wider, other, empty):
        _refused(
            service, _mandate(mandate_key, finding, clock, **scope), 403, "asset scope differs"
        )


def test_a_mandate_id_is_signed_once(service, finding, clock, mandate_key):
    body = _mandate(mandate_key, finding, clock)
    service.sign_mandate(_raw(body), caller="worker")
    again = dict(body, max_calls=5)
    _refused(service, again, 409, "already signed")


def test_delegation_may_only_narrow_a_mandate_the_signer_signed(
    engine, service, finding, findings, clock, mandate_key
):
    parent = _mandate(mandate_key, finding, clock)
    service.sign_mandate(_raw(parent), caller="worker")
    child = _mandate(
        mandate_key,
        finding,
        clock,
        parent_mandate_id=parent["mandate_id"],
        allowed_tools=["get_asset"],
        evidence_ids=[],
        max_calls=2,
        max_calls_per_tool=1,
        max_evidence_requests=0,
        expires_at=(clock() + timedelta(minutes=10)).isoformat(),
    )
    service.sign_mandate(_raw(child), caller="worker")
    audited = _last_audit(engine, "MANDATE_DELEGATED")
    assert audited.detail["parent_mandate_id"] == parent["mandate_id"]
    with engine.connect() as connection:
        assert connection.execute(
            text("SELECT parent_id FROM signed_mandate WHERE id = :id"),
            {"id": uuid.UUID(child["mandate_id"])},
        ).scalar_one() == uuid.UUID(parent["mandate_id"])

    def delegated(**changes):
        return _mandate(
            mandate_key, finding, clock, parent_mandate_id=parent["mandate_id"], **changes
        )

    _refused(service, delegated(allowed_tools=["get_component"]), 403, "widens allowed_tools")
    _refused(
        service,
        delegated(evidence_ids=["osquery.processes"]),
        403,
        "widens evidence_ids",
    )
    _refused(
        service,
        delegated(max_calls=7),
        403,
        "widens the budget",
    )
    _refused(
        service,
        delegated(max_evidence_requests=2),
        403,
        "widens the budget",
    )
    _refused(
        service,
        delegated(expires_at=(clock() + timedelta(minutes=45)).isoformat()),
        403,
        "outlives",
    )
    other = findings()
    elsewhere = _mandate(mandate_key, other, clock, parent_mandate_id=parent["mandate_id"])
    _refused(service, elsewhere, 403, "keep its parent's finding")

    clock.advance(minutes=31)
    _refused(
        service,
        delegated(expires_at=(clock() + timedelta(minutes=1)).isoformat()),
        403,
        "parent mandate has expired",
    )


def test_signed_mandates_are_append_only(
    engine, service, finding, clock, role_engines, mandate_key
):
    from sqlalchemy.exc import DBAPIError

    body = _mandate(mandate_key, finding, clock)
    service.sign_mandate(_raw(body), caller="worker")
    with pytest.raises(DBAPIError), engine.begin() as connection:
        connection.execute(text("UPDATE signed_mandate SET caller = 'api'"))
    with pytest.raises(DBAPIError), role_engines[SIGNER].begin() as connection:
        connection.execute(text("DELETE FROM signed_mandate"))


@pytest.fixture
def granted(engine, service):
    with engine.begin() as connection:
        requester = make_user(connection, "operator")
        approver = make_user(connection, "approver")
        admin = make_user(connection, "admin")
        operator = make_user(connection, "operator")
    admin_key = FakeAuthenticator(EDDSA)
    service.enroll_first_admin(admin, admin_key.registration())
    approver_key = FakeAuthenticator(ES256)
    issued = service.request_enrolment_challenge(
        admin_id=admin, user_id=approver, role="approver", registration=approver_key.registration()
    )
    service.submit_enrolment(
        uuid.UUID(issued["challenge_id"]), admin_key.assertion(issued["challenge"])
    )
    with engine.begin() as connection:
        change = make_change_record(connection, requester)
    challenge = service.request_approval_challenge(change, approver)
    grant = service.submit_approval(
        uuid.UUID(challenge["challenge_id"]), change, approver_key.assertion(challenge["challenge"])
    )
    users = {"requester": requester, "approver": approver, "admin": admin, "operator": operator}
    yield uuid.UUID(grant["grant_id"]), change, users
    with engine.begin() as connection:
        wipe_signer_state(connection)
        connection.execute(
            text("DELETE FROM app_user WHERE id = ANY(:ids)"), {"ids": list(users.values())}
        )


def _grant_state(engine, grant_id):
    with engine.connect() as connection:
        return connection.execute(
            text("SELECT state, outcome FROM approval_grant WHERE id = :id"), {"id": grant_id}
        ).one()


def test_an_approver_revokes_an_issued_grant(engine, service, granted):
    grant_id, change, users = granted
    revoked = service.revoke_grant(grant_id, users["admin"], "  wrong   target  ")
    assert revoked["state"] == "revoked"
    state = _grant_state(engine, grant_id)
    assert state.state == "revoked"
    assert state.outcome == f"revoked by user:{users['admin']}: wrong target"
    audited = _last_audit(engine, "GRANT_REVOKED")
    assert audited.actor == f"user:{users['admin']}"
    assert audited.subject == f"change_record:{change}"
    assert audited.detail["grant_id"] == str(grant_id)

    with pytest.raises(SignerRefusal, match="revoked and cannot") as again:
        service.revoke_grant(grant_id, users["approver"], "twice")
    assert again.value.status == 409


def test_only_an_active_approver_or_admin_may_revoke(engine, service, granted):
    grant_id, _, users = granted
    with pytest.raises(SignerRefusal, match="approver or admin") as caught:
        service.revoke_grant(grant_id, users["operator"], "not mine")
    assert caught.value.status == 403
    with engine.begin() as connection:
        connection.execute(
            text("UPDATE app_user SET disabled_at = now() WHERE id = :id"),
            {"id": users["approver"]},
        )
    with pytest.raises(SignerRefusal, match="disabled"):
        service.revoke_grant(grant_id, users["approver"], "disabled")
    with pytest.raises(SignerRefusal, match="not found") as missing:
        service.revoke_grant(uuid.uuid4(), users["admin"], "gone")
    assert missing.value.status == 404
    with pytest.raises(SignerRefusal, match="reason"):
        service.revoke_grant(grant_id, users["admin"], "   ")
    assert _grant_state(engine, grant_id).state == "issued"
    audited = _last_audit(engine, "GRANT_REVOKE_REFUSED")
    assert audited.detail["reason"]


def test_a_grant_being_applied_cannot_be_revoked(engine, service, granted):
    grant_id, _, users = granted
    with engine.begin() as connection:
        connection.execute(
            text("UPDATE approval_grant SET state = 'applying' WHERE id = :id"), {"id": grant_id}
        )
    with pytest.raises(SignerRefusal, match="applying") as caught:
        service.revoke_grant(grant_id, users["admin"], "too late")
    assert caught.value.status == 409


def test_revocation_travels_from_the_api_caller_over_http(engine, http, granted):
    grant_id, _, users = granted
    client = SignerClient(http, caller="api", secret=API_SECRET)
    answer = client.revoke_grant(grant_id, users["approver"], "superseded")
    assert answer["state"] == "revoked"
    worker = SignerClient(http, caller="worker", secret=WORKER_SECRET)
    with pytest.raises(SignerError) as caught:
        worker.revoke_grant(grant_id, users["approver"], "again")
    assert caught.value.status == 403
