from __future__ import annotations

import base64
import os
import uuid

import pytest
from sqlalchemy import func, select, text

from athena.api import auth as A
from athena.api.idempotency import IDEMPOTENCY_HEADER, REPLAYED_HEADER, sweep_idempotency_keys
from athena.config import get_settings
from athena.db.models import AuditEvent, User

PASSWORD = "correct-horse-battery"  # noqa: S105


@pytest.fixture
def app(engine, monkeypatch):
    from athena.api.app import create_app

    key = base64.b64encode(os.urandom(32)).decode()
    monkeypatch.setattr(get_settings(), "master_key", key, raising=False)
    return create_app()


def _make_user(session, role):
    user = User(
        email=f"{role}-{uuid.uuid4().hex[:12]}@example.com",
        password_hash=A.hash_password(PASSWORD),
        role=role,
    )
    session.add(user)
    session.commit()
    return user


def _signed_in(app, user, *, step_up=True):
    from fastapi.testclient import TestClient

    client = TestClient(app, base_url="https://testserver")
    body = {"email": user.email, "password": PASSWORD}
    assert client.post("/api/v1/auth/login", json=body).status_code == 200
    if step_up:
        assert client.post("/api/v1/auth/step-up", json=body).status_code == 200
    return client


def test_step_up_refusal_is_not_stored_so_the_retry_runs(app, session):
    admin = _make_user(session, "admin")
    target = _make_user(session, "viewer")
    client = _signed_in(app, admin, step_up=False)
    key = str(uuid.uuid4())
    path = f"/api/v1/users/{target.id}/role"

    refused = client.post(path, json={"role": "operator"}, headers={IDEMPOTENCY_HEADER: key})
    assert refused.status_code == 403
    body = {"email": admin.email, "password": PASSWORD}
    assert client.post("/api/v1/auth/step-up", json=body).status_code == 200
    retried = client.post(path, json={"role": "operator"}, headers={IDEMPOTENCY_HEADER: key})
    assert retried.status_code == 200
    assert REPLAYED_HEADER not in retried.headers
    assert _role_changes(session, target.id) == 1


def _role_changes(session, target_id):
    session.expire_all()
    return session.execute(
        select(func.count())
        .select_from(AuditEvent)
        .where(AuditEvent.subject == f"user:{target_id}")
        .where(AuditEvent.action == "USER_ROLE_CHANGED")
    ).scalar_one()


def test_replay_returns_stored_response_without_running_handler(app, session):
    admin = _make_user(session, "admin")
    target = _make_user(session, "viewer")
    client = _signed_in(app, admin)
    key = str(uuid.uuid4())
    path = f"/api/v1/users/{target.id}/role"

    first = client.post(path, json={"role": "operator"}, headers={IDEMPOTENCY_HEADER: key})
    assert first.status_code == 200
    assert REPLAYED_HEADER not in first.headers
    assert _role_changes(session, target.id) == 1

    second = client.post(path, json={"role": "operator"}, headers={IDEMPOTENCY_HEADER: key})
    assert second.status_code == 200
    assert second.headers[REPLAYED_HEADER] == "true"
    assert second.json() == first.json()
    assert _role_changes(session, target.id) == 1


def test_client_error_is_stored_and_replayed(app, session):
    admin = _make_user(session, "admin")
    client = _signed_in(app, admin)
    key = str(uuid.uuid4())
    path = f"/api/v1/users/{uuid.uuid4()}/role"

    first = client.post(path, json={"role": "operator"}, headers={IDEMPOTENCY_HEADER: key})
    assert 400 <= first.status_code < 500
    second = client.post(path, json={"role": "operator"}, headers={IDEMPOTENCY_HEADER: key})
    assert second.status_code == first.status_code
    assert second.headers[REPLAYED_HEADER] == "true"
    assert second.json() == first.json()


def test_mismatched_reuse_is_rejected(app, session):
    admin = _make_user(session, "admin")
    target = _make_user(session, "viewer")
    client = _signed_in(app, admin)
    key = str(uuid.uuid4())
    path = f"/api/v1/users/{target.id}/role"

    assert (
        client.post(path, json={"role": "operator"}, headers={IDEMPOTENCY_HEADER: key}).status_code
        == 200
    )
    different_body = client.post(path, json={"role": "auditor"}, headers={IDEMPOTENCY_HEADER: key})
    assert different_body.status_code == 422
    different_path = client.post(
        f"/api/v1/users/{target.id}/disable", headers={IDEMPOTENCY_HEADER: key}
    )
    assert different_path.status_code == 422
    assert _role_changes(session, target.id) == 1


def test_requests_without_the_header_are_unchanged(app, session):
    admin = _make_user(session, "admin")
    target = _make_user(session, "viewer")
    client = _signed_in(app, admin)
    path = f"/api/v1/users/{target.id}/role"

    for role in ("operator", "operator"):
        response = client.post(path, json={"role": role})
        assert response.status_code == 200
        assert REPLAYED_HEADER not in response.headers
    assert _role_changes(session, target.id) == 2
    stored = session.execute(
        text("SELECT count(*) FROM idempotency_key WHERE user_id = :u"), {"u": admin.id}
    ).scalar_one()
    assert stored == 0


def test_same_key_for_a_different_user_is_independent(app, session):
    first_admin = _make_user(session, "admin")
    second_admin = _make_user(session, "admin")
    target = _make_user(session, "viewer")
    key = str(uuid.uuid4())
    path = f"/api/v1/users/{target.id}/role"

    one = _signed_in(app, first_admin).post(
        path, json={"role": "operator"}, headers={IDEMPOTENCY_HEADER: key}
    )
    two = _signed_in(app, second_admin).post(
        path, json={"role": "auditor"}, headers={IDEMPOTENCY_HEADER: key}
    )
    assert one.status_code == 200
    assert two.status_code == 200
    assert REPLAYED_HEADER not in two.headers
    assert two.json()["role"] == "auditor"
    assert _role_changes(session, target.id) == 2


def test_oversized_key_is_rejected(app, session):
    admin = _make_user(session, "admin")
    target = _make_user(session, "viewer")
    client = _signed_in(app, admin)
    response = client.post(
        f"/api/v1/users/{target.id}/role",
        json={"role": "operator"},
        headers={IDEMPOTENCY_HEADER: "k" * 129},
    )
    assert response.status_code == 422
    assert _role_changes(session, target.id) == 0


def test_sweep_removes_only_expired_keys(app, session):
    admin = _make_user(session, "admin")
    target = _make_user(session, "viewer")
    client = _signed_in(app, admin)
    path = f"/api/v1/users/{target.id}/role"
    expired_key = f"expired-{uuid.uuid4()}"
    fresh_key = f"fresh-{uuid.uuid4()}"
    for key in (expired_key, fresh_key):
        assert (
            client.post(
                path, json={"role": "operator"}, headers={IDEMPOTENCY_HEADER: key}
            ).status_code
            == 200
        )
    session.execute(
        text(
            "UPDATE idempotency_key SET created_at = now() - interval '25 hours'"
            " WHERE user_id = :u AND key = :k"
        ),
        {"u": admin.id, "k": expired_key},
    )
    session.commit()

    replay_after_expiry = client.post(
        path, json={"role": "operator"}, headers={IDEMPOTENCY_HEADER: expired_key}
    )
    assert REPLAYED_HEADER not in replay_after_expiry.headers
    session.execute(
        text(
            "UPDATE idempotency_key SET created_at = now() - interval '25 hours'"
            " WHERE user_id = :u AND key = :k"
        ),
        {"u": admin.id, "k": expired_key},
    )
    session.commit()

    assert sweep_idempotency_keys(session) >= 1
    session.commit()
    remaining = (
        session.execute(text("SELECT key FROM idempotency_key WHERE user_id = :u"), {"u": admin.id})
        .scalars()
        .all()
    )
    assert remaining == [fresh_key]


def test_server_error_is_not_stored(app, session):
    from fastapi import Depends
    from fastapi.responses import JSONResponse

    from athena.api.deps import can_read

    @app.post("/api/v1/unavailable", dependencies=[Depends(can_read)])
    def unavailable():
        return JSONResponse(status_code=503, content={"title": "unavailable"})

    admin = _make_user(session, "admin")
    client = _signed_in(app, admin)
    key = str(uuid.uuid4())
    first = client.post("/api/v1/unavailable", headers={IDEMPOTENCY_HEADER: key})
    second = client.post("/api/v1/unavailable", headers={IDEMPOTENCY_HEADER: key})
    assert first.status_code == second.status_code == 503
    assert REPLAYED_HEADER not in second.headers
    stored = session.execute(
        text("SELECT count(*) FROM idempotency_key WHERE user_id = :u"), {"u": admin.id}
    ).scalar_one()
    assert stored == 0


def _stored(session, user_id):
    session.expire_all()
    return session.execute(
        text(
            "SELECT key, response_status, response_body::text AS body, response_withheld"
            " FROM idempotency_key WHERE user_id = :u"
        ),
        {"u": user_id},
    ).all()


def test_overlapping_requests_with_one_key_run_the_handler_once(app, session):
    import threading
    import time

    from fastapi import Depends
    from fastapi.testclient import TestClient

    from athena.api.deps import can_read

    calls = []

    @app.post("/api/v1/slow-mutation", dependencies=[Depends(can_read)])
    def slow_mutation():
        calls.append(1)
        time.sleep(0.6)
        return {"done": True}

    admin = _make_user(session, "admin")
    client = _signed_in(app, admin)
    other = TestClient(app, base_url="https://testserver")
    other.cookies.update(client.cookies)
    key = str(uuid.uuid4())
    statuses = []

    def send(c):
        statuses.append(
            c.post("/api/v1/slow-mutation", headers={IDEMPOTENCY_HEADER: key}).status_code
        )

    threads = [threading.Thread(target=send, args=(c,)) for c in (client, other)]
    threads[0].start()
    time.sleep(0.2)
    threads[1].start()
    for t in threads:
        t.join()

    assert len(calls) == 1
    assert sorted(statuses) == [200, 409]


def test_a_failure_before_the_replay_record_is_written_never_reruns_the_mutation(
    app, session, monkeypatch
):
    from fastapi.testclient import TestClient

    from athena.api import idempotency

    def broken(*_args, **_kwargs):
        raise RuntimeError("process stopped before the replay record was written")

    admin = _make_user(session, "admin")
    target = _make_user(session, "viewer")
    client = _signed_in(app, admin)
    crashing = TestClient(app, base_url="https://testserver", raise_server_exceptions=False)
    crashing.cookies.update(client.cookies)
    key = str(uuid.uuid4())
    path = f"/api/v1/users/{target.id}/role"

    monkeypatch.setattr(idempotency, "_complete", broken)
    assert (
        crashing.post(
            path, json={"role": "operator"}, headers={IDEMPOTENCY_HEADER: key}
        ).status_code
        == 500
    )
    monkeypatch.undo()
    retry = client.post(path, json={"role": "operator"}, headers={IDEMPOTENCY_HEADER: key})
    assert retry.status_code == 409
    assert _role_changes(session, target.id) == 1


def test_a_handler_failure_with_an_unknown_commit_outcome_keeps_the_reservation(app, session):
    from fastapi import Depends
    from fastapi.testclient import TestClient

    from athena.api.deps import can_read

    calls = []

    @app.post("/api/v1/lost-ack", dependencies=[Depends(can_read)])
    def lost_ack():
        calls.append(1)
        raise ConnectionError("connection dropped before the commit was acknowledged")

    admin = _make_user(session, "admin")
    client = _signed_in(app, admin)
    crashing = TestClient(app, base_url="https://testserver", raise_server_exceptions=False)
    crashing.cookies.update(client.cookies)
    key = str(uuid.uuid4())

    first = crashing.post("/api/v1/lost-ack", headers={IDEMPOTENCY_HEADER: key})
    assert first.status_code == 500
    retry = crashing.post("/api/v1/lost-ack", headers={IDEMPOTENCY_HEADER: key})
    assert retry.status_code == 409
    assert len(calls) == 1
    assert [row.response_status for row in _stored(session, admin.id)] == [None]


def test_credential_responses_are_never_stored_or_replayed(app, session):
    admin = _make_user(session, "admin")
    client = _signed_in(app, admin)
    key = str(uuid.uuid4())
    body = {"email": f"invitee-{uuid.uuid4().hex[:8]}@example.com", "role": "viewer"}

    first = client.post("/api/v1/users/invite", json=body, headers={IDEMPOTENCY_HEADER: key})
    assert first.status_code == 201
    credential = first.json()["invite_credential"]
    assert "x-athena-secret-response" not in first.headers

    rows = _stored(session, admin.id)
    assert [r.key for r in rows] == [key]
    assert rows[0].body is None and rows[0].response_withheld is True
    assert credential not in repr(rows)

    again = client.post("/api/v1/users/invite", json=body, headers={IDEMPOTENCY_HEADER: key})
    assert again.status_code == 409
    assert credential not in again.text
    assert (
        session.execute(
            text("SELECT count(*) FROM app_user WHERE email = :e"), {"e": body["email"]}
        ).scalar_one()
        == 1
    )


def test_mfa_enrolment_seed_is_not_stored(app, session):
    admin = _make_user(session, "admin")
    client = _signed_in(app, admin)
    key = str(uuid.uuid4())
    first = client.post("/api/v1/auth/mfa/enrol", headers={IDEMPOTENCY_HEADER: key})
    assert first.status_code == 200
    seed = first.json()["provisioning_uri"]
    rows = _stored(session, admin.id)
    assert rows[0].body is None and rows[0].response_withheld is True
    assert seed not in repr(rows)


def test_a_retried_enrol_token_request_mints_one_token(app, session):
    from athena.db.models import NodeEnrolmentToken

    admin = _make_user(session, "admin")
    client = _signed_in(app, admin)
    key = str(uuid.uuid4())
    before = session.execute(select(func.count()).select_from(NodeEnrolmentToken)).scalar_one()

    first = client.post(
        "/api/v1/nodes/enrol-token", json={"tier": "production"}, headers={IDEMPOTENCY_HEADER: key}
    )
    assert first.status_code == 201
    second = client.post(
        "/api/v1/nodes/enrol-token", json={"tier": "production"}, headers={IDEMPOTENCY_HEADER: key}
    )
    assert second.status_code == 409
    session.expire_all()
    after = session.execute(select(func.count()).select_from(NodeEnrolmentToken)).scalar_one()
    assert after == before + 1


def test_agent_endpoints_stay_outside_replay_and_human_node_mutations_are_inside():
    from starlette.requests import Request

    from athena.api.idempotency import applies_to

    def request(method, path):
        return Request(
            {
                "type": "http",
                "method": method,
                "path": path,
                "headers": [(b"idempotency-key", b"k")],
                "query_string": b"",
            }
        )

    for method, path in (
        ("POST", "/api/v1/nodes/enrol"),
        ("POST", "/api/v1/nodes/results"),
        ("POST", "/api/v1/nodes/grant-results"),
        ("POST", "/api/v1/nodes/tasks"),
        ("POST", "/api/v1/auth/login"),
    ):
        assert applies_to(request(method, path)) is False
    for method, path in (
        ("POST", "/api/v1/nodes/enrol-token"),
        ("DELETE", f"/api/v1/nodes/{uuid.uuid4()}"),
        ("POST", f"/api/v1/nodes/{uuid.uuid4()}/collect"),
    ):
        assert applies_to(request(method, path)) is True


def test_the_query_string_is_part_of_the_request_fingerprint(app, session):
    from fastapi import Depends

    from athena.api.deps import can_read

    seen = []

    @app.delete("/api/v1/scoped-delete", dependencies=[Depends(can_read)])
    def scoped_delete(asset_id: str):
        seen.append(asset_id)
        return {"asset_id": asset_id}

    admin = _make_user(session, "admin")
    client = _signed_in(app, admin)
    key = str(uuid.uuid4())
    headers = {IDEMPOTENCY_HEADER: key}

    first = client.delete("/api/v1/scoped-delete?asset_id=a", headers=headers)
    assert first.status_code == 200
    same = client.delete("/api/v1/scoped-delete?asset_id=a", headers=headers)
    assert same.headers[REPLAYED_HEADER] == "true"
    other = client.delete("/api/v1/scoped-delete?asset_id=b", headers=headers)
    assert other.status_code == 422
    assert seen == ["a"]


def test_migration_round_trips(engine):
    from alembic import command
    from alembic.config import Config
    from sqlalchemy import inspect

    cfg = Config("alembic.ini")
    cfg.set_main_option("sqlalchemy.url", os.environ["ATHENA_TEST_DB_URL"])
    command.downgrade(cfg, "0022")
    assert "idempotency_key" not in inspect(engine).get_table_names()
    command.upgrade(cfg, "head")
    assert "idempotency_key" in inspect(engine).get_table_names()
