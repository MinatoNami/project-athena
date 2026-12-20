from __future__ import annotations

import base64
import os
import uuid
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import pytest
from sqlalchemy import select

from athena.api import auth as A
from athena.api import totp
from athena.config import get_settings
from athena.db.models import AuditEvent, User

PASSWORD = "correct-horse-battery"  # noqa: S105
START = 1_800_000_000.0


@pytest.fixture
def clock(monkeypatch):
    now = [START]
    monkeypatch.setattr(totp, "time", SimpleNamespace(time=lambda: now[0]))
    return now


@pytest.fixture
def client(engine, monkeypatch):
    from fastapi.testclient import TestClient

    from athena.api.app import create_app

    key = base64.b64encode(os.urandom(32)).decode()
    monkeypatch.setattr(get_settings(), "master_key", key, raising=False)
    return TestClient(create_app(), base_url="https://testserver")


@pytest.fixture
def account(session):
    email = f"mfa-{uuid.uuid4().hex[:12]}@example.com"
    user = User(email=email, password_hash=A.hash_password(PASSWORD), role="admin")
    session.add(user)
    session.commit()
    return user


def _login(client, email, code=None):
    body = {"email": email, "password": PASSWORD}
    if code is not None:
        body["totp_code"] = code
    return client.post("/api/v1/auth/login", json=body)


def _step_up(client, email, code=None):
    body = {"email": email, "password": PASSWORD}
    if code is not None:
        body["totp_code"] = code
    return client.post("/api/v1/auth/step-up", json=body)


def _actions(session, user):
    session.expire_all()
    return (
        session.execute(
            select(AuditEvent.action)
            .where(AuditEvent.subject == f"user:{user.id}")
            .order_by(AuditEvent.seq)
        )
        .scalars()
        .all()
    )


def _code(secret, at):
    return totp.totp(totp.decode_secret(secret), at)


def _enrol(client, account, clock):
    assert _login(client, account.email).status_code == 200
    assert _step_up(client, account.email).status_code == 200
    enrolled = client.post("/api/v1/auth/mfa/enrol")
    assert enrolled.status_code == 200
    uri = enrolled.json()["provisioning_uri"]
    secret = parse_qs(urlsplit(uri).query)["secret"][0]
    confirmed = client.post("/api/v1/auth/mfa/confirm", json={"code": _code(secret, clock[0])})
    assert confirmed.status_code == 200
    return secret


def test_enrol_needs_a_fresh_step_up(client, account, clock):
    assert _login(client, account.email).status_code == 200
    assert client.post("/api/v1/auth/mfa/enrol").status_code == 403


def test_enrol_and_confirm_activate_mfa_with_a_sealed_secret(client, session, account, clock):
    assert _login(client, account.email).status_code == 200
    assert _step_up(client, account.email).status_code == 200

    enrolled = client.post("/api/v1/auth/mfa/enrol")
    assert enrolled.status_code == 200
    secret = parse_qs(urlsplit(enrolled.json()["provisioning_uri"]).query)["secret"][0]

    session.expire_all()
    stored = session.get(User, account.id)
    assert stored.mfa_enabled is False
    assert stored.mfa_secret.startswith(totp.SEALED_PREFIX)
    assert secret not in stored.mfa_secret

    wrong = client.post("/api/v1/auth/mfa/confirm", json={"code": "000000"})
    if _code(secret, clock[0]) != "000000":
        assert wrong.status_code == 401

    confirmed = client.post("/api/v1/auth/mfa/confirm", json={"code": _code(secret, clock[0])})
    assert confirmed.status_code == 200
    assert client.get("/api/v1/auth/me").json()["mfa_enabled"] is True

    session.expire_all()
    stored = session.get(User, account.id)
    assert stored.mfa_enabled is True
    assert stored.mfa_last_counter == totp.counter_at(clock[0])

    again = client.post("/api/v1/auth/mfa/enrol")
    assert again.status_code == 409

    actions = _actions(session, account)
    assert "MFA_ENROL_STARTED" in actions
    assert "MFA_FAILED" in actions
    assert actions[-1] == "MFA_ENABLED"


def test_login_requires_the_code_once_mfa_is_active(client, session, account, clock):
    secret = _enrol(client, account, clock)
    client.cookies.clear()

    assert _login(client, account.email).status_code == 401
    assert _login(client, account.email, "not-a-code").status_code == 401

    replayed = _login(client, account.email, _code(secret, clock[0]))
    assert replayed.status_code == 401

    clock[0] += totp.STEP_SECONDS
    fresh = _code(secret, clock[0])
    assert _login(client, account.email, fresh).status_code == 200

    client.cookies.clear()
    assert _login(client, account.email, fresh).status_code == 401

    actions = _actions(session, account)
    assert actions.count("MFA_FAILED") >= 4
    assert actions[-1] == "MFA_FAILED"
    assert "LOGIN" in actions


def test_step_up_accepts_the_code_when_mfa_is_active(client, session, account, clock):
    secret = _enrol(client, account, clock)
    client.cookies.clear()

    clock[0] += totp.STEP_SECONDS
    assert _login(client, account.email, _code(secret, clock[0])).status_code == 200

    assert _step_up(client, account.email).status_code == 401
    assert _step_up(client, account.email, _code(secret, clock[0])).status_code == 401

    clock[0] += totp.STEP_SECONDS
    assert _step_up(client, account.email, _code(secret, clock[0])).status_code == 200
    assert client.get("/api/v1/auth/me").json()["step_up_fresh"] is True


def test_a_code_used_in_one_session_is_refused_in_another(engine, session, account, monkeypatch):
    from sqlalchemy.orm import sessionmaker

    key = base64.b64encode(os.urandom(32)).decode()
    monkeypatch.setattr(get_settings(), "master_key", key, raising=False)
    secret = totp.generate_secret()
    user = session.get(User, account.id)
    user.mfa_secret = totp.seal_secret(user.id, secret)
    user.mfa_enabled = True
    session.commit()

    code = _code(secret, START)
    monkeypatch.setattr(totp, "time", SimpleNamespace(time=lambda: START))
    factory = sessionmaker(bind=engine, expire_on_commit=False, future=True)
    first, second = factory(), factory()
    try:
        assert A.verify_totp(first, first.get(User, account.id), code) is True
        first.commit()
        assert A.verify_totp(second, second.get(User, account.id), code) is False
    finally:
        first.close()
        second.close()


def _wrong_code(secret, at):
    return "000000" if _code(secret, at) != "000000" else "111111"


def _assert_locked(response):
    assert response.status_code == 429
    assert int(response.headers["Retry-After"]) > 0


def test_login_locks_out_totp_after_repeated_failures(client, session, account, clock):
    secret = _enrol(client, account, clock)
    client.cookies.clear()
    for _ in range(get_settings().mfa_lockout_failures):
        assert _login(client, account.email, _wrong_code(secret, clock[0])).status_code == 401

    clock[0] += totp.STEP_SECONDS
    _assert_locked(_login(client, account.email, _code(secret, clock[0])))

    session.expire_all()
    assert session.get(User, account.id).mfa_last_counter != totp.counter_at(clock[0])
    actions = _actions(session, account)
    assert actions[-1] == "MFA_LOCKED_OUT"
    assert "LOGIN" not in actions[actions.index("MFA_ENABLED") :]


def test_step_up_locks_out_totp_after_repeated_failures(client, session, account, clock):
    secret = _enrol(client, account, clock)
    client.cookies.clear()
    clock[0] += totp.STEP_SECONDS
    assert _login(client, account.email, _code(secret, clock[0])).status_code == 200
    for _ in range(get_settings().mfa_lockout_failures):
        assert _step_up(client, account.email, _wrong_code(secret, clock[0])).status_code == 401

    clock[0] += totp.STEP_SECONDS
    _assert_locked(_step_up(client, account.email, _code(secret, clock[0])))
    assert _actions(session, account)[-1] == "MFA_LOCKED_OUT"


def test_confirm_locks_out_totp_after_repeated_failures(client, session, account, clock):
    assert _login(client, account.email).status_code == 200
    assert _step_up(client, account.email).status_code == 200
    uri = client.post("/api/v1/auth/mfa/enrol").json()["provisioning_uri"]
    secret = parse_qs(urlsplit(uri).query)["secret"][0]
    for _ in range(get_settings().mfa_lockout_failures):
        wrong = client.post(
            "/api/v1/auth/mfa/confirm", json={"code": _wrong_code(secret, clock[0])}
        )
        assert wrong.status_code == 401

    locked = client.post("/api/v1/auth/mfa/confirm", json={"code": _code(secret, clock[0])})
    _assert_locked(locked)
    session.expire_all()
    assert session.get(User, account.id).mfa_enabled is False
    assert _actions(session, account)[-1] == "MFA_LOCKED_OUT"


def test_concurrent_wrong_codes_never_exceed_the_lockout_threshold(
    client, session, account, clock, monkeypatch
):
    import threading

    from fastapi.testclient import TestClient

    secret = _enrol(client, account, clock)
    threshold = get_settings().mfa_lockout_failures
    extra = 4
    calls = []
    real = A.verify_totp

    def counting(*args, **kwargs):
        calls.append(1)
        return real(*args, **kwargs)

    monkeypatch.setattr(A, "verify_totp", counting)
    wrong = _wrong_code(secret, clock[0])
    statuses = []

    def attempt():
        other = TestClient(client.app, base_url="https://testserver")
        statuses.append(_login(other, account.email, wrong).status_code)

    threads = [threading.Thread(target=attempt) for _ in range(threshold + extra)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert len(calls) == threshold
    assert sorted(statuses) == [401] * threshold + [429] * extra


def test_a_login_that_checked_the_old_password_leaves_no_session_after_a_reset(
    client, session, account, engine
):
    import threading
    import time

    from fastapi.testclient import TestClient
    from sqlalchemy.orm import sessionmaker

    from athena.db.models import Session_

    factory = sessionmaker(bind=engine, expire_on_commit=False, future=True)
    resetter = factory()
    outcome = {}

    def attempt():
        other = TestClient(client.app, base_url="https://testserver")
        outcome["response"] = _login(other, account.email)

    try:
        locked = resetter.execute(
            select(User).where(User.id == account.id).with_for_update()
        ).scalar_one()
        thread = threading.Thread(target=attempt)
        thread.start()
        time.sleep(1.0)
        locked.password_hash = A.hash_password("a-replacement-credential-1")
        locked.password_change_required = True
        resetter.commit()
        thread.join()
    finally:
        resetter.close()

    assert outcome["response"].status_code == 401
    session.expire_all()
    remaining = (
        session.execute(select(Session_).where(Session_.user_id == account.id)).scalars().all()
    )
    assert remaining == []


def test_totp_lockout_ends_once_the_failures_age_out_of_the_window(
    client, session, account, clock
):
    secret = _enrol(client, account, clock)
    client.cookies.clear()
    for _ in range(get_settings().mfa_lockout_failures - 1):
        assert _login(client, account.email, _wrong_code(secret, clock[0])).status_code == 401
    session.expire_all()
    user = session.get(User, account.id)
    assert A.mfa_lockout_retry_after(session, user) is None

    assert _login(client, account.email, _wrong_code(secret, clock[0])).status_code == 401
    now = datetime.now(UTC)
    retry_after = A.mfa_lockout_retry_after(session, user, now=now)
    window = get_settings().mfa_lockout_window_seconds
    assert retry_after is not None and 0 < retry_after <= window

    later = now + timedelta(seconds=window + 1)
    assert A.mfa_lockout_retry_after(session, user, now=later) is None
