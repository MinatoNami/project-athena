from __future__ import annotations

import base64
import os
import uuid

import pytest
from pydantic import ValidationError
from sqlalchemy import select

from athena.api import auth as A
from athena.api.ratelimit import (
    CLIENT_IP_HEADER,
    SlidingWindowLimiter,
    TrustedProxies,
    bucket_for,
    parse_ip,
    resolve_client_ip,
)
from athena.config import Settings, get_settings
from athena.db.models import AuditEvent, User

PASSWORD = "correct-horse-battery"  # noqa: S105
PROXY = "10.20.0.7"
CLIENT = "203.0.113.9"


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def test_the_limiter_admits_up_to_the_limit_then_refuses_with_a_retry_after() -> None:
    clock = Clock()
    limiter = SlidingWindowLimiter(3, 60, clock=clock)
    for step in range(3):
        clock.now = 1000.0 + step * 10
        assert limiter.hit("a").allowed
    clock.now = 1025.0
    refused = limiter.hit("a")
    assert not refused.allowed
    assert refused.retry_after == 35
    assert refused.newly_tripped


def test_only_the_first_refusal_of_an_episode_is_new() -> None:
    clock = Clock()
    limiter = SlidingWindowLimiter(1, 60, clock=clock)
    assert limiter.hit("a").allowed
    assert limiter.hit("a").newly_tripped
    assert not limiter.hit("a").newly_tripped
    clock.now += 61
    assert limiter.hit("a").allowed
    assert limiter.hit("a").newly_tripped


def test_refused_attempts_do_not_extend_the_window() -> None:
    clock = Clock()
    limiter = SlidingWindowLimiter(2, 60, clock=clock)
    assert limiter.hit("a").allowed
    assert limiter.hit("a").allowed
    for _ in range(50):
        clock.now += 1
        assert not limiter.hit("a").allowed
    clock.now = 1060.0
    assert limiter.hit("a").allowed


def test_the_window_slides_rather_than_resetting() -> None:
    clock = Clock()
    limiter = SlidingWindowLimiter(2, 60, clock=clock)
    assert limiter.hit("a").allowed
    clock.now = 1050.0
    assert limiter.hit("a").allowed
    clock.now = 1061.0
    assert limiter.hit("a").allowed
    assert not limiter.hit("a").allowed


def test_clients_are_limited_independently() -> None:
    limiter = SlidingWindowLimiter(1, 60, clock=Clock())
    assert limiter.hit("a").allowed
    assert not limiter.hit("a").allowed
    assert limiter.hit("b").allowed


def test_tracked_clients_stay_bounded() -> None:
    clock = Clock()
    limiter = SlidingWindowLimiter(5, 60, clock=clock, max_tracked=10)
    for n in range(10):
        limiter.hit(f"old-{n}")
    clock.now += 120
    limiter.hit("fresh")
    assert limiter.tracked() == 1
    for n in range(50):
        limiter.hit(f"busy-{n}")
    assert limiter.tracked() <= 10


def test_ipv4_mapped_addresses_are_normalised() -> None:
    assert str(parse_ip("::ffff:192.0.2.1")) == "192.0.2.1"
    assert parse_ip("not-an-ip") is None
    assert parse_ip(None) is None


def test_ipv6_clients_share_a_bucket_per_64() -> None:
    assert bucket_for("2001:db8:1:2::1") == bucket_for("2001:db8:1:2:ffff::9")
    assert bucket_for("2001:db8:1:2::1") != bucket_for("2001:db8:1:3::1")
    assert bucket_for("192.0.2.1") == "192.0.2.1"
    assert bucket_for("testclient") == "unknown:testclient"


def test_headers_from_an_untrusted_peer_are_ignored() -> None:
    trusted = TrustedProxies(PROXY)
    headers = {CLIENT_IP_HEADER: CLIENT, "x-forwarded-for": CLIENT}
    assert str(resolve_client_ip("198.51.100.4", headers, trusted)) == "198.51.100.4"


def test_nothing_is_trusted_by_default() -> None:
    trusted = TrustedProxies("")
    assert not trusted
    headers = {CLIENT_IP_HEADER: CLIENT}
    assert str(resolve_client_ip("127.0.0.1", headers, trusted)) == "127.0.0.1"


def test_a_trusted_proxy_supplies_the_client_address() -> None:
    trusted = TrustedProxies("10.20.0.0/16")
    resolved = resolve_client_ip(PROXY, {CLIENT_IP_HEADER: CLIENT}, trusted)
    assert str(resolved) == CLIENT


def test_an_invalid_client_header_falls_back_to_the_peer() -> None:
    trusted = TrustedProxies(PROXY)
    assert str(resolve_client_ip(PROXY, {CLIENT_IP_HEADER: "x"}, trusted)) == PROXY


def test_forwarded_for_takes_the_rightmost_untrusted_hop() -> None:
    trusted = TrustedProxies(f"{PROXY},10.30.0.1")
    headers = {"x-forwarded-for": f"1.1.1.1, {CLIENT}, 10.30.0.1"}
    assert str(resolve_client_ip(PROXY, headers, trusted)) == CLIENT


def test_a_malformed_forwarded_for_hop_falls_back_to_the_peer() -> None:
    trusted = TrustedProxies(PROXY)
    headers = {"x-forwarded-for": f"{CLIENT}, garbage"}
    assert str(resolve_client_ip(PROXY, headers, trusted)) == PROXY


def test_hostnames_are_resolved_and_cached() -> None:
    clock = Clock()
    lookups: list[str] = []
    answers = {"web": {PROXY}}

    def resolve(name: str) -> set[str]:
        lookups.append(name)
        return answers[name]

    trusted = TrustedProxies("web", resolve=resolve, clock=clock)
    assert trusted.contains(parse_ip(PROXY))
    assert trusted.contains(parse_ip(PROXY))
    assert lookups == ["web"]
    answers["web"] = {"10.20.0.8"}
    clock.now += 31
    assert not trusted.contains(parse_ip(PROXY))
    assert trusted.contains(parse_ip("10.20.0.8"))


def test_an_unresolvable_hostname_trusts_nobody() -> None:
    trusted = TrustedProxies("web", resolve=lambda _: set())
    assert str(resolve_client_ip(PROXY, {CLIENT_IP_HEADER: CLIENT}, trusted)) == PROXY


def test_limits_must_be_positive() -> None:
    with pytest.raises(ValidationError):
        Settings(auth_rate_limit_attempts=0)
    with pytest.raises(ValidationError):
        Settings(auth_rate_limit_window_seconds=0)


def _client(monkeypatch, *, attempts: int, trusted: str = "", peer: str = "testclient"):
    from fastapi.testclient import TestClient

    from athena.api.app import create_app

    settings = get_settings()
    monkeypatch.setattr(settings, "master_key", base64.b64encode(os.urandom(32)).decode())
    monkeypatch.setattr(settings, "auth_rate_limit_attempts", attempts)
    monkeypatch.setattr(settings, "auth_rate_limit_window_seconds", 300)
    monkeypatch.setattr(settings, "trusted_proxies", trusted)
    return TestClient(create_app(), base_url="https://testserver", client=(peer, 50000))


@pytest.fixture
def account(session):
    user = User(
        email=f"rl-{uuid.uuid4().hex[:12]}@example.com",
        password_hash=A.hash_password(PASSWORD),
        role="admin",
    )
    session.add(user)
    session.commit()
    return user


def _login(client, email, password=PASSWORD, headers=None):
    return client.post(
        "/api/v1/auth/login", json={"email": email, "password": password}, headers=headers
    )


def _rate_limit_events(session, subject):
    session.expire_all()
    return (
        session.execute(
            select(AuditEvent)
            .where(AuditEvent.action == "AUTH_RATE_LIMITED", AuditEvent.subject == subject)
            .order_by(AuditEvent.seq)
        )
        .scalars()
        .all()
    )


def test_login_is_refused_with_429_once_an_address_exceeds_its_limit(
    engine, session, monkeypatch, account
):
    peer = f"198.51.100.{uuid.uuid4().int % 250 + 1}"
    client = _client(monkeypatch, attempts=3, peer=peer)
    for _ in range(3):
        assert _login(client, account.email, "wrong-password").status_code == 401

    refused = _login(client, account.email)
    assert refused.status_code == 429
    assert 0 < int(refused.headers["retry-after"]) <= 300
    assert _login(client, account.email).status_code == 429

    events = _rate_limit_events(session, f"ip:{peer}")
    assert len(events) == 1
    assert events[0].detail["route"] == "/api/v1/auth/login"
    assert events[0].detail["ip"] == peer


def test_a_spoofed_client_header_from_an_untrusted_peer_does_not_escape_the_limit(
    engine, monkeypatch, account
):
    client = _client(monkeypatch, attempts=2, peer="198.51.100.200")
    for n in range(2):
        spoof = {CLIENT_IP_HEADER: f"192.0.2.{n + 1}", "x-forwarded-for": f"192.0.2.{n + 1}"}
        assert _login(client, account.email, "wrong", headers=spoof).status_code == 401
    spoof = {CLIENT_IP_HEADER: "192.0.2.99"}
    assert _login(client, account.email, headers=spoof).status_code == 429


def test_a_trusted_proxy_gets_a_bucket_per_forwarded_client(engine, session, monkeypatch, account):
    client = _client(monkeypatch, attempts=2, trusted="10.20.0.0/16", peer=PROXY)
    first = {CLIENT_IP_HEADER: "192.0.2.10"}
    second = {CLIENT_IP_HEADER: "192.0.2.11"}
    assert _login(client, account.email, "wrong", headers=first).status_code == 401
    assert _login(client, account.email, "wrong", headers=first).status_code == 401
    assert _login(client, account.email, headers=first).status_code == 429
    assert _login(client, account.email, headers=second).status_code == 200

    session.expire_all()
    failed = (
        session.execute(
            select(AuditEvent)
            .where(
                AuditEvent.action == "LOGIN_FAILED",
                AuditEvent.subject == f"email:{account.email}",
            )
            .order_by(AuditEvent.seq)
        )
        .scalars()
        .all()
    )
    assert [e.detail["ip"] for e in failed] == ["192.0.2.10", "192.0.2.10"]
    assert len(_rate_limit_events(session, "ip:192.0.2.10")) == 1


def test_step_up_and_mfa_confirm_share_the_address_limit(engine, monkeypatch, account):
    client = _client(monkeypatch, attempts=2, peer="198.51.100.201")
    assert _login(client, account.email).status_code == 200
    step_up = client.post(
        "/api/v1/auth/step-up", json={"email": account.email, "password": "wrong"}
    )
    assert step_up.status_code == 401
    again = client.post("/api/v1/auth/step-up", json={"email": account.email, "password": PASSWORD})
    assert again.status_code == 429
    confirm = client.post("/api/v1/auth/mfa/confirm", json={"code": "000000"})
    assert confirm.status_code == 429
    assert "retry-after" in confirm.headers


def test_bootstrap_is_rate_limited(engine, monkeypatch):
    client = _client(monkeypatch, attempts=1, peer="198.51.100.202")
    body = {"token": "nope", "email": "x@example.com", "password": "correct-horse-battery-x"}
    assert client.post("/api/v1/auth/bootstrap", json=body).status_code != 429
    assert client.post("/api/v1/auth/bootstrap", json=body).status_code == 429


def test_other_routes_are_not_counted(engine, monkeypatch, account):
    client = _client(monkeypatch, attempts=1, peer="198.51.100.203")
    assert _login(client, account.email).status_code == 200
    for _ in range(5):
        assert client.get("/api/v1/auth/me").status_code == 200
    assert client.get("/api/v1/auth/bootstrap-required").status_code == 200


def test_the_account_lockout_still_trips_when_attempts_rotate_addresses(
    engine, session, monkeypatch, account
):
    from athena.api import totp

    client = _client(monkeypatch, attempts=100, trusted=PROXY, peer=PROXY)
    account.mfa_secret = totp.seal_secret(account.id, totp.generate_secret())
    account.mfa_enabled = True
    session.commit()

    failures = get_settings().mfa_lockout_failures
    for n in range(failures):
        body = {"email": account.email, "password": PASSWORD, "totp_code": "000000"}
        headers = {CLIENT_IP_HEADER: f"192.0.2.{100 + n}"}
        assert client.post("/api/v1/auth/login", json=body, headers=headers).status_code == 401

    body = {"email": account.email, "password": PASSWORD, "totp_code": "000000"}
    locked = client.post("/api/v1/auth/login", json=body, headers={CLIENT_IP_HEADER: "192.0.2.200"})
    assert locked.status_code == 429
    assert "authenticator" in locked.json()["detail"]
