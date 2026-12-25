from __future__ import annotations

import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

import pytest
from athena_executor.actions.base import ActionRequest
from athena_executor.grants import GrantVerifier
from athena_executor.registry import ActionRegistry
from athena_executor.service import Executor
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session, sessionmaker

from athena.api import auth as A
from athena.audit import verify_chain
from athena.db.roles import API, EXECUTOR, SIGNER
from athena_signer.keys import GrantKey
from athena_signer.service import SignerService
from athena_signer.webauthn import EDDSA, ES256
from tests.signer_support import (
    RELYING_PARTY,
    FakeAuthenticator,
    make_change_record,
    wipe_signer_state,
)
from tests.test_executor_service import FaultyNoop, SimulatedCrash, Target

PASSWORD = "correct-horse-battery"  # noqa: S105
HOUR = timedelta(hours=1)


@dataclass
class Watched(Target):
    healthy: bool = True
    health_calls: int = 0


class WatchedNoop(FaultyNoop):
    def __init__(self, target: Watched, *, window: timedelta = HOUR, **kwargs: Any) -> None:
        super().__init__(target, **kwargs)
        self.health_window = window

    def verify(self, request: ActionRequest, plan: Any, applied: Any) -> bool:
        self.target.calls.append("verify")
        return self.target.applied[-2:] == list(self.steps)

    def health(self, request: ActionRequest, plan: Any) -> bool:
        self.target.health_calls += 1
        return self.target.healthy


class IrreversibleWatchedNoop(WatchedNoop):
    reversible = False


@pytest.fixture
def users(engine):
    made: dict[str, tuple[uuid.UUID, str]] = {}
    with engine.begin() as connection:
        wipe_signer_state(connection)
        connection.execute(text("DELETE FROM action_autonomy WHERE action_class = 'noop'"))
        connection.execute(
            text(
                "INSERT INTO action_autonomy (action_class, level, updated_by) "
                "VALUES ('noop', 1, 'test')"
            )
        )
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
        connection.execute(text("UPDATE action_autonomy SET max_concurrent = NULL"))
        ids = [user_id for user_id, _ in made.values()]
        connection.execute(text("DELETE FROM app_session WHERE user_id = ANY(:ids)"), {"ids": ids})
        connection.execute(text("DELETE FROM app_user WHERE id = ANY(:ids)"), {"ids": ids})
        connection.execute(text("UPDATE control_state SET halted = false, reason = NULL"))


@pytest.fixture
def grant_key():
    return GrantKey(Ed25519PrivateKey.generate())


@pytest.fixture
def signer(role_engines, grant_key):
    return SignerService(
        key=grant_key,
        relying_party=RELYING_PARTY,
        session_factory=sessionmaker(bind=role_engines[SIGNER], expire_on_commit=False),
        challenge_ttl=timedelta(minutes=2),
        grant_ttl=timedelta(minutes=5),
    )


@pytest.fixture
def approver(signer, users):
    admin = FakeAuthenticator(EDDSA)
    signer.enroll_first_admin(users["admin"][0], admin.registration())
    key = FakeAuthenticator(ES256)
    issued = signer.request_enrolment_challenge(
        admin_id=users["admin"][0],
        user_id=users["approver"][0],
        role="approver",
        registration=key.registration(),
    )
    signer.submit_enrolment(uuid.UUID(issued["challenge_id"]), admin.assertion(issued["challenge"]))
    return key


@pytest.fixture
def issue(engine, signer, users, approver):
    def make(target: str = "asset:fixture") -> tuple[uuid.UUID, uuid.UUID]:
        with engine.begin() as connection:
            change = make_change_record(connection, users["operator"][0], target=target)
        return change, grant_for(change)

    def grant_for(change: uuid.UUID) -> uuid.UUID:
        issued = signer.request_approval_challenge(change, users["approver"][0])
        granted = signer.submit_approval(
            uuid.UUID(issued["challenge_id"]), change, approver.assertion(issued["challenge"])
        )
        return uuid.UUID(granted["grant_id"])

    make.grant_for = grant_for
    return make


def _executor(role_engines, grant_key, *actions, **kwargs) -> Executor:
    return Executor(
        role_engines[EXECUTOR],
        GrantVerifier(grant_key.public_key),
        ActionRegistry(actions),
        **kwargs,
    )


def _record(engine, change):
    with engine.connect() as connection:
        return connection.execute(
            text(
                "SELECT state, claimed_by_grant, health_state, window_ends_at, "
                "rollback_requested_by FROM change_record WHERE id = :id"
            ),
            {"id": change},
        ).one()


def _grant_state(engine, grant):
    with engine.connect() as connection:
        return connection.execute(
            text("SELECT state, outcome FROM approval_grant WHERE id = :id"), {"id": grant}
        ).one()


def _audit(engine, change, actor="executor"):
    with engine.connect() as connection:
        return [
            (row.action, row.detail)
            for row in connection.execute(
                text(
                    "SELECT action, detail FROM audit_event WHERE subject = :s AND actor = :actor "
                    "ORDER BY seq"
                ),
                {"s": f"change_record:{change}", "actor": actor},
            )
        ]


def _actions(engine, change, actor="executor"):
    return [action for action, _ in _audit(engine, change, actor)]


def _chain_ok(engine):
    with Session(engine) as session:
        return verify_chain(session)["intact"] is True


def test_an_action_with_a_window_is_verified_and_watched_under_its_claim(
    engine, role_engines, grant_key, issue
):
    change, grant = issue()
    target = Watched()

    outcome = _executor(role_engines, grant_key, WatchedNoop(target)).run_once()

    assert outcome.record_state == "verified"
    row = _record(engine, change)
    assert (row.state, row.claimed_by_grant, row.health_state) == ("verified", grant, "watching")
    assert row.window_ends_at is not None
    assert tuple(_grant_state(engine, grant)) == ("consumed", "verified")
    applied = _audit(engine, change)[-1]
    assert applied[0] == "CHANGE_APPLIED"
    assert applied[1]["health_window_seconds"] == HOUR.total_seconds()


def test_a_healthy_change_passes_its_watch_when_the_window_ends(
    engine, role_engines, grant_key, issue
):
    change, grant = issue()
    target = Watched()
    executor = _executor(
        role_engines, grant_key, WatchedNoop(target, window=timedelta(milliseconds=300))
    )
    executor.run_once()

    assert executor.watch() == []
    assert _record(engine, change).health_state == "watching"
    time.sleep(0.4)
    outcomes = executor.watch()

    assert [(o.result, o.record_state) for o in outcomes] == [("health_passed", "verified")]
    assert _record(engine, change).health_state == "passed"
    assert target.health_calls == 2
    assert target.applied == ["first", "second"]
    assert _actions(engine, change)[-1] == "CHANGE_HEALTH_PASSED"
    assert executor.watch() == []


def test_a_failing_health_check_in_the_window_rolls_back_under_the_same_claim(
    engine, role_engines, grant_key, issue
):
    change, grant = issue()
    target = Watched()
    executor = _executor(role_engines, grant_key, WatchedNoop(target))
    executor.run_once()
    target.healthy = False

    outcomes = executor.watch()

    assert [o.record_state for o in outcomes] == ["rolled_back"]
    assert target.applied == []
    row = _record(engine, change)
    assert (row.state, row.claimed_by_grant, row.health_state) == ("rolled_back", grant, "failed")
    action, detail = _audit(engine, change)[-1]
    assert action == "CHANGE_ROLLED_BACK"
    assert detail["trigger"] == "health"
    assert detail["grant_id"] == str(grant)
    assert _chain_ok(engine)
    assert executor.watch() == []


def test_health_checks_respect_the_interval(engine, role_engines, grant_key, issue):
    change, _ = issue()
    target = Watched()
    now = [100.0]
    executor = _executor(
        role_engines, grant_key, WatchedNoop(target), health_interval=30, clock=lambda: now[0]
    )
    executor.run_once()

    executor.watch()
    executor.watch()
    assert target.health_calls == 1
    now[0] += 31
    executor.watch()
    assert target.health_calls == 2


def test_an_executor_crash_inside_the_window_is_watched_after_restart(
    engine, role_engines, grant_key, issue
):
    change, grant = issue()
    target = Watched()
    _executor(role_engines, grant_key, WatchedNoop(target)).run_once()
    target.healthy = False

    restarted = _executor(role_engines, grant_key, WatchedNoop(target))
    assert restarted.recover() == []
    outcomes = restarted.watch()

    assert [o.record_state for o in outcomes] == ["rolled_back"]
    assert target.applied == []
    assert _record(engine, change).state == "rolled_back"


def test_a_crash_during_a_health_rollback_leaves_the_watch_for_the_next_pass(
    engine, role_engines, grant_key, issue
):
    change, grant = issue()
    target = Watched()
    _executor(role_engines, grant_key, WatchedNoop(target)).run_once()
    target.healthy = False

    def crash(stage, _grant_id):
        if stage == "watch_before_commit":
            raise SimulatedCrash(stage)

    with pytest.raises(SimulatedCrash):
        _executor(role_engines, grant_key, WatchedNoop(target), hook=crash).watch()
    row = _record(engine, change)
    assert (row.state, row.health_state) == ("verified", "watching")
    assert "CHANGE_ROLLED_BACK" not in _actions(engine, change)

    outcomes = _executor(role_engines, grant_key, WatchedNoop(target)).watch()

    assert [o.record_state for o in outcomes] == ["rolled_back"]
    assert target.calls.count("rollback") == 2
    assert _actions(engine, change).count("CHANGE_ROLLED_BACK") == 1


def test_a_crash_mid_apply_recovers_as_verified_and_is_then_watched(
    engine, role_engines, grant_key, issue
):
    change, grant = issue()
    target = Watched()

    def crash(stage, _grant_id):
        if stage == "before_finalize":
            raise SimulatedCrash(stage)

    with pytest.raises(SimulatedCrash):
        _executor(role_engines, grant_key, WatchedNoop(target), hook=crash).run_once()

    restarted = _executor(role_engines, grant_key, WatchedNoop(target))
    assert [o.record_state for o in restarted.recover()] == ["verified"]
    assert _record(engine, change).health_state == "watching"
    target.healthy = False
    assert [o.record_state for o in restarted.watch()] == ["rolled_back"]


def test_an_irreversible_action_failing_its_health_check_needs_a_human(
    engine, role_engines, grant_key, issue
):
    change, _ = issue()
    target = Watched()
    executor = _executor(role_engines, grant_key, IrreversibleWatchedNoop(target))
    executor.run_once()
    target.healthy = False

    outcomes = executor.watch()

    assert [o.record_state for o in outcomes] == ["needs_human"]
    assert "rollback" not in target.calls
    assert target.applied == ["first", "second"]
    row = _record(engine, change)
    assert (row.state, row.health_state) == ("needs_human", "failed")
    assert _actions(engine, change)[-1] == "CHANGE_NEEDS_HUMAN"


def test_an_action_without_a_window_is_final_once_verified(engine, role_engines, grant_key, issue):
    change, _ = issue()
    target = Watched()
    executor = _executor(role_engines, grant_key, WatchedNoop(target, window=timedelta(0)))
    executor.run_once()

    row = _record(engine, change)
    assert (row.state, row.health_state, row.window_ends_at) == ("verified", "none", None)
    assert executor.watch() == []
    assert target.health_calls == 0


def test_a_revoked_grant_is_never_claimed(engine, role_engines, grant_key, issue):
    change, grant = issue()
    with engine.begin() as connection:
        connection.execute(
            text("UPDATE approval_grant SET state = 'revoked', outcome = 'revoked' WHERE id = :id"),
            {"id": grant},
        )
    target = Watched()

    assert _executor(role_engines, grant_key, WatchedNoop(target)).run_once() is None
    assert target.calls == []
    assert _record(engine, change).state == "approved"
    assert tuple(_grant_state(engine, grant)) == ("revoked", "revoked")
    assert _actions(engine, change) == []


def test_a_deferred_grant_that_is_then_revoked_is_never_claimed(
    engine, role_engines, grant_key, issue
):
    first, _ = issue("asset:one")
    second, deferred = issue("asset:two")
    with engine.begin() as connection:
        connection.execute(
            text("UPDATE action_autonomy SET max_concurrent = 1 WHERE action_class = 'noop'")
        )
    target = Watched()
    executor = _executor(role_engines, grant_key, WatchedNoop(target))
    assert executor.run_once().record_state == "verified"
    assert executor.run_once().result == "deferred"
    with engine.begin() as connection:
        connection.execute(
            text("UPDATE approval_grant SET state = 'revoked' WHERE id = :id"), {"id": deferred}
        )
        connection.execute(text("UPDATE action_autonomy SET max_concurrent = NULL"))

    assert executor.run_once() is None
    assert executor.run_once() is None
    assert _record(engine, second).state == "approved"
    assert target.calls.count("apply") == 1


def test_the_executor_defers_past_the_concurrency_limit_and_audits_once(
    engine, role_engines, grant_key, issue
):
    first, first_grant = issue("asset:one")
    second, second_grant = issue("asset:two")
    with engine.begin() as connection:
        connection.execute(
            text("UPDATE action_autonomy SET max_concurrent = 1 WHERE action_class = 'noop'")
        )
    target = Watched()
    executor = _executor(
        role_engines, grant_key, WatchedNoop(target, window=timedelta(milliseconds=300))
    )

    assert executor.run_once().grant_id == first_grant
    deferred = executor.run_once()
    assert (deferred.result, deferred.grant_id) == ("deferred", second_grant)
    assert executor.run_once() is None
    assert executor.run_once().result == "deferred"
    assert _actions(engine, second) == ["GRANT_DEFERRED"]
    assert _audit(engine, second)[0][1]["code"] == "concurrency"
    assert tuple(_grant_state(engine, second_grant)) == ("issued", None)

    time.sleep(0.4)
    executor.watch()
    assert _record(engine, first).health_state == "passed"
    claimed = _next_pass(executor)
    assert (claimed.grant_id, claimed.record_state) == (second_grant, "verified")
    assert target.calls.count("apply") == 2


def _next_pass(executor):
    return executor.run_once() or executor.run_once()


def _rollout(engine, users, canary, fleet):
    group = uuid.uuid4()
    with engine.begin() as connection:
        for change, stage in ((canary, "canary"), (fleet, "fleet")):
            connection.execute(
                text(
                    "INSERT INTO approval_proposal (change_record_id, source, summary, "
                    "rollout_group, rollout_stage, requested_by) VALUES (:c, 'planner', "
                    "'rollout', :g, :stage, 'test')"
                ),
                {"c": change, "g": group, "stage": stage},
            )


def test_the_executor_holds_the_fleet_until_its_canary_is_verified_and_healthy(
    engine, role_engines, grant_key, issue, users
):
    with engine.begin() as connection:
        canary = make_change_record(connection, users["operator"][0], target="asset:canary")
        fleet = make_change_record(connection, users["operator"][0], target="asset:fleet")
    _rollout(engine, users, canary, fleet)
    fleet_grant = issue.grant_for(fleet)
    target = Watched()
    executor = _executor(
        role_engines, grant_key, WatchedNoop(target, window=timedelta(milliseconds=300))
    )

    held = executor.run_once()
    assert (held.result, held.grant_id) == ("deferred", fleet_grant)
    assert _audit(engine, fleet)[0][1]["code"] == "canary_pending"
    assert target.calls == []

    canary_grant = issue.grant_for(canary)
    assert executor.run_once().grant_id == canary_grant
    assert executor.run_once() is None
    assert executor.run_once().result == "deferred"

    time.sleep(0.4)
    executor.watch()
    claimed = _next_pass(executor)
    assert (claimed.grant_id, claimed.record_state) == (fleet_grant, "verified")


def test_two_executors_share_the_limit(engine, role_engines, grant_key, issue):
    issue("asset:one")
    issue("asset:two")
    with engine.begin() as connection:
        connection.execute(
            text("UPDATE action_autonomy SET max_concurrent = 1 WHERE action_class = 'noop'")
        )
    target = Watched()
    one = _executor(role_engines, grant_key, WatchedNoop(target))
    two = _executor(role_engines, grant_key, WatchedNoop(target))

    results = [one.run_once(), two.run_once(), one.run_once(), two.run_once()]

    assert [r.record_state for r in results if r is not None and r.record_state] == ["verified"]
    assert target.calls.count("apply") == 1


def _api(role_engines, monkeypatch):
    import athena.db.base as base
    from athena.api.app import create_app

    api_engine = role_engines[API]
    monkeypatch.setattr(base, "_engine", api_engine)
    monkeypatch.setattr(
        base, "_factory", sessionmaker(bind=api_engine, expire_on_commit=False, future=True)
    )
    return create_app()


def _client(app, users, role, *, step_up=True):
    from fastapi.testclient import TestClient

    client = TestClient(app, base_url="https://testserver")
    body = {"email": users[role][1], "password": PASSWORD}
    assert client.post("/api/v1/auth/login", json=body).status_code == 200
    if step_up:
        assert client.post("/api/v1/auth/step-up", json=body).status_code == 200
    return client


def test_an_approver_requests_a_rollback_that_the_executor_carries_out(
    engine, role_engines, grant_key, issue, users, monkeypatch
):
    change, grant = issue()
    target = Watched()
    executor = _executor(role_engines, grant_key, WatchedNoop(target))
    executor.run_once()
    client = _client(_api(role_engines, monkeypatch), users, "approver")

    response = client.post(
        f"/api/v1/change-records/{change}/rollback", json={"reason": "drill: undo the change"}
    )

    assert response.status_code == 202, response.text
    body = response.json()
    assert body["rollback_requested_by"] == f"user:{users['approver'][0]}"
    assert body["rollback_reason"] == "drill: undo the change"
    assert body["verifications"] == []
    requested = _actions(engine, change, f"user:{users['approver'][0]}")
    assert requested[-1] == "CHANGE_ROLLBACK_REQUESTED"

    outcomes = executor.watch()

    assert [o.record_state for o in outcomes] == ["rolled_back"]
    assert target.applied == []
    row = _record(engine, change)
    assert (row.state, row.claimed_by_grant, row.health_state) == (
        "rolled_back",
        grant,
        "cancelled",
    )
    action, detail = _audit(engine, change)[-1]
    assert action == "CHANGE_ROLLED_BACK"
    assert detail["trigger"] == "human"
    assert detail["requested_by"] == body["rollback_requested_by"]
    assert target.health_calls == 0

    again = client.post(f"/api/v1/change-records/{change}/rollback", json={"reason": "again"})
    assert again.status_code == 409


class SlowWatchedNoop(WatchedNoop):
    """Holds its health check and its rollback open until the test lets each one go."""

    def __init__(self, target: Watched, **kwargs: Any) -> None:
        super().__init__(target, **kwargs)
        self.checking, self.checked = threading.Event(), threading.Event()
        self.undoing, self.undone = threading.Event(), threading.Event()

    def health(self, request: ActionRequest, plan: Any) -> bool:
        answer = super().health(request, plan)
        self.checking.set()
        assert self.checked.wait(20)
        return answer

    def rollback(self, request: ActionRequest, plan: Any, applied: Any) -> None:
        self.undoing.set()
        assert self.undone.wait(20)
        super().rollback(request, plan, applied)


def _unlocked(engine, change):
    """Fails at once if any transaction still holds the change record."""
    with engine.begin() as connection:
        connection.execute(
            text("SELECT id FROM change_record WHERE id = :id FOR UPDATE NOWAIT"), {"id": change}
        ).one()


@pytest.mark.parametrize("healthy", [True, False])
def test_a_rollback_requested_during_a_health_check_wins_and_runs_once(
    engine, role_engines, grant_key, issue, users, monkeypatch, healthy
):
    change, grant = issue()
    target = Watched(healthy=healthy)
    action = SlowWatchedNoop(target)
    executor = _executor(role_engines, grant_key, action)
    other = _executor(role_engines, grant_key, action)
    executor.run_once()
    client = _client(_api(role_engines, monkeypatch), users, "approver")

    with ThreadPoolExecutor(1) as pool:
        watching = pool.submit(executor.watch)
        try:
            assert action.checking.wait(20)
            _unlocked(engine, change)
            asked = client.post(f"/api/v1/change-records/{change}/rollback", json={"reason": "no"})
            assert asked.status_code == 202, asked.text
            action.checked.set()

            assert action.undoing.wait(20)
            _unlocked(engine, change)
            with engine.connect() as connection:
                started = connection.execute(
                    text("SELECT rollback_started_at FROM approval_grant WHERE id = :id"),
                    {"id": grant},
                ).scalar_one()
            assert started is not None, "the mark is committed before the rollback runs"
            assert other.watch() == [], "the grant lock keeps a second executor off it"
        finally:
            action.checked.set()
            action.undone.set()
        outcomes = watching.result(20)

    assert [o.record_state for o in outcomes] == ["rolled_back"]
    assert target.calls.count("rollback") == 1
    assert target.health_calls == 1, "a requested rollback needs no further health check"
    assert _audit(engine, change)[-1][1]["trigger"] == "human"
    assert _record(engine, change).health_state == "cancelled"


def test_a_health_answer_that_arrives_after_another_executor_rolled_back_changes_nothing(
    engine, role_engines, grant_key, issue
):
    change, _ = issue()
    target = Watched(healthy=True)
    slow = SlowWatchedNoop(target, window=timedelta(milliseconds=50))
    first = _executor(role_engines, grant_key, slow)
    second = _executor(role_engines, grant_key, WatchedNoop(target))
    first.run_once()
    time.sleep(0.1)

    with ThreadPoolExecutor(1) as pool:
        watching = pool.submit(first.watch)
        try:
            assert slow.checking.wait(20)
            target.healthy = False
            assert [o.record_state for o in second.watch()] == ["rolled_back"]
        finally:
            slow.checked.set()
            slow.undone.set()
        assert watching.result(20) == []

    assert _record(engine, change).state == "rolled_back"
    assert target.calls.count("rollback") == 1
    assert "CHANGE_HEALTH_PASSED" not in _actions(engine, change)


def _audit_any(engine, change):
    with engine.connect() as connection:
        return [
            (row.action, row.actor)
            for row in connection.execute(
                text("SELECT action, actor FROM audit_event WHERE subject = :s ORDER BY seq"),
                {"s": f"change_record:{change}"},
            )
        ]


def test_rollback_is_refused_outside_the_window_and_audited(
    engine, role_engines, grant_key, issue, users, monkeypatch
):
    change, _ = issue()
    _executor(role_engines, grant_key, WatchedNoop(Watched(), window=timedelta(0))).run_once()
    app = _api(role_engines, monkeypatch)
    approver = _client(app, users, "approver")

    refused = approver.post(f"/api/v1/change-records/{change}/rollback", json={"reason": "late"})

    assert refused.status_code == 409
    denied = ("CHANGE_ROLLBACK_DENIED", f"user:{users['approver'][0]}")
    assert denied in _audit_any(engine, change)
    assert _record(engine, change).rollback_requested_by is None


def test_rollback_is_refused_before_the_change_is_verified(
    engine, role_engines, issue, users, monkeypatch
):
    change, _ = issue()
    approver = _client(_api(role_engines, monkeypatch), users, "approver")

    refused = approver.post(f"/api/v1/change-records/{change}/rollback", json={"reason": "early"})

    assert refused.status_code == 409
    assert _record(engine, change).state == "approved"


@pytest.mark.parametrize(
    ("role", "step_up", "code"), [("operator", True, 403), ("approver", False, 403)]
)
def test_rollback_needs_an_approver_with_a_fresh_step_up(
    engine, role_engines, grant_key, issue, users, monkeypatch, role, step_up, code
):
    change, _ = issue()
    _executor(role_engines, grant_key, WatchedNoop(Watched())).run_once()
    client = _client(_api(role_engines, monkeypatch), users, role, step_up=step_up)

    response = client.post(f"/api/v1/change-records/{change}/rollback", json={"reason": "no"})

    assert response.status_code == code
    assert _record(engine, change).rollback_requested_by is None


def test_the_record_read_shows_the_watch(
    engine, role_engines, grant_key, issue, users, monkeypatch
):
    change, _ = issue()
    _executor(role_engines, grant_key, WatchedNoop(Watched())).run_once()
    viewer = _client(_api(role_engines, monkeypatch), users, "viewer", step_up=False)

    body = viewer.get(f"/api/v1/change-records/{change}").json()

    assert body["health_state"] == "watching"
    assert body["window_ends_at"] is not None
    assert body["verifications"] == []


def test_the_record_list_pages_newest_first_with_watch_and_verifications(
    engine, role_engines, grant_key, issue, users, monkeypatch
):
    watched, _ = issue()
    _executor(role_engines, grant_key, WatchedNoop(Watched())).run_once()
    waiting, _ = issue("asset:second")
    viewer = _client(_api(role_engines, monkeypatch), users, "viewer", step_up=False)

    first = viewer.get("/api/v1/change-records", params={"limit": 1}).json()
    second = viewer.get("/api/v1/change-records", params={"limit": 1, "offset": 1}).json()

    assert (first["total"], first["limit"], first["offset"]) == (2, 1, 0)
    assert [r["id"] for r in first["change_records"]] == [str(waiting)]
    assert first["change_records"][0]["state"] == "approved"
    [shown] = second["change_records"]
    assert shown["id"] == str(watched)
    assert (shown["state"], shown["health_state"]) == ("verified", "watching")
    assert shown["window_ends_at"] is not None
    assert shown["verifications"] == []

    verified = viewer.get("/api/v1/change-records", params={"state": "verified"}).json()
    assert [r["id"] for r in verified["change_records"]] == [str(watched)]
    assert verified["total"] == 1
    assert viewer.get("/api/v1/change-records", params={"state": "bogus"}).status_code == 422
    assert viewer.get("/api/v1/change-records", params={"limit": 0}).status_code == 422


def _refused(engine, statement, params):
    with pytest.raises(DBAPIError):
        with engine.begin() as connection:
            connection.execute(text(statement), params)


def test_the_guard_keeps_verified_final_unless_watched_or_rollback_requested(
    engine, role_engines, grant_key, issue
):
    change, _ = issue()
    _executor(role_engines, grant_key, WatchedNoop(Watched(), window=timedelta(0))).run_once()
    executor_engine = role_engines[EXECUTOR]

    _refused(
        executor_engine,
        "UPDATE change_record SET state = 'rolled_back' WHERE id = :id",
        {"id": change},
    )
    _refused(
        executor_engine,
        "UPDATE change_record SET health_state = 'watching', window_ends_at = now() WHERE id = :id",
        {"id": change},
    )
    _refused(
        role_engines[API],
        "UPDATE change_record SET rollback_requested_at = now(), rollback_requested_by = 'x', "
        "rollback_reason = 'y' WHERE id = :id",
        {"id": change},
    )


def test_the_guard_sets_a_window_once_and_a_rollback_request_once(
    engine, role_engines, grant_key, issue
):
    change, _ = issue()
    _executor(role_engines, grant_key, WatchedNoop(Watched())).run_once()

    _refused(
        role_engines[EXECUTOR],
        "UPDATE change_record SET window_ends_at = now() + interval '9 days' WHERE id = :id",
        {"id": change},
    )
    with role_engines[API].begin() as connection:
        connection.execute(
            text(
                "UPDATE change_record SET rollback_requested_at = now(), "
                "rollback_requested_by = 'user:a', rollback_reason = 'r' WHERE id = :id"
            ),
            {"id": change},
        )
    _refused(
        role_engines[API],
        "UPDATE change_record SET rollback_requested_by = 'user:b' WHERE id = :id",
        {"id": change},
    )
    _refused(
        role_engines[API],
        "UPDATE change_record SET state = 'rolled_back' WHERE id = :id",
        {"id": change},
    )


@pytest.mark.parametrize(
    ("role", "statement"),
    [
        (EXECUTOR, "UPDATE change_record SET attention_notified_at = now()"),
        (EXECUTOR, "UPDATE change_record SET rollback_reason = 'x'"),
        (EXECUTOR, "SELECT requested_by FROM approval_proposal LIMIT 1"),
        (EXECUTOR, "SELECT updated_by FROM action_autonomy LIMIT 1"),
        (EXECUTOR, "SELECT 1 FROM verification_run LIMIT 1"),
        (API, "UPDATE change_record SET health_state = 'passed'"),
        (API, "UPDATE change_record SET attention_notified_at = now()"),
        (API, "INSERT INTO verification_run (finding_id) VALUES (gen_random_uuid())"),
    ],
)
def test_the_api_and_executor_reach_only_their_lifecycle_columns(role_engines, role, statement):
    _refused(role_engines[role], statement, {})


def _window(engine, kind, *, action_class="noop"):
    with engine.begin() as connection:
        return connection.execute(
            text(
                "INSERT INTO change_window (kind, action_class, starts_at, ends_at, reason, "
                "created_by) VALUES (:kind, :a, now() - interval '1 minute', "
                "now() + interval '1 hour', 'drill', 'test') RETURNING id"
            ),
            {"kind": kind, "a": action_class},
        ).scalar_one()


def _clear_windows(engine):
    with engine.begin() as connection:
        connection.execute(text("DELETE FROM change_window"))
        connection.execute(text("UPDATE action_autonomy SET requires_window = false"))


def test_the_executor_defers_during_a_freeze_until_it_is_cancelled(
    engine, role_engines, grant_key, issue
):
    change, grant = issue()
    freeze = _window(engine, "freeze")
    target = Watched()
    executor = _executor(role_engines, grant_key, WatchedNoop(target))
    try:
        held = executor.run_once()
        assert (held.result, held.grant_id) == ("deferred", grant)
        assert _audit(engine, change)[0][1]["code"] == "frozen"
        assert target.calls == []
        with engine.begin() as connection:
            connection.execute(
                text(
                    "UPDATE change_window SET cancelled_at = now(), cancelled_by = 'test' "
                    "WHERE id = :id"
                ),
                {"id": freeze},
            )
        assert _next_pass(executor).record_state == "verified"
    finally:
        _clear_windows(engine)


def test_the_executor_defers_outside_a_required_maintenance_window(
    engine, role_engines, grant_key, issue
):
    change, grant = issue()
    with engine.begin() as connection:
        connection.execute(
            text("UPDATE action_autonomy SET requires_window = true WHERE action_class = 'noop'")
        )
    target = Watched()
    executor = _executor(role_engines, grant_key, WatchedNoop(target))
    try:
        held = executor.run_once()
        assert held.result == "deferred"
        assert _audit(engine, change)[0][1]["code"] == "outside_window"
        _window(engine, "maintenance")
        assert _next_pass(executor).record_state == "verified"
    finally:
        _clear_windows(engine)
