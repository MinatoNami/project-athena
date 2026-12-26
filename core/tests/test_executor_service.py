from __future__ import annotations

import secrets
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any

import pytest
from athena_executor.actions.base import Action, ActionRequest
from athena_executor.credentials import context_factory
from athena_executor.grants import GrantVerifier
from athena_executor.registry import ActionRegistry, default_registry
from athena_executor.service import Executor
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy import text
from sqlalchemy.orm import Session, sessionmaker

from athena.approvals.controls import configure_autonomy
from athena.approvals.plans import dry_run
from athena.audit import verify_chain
from athena.db.models import RuntimePolicy
from athena.db.roles import EXECUTOR, SIGNER
from athena.runtime.deployments import deployment_parameters, node_states, record_deployments
from athena.runtime.policy import ProtectFile
from athena.runtime.store import create_from_spec, validate_stored
from athena_signer.keys import GrantKey
from athena_signer.service import SignerService
from athena_signer.webauthn import EDDSA, ES256
from tests.signer_support import (
    RELYING_PARTY,
    FakeAuthenticator,
    MovableClock,
    drop_finding,
    make_change_record,
    make_finding,
    make_user,
    wipe_signer_state,
)


class SimulatedCrash(BaseException):
    pass


@dataclass
class Target:
    applied: list[str] = field(default_factory=list)
    calls: list[str] = field(default_factory=list)


class FaultyNoop(Action):
    name = "noop"
    steps = ("first", "second")

    def __init__(
        self,
        target: Target,
        *,
        crash_after_first: bool = False,
        hold: threading.Event | None = None,
        entered: threading.Event | None = None,
    ) -> None:
        self.target = target
        self.crash_after_first = crash_after_first
        self.hold = hold
        self.entered = entered

    def plan(self, request: ActionRequest) -> dict[str, Any]:
        return {"action": "noop", "target": request.target, "changes": []}

    def apply(self, request: ActionRequest, plan: Any) -> dict[str, Any]:
        self.target.calls.append("apply")
        if self.entered is not None:
            self.entered.set()
        if self.hold is not None:
            assert self.hold.wait(10)
        for step in self.steps:
            self.target.applied.append(step)
            if self.crash_after_first:
                raise SimulatedCrash(step)
        return {"changed": len(self.steps)}

    def verify(self, request: ActionRequest, plan: Any, applied: Any) -> bool:
        self.target.calls.append("verify")
        return self.target.applied == list(self.steps)

    def rollback(self, request: ActionRequest, plan: Any, applied: Any) -> None:
        self.target.calls.append("rollback")
        self.target.applied.clear()


class IrreversibleFaultyNoop(FaultyNoop):
    reversible = False


@pytest.fixture
def people(engine):
    with engine.begin() as connection:
        wipe_signer_state(connection)
        made = {
            "requester": make_user(connection, "operator"),
            "approver": make_user(connection, "approver"),
            "admin": make_user(connection, "admin"),
        }
    yield made
    with engine.begin() as connection:
        wipe_signer_state(connection)
        connection.execute(
            text("DELETE FROM app_user WHERE id = ANY(:ids)"), {"ids": list(made.values())}
        )
        connection.execute(text("UPDATE control_state SET halted = false, reason = NULL"))


@pytest.fixture
def clock():
    return MovableClock()


@pytest.fixture
def grant_key():
    return GrantKey(Ed25519PrivateKey.generate())


@pytest.fixture
def signer(role_engines, grant_key, clock):
    return SignerService(
        key=grant_key,
        relying_party=RELYING_PARTY,
        session_factory=sessionmaker(bind=role_engines[SIGNER], expire_on_commit=False),
        clock=clock,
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


@pytest.fixture
def change(engine, people):
    with engine.begin() as connection:
        return make_change_record(connection, people["requester"])


@pytest.fixture
def grant(signer, people, approver, change):
    return _approve(signer, people, approver, change)


def _approve(signer, people, approver, change) -> uuid.UUID:
    issued = signer.request_approval_challenge(change, people["approver"])
    granted = signer.submit_approval(
        uuid.UUID(issued["challenge_id"]), change, approver.assertion(issued["challenge"])
    )
    return uuid.UUID(granted["grant_id"])


def _executor(role_engines, grant_key, registry=None, **kwargs) -> Executor:
    return Executor(
        role_engines[EXECUTOR],
        GrantVerifier(grant_key.public_key),
        registry or default_registry(),
        **kwargs,
    )


def _states(engine, grant_id, change_id):
    with engine.connect() as connection:
        grant = connection.execute(
            text("SELECT state, outcome FROM approval_grant WHERE id = :id"), {"id": grant_id}
        ).one()
        record = connection.execute(
            text("SELECT state, claimed_by_grant FROM change_record WHERE id = :id"),
            {"id": change_id},
        ).one()
    return grant.state, grant.outcome, record.state, record.claimed_by_grant


def _audit(engine, change_id):
    with engine.connect() as connection:
        return [
            row.action
            for row in connection.execute(
                text(
                    "SELECT action FROM audit_event WHERE subject = :s AND actor = 'executor' "
                    "ORDER BY seq"
                ),
                {"s": f"change_record:{change_id}"},
            )
        ]


def _chain_ok(engine):
    with Session(engine) as session:
        return verify_chain(session)["intact"] is True


def test_an_approved_noop_is_claimed_applied_verified_and_audited(
    engine, role_engines, grant_key, grant, change
):
    outcome = _executor(role_engines, grant_key).run_once()

    assert outcome.grant_id == grant
    assert outcome.record_state == "verified"
    assert _states(engine, grant, change) == ("consumed", "verified", "verified", grant)
    assert _audit(engine, change) == ["GRANT_CLAIMED", "CHANGE_APPLIED"]
    assert _chain_ok(engine)
    assert _executor(role_engines, grant_key).run_once() is None


def test_a_halt_refuses_once_and_leaves_the_grant_issued_until_resumed(
    engine, role_engines, grant_key, grant, change
):
    with engine.begin() as connection:
        connection.execute(text("UPDATE control_state SET halted = true, reason = 'drill'"))
    target = Target()
    executor = _executor(role_engines, grant_key, ActionRegistry([FaultyNoop(target)]))

    assert executor.run_once().result == "halted"
    assert executor.run_once() is None
    assert _states(engine, grant, change) == ("issued", None, "approved", None)
    assert _audit(engine, change) == ["GRANT_REFUSED_HALTED"]
    assert target.calls == []

    with engine.begin() as connection:
        connection.execute(text("UPDATE control_state SET halted = false, reason = NULL"))
    assert executor.run_once().record_state == "verified"
    assert target.applied == ["first", "second"]


def test_a_claim_waits_for_an_uncommitted_halt_and_then_refuses(
    engine, role_engines, grant_key, grant, change
):
    from athena.control import CONTROL_LOCK_KEY

    target = Target()
    executor = _executor(role_engines, grant_key, ActionRegistry([FaultyNoop(target)]))
    results: list[Any] = []
    with engine.connect() as admin:
        admin.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": CONTROL_LOCK_KEY})
        admin.execute(text("UPDATE control_state SET halted = true, reason = 'drill'"))
        worker = threading.Thread(target=lambda: results.append(executor.run_once()))
        worker.start()
        worker.join(timeout=0.5)
        assert worker.is_alive()
        admin.commit()
    worker.join(timeout=10)

    assert results[0].result == "halted"
    assert target.calls == []
    assert _states(engine, grant, change) == ("issued", None, "approved", None)


def test_a_halt_committed_during_an_admitted_apply_does_not_stop_that_apply(
    engine, role_engines, grant_key, grant, change
):
    from athena.control import is_halted, set_halt

    target = Target()
    hold, entered = threading.Event(), threading.Event()
    executor = _executor(
        role_engines, grant_key, ActionRegistry([FaultyNoop(target, hold=hold, entered=entered)])
    )
    results: list[Any] = []
    worker = threading.Thread(target=lambda: results.append(executor.run_once()))
    worker.start()
    try:
        assert entered.wait(10)
        with Session(engine) as session:
            session.execute(text("SET LOCAL lock_timeout = '5s'"))
            set_halt(session, halted=True, reason="late", actor="test")
            session.commit()
        with Session(engine) as session:
            assert is_halted(session)
        assert _states(engine, grant, change) == ("applying", None, "applying", grant)
        assert target.calls == ["apply"]
        assert target.applied == []
    finally:
        hold.set()
        worker.join(10)

    assert not worker.is_alive()
    assert results[0].record_state == "verified"
    assert target.calls == ["apply", "verify"]
    assert target.applied == ["first", "second"]
    assert _states(engine, grant, change) == ("consumed", "verified", "verified", grant)
    assert _audit(engine, change) == ["GRANT_CLAIMED", "CHANGE_APPLIED"]


def test_an_expired_grant_is_retired_without_a_claim(
    engine, role_engines, grant_key, signer, people, approver, change, clock
):
    clock.advance(minutes=-10)
    stale = _approve(signer, people, approver, change)

    outcome = _executor(role_engines, grant_key).run_once()

    assert outcome.result == "expired"
    assert _states(engine, stale, change) == ("expired", "expired", "approved", None)
    assert _audit(engine, change) == ["GRANT_EXPIRED"]


def test_a_grant_from_an_untrusted_key_is_rejected_without_a_claim(
    engine, role_engines, grant, change
):
    stranger = GrantKey(Ed25519PrivateKey.generate())

    outcome = _executor(role_engines, stranger).run_once()

    assert outcome.result == "consumed"
    state, result, record_state, claimed = _states(engine, grant, change)
    assert (state, record_state, claimed) == ("consumed", "approved", None)
    assert result.startswith("rejected")
    assert _audit(engine, change) == ["GRANT_REJECTED"]


def test_a_crash_after_the_first_side_effect_is_rolled_back_on_restart(
    engine, role_engines, grant_key, grant, change
):
    target = Target()
    crashing = _executor(
        role_engines, grant_key, ActionRegistry([FaultyNoop(target, crash_after_first=True)])
    )
    with pytest.raises(SimulatedCrash):
        crashing.run_once()
    assert target.applied == ["first"]
    assert _states(engine, grant, change) == ("applying", None, "applying", grant)

    restarted = _executor(role_engines, grant_key, ActionRegistry([FaultyNoop(target)]))
    outcomes = restarted.recover()

    assert [o.record_state for o in outcomes] == ["rolled_back"]
    assert target.applied == []
    assert target.calls[-2:] == ["verify", "rollback"]
    assert _states(engine, grant, change) == ("consumed", "rolled_back", "rolled_back", grant)
    assert _audit(engine, change) == ["GRANT_CLAIMED", "CHANGE_RECOVERED"]
    assert restarted.recover() == []
    assert _chain_ok(engine)


def test_a_crash_during_recovery_finalization_leaves_both_applying_for_the_next_restart(
    engine, role_engines, grant_key, grant, change
):
    target = Target()
    with pytest.raises(SimulatedCrash):
        _executor(
            role_engines, grant_key, ActionRegistry([FaultyNoop(target, crash_after_first=True)])
        ).run_once()

    def crash_in_finalize(stage, _grant_id):
        if stage == "finalize_before_commit":
            raise SimulatedCrash(stage)

    with pytest.raises(SimulatedCrash):
        _executor(
            role_engines, grant_key, ActionRegistry([FaultyNoop(target)]), hook=crash_in_finalize
        ).recover()
    assert _states(engine, grant, change) == ("applying", None, "applying", grant)
    assert _audit(engine, change) == ["GRANT_CLAIMED"]

    outcomes = _executor(role_engines, grant_key, ActionRegistry([FaultyNoop(target)])).recover()

    assert [o.record_state for o in outcomes] == ["rolled_back"]
    assert target.applied == []
    assert target.calls.count("rollback") == 2
    assert _states(engine, grant, change) == ("consumed", "rolled_back", "rolled_back", grant)
    assert _audit(engine, change) == ["GRANT_CLAIMED", "CHANGE_RECOVERED"]


def test_a_crash_before_finalizing_a_completed_apply_recovers_as_verified(
    engine, role_engines, grant_key, grant, change
):
    target = Target()

    def crash_before_finalize(stage, _grant_id):
        if stage == "before_finalize":
            raise SimulatedCrash(stage)

    with pytest.raises(SimulatedCrash):
        _executor(
            role_engines,
            grant_key,
            ActionRegistry([FaultyNoop(target)]),
            hook=crash_before_finalize,
        ).run_once()

    outcomes = _executor(role_engines, grant_key, ActionRegistry([FaultyNoop(target)])).recover()

    assert [o.record_state for o in outcomes] == ["verified"]
    assert target.applied == ["first", "second"]
    assert _states(engine, grant, change) == ("consumed", "verified", "verified", grant)


def test_an_interrupted_irreversible_action_needs_a_human_and_is_not_rolled_back(
    engine, role_engines, grant_key, grant, change
):
    target = Target()
    with pytest.raises(SimulatedCrash):
        _executor(
            role_engines,
            grant_key,
            ActionRegistry([IrreversibleFaultyNoop(target, crash_after_first=True)]),
        ).run_once()

    outcomes = _executor(
        role_engines, grant_key, ActionRegistry([IrreversibleFaultyNoop(target)])
    ).recover()

    assert [o.record_state for o in outcomes] == ["needs_human"]
    assert target.applied == ["first"]
    assert "rollback" not in target.calls
    assert _states(engine, grant, change) == ("consumed", "needs_human", "needs_human", grant)


def test_two_grants_for_one_record_let_exactly_one_apply(
    engine, role_engines, grant_key, signer, people, approver, change
):
    first = _approve(signer, people, approver, change)
    second = _approve(signer, people, approver, change)
    target = Target()
    hold, entered = threading.Event(), threading.Event()
    winner = _executor(
        role_engines, grant_key, ActionRegistry([FaultyNoop(target, hold=hold, entered=entered)])
    )
    loser = _executor(role_engines, grant_key, ActionRegistry([FaultyNoop(target)]))
    results: dict[str, Any] = {}
    thread = threading.Thread(target=lambda: results.setdefault("winner", winner.run_once()))
    thread.start()
    try:
        assert entered.wait(10)
        results["loser"] = loser.run_once()
        assert loser.recover() == []
    finally:
        hold.set()
        thread.join(10)

    assert results["loser"].result == "lost_claim"
    assert results["winner"].record_state == "verified"
    assert target.calls.count("apply") == 1
    applied, lost = results["winner"].grant_id, results["loser"].grant_id
    assert {applied, lost} == {first, second}
    assert _states(engine, applied, change) == ("consumed", "verified", "verified", applied)
    assert _states(engine, lost, change)[:2] == ("consumed", "lost_claim")
    assert "GRANT_LOST_CLAIM" in _audit(engine, change)

    with role_engines[EXECUTOR].begin() as connection:
        moved = connection.execute(
            text(
                "UPDATE change_record SET state = 'rolled_back' "
                "WHERE id = :id AND claimed_by_grant = :g AND state = 'applying'"
            ),
            {"id": change, "g": lost},
        ).rowcount
    assert moved == 0


@pytest.fixture
def finding_change(engine, people):
    made = make_finding(engine)
    with engine.begin() as connection:
        change = make_change_record(
            connection, people["requester"], finding_id=made[0], advisory_revision=1
        )
        connection.execute(
            text(
                "INSERT INTO approval_proposal (change_record_id, source, summary, requested_by) "
                "VALUES (:c, 'planner', 'noop', 'test')"
            ),
            {"c": change},
        )
    yield change, made[0]
    with engine.begin() as connection:
        wipe_signer_state(connection)
        connection.execute(text("UPDATE action_autonomy SET level = 1 WHERE action_class = 'noop'"))
    drop_finding(engine, made)


INVALIDATIONS = {
    "withdrawn": (
        "UPDATE approval_proposal SET state = 'withdrawn' WHERE change_record_id = :change",
        "the proposal is withdrawn",
    ),
    "stale": (
        "UPDATE approval_proposal SET state = 'stale', stale_reason = 'revised' "
        "WHERE change_record_id = :change",
        "the proposal is stale",
    ),
    "advisory revised": (
        "UPDATE vulnerability SET revision = 2 WHERE id = "
        "(SELECT vulnerability_id FROM finding WHERE id = :finding)",
        "the finding or advisory was revised since the dry run",
    ),
    "finding revised": (
        "UPDATE finding SET advisory_revision = 2 WHERE id = :finding",
        "the finding or advisory was revised since the dry run",
    ),
    "finding deleted": (
        "DELETE FROM finding WHERE id = :finding",
        "the finding no longer exists",
    ),
}


@pytest.mark.parametrize("name", INVALIDATIONS)
def test_a_grant_overtaken_after_it_was_issued_is_never_claimed(
    engine, role_engines, grant_key, signer, people, approver, finding_change, name
):
    change, finding = finding_change
    grant = _approve(signer, people, approver, change)
    statement, reason = INVALIDATIONS[name]
    with engine.begin() as connection:
        connection.execute(
            text(statement),
            {k: v for k, v in (("change", change), ("finding", finding)) if f":{k}" in statement},
        )
    target = Target()
    executor = _executor(role_engines, grant_key, ActionRegistry([FaultyNoop(target)]))

    outcome = executor.run_once()

    assert (outcome.result, outcome.reason) == ("consumed", reason)
    assert target.calls == []
    assert _states(engine, grant, change) == (
        "consumed", f"rejected: {reason}", "approved", None
    )
    assert "GRANT_CLAIMED" not in [action for action, *_ in _audit(engine, change)]
    assert executor.run_once() is None


@pytest.mark.parametrize("missing", [False, True])
def test_autonomy_level_zero_holds_an_issued_grant_until_it_is_raised(
    engine, role_engines, grant_key, signer, people, approver, finding_change, missing
):
    change, _ = finding_change
    grant = _approve(signer, people, approver, change)
    lowered = (
        "DELETE FROM action_autonomy WHERE action_class = 'noop'"
        if missing
        else "UPDATE action_autonomy SET level = 0 WHERE action_class = 'noop'"
    )
    with engine.begin() as connection:
        connection.execute(text(lowered))
    target = Target()
    executor = _executor(role_engines, grant_key, ActionRegistry([FaultyNoop(target)]))

    outcome = executor.run_once()

    with engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO action_autonomy (action_class, level, updated_by) "
                "VALUES ('noop', 1, 'test') ON CONFLICT (action_class) DO UPDATE SET level = 1"
            )
        )
    assert outcome.result == "deferred"
    assert target.calls == []
    assert _states(engine, grant, change) == ("issued", None, "approved", None)

    assert executor.run_once() is None, "a deferred grant is passed over once"
    assert executor.run_once().record_state == "verified"


def test_a_claim_waits_for_a_halt_that_is_being_set(
    engine, role_engines, grant_key, grant, change
):
    from athena.control import CONTROL_LOCK_KEY

    target = Target()
    executor = _executor(role_engines, grant_key, ActionRegistry([FaultyNoop(target)]))
    with ThreadPoolExecutor(1) as pool:
        with engine.begin() as connection:
            connection.execute(
                text("SELECT pg_advisory_xact_lock(:key)"), {"key": CONTROL_LOCK_KEY}
            )
            claiming = pool.submit(executor.run_once)
            with pytest.raises(TimeoutError):
                claiming.result(timeout=0.5)
            connection.execute(
                text(
                    "INSERT INTO control_state (id, halted) VALUES (1, true) "
                    "ON CONFLICT (id) DO UPDATE SET halted = true"
                )
            )
        assert claiming.result(timeout=10).result == "halted"
    assert target.calls == []


class HelperAfterACrash:
    """Applies, but the executor dies before it reads the answer."""

    def __init__(self, applies: bool) -> None:
        self.applies = applies

    def exchange(self, grant, op):
        if op == "apply":
            raise SimulatedCrash(op)
        if op == "verify":
            return {"status": "verified" if self.applies else "not_applied"}
        return {"status": "nothing_applied"}

    def probe(self, grant):
        return self.exchange(grant, "verify")


@pytest.fixture
def sensor_node(engine):
    node_id = uuid.uuid4()
    with engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO node (id, display_name, public_key, capabilities) "
                "VALUES (:id, 'recovery-host', :key, '[]'::jsonb)"
            ),
            {"id": node_id, "key": secrets.token_bytes(32)},
        )
    yield node_id
    with engine.begin() as connection:
        connection.execute(text("DELETE FROM action_autonomy WHERE action_class LIKE 'sensor.%'"))
        connection.execute(text("DELETE FROM node WHERE id = :id"), {"id": node_id})


def test_a_policy_change_that_survives_an_executor_crash_is_recorded_on_its_node(
    engine, role_engines, grant_key, signer, people, approver, sensor_node
):
    with Session(engine) as s:
        policy, _ = create_from_spec(
            s, ProtectFile(path="/etc/shadow", name=f"crash-{uuid.uuid4().hex[:8]}"), actor="test"
        )
        validate_stored(s, policy, actor="test")
        policy_id = policy.id
        for action in ("sensor.policy_apply", "sensor.policy_remove"):
            configure_autonomy(
                s,
                action_class=action,
                level=1,
                max_concurrent=None,
                requires_window=False,
                actor="test",
            )
        s.commit()

    def crash_and_recover(operation: str, applies: bool) -> tuple[str, dict | None]:
        with Session(engine) as s:
            action, parameters = deployment_parameters(
                s, s.get(RuntimePolicy, policy_id), node_id=sensor_node, operation=operation
            )
        target = f"node:{sensor_node}"
        with engine.begin() as connection:
            change = make_change_record(
                connection,
                people["requester"],
                action=action,
                target=target,
                parameters=parameters,
                plan=dry_run(action, target, parameters)[0],
            )
        _approve(signer, people, approver, change)
        contexts = context_factory(nodes=HelperAfterACrash(applies))
        with pytest.raises(SimulatedCrash):
            _executor(role_engines, grant_key, contexts=contexts).run_once()
        [outcome] = _executor(role_engines, grant_key, contexts=contexts).recover()
        assert _audit(engine, change) == ["GRANT_CLAIMED", "CHANGE_RECOVERED"]
        with Session(engine) as s:
            record_deployments(s)
            s.commit()
            return outcome.record_state, node_states(s, policy_id).get(str(sensor_node))

    assert crash_and_recover("apply", applies=False) == ("rolled_back", None)
    state, held = crash_and_recover("apply", applies=True)
    assert state == "verified" and held is not None
    with Session(engine) as s:
        policy = s.get(RuntimePolicy, policy_id)
        assert (held["state"], held["mode"], held["policy_version"], held["content_hash"]) == (
            "present",
            "observe",
            policy.version,
            policy.content_hash,
        )
    state, held = crash_and_recover("remove", applies=False)
    assert (state, held["state"]) == ("rolled_back", "present")
    state, held = crash_and_recover("remove", applies=True)
    assert (state, held["state"]) == ("verified", "absent")
