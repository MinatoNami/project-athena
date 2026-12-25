from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from athena_executor.actions.base import Action, ActionRequest
from athena_executor.actions.noop import NoopAction
from athena_executor.canonical import canonical_json
from athena_executor.grants import GrantVerifier, VerifiedGrant, key_fingerprint
from athena_executor.registry import ActionRegistry, UnknownAction, default_registry
from athena_executor.runner import Runner, RunStatus, plan_digest

NOW = datetime(2026, 11, 28, 12, 0, tzinfo=UTC)


class Recording(Action):
    name = "recording"

    def __init__(
        self,
        *,
        plan_output: Any = None,
        verify_returns: Any = True,
        fail_in: str | None = None,
    ) -> None:
        self.calls: list[str] = []
        self.plan_output = {"steps": ["touch"]} if plan_output is None else plan_output
        self.verify_returns = verify_returns
        self.fail_in = fail_in

    def _step(self, step: str) -> None:
        self.calls.append(step)
        if self.fail_in == step:
            raise RuntimeError(f"{step} broke")

    def plan(self, request: ActionRequest) -> Any:
        self._step("plan")
        return self.plan_output

    def apply(self, request: ActionRequest, plan: Any) -> Any:
        self._step("apply")
        return {"applied": True}

    def verify(self, request: ActionRequest, plan: Any, applied: Any) -> bool:
        self._step("verify")
        return self.verify_returns

    def rollback(self, request: ActionRequest, plan: Any, applied: Any) -> None:
        self._step("rollback")


def grant(action: str = "recording", dry_run_hash: str | None = None) -> VerifiedGrant:
    payload = {"action": action, "target": "asset:1", "parameters": {}}
    return VerifiedGrant(
        action=action,
        target="asset:1",
        parameters={},
        dry_run_hash=dry_run_hash or plan_digest({"steps": ["touch"]}),
        key_id="k",
        nonce="n",
        issued_at=NOW,
        expires_at=NOW + timedelta(minutes=5),
        payload=payload,
    )


def run_with(recording: Recording, **grant_overrides):
    return Runner(ActionRegistry([recording])).run(grant(**grant_overrides))


def test_steps_run_plan_then_apply_then_verify():
    action = Recording()
    result = run_with(action)
    assert action.calls == ["plan", "apply", "verify"]
    assert result.status is RunStatus.VERIFIED
    assert result.steps == ("plan", "apply", "verify")


def test_rollback_runs_when_verify_fails():
    action = Recording(verify_returns=False)
    result = run_with(action)
    assert action.calls == ["plan", "apply", "verify", "rollback"]
    assert result.status is RunStatus.ROLLED_BACK


def test_rollback_runs_when_verify_raises():
    action = Recording(fail_in="verify")
    result = run_with(action)
    assert action.calls == ["plan", "apply", "verify", "rollback"]
    assert result.status is RunStatus.ROLLED_BACK


@pytest.mark.parametrize("answer", ["yes", 1, None])
def test_only_a_true_verify_counts_as_passed(answer):
    action = Recording(verify_returns=answer)
    assert run_with(action).status is RunStatus.ROLLED_BACK


def test_rollback_compensates_a_failed_apply():
    action = Recording(fail_in="apply")
    result = run_with(action)
    assert action.calls == ["plan", "apply", "rollback"]
    assert result.status is RunStatus.ROLLED_BACK
    assert result.reason == "apply failed: RuntimeError"


class Irreversible(Recording):
    reversible = False


@pytest.mark.parametrize("failure", [{"fail_in": "apply"}, {"verify_returns": False}])
def test_a_failed_irreversible_action_needs_a_human_and_is_never_rolled_back(failure):
    action = Irreversible(**failure)
    result = run_with(action)
    assert "rollback" not in action.calls
    assert result.status is RunStatus.NEEDS_HUMAN


def test_recovery_verifies_then_rolls_back_an_interrupted_apply():
    action = Recording(verify_returns=False)
    result = Runner(ActionRegistry([action])).recover(grant(), {"steps": ["touch"]})
    assert action.calls == ["verify", "rollback"]
    assert result.status is RunStatus.ROLLED_BACK


def test_recovery_keeps_an_apply_that_had_completed():
    action = Recording()
    result = Runner(ActionRegistry([action])).recover(grant(), {"steps": ["touch"]})
    assert action.calls == ["verify"]
    assert result.status is RunStatus.VERIFIED


def test_recovery_of_an_irreversible_action_needs_a_human():
    action = Irreversible()
    result = Runner(ActionRegistry([action])).recover(grant(), {"steps": ["touch"]})
    assert action.calls == []
    assert result.status is RunStatus.NEEDS_HUMAN


def test_recovery_refuses_a_stored_plan_the_grant_did_not_approve():
    action = Recording()
    result = Runner(ActionRegistry([action])).recover(grant(), {"steps": ["other"]})
    assert action.calls == []
    assert result.status is RunStatus.NEEDS_HUMAN


def test_a_failing_rollback_is_reported():
    action = Recording(verify_returns=False, fail_in="rollback")
    result = run_with(action)
    assert result.status is RunStatus.ROLLBACK_FAILED


def test_a_plan_that_differs_from_the_approved_dry_run_refuses_apply():
    action = Recording(plan_output={"steps": ["touch", "and something else"]})
    result = run_with(action)
    assert action.calls == ["plan"]
    assert result.status is RunStatus.REFUSED
    assert "dry run" in result.reason


def test_a_forged_hash_refuses_apply():
    action = Recording()
    result = run_with(action, dry_run_hash="f" * 64)
    assert action.calls == ["plan"]
    assert result.status is RunStatus.REFUSED


def test_a_plan_exception_refuses_apply():
    action = Recording(fail_in="plan")
    result = run_with(action)
    assert action.calls == ["plan"]
    assert result.status is RunStatus.REFUSED


def test_a_plan_that_is_not_canonical_json_refuses_apply():
    action = Recording(plan_output={"when": datetime(2026, 11, 28, tzinfo=UTC)})
    result = run_with(action)
    assert action.calls == ["plan"]
    assert result.status is RunStatus.REFUSED


def test_an_unknown_action_is_refused():
    action = Recording()
    result = run_with(action, action="rm")
    assert action.calls == []
    assert result.status is RunStatus.REFUSED


def test_the_runner_takes_only_admitted_grants():
    with pytest.raises(TypeError):
        Runner(default_registry()).run({"action": "noop"})


def test_the_registry_refuses_duplicates_and_unknown_names():
    registry = default_registry()
    assert registry.names() == frozenset(
        {
            "noop",
            "forge.open_pull_request",
            "secret.validate",
            "credential.revoke",
            "secret.rotate",
            "host.firewall_block",
            "host.service_stop",
            "host.container_isolate",
            "host.package_pin",
            "package.pin",
            "sensor.policy_apply",
            "sensor.policy_remove",
        }
    )
    with pytest.raises(ValueError, match="already"):
        registry.register(NoopAction())
    with pytest.raises(UnknownAction):
        registry.get("shell")


def test_plan_digest_ignores_key_order():
    assert plan_digest({"a": 1, "b": [1, 2]}) == plan_digest({"b": [1, 2], "a": 1})


def test_noop_round_trip_from_dry_run_to_verified():
    signer = Ed25519PrivateKey.generate()
    public = signer.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    runner = Runner(default_registry())

    dry_run = runner.dry_run("noop", ActionRequest(target="node:7"))
    payload = {
        "action": "noop",
        "target": "node:7",
        "parameters": {},
        "approver": "user:1",
        "change_record_id": "change:1",
        "dry_run_hash": dry_run.digest,
        "key_id": key_fingerprint(public),
        "nonce": "round-trip",
        "issued_at": NOW.isoformat(),
        "expires_at": (NOW + timedelta(minutes=5)).isoformat(),
    }
    signature = signer.sign(canonical_json(payload))

    verifier = GrantVerifier(public, clock=lambda: NOW + timedelta(seconds=1))
    result = runner.run(verifier.admit(payload, signature))

    assert dry_run.plan == {"action": "noop", "target": "node:7", "changes": []}
    assert result.status is RunStatus.VERIFIED
    assert result.plan_digest == dry_run.digest
    assert result.steps == ("plan", "apply", "verify")


class Watched(Recording):
    def __init__(self, *, window: timedelta, healthy: Any = True, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.health_window = window
        self.healthy = healthy

    def health(self, request: ActionRequest, plan: Any) -> bool:
        self._step("health")
        return self.healthy


def test_a_verified_run_carries_the_actions_health_window():
    result = run_with(Watched(window=timedelta(minutes=10)))
    assert result.status is RunStatus.VERIFIED
    assert result.health_window == timedelta(minutes=10)


def test_an_action_without_a_window_is_not_watched():
    assert run_with(Recording()).health_window is None


def test_a_recovered_apply_that_completed_is_watched_too():
    action = Watched(window=timedelta(seconds=30))
    result = Runner(ActionRegistry([action])).recover(grant(), {"steps": ["touch"]})
    assert result.status is RunStatus.VERIFIED
    assert result.health_window == timedelta(seconds=30)


@pytest.mark.parametrize("answer", [True, False, "yes", None])
def test_only_a_true_health_answer_counts_as_healthy(answer):
    runner = Runner(ActionRegistry([Watched(window=timedelta(1), healthy=answer)]))
    assert runner.check_health(grant(), {"steps": ["touch"]}) is (answer is True)


def test_a_raising_health_check_is_unhealthy():
    action = Watched(window=timedelta(1), fail_in="health")
    assert Runner(ActionRegistry([action])).check_health(grant(), {"steps": ["touch"]}) is False


def test_health_is_never_checked_against_an_unapproved_plan():
    action = Watched(window=timedelta(1))
    runner = Runner(ActionRegistry([action]))
    assert runner.check_health(grant(), {"steps": ["other"]}) is False
    assert action.calls == []


def test_roll_back_compensates_a_verified_change():
    action = Recording()
    result = Runner(ActionRegistry([action])).roll_back(grant(), {"steps": ["touch"]}, "asked")
    assert action.calls == ["rollback"]
    assert (result.status, result.reason, result.steps) == (
        RunStatus.ROLLED_BACK,
        "asked",
        ("rollback",),
    )


def test_roll_back_of_an_irreversible_action_needs_a_human():
    action = Irreversible()
    result = Runner(ActionRegistry([action])).roll_back(grant(), {"steps": ["touch"]}, "asked")
    assert action.calls == []
    assert result.status is RunStatus.NEEDS_HUMAN


def test_roll_back_refuses_a_stored_plan_the_grant_did_not_approve():
    action = Recording()
    result = Runner(ActionRegistry([action])).roll_back(grant(), {"steps": ["other"]}, "asked")
    assert action.calls == []
    assert result.status is RunStatus.NEEDS_HUMAN


def test_a_failing_roll_back_is_reported():
    action = Recording(fail_in="rollback")
    result = Runner(ActionRegistry([action])).roll_back(grant(), {"steps": ["touch"]}, "asked")
    assert result.status is RunStatus.ROLLBACK_FAILED


def test_the_noop_health_check_and_window_are_configurable():
    registry = default_registry(noop_health_window=timedelta(seconds=5), noop_healthy=False)
    noop = registry.get("noop")
    request = ActionRequest(target="node:7")
    assert noop.health_window == timedelta(seconds=5)
    assert noop.health(request, noop.plan(request)) is False
    plain = default_registry().get("noop")
    assert plain.health_window == timedelta(0)
    assert plain.health(request, plain.plan(request)) is True


def test_a_negative_noop_window_is_refused():
    with pytest.raises(ValueError):
        NoopAction(health_window=timedelta(seconds=-1))


def test_opening_a_pull_request_declares_a_rollback_window():
    from athena_executor.actions.forge import OpenPullRequest
    from athena_executor.config import ExecutorSettings

    assert default_registry().get(OpenPullRequest.name).health_window == timedelta(hours=1)
    settings = ExecutorSettings(forge_rollback_window_seconds=60)
    registry = default_registry(forge_rollback_window=settings.forge_rollback_window)
    assert registry.get(OpenPullRequest.name).health_window == timedelta(minutes=1)
    with pytest.raises(ValueError):
        ExecutorSettings(forge_rollback_window_seconds=0)
