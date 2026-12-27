from __future__ import annotations

import base64
import json
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from athena_executor.actions.base import ActionRequest
from athena_executor.actions.host import HostAction, NodeHostActions, host_plan
from athena_executor.canonical import canonical_json
from athena_executor.credentials import (
    ApplyContext,
    activate,
    context_factory,
    deactivate,
)
from athena_executor.grants import GrantVerifier, VerifiedGrant
from athena_executor.nodes import (
    NodeChannel,
    NodeResultRejected,
    NodeUnavailable,
    _verified_result,
    signed_payload,
)
from athena_executor.registry import ActionRegistry
from athena_executor.runner import Runner, RunStatus, plan_digest

NOW = datetime(2026, 12, 21, 12, 0, tzinfo=UTC)
NODE = "6f1c1d2e-0000-4000-8000-000000000001"
GRANT_ID = "00000000-0000-4000-8000-000000000001"
ACTION = "host.service_stop"
PARAMETERS = {"unit": "nginx.service", "disable": False}


class FakeNodes:
    def __init__(self, answers: dict[str, list[dict[str, Any]]]) -> None:
        self.answers = answers
        self.ops: list[str] = []
        self.grants: list[VerifiedGrant] = []

    def exchange(self, grant: VerifiedGrant, op: str) -> dict[str, Any]:
        self.ops.append(op)
        self.grants.append(grant)
        answer = self.answers[op].pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer

    def probe(self, grant: VerifiedGrant) -> dict[str, Any]:
        return self.exchange(grant, "verify")


def grant(
    action: str = ACTION, parameters: dict[str, Any] | None = None
) -> VerifiedGrant:
    parameters = parameters if parameters is not None else PARAMETERS
    plan = host_plan(action, f"node:{NODE}", parameters)
    return VerifiedGrant(
        action=action,
        target=f"node:{NODE}",
        parameters=parameters,
        dry_run_hash=plan_digest(plan),
        key_id="k",
        nonce="n",
        issued_at=NOW,
        expires_at=NOW + timedelta(minutes=5),
        payload={"grant_id": GRANT_ID},
        signature=b"s" * 64,
    )


def run(nodes: FakeNodes) -> Any:
    runner = Runner(ActionRegistry([HostAction(ACTION)]), context_factory(nodes=nodes))
    return runner.run(grant())


def test_a_verified_helper_apply_is_verified_without_another_trip():
    nodes = FakeNodes({"apply": [{"status": "verified"}]})
    result = run(nodes)
    assert result.status is RunStatus.VERIFIED
    assert nodes.ops == ["apply"]
    assert nodes.grants[0].signature == b"s" * 64


@pytest.mark.parametrize("status", ["refused", "rolled_back"])
def test_nothing_left_on_the_host_needs_no_rollback_trip(status):
    nodes = FakeNodes({"apply": [{"status": status}]})
    assert run(nodes).status is RunStatus.ROLLED_BACK
    assert nodes.ops == ["apply"]


@pytest.mark.parametrize(
    "apply",
    [{"status": "unavailable"}, {"status": "drifted"}, NodeUnavailable("no result")],
)
def test_an_uncertain_apply_is_followed_by_a_rollback_trip(apply):
    nodes = FakeNodes({"apply": [apply], "rollback": [{"status": "nothing_applied"}]})
    assert run(nodes).status is RunStatus.ROLLED_BACK
    assert nodes.ops == ["apply", "rollback"]


def test_a_helper_that_cannot_restore_needs_a_human():
    nodes = FakeNodes({"apply": [{"status": "rollback_failed"}]})
    result = run(nodes)
    assert result.status is RunStatus.ROLLBACK_FAILED
    assert nodes.ops == ["apply"]

    nodes = FakeNodes(
        {"apply": [{"status": "unavailable"}], "rollback": [{"status": "refused"}]}
    )
    assert run(nodes).status is RunStatus.ROLLBACK_FAILED


def test_recovery_asks_the_helper_to_verify_then_rolls_back():
    plan = host_plan(ACTION, f"node:{NODE}", PARAMETERS)
    nodes = FakeNodes(
        {
            "verify": [{"status": "not_applied"}],
            "rollback": [{"status": "nothing_applied"}],
        }
    )
    runner = Runner(ActionRegistry([HostAction(ACTION)]), context_factory(nodes=nodes))
    assert runner.recover(grant(), plan).status is RunStatus.ROLLED_BACK
    assert nodes.ops == ["verify", "rollback"]

    nodes = FakeNodes({"verify": [{"status": "verified"}]})
    runner = Runner(ActionRegistry([HostAction(ACTION)]), context_factory(nodes=nodes))
    assert runner.recover(grant(), plan).status is RunStatus.VERIFIED


def test_a_node_is_unreachable_without_a_channel_a_grant_or_an_open_context():
    with pytest.raises(NodeUnavailable, match="no node channel"):
        ApplyContext(GRANT_ID, {}, grant=grant()).node_exchange("apply")
    with pytest.raises(NodeUnavailable, match="no signed grant"):
        ApplyContext(GRANT_ID, {}, nodes=FakeNodes({})).node_exchange("apply")
    context = ApplyContext(GRANT_ID, {}, grant=grant(), nodes=FakeNodes({}))
    context.close()
    with pytest.raises(NodeUnavailable, match="only reachable while applying"):
        context.node_exchange("apply")


def test_the_channel_sends_only_an_authenticated_grant_with_its_signature():
    channel = NodeChannel(object(), timeout=timedelta(seconds=1))
    unsigned = VerifiedGrant(**{**grant().__dict__, "signature": b""})
    with pytest.raises(TypeError):
        channel.exchange(unsigned, "apply")
    with pytest.raises(ValueError, match="unknown helper operation"):
        channel.exchange(grant(), "shell")


def test_the_signed_payload_is_the_exact_bytes_the_signer_signed():
    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    body = {
        "grant_id": GRANT_ID,
        "change_record_id": str(uuid.uuid4()),
        "action": ACTION,
        "target": f"node:{NODE}",
        "parameters": {"unit": "café.service", "disable": False},
        "dry_run_hash": "a" * 64,
        "issued_at": NOW.isoformat(),
        "expires_at": (NOW + timedelta(minutes=5)).isoformat(),
        "nonce": "n",
        "key_id": GrantVerifier(public).key_id,
    }
    message = canonical_json(body)
    verifier = GrantVerifier(public, clock=lambda: NOW + timedelta(minutes=1))
    verified = verifier.authenticate(body, key.sign(message))
    assert signed_payload(verified).encode("utf-8") == message
    assert verified.signature == key.sign(message)


def _signed(key: Ed25519PrivateKey, body: dict[str, Any]) -> tuple[str, str]:
    payload = json.dumps(body, sort_keys=True, separators=(",", ":"))
    return payload, base64.b64encode(key.sign(payload.encode())).decode()


def test_a_node_result_must_be_signed_by_the_node_and_bound_to_the_task():
    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    binding = {"task_id": "t", "node_id": NODE, "grant_id": GRANT_ID, "op": "apply"}
    good = {**binding, "helper": {"status": "verified", "grant_id": GRANT_ID}}

    assert (
        _verified_result(public, *_signed(key, good), **binding)["status"] == "verified"
    )

    stranger = Ed25519PrivateKey.generate()
    with pytest.raises(NodeResultRejected, match="not signed"):
        _verified_result(public, *_signed(stranger, good), **binding)
    for field, value in [("task_id", "other"), ("op", "rollback"), ("node_id", "x")]:
        with pytest.raises(NodeResultRejected, match="another task"):
            _verified_result(public, *_signed(key, {**good, field: value}), **binding)
    with pytest.raises(NodeResultRejected, match="another grant"):
        _verified_result(
            public,
            *_signed(
                key, {**binding, "helper": {"status": "verified", "grant_id": "x"}}
            ),
            **binding,
        )
    with pytest.raises(NodeResultRejected, match="no helper status"):
        _verified_result(public, *_signed(key, {**binding, "helper": {}}), **binding)


def _indicator_grant(direction: str = "both") -> VerifiedGrant:
    return VerifiedGrant(
        **{
            **grant().__dict__,
            "action": "indicator.block",
            "parameters": {"indicator": "8.8.8.0/24", "direction": direction},
        }
    )


def test_node_host_actions_map_block_and_unblock_onto_the_applied_grant():
    nodes = FakeNodes(
        {"apply": [{"status": "verified"}], "rollback": [{"status": "rolled_back"}]}
    )
    host = NodeHostActions()
    context = ApplyContext(GRANT_ID, {}, grant=_indicator_grant(), nodes=nodes)
    cidr = {"cidr": "8.8.8.0/24", "direction": "both"}
    token = activate(context)
    try:
        assert host.perform(NODE, "host.firewall_block", cidr)["present"] is True
        assert host.perform(NODE, "host.firewall_unblock", cidr)["present"] is False
        with pytest.raises(NodeUnavailable, match="no verb"):
            host.perform(NODE, "host.shell", cidr)
        with pytest.raises(NodeUnavailable, match="does not belong"):
            host.perform(str(uuid.uuid4()), "host.firewall_block", cidr)
        with pytest.raises(NodeUnavailable, match="does not match"):
            host.perform(NODE, "host.firewall_block", {**cidr, "direction": "inbound"})
    finally:
        deactivate(token)
    assert nodes.ops == ["apply", "rollback"]
    with pytest.raises(NodeUnavailable, match="only while a grant"):
        host.perform(NODE, "host.firewall_block", cidr)


def test_an_indicator_block_runs_through_the_helper_with_the_delegating_action():
    from athena_executor.actions.delegated import IndicatorBlockAction
    from athena_executor.actions.host_plans import indicator_plan

    parameters = {"indicator": "8.8.8.0/24", "direction": "both"}
    plan = indicator_plan(f"node:{NODE}", parameters)
    signed = VerifiedGrant(
        **{
            **_indicator_grant().__dict__,
            "dry_run_hash": plan_digest(plan),
        }
    )
    nodes = FakeNodes(
        {"apply": [{"status": "refused"}], "rollback": [{"status": "nothing_applied"}]}
    )
    runner = Runner(
        ActionRegistry([IndicatorBlockAction(NodeHostActions())]),
        context_factory(nodes=nodes),
    )
    assert runner.run(signed).status is RunStatus.ROLLED_BACK
    assert nodes.ops == ["apply", "rollback"]


def _watched(action: str, nodes: FakeNodes) -> tuple[Runner, VerifiedGrant, Any]:
    from athena_executor.registry import default_registry

    registry = default_registry(host=NodeHostActions())
    signed = grant() if action == ACTION else _indicator_grant()
    plan = registry.get(action).plan(ActionRequest(signed.target, signed.parameters))
    signed = VerifiedGrant(**{**signed.__dict__, "dry_run_hash": plan_digest(plan)})
    return Runner(registry, context_factory(nodes=nodes)), signed, plan


@pytest.mark.parametrize("action", [ACTION, "indicator.block"])
def test_a_verified_host_change_can_be_watched_and_rolled_back(action):
    nodes = FakeNodes(
        {
            "apply": [{"status": "verified"}],
            "verify": [
                {"status": "verified"},
                {"status": "drifted"},
                {"status": "refused"},
                {"status": "unavailable"},
                NodeUnavailable("no result"),
            ],
            "rollback": [{"status": "rolled_back"}],
        }
    )
    runner, signed, plan = _watched(action, nodes)

    applied = runner.run(signed)
    assert applied.status is RunStatus.VERIFIED
    assert applied.health_window == timedelta(hours=1)
    assert runner.health_interval(action) == timedelta(minutes=5)
    answers = [runner.check_health(signed, plan) for _ in range(5)]
    assert answers == [True, False, False, None, None]
    undone = runner.roll_back(signed, plan, "a person requested a rollback")
    assert undone.status is RunStatus.ROLLED_BACK
    assert nodes.ops == ["apply", *["verify"] * 5, "rollback"]


def test_every_host_action_offers_a_rollback_window():
    from athena_executor.actions.helper_plans import SPECS
    from athena_executor.registry import default_registry

    registry = default_registry(
        host=NodeHostActions(), host_health_window=timedelta(minutes=20)
    )
    for name in [*SPECS, "indicator.block"]:
        assert registry.get(name).health_window == timedelta(minutes=20)
    with pytest.raises(ValueError, match="rollback window"):
        HostAction(ACTION, health_window=timedelta(0))
