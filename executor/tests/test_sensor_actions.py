from __future__ import annotations

import copy
import hashlib
import json
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from athena_executor.actions.sensor import (
    NodeVirtualPatches,
    SensorPolicyAction,
    virtual_patch_payload,
)
from athena_executor.actions.sensor_plans import (
    POLICY_APPLY,
    POLICY_REMOVE,
    SensorPlanError,
    canonical_document,
    sensor_plan,
)
from athena_executor.credentials import activate, context_factory, deactivate
from athena_executor.grants import VerifiedGrant
from athena_executor.nodes import NodeUnavailable
from athena_executor.registry import ActionRegistry, default_registry
from athena_executor.runner import Runner, RunStatus, plan_digest
from athena_executor.service import RECORD_STATE

NOW = datetime(2026, 12, 21, 12, 0, tzinfo=UTC)
NODE = "6f1c1d2e-0000-4000-8000-000000000001"
GRANT_ID = "00000000-0000-4000-8000-000000000002"
POLICY_ID = str(uuid.UUID(int=7))


def document(actions: list[dict[str, Any]] | None = None, hook: str = "kprobes"):
    return {
        "apiVersion": "cilium.io/v1alpha1",
        "kind": "TracingPolicy",
        "metadata": {"name": "athena-block-exec"},
        "spec": {
            hook: [
                {
                    "call": "sys_execve",
                    "syscall": True,
                    "args": [{"index": 0, "type": "string"}],
                    "selectors": [
                        {
                            "matchArgs": [
                                {"index": 0, "operator": "Equal", "values": ["/tmp/x"]}
                            ],
                            "matchActions": actions or [{"action": "Post"}],
                        }
                    ],
                }
            ]
        },
    }


def parameters(doc: dict[str, Any] | None = None, mode: str = "observe") -> dict:
    doc = doc if doc is not None else document()
    return {
        "policy_id": POLICY_ID,
        "policy_name": doc["metadata"]["name"],
        "policy_version": 1,
        "content_hash": hashlib.sha256(canonical_document(doc)).hexdigest(),
        "mode": mode,
        "document": doc,
        "replaces": None,
    }


class FakeNodes:
    def __init__(self, answers: dict[str, list[Any]]) -> None:
        self.answers = answers
        self.ops: list[str] = []

    def exchange(self, grant: VerifiedGrant, op: str) -> dict[str, Any]:
        self.ops.append(op)
        answer = self.answers[op].pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer


def grant(action: str = POLICY_APPLY, params: dict | None = None) -> VerifiedGrant:
    params = params if params is not None else parameters()
    plan = sensor_plan(action, f"node:{NODE}", params)
    return VerifiedGrant(
        action=action,
        target=f"node:{NODE}",
        parameters=params,
        dry_run_hash=plan_digest(plan),
        key_id="k",
        nonce="n",
        issued_at=NOW,
        expires_at=NOW + timedelta(minutes=5),
        payload={"grant_id": GRANT_ID},
        signature=b"s" * 64,
    )


def run(nodes: FakeNodes, action: str = POLICY_APPLY, params: dict | None = None):
    registry = ActionRegistry([SensorPolicyAction(action)])
    return Runner(registry, context_factory(nodes=nodes)).run(grant(action, params))


def test_the_plan_summarises_the_policy_for_the_approver():
    plan = sensor_plan(POLICY_APPLY, f"node:{NODE}", parameters())
    assert plan["verb"] == "tetragon.policy_add"
    assert plan["inverse"] == "tetragon.policy_delete"
    assert plan["change"]["actions"] == ["Post"]
    assert plan["change"]["mode"] == "observe"
    assert plan["change"]["hooks"] == {"kprobes": 1}
    remove = sensor_plan(POLICY_REMOVE, f"node:{NODE}", parameters())
    assert (remove["verb"], remove["inverse"]) == (
        "tetragon.policy_delete",
        "tetragon.policy_add",
    )


def test_observe_mode_emits_only_post_and_enforce_needs_an_enforcing_action():
    kill = document([{"action": "Post"}, {"action": "Sigkill"}])
    with pytest.raises(SensorPlanError, match="only Post"):
        sensor_plan(POLICY_APPLY, f"node:{NODE}", parameters(kill))
    plan = sensor_plan(POLICY_APPLY, f"node:{NODE}", parameters(kill, "enforce"))
    assert plan["change"]["actions"] == ["Post", "Sigkill"]
    with pytest.raises(SensorPlanError, match="enforcing action"):
        sensor_plan(POLICY_APPLY, f"node:{NODE}", parameters(mode="enforce"))


def test_uprobe_override_and_unknown_actions_are_always_refused():
    uprobe = document([{"action": "Override"}], hook="uprobes")
    with pytest.raises(SensorPlanError, match="uprobe Override"):
        sensor_plan(POLICY_APPLY, f"node:{NODE}", parameters(uprobe, "enforce"))
    fetch = document([{"action": "GetUrl"}])
    with pytest.raises(SensorPlanError, match="unsupported"):
        sensor_plan(POLICY_APPLY, f"node:{NODE}", parameters(fetch, "enforce"))


def test_the_plan_refuses_a_tampered_or_misshapen_request():
    params = parameters()
    tampered = copy.deepcopy(params)
    tampered["document"]["spec"]["kprobes"][0]["call"] = "sys_openat"
    cases = [
        ("node:not-a-uuid", params, "node:<uuid>"),
        (f"node:{NODE}", tampered, "digest"),
        (f"node:{NODE}", {**params, "extra": 1}, "exactly"),
        (f"node:{NODE}", {**params, "policy_version": True}, "positive"),
        (f"node:{NODE}", {**params, "policy_name": "other"}, "metadata.name"),
        (f"node:{NODE}", {**params, "mode": "audit"}, "mode"),
        (f"node:{NODE}", {**params, "replaces": "x"}, "replaces"),
        (f"node:{NODE}", {**params, "policy_id": "x"}, "UUID"),
    ]
    for target, bad, match in cases:
        with pytest.raises(SensorPlanError, match=match):
            sensor_plan(POLICY_APPLY, target, bad)
    namespaced = document()
    namespaced["kind"] = "TracingPolicyNamespaced"
    with pytest.raises(SensorPlanError, match="cluster-scoped"):
        sensor_plan(POLICY_APPLY, f"node:{NODE}", parameters(namespaced))


def test_the_plan_shows_what_an_apply_replaces_and_a_remove_replaces_nothing():
    params = {**parameters(), "replaces": "a" * 64}
    plan = sensor_plan(POLICY_APPLY, f"node:{NODE}", params)
    assert plan["change"]["replaces"] == "a" * 64
    with pytest.raises(SensorPlanError, match="only an apply"):
        sensor_plan(POLICY_REMOVE, f"node:{NODE}", params)


def test_the_content_hash_matches_core_canonical_json():
    doc = document()
    doc["metadata"]["annotations"] = {"note": "café"}
    encoded = json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    assert canonical_document(doc) == encoded.encode("utf-8")


def test_a_verified_apply_records_an_observation_without_another_trip():
    nodes = FakeNodes({"apply": [{"status": "verified"}]})
    result = run(nodes)
    assert result.status is RunStatus.VERIFIED
    assert nodes.ops == ["apply"]
    assert result.observation["operation"] == "apply"
    assert result.observation["mode"] == "observe"
    assert result.observation["policy_id"] == POLICY_ID


def test_a_remove_runs_the_same_way_and_rolls_back_by_re_adding():
    nodes = FakeNodes({"apply": [{"status": "verified"}]})
    assert run(nodes, POLICY_REMOVE).status is RunStatus.VERIFIED
    nodes = FakeNodes(
        {
            "apply": [NodeUnavailable("no result")],
            "rollback": [{"status": "rolled_back"}],
        }
    )
    assert run(nodes, POLICY_REMOVE).status is RunStatus.ROLLED_BACK
    assert nodes.ops == ["apply", "rollback"]


@pytest.mark.parametrize("status", ["refused", "rolled_back"])
def test_nothing_left_on_the_host_needs_no_rollback_trip(status):
    nodes = FakeNodes({"apply": [{"status": status}]})
    assert run(nodes).status is RunStatus.ROLLED_BACK
    assert nodes.ops == ["apply"]


def test_a_helper_that_cannot_restore_needs_a_human():
    nodes = FakeNodes({"apply": [{"status": "rollback_failed"}]})
    assert run(nodes).status is RunStatus.ROLLBACK_FAILED
    nodes = FakeNodes({"apply": [{"status": "drifted"}], "rollback": [{"status": "x"}]})
    assert run(nodes).status is RunStatus.ROLLBACK_FAILED


def test_a_rollback_the_helper_refuses_is_not_recorded_as_rolled_back():
    plan = sensor_plan(POLICY_APPLY, f"node:{NODE}", parameters())
    refused = {"status": "refused", "reason": "a later grant changed the policy"}

    def runner(nodes: FakeNodes) -> Runner:
        registry = ActionRegistry([SensorPolicyAction(POLICY_APPLY)])
        return Runner(registry, context_factory(nodes=nodes))

    nodes = FakeNodes({"rollback": [refused]})
    requested = runner(nodes).roll_back(grant(), plan, "a person requested a rollback")
    nodes = FakeNodes({"verify": [{"status": "drifted"}], "rollback": [refused]})
    recovered = runner(nodes).recover(grant(), plan)
    for result in (requested, recovered):
        assert result.status is RunStatus.ROLLBACK_FAILED
        assert RECORD_STATE[result.status] == "needs_human"


@pytest.mark.parametrize("action", [POLICY_APPLY, POLICY_REMOVE])
def test_a_recovery_that_verified_the_host_carries_the_same_observation(action):
    applied = run(FakeNodes({"apply": [{"status": "verified"}]}), action)
    plan = sensor_plan(action, f"node:{NODE}", parameters())
    nodes = FakeNodes({"verify": [{"status": "verified"}]})
    runner = Runner(
        ActionRegistry([SensorPolicyAction(action)]), context_factory(nodes=nodes)
    )
    recovered = runner.recover(grant(action), plan)
    assert recovered.status is RunStatus.VERIFIED
    assert nodes.ops == ["verify"]
    assert recovered.observation == applied.observation
    assert recovered.observation["content_hash"] == parameters()["content_hash"]


@pytest.mark.parametrize(
    ("rollback", "status"),
    [
        ({"status": "rolled_back"}, RunStatus.ROLLED_BACK),
        ({"status": "refused"}, RunStatus.ROLLBACK_FAILED),
        (NodeUnavailable("no result"), RunStatus.ROLLBACK_FAILED),
    ],
)
def test_a_recovery_that_verified_nothing_carries_no_observation(rollback, status):
    plan = sensor_plan(POLICY_APPLY, f"node:{NODE}", parameters())
    nodes = FakeNodes({"verify": [{"status": "drifted"}], "rollback": [rollback]})
    runner = Runner(
        ActionRegistry([SensorPolicyAction(POLICY_APPLY)]), context_factory(nodes=nodes)
    )
    result = runner.recover(grant(), plan)
    assert (result.status, result.observation) == (status, None)


def test_recovery_verifies_then_rolls_back():
    params = parameters()
    plan = sensor_plan(POLICY_APPLY, f"node:{NODE}", params)
    nodes = FakeNodes(
        {
            "verify": [{"status": "not_applied"}],
            "rollback": [{"status": "nothing_applied"}],
        }
    )
    runner = Runner(
        ActionRegistry([SensorPolicyAction(POLICY_APPLY)]), context_factory(nodes=nodes)
    )
    assert runner.recover(grant(), plan).status is RunStatus.ROLLED_BACK
    assert nodes.ops == ["verify", "rollback"]


def test_the_enforcer_refuses_a_payload_that_is_not_the_signed_grant():
    nodes = FakeNodes({"apply": [{"status": "verified"}]})
    signed = grant()
    context = context_factory(nodes=nodes)(GRANT_ID, signed.parameters, signed)
    token = activate(context)
    try:
        payload = virtual_patch_payload(POLICY_APPLY, f"node:{NODE}", parameters())
        assert payload["grant_id"] == GRANT_ID
        assert payload["node_id"] == NODE
        enforcer = NodeVirtualPatches()
        with pytest.raises(NodeUnavailable, match="does not belong"):
            enforcer.remove(payload)
        with pytest.raises(NodeUnavailable, match="content_hash"):
            enforcer.apply({**payload, "content_hash": "0" * 64})
        with pytest.raises(NodeUnavailable, match="another node"):
            enforcer.apply({**payload, "node_id": str(uuid.uuid4())})
        result = enforcer.apply(payload)
        assert result["outcome"] == "applied"
        assert result["observed_hash"] == payload["content_hash"]
    finally:
        deactivate(token)
        context.close()
    with pytest.raises(NodeUnavailable, match="while a grant is applied"):
        NodeVirtualPatches().apply(payload)


def test_the_default_registry_carries_both_sensor_actions():
    names = default_registry().names()
    assert {POLICY_APPLY, POLICY_REMOVE} <= set(names)
    assert SensorPolicyAction(POLICY_APPLY).reversible
    with pytest.raises(ValueError):
        SensorPolicyAction("host.firewall_block")
