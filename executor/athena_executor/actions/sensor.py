from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from athena_executor.actions.base import Action, ActionRequest
from athena_executor.actions.sensor_plans import (
    POLICY_APPLY,
    POLICY_REMOVE,
    SENSOR_ACTIONS,
    sensor_node,
    sensor_plan,
)
from athena_executor.credentials import active_context
from athena_executor.nodes import NodeUnavailable

PAYLOAD_VERSION = 1
NOTHING_ON_HOST = frozenset({"refused", "rolled_back"})
ROLLED_BACK = frozenset({"rolled_back", "nothing_applied"})
OUTCOMES = {POLICY_APPLY: "applied", POLICY_REMOVE: "removed"}
OPERATIONS = {POLICY_APPLY: "apply", POLICY_REMOVE: "remove"}


class SensorRollbackFailed(RuntimeError):
    pass


def virtual_patch_payload(
    action: str, target: str, parameters: Mapping[str, Any]
) -> dict:
    grant = _grant()
    return {
        "payload_version": PAYLOAD_VERSION,
        "action": action,
        "operation": OPERATIONS[action],
        "mode": parameters["mode"],
        "policy_id": parameters["policy_id"],
        "policy_name": parameters["policy_name"],
        "policy_version": parameters["policy_version"],
        "content_hash": parameters["content_hash"],
        "replaces": parameters["replaces"],
        "document": parameters["document"],
        "node_id": str(sensor_node(target)),
        "grant_id": str(grant.payload.get("grant_id", "")),
    }


def _grant() -> Any:
    context = active_context()
    grant = context.grant if context is not None else None
    if context is None or grant is None:
        raise NodeUnavailable("a sensor policy runs only while a grant is applied")
    return grant


class NodeVirtualPatches:
    def apply(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        return self._run(POLICY_APPLY, payload)

    def remove(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        return self._run(POLICY_REMOVE, payload)

    def _run(self, action: str, payload: Mapping[str, Any]) -> dict[str, Any]:
        grant = _grant()
        if grant.action != action or payload.get("action") != action:
            raise NodeUnavailable(
                "the sensor policy does not belong to the applied grant"
            )
        if grant.target != f"node:{payload.get('node_id')}":
            raise NodeUnavailable(
                "the sensor policy targets another node than the grant"
            )
        signed = grant.parameters
        for key in (
            "policy_id",
            "content_hash",
            "mode",
            "policy_version",
            "replaces",
        ):
            if signed.get(key) != payload.get(key):
                raise NodeUnavailable(
                    f"the sensor policy {key} does not match the signed grant"
                )
        context = active_context()
        outcome = dict(context.node_exchange("apply"))
        status = outcome.get("status")
        verified = status == "verified"
        return {
            "policy_id": payload["policy_id"],
            "content_hash": payload["content_hash"],
            "operation": OPERATIONS[action],
            "outcome": _outcome(action, status),
            "observed_hash": payload["content_hash"] if verified else None,
            "detail": str(outcome.get("reason") or ""),
            "status": status,
        }


class SensorPolicyAction(Action):
    reversible = True

    def __init__(self, name: str, enforcer: NodeVirtualPatches | None = None) -> None:
        if name not in SENSOR_ACTIONS:
            raise ValueError(f"{name} is not a sensor policy action")
        self.name = name
        self.enforcer = enforcer if enforcer is not None else NodeVirtualPatches()

    def plan(self, request: ActionRequest) -> dict[str, Any]:
        return sensor_plan(self.name, request.target, request.parameters)

    def apply(self, request: ActionRequest, plan: Any) -> Mapping[str, Any]:
        _require_context(request)
        payload = virtual_patch_payload(self.name, request.target, request.parameters)
        if self.name == POLICY_APPLY:
            return self.enforcer.apply(payload)
        return self.enforcer.remove(payload)

    def verify(self, request: ActionRequest, plan: Any, applied: Any) -> bool:
        if applied is None:
            applied = _require_context(request).node_exchange("verify")
        return isinstance(applied, Mapping) and applied.get("status") == "verified"

    def rollback(self, request: ActionRequest, plan: Any, applied: Any) -> None:
        if isinstance(applied, Mapping):
            status = applied.get("status")
            if status in NOTHING_ON_HOST:
                return
            if status == "rollback_failed":
                raise SensorRollbackFailed(
                    "the helper could not restore the policy snapshot"
                )
        outcome = _require_context(request).node_exchange("rollback")
        if outcome.get("status") not in ROLLED_BACK:
            raise SensorRollbackFailed(f"the helper answered {outcome.get('status')!r}")

    def observation(self, request: ActionRequest, plan: Any, applied: Any) -> Any:
        change = plan["change"]
        return {
            "target": plan["target"],
            "operation": OPERATIONS[self.name],
            "policy_id": change["policy_id"],
            "policy_version": change["policy_version"],
            "content_hash": change["content_hash"],
            "replaces": change["replaces"],
            "mode": change["mode"],
        }


def _require_context(request: ActionRequest) -> Any:
    if request.context is None:
        raise RuntimeError("a sensor policy action needs an apply context")
    return request.context


def sensor_actions() -> list[SensorPolicyAction]:
    return [SensorPolicyAction(name) for name in sorted(SENSOR_ACTIONS)]


def _outcome(action: str, status: Any) -> str:
    if status == "verified":
        return OUTCOMES[action]
    return "refused" if status == "refused" else "failed"
