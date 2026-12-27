from __future__ import annotations

from collections.abc import Mapping
from datetime import timedelta
from typing import Any

from athena_executor.actions.base import Action, ActionRequest, HealthUnknown
from athena_executor.actions.helper_plans import SPECS, helper_plan
from athena_executor.actions.host_plans import (
    BLOCK_INDICATOR,
    FIREWALL_BLOCK,
    FIREWALL_UNBLOCK,
)
from athena_executor.credentials import ApplyContext, active_context
from athena_executor.nodes import NodeUnavailable

NOTHING_ON_HOST = frozenset({"refused", "rolled_back"})
ROLLED_BACK = frozenset({"rolled_back", "nothing_applied"})
VERB_OPS = {FIREWALL_BLOCK: "apply", FIREWALL_UNBLOCK: "rollback"}
DELEGATING = frozenset({BLOCK_INDICATOR, FIREWALL_BLOCK})

# An approver can roll a verified host change back while its window is open.
HOST_HEALTH_WINDOW = timedelta(hours=1)
# Each check waits for the node's next poll, so it runs less often than the
# executor's own interval.
HOST_HEALTH_INTERVAL = timedelta(minutes=5)

host_plan = helper_plan


class HostRollbackFailed(RuntimeError):
    pass


def _rolled_back(outcome: Mapping[str, Any]) -> None:
    if outcome.get("status") not in ROLLED_BACK:
        raise HostRollbackFailed(f"the helper answered {outcome.get('status')!r}")


def _healthy(context: ApplyContext) -> bool:
    try:
        status = context.node_probe().get("status")
    except NodeUnavailable as exc:
        raise HealthUnknown(str(exc)) from None
    if status == "unavailable":
        raise HealthUnknown("the node could not reach its helper")
    return status == "verified"


class HostAction(Action):
    reversible = True
    health_interval = HOST_HEALTH_INTERVAL

    def __init__(self, name: str, *, health_window: timedelta = HOST_HEALTH_WINDOW) -> None:
        if name not in SPECS:
            raise ValueError(f"{name} is not a host action")
        if health_window <= timedelta(0):
            raise ValueError("a host action needs a rollback window")
        self.name = name
        self.health_window = health_window

    def plan(self, request: ActionRequest) -> dict[str, Any]:
        return helper_plan(self.name, request.target, request.parameters)

    def apply(self, request: ActionRequest, plan: Any) -> Mapping[str, Any]:
        return dict(_context(request).node_exchange("apply"))

    def verify(self, request: ActionRequest, plan: Any, applied: Any) -> bool:
        if applied is None:
            applied = _context(request).node_exchange("verify")
        return isinstance(applied, Mapping) and applied.get("status") == "verified"

    def rollback(self, request: ActionRequest, plan: Any, applied: Any) -> None:
        if isinstance(applied, Mapping):
            status = applied.get("status")
            if status in NOTHING_ON_HOST:
                return
            if status == "rollback_failed":
                raise HostRollbackFailed("the helper could not restore the snapshot")
        _rolled_back(_context(request).node_exchange("rollback"))

    def health(self, request: ActionRequest, plan: Any) -> bool:
        return _healthy(_context(request))


class NodeHostActions:
    def perform(
        self, node_id: str, verb: str, parameters: Mapping[str, Any]
    ) -> Mapping[str, Any]:
        op = VERB_OPS.get(verb)
        if op is None:
            raise NodeUnavailable(f"the node helper has no verb {verb}")
        outcome = self._bound(node_id, parameters).node_exchange(op)
        if op == "rollback":
            _rolled_back(outcome)
            return {"present": False, "status": outcome.get("status")}
        status = outcome.get("status")
        return {"present": status == "verified", "status": status}

    def healthy(self, node_id: str, parameters: Mapping[str, Any]) -> bool:
        return _healthy(self._bound(node_id, parameters))

    @staticmethod
    def _bound(node_id: str, parameters: Mapping[str, Any]) -> ApplyContext:
        context = active_context()
        grant = context.grant if context is not None else None
        if context is None or grant is None:
            raise NodeUnavailable("a host verb runs only while a grant is applied")
        if grant.target != f"node:{node_id}" or grant.action not in DELEGATING:
            raise NodeUnavailable("the host verb does not belong to the applied grant")
        if parameters.get("direction") != grant.parameters.get("direction"):
            raise NodeUnavailable("the host verb does not match the signed grant")
        return context


def _context(request: ActionRequest) -> ApplyContext:
    if request.context is None:
        raise RuntimeError("a host action needs an apply context")
    return request.context


def host_actions(health_window: timedelta = HOST_HEALTH_WINDOW) -> list[HostAction]:
    return [HostAction(name, health_window=health_window) for name in SPECS]
