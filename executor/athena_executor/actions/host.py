from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from athena_executor.actions.base import Action, ActionRequest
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

host_plan = helper_plan


class HostRollbackFailed(RuntimeError):
    pass


def _rolled_back(outcome: Mapping[str, Any]) -> None:
    if outcome.get("status") not in ROLLED_BACK:
        raise HostRollbackFailed(f"the helper answered {outcome.get('status')!r}")


class HostAction(Action):
    reversible = True

    def __init__(self, name: str) -> None:
        if name not in SPECS:
            raise ValueError(f"{name} is not a host action")
        self.name = name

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


class NodeHostActions:
    def perform(
        self, node_id: str, verb: str, parameters: Mapping[str, Any]
    ) -> Mapping[str, Any]:
        op = VERB_OPS.get(verb)
        if op is None:
            raise NodeUnavailable(f"the node helper has no verb {verb}")
        context = active_context()
        grant = context.grant if context is not None else None
        if context is None or grant is None:
            raise NodeUnavailable("a host verb runs only while a grant is applied")
        if grant.target != f"node:{node_id}" or grant.action not in DELEGATING:
            raise NodeUnavailable("the host verb does not belong to the applied grant")
        if parameters.get("direction") != grant.parameters.get("direction"):
            raise NodeUnavailable("the host verb does not match the signed grant")
        outcome = context.node_exchange(op)
        if op == "rollback":
            _rolled_back(outcome)
            return {"present": False, "status": outcome.get("status")}
        status = outcome.get("status")
        return {"present": status == "verified", "status": status}


def _context(request: ActionRequest) -> ApplyContext:
    if request.context is None:
        raise RuntimeError("a host action needs an apply context")
    return request.context


def host_actions() -> list[HostAction]:
    return [HostAction(name) for name in SPECS]
