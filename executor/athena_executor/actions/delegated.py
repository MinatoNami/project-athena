from __future__ import annotations

from collections.abc import Mapping
from typing import Any, ClassVar, Protocol

from athena_executor.actions.base import Action, ActionRequest
from athena_executor.actions.host_plans import (
    BLOCK_INDICATOR,
    PIN_PACKAGE,
    indicator_plan,
    node_target,
    pin_plan,
)


class HostActions(Protocol):
    def perform(
        self, node_id: str, verb: str, parameters: Mapping[str, Any]
    ) -> Mapping[str, Any]: ...


class PullRequests(Protocol):
    def check(self, request: ActionRequest) -> None: ...

    def open(self, request: ActionRequest) -> Mapping[str, Any]: ...

    def is_open(self, request: ActionRequest, opened: Any) -> bool: ...

    def close(self, request: ActionRequest, opened: Any) -> None: ...


class IndicatorBlockAction(Action):
    name: ClassVar[str] = BLOCK_INDICATOR

    def __init__(self, host: HostActions) -> None:
        self._host = host

    def plan(self, request: ActionRequest) -> dict[str, Any]:
        return indicator_plan(request.target, request.parameters)

    def apply(self, request: ActionRequest, plan: Any) -> dict[str, Any]:
        step = plan["host_action"]
        done = self._host.perform(node_target(request.target), step["verb"], step["parameters"])
        return {"verb": step["verb"], "present": done.get("present") is True}

    def verify(self, request: ActionRequest, plan: Any, applied: Any) -> bool:
        return isinstance(applied, Mapping) and applied.get("present") is True

    def rollback(self, request: ActionRequest, plan: Any, applied: Any) -> None:
        step = plan["rollback"]
        self._host.perform(node_target(request.target), step["verb"], step["parameters"])


class RefusedRollback(Exception):
    pass


class PackagePinAction(Action):
    name: ClassVar[str] = PIN_PACKAGE

    def __init__(self, pulls: PullRequests) -> None:
        self._pulls = pulls

    def plan(self, request: ActionRequest) -> dict[str, Any]:
        plan = pin_plan(request.target, request.parameters)
        self._pulls.check(request)
        return plan

    def apply(self, request: ActionRequest, plan: Any) -> dict[str, Any]:
        opened = dict(self._pulls.open(request))
        return {
            "branch": plan["branch"],
            "number": opened.get("number"),
            "pin": plan["pin"],
            "opened": opened,
        }

    def verify(self, request: ActionRequest, plan: Any, applied: Any) -> bool:
        return self._pulls.is_open(request, _opened(applied)) is True

    def rollback(self, request: ActionRequest, plan: Any, applied: Any) -> None:
        if plan["rollback"].get("reinstall_previous") is not False:
            raise RefusedRollback("a pin never reinstalls the version it replaced")
        self._pulls.close(request, _opened(applied))


def _opened(applied: Any) -> Any:
    return applied.get("opened") if isinstance(applied, Mapping) else None
