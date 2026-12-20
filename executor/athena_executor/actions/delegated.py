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
    def open(self, repository: str, branch: str, diff_sha256: str) -> Mapping[str, Any]: ...

    def state(self, repository: str, branch: str) -> str | None: ...

    def close(self, repository: str, branch: str) -> None: ...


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
        return pin_plan(request.target, request.parameters)

    def apply(self, request: ActionRequest, plan: Any) -> dict[str, Any]:
        opened = self._pulls.open(plan["target"], plan["branch"], plan["diff_sha256"])
        return {"branch": plan["branch"], "number": opened.get("number"), "pin": plan["pin"]}

    def verify(self, request: ActionRequest, plan: Any, applied: Any) -> bool:
        return self._pulls.state(plan["target"], plan["branch"]) == "open"

    def rollback(self, request: ActionRequest, plan: Any, applied: Any) -> None:
        if plan["rollback"].get("reinstall_previous") is not False:
            raise RefusedRollback("a pin never reinstalls the version it replaced")
        self._pulls.close(plan["target"], plan["branch"])
