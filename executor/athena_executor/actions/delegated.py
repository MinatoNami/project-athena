from __future__ import annotations

from collections.abc import Mapping
from datetime import timedelta
from typing import Any, ClassVar, Protocol

from athena_executor.actions.base import Action, ActionRequest
from athena_executor.actions.forge import ROLLBACK_WINDOW
from athena_executor.actions.host import HOST_HEALTH_INTERVAL, HOST_HEALTH_WINDOW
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

    def healthy(self, node_id: str, parameters: Mapping[str, Any]) -> bool: ...


class PullRequests(Protocol):
    def check(self, request: ActionRequest) -> None: ...

    def open(self, request: ActionRequest) -> Mapping[str, Any]: ...

    def is_open(self, request: ActionRequest, opened: Any) -> bool: ...

    def close(self, request: ActionRequest, opened: Any) -> None: ...

    def reference(self, request: ActionRequest, opened: Any) -> Mapping[str, Any] | None: ...


class IndicatorBlockAction(Action):
    name: ClassVar[str] = BLOCK_INDICATOR
    health_interval = HOST_HEALTH_INTERVAL

    def __init__(
        self, host: HostActions, *, health_window: timedelta = HOST_HEALTH_WINDOW
    ) -> None:
        if health_window <= timedelta(0):
            raise ValueError("a host action needs a rollback window")
        self._host = host
        self.health_window = health_window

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

    def health(self, request: ActionRequest, plan: Any) -> bool:
        step = plan["host_action"]
        return self._host.healthy(node_target(request.target), step["parameters"])


class RefusedRollback(Exception):
    pass


class PackagePinAction(Action):
    name: ClassVar[str] = PIN_PACKAGE

    def __init__(
        self, pulls: PullRequests, *, rollback_window: timedelta = ROLLBACK_WINDOW
    ) -> None:
        self._pulls = pulls
        self.health_window = rollback_window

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

    def reference(self, request: ActionRequest, plan: Any, applied: Any) -> Any:
        return self._pulls.reference(request, _opened(applied))


def _opened(applied: Any) -> Any:
    """What the forge opened, from `apply` or from the reference a later rollback is given."""
    return applied.get("opened", applied) if isinstance(applied, Mapping) else None
