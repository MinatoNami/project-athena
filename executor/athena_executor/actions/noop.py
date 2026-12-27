from __future__ import annotations

from collections.abc import Callable
from datetime import timedelta
from typing import Any

from athena_executor.actions.base import Action, ActionRequest

HealthCheck = Callable[[ActionRequest, Any], bool]


def _healthy(_request: ActionRequest, _plan: Any) -> bool:
    return True


class NoopAction(Action):
    name = "noop"

    def __init__(
        self,
        *,
        health_window: timedelta = timedelta(0),
        health_check: HealthCheck = _healthy,
    ) -> None:
        if health_window < timedelta(0):
            raise ValueError("a health window cannot be negative")
        self.health_window = health_window
        self._health_check = health_check

    def plan(self, request: ActionRequest) -> dict[str, Any]:
        return {"action": self.name, "target": request.target, "changes": []}

    def apply(self, request: ActionRequest, plan: Any) -> dict[str, Any]:
        return {"changed": 0}

    def verify(self, request: ActionRequest, plan: Any, applied: Any) -> bool:
        return applied is None or applied == {"changed": 0}

    def rollback(self, request: ActionRequest, plan: Any, applied: Any) -> None:
        return None

    def health(self, request: ActionRequest, plan: Any) -> bool:
        return self._health_check(request, plan)


def fixed_health(healthy: bool) -> HealthCheck:
    def check(_request: ActionRequest, _plan: Any) -> bool:
        return healthy

    return check
