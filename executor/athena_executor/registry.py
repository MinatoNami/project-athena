from __future__ import annotations

from collections.abc import Iterable
from datetime import timedelta

from athena_executor.actions.base import Action
from athena_executor.actions.forge import ROLLBACK_WINDOW, OpenPullRequest
from athena_executor.actions.noop import NoopAction, fixed_health


class UnknownAction(LookupError):
    pass


class ActionRegistry:
    def __init__(self, actions: Iterable[Action] = ()) -> None:
        self._actions: dict[str, Action] = {}
        for action in actions:
            self.register(action)

    def register(self, action: Action) -> None:
        name = getattr(action, "name", None)
        if not isinstance(name, str) or not name:
            raise ValueError("an action needs a non-empty name")
        if name in self._actions:
            raise ValueError(f"action {name} is already registered")
        self._actions[name] = action

    def get(self, name: str) -> Action:
        try:
            return self._actions[name]
        except KeyError:
            raise UnknownAction(name) from None

    def names(self) -> frozenset[str]:
        return frozenset(self._actions)


def default_registry(
    *,
    noop_health_window: timedelta = timedelta(0),
    noop_healthy: bool = True,
    forge_hosts: str = "github.com=github",
    forge_timeout: float = 20.0,
    forge_rollback_window: timedelta = ROLLBACK_WINDOW,
) -> ActionRegistry:
    return ActionRegistry(
        [
            NoopAction(health_window=noop_health_window, health_check=fixed_health(noop_healthy)),
            OpenPullRequest(
                forge_hosts=forge_hosts,
                timeout=forge_timeout,
                rollback_window=forge_rollback_window,
            ),
        ]
    )
