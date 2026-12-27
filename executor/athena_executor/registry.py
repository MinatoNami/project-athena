from __future__ import annotations

from collections.abc import Iterable
from datetime import timedelta

from athena_executor.actions.base import Action
from athena_executor.actions.connector_plans import REVOKE, ROTATE
from athena_executor.actions.delegated import (
    HostActions,
    IndicatorBlockAction,
    PackagePinAction,
    PullRequests,
)
from athena_executor.actions.forge import ROLLBACK_WINDOW, ForgePullRequests, OpenPullRequest
from athena_executor.actions.host import HOST_HEALTH_WINDOW, host_actions
from athena_executor.actions.noop import NoopAction, fixed_health
from athena_executor.actions.secrets import CredentialRevokeAction, SecretValidateAction
from athena_executor.actions.sensor import sensor_actions
from athena_executor.http import TransportFactory, proxied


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
    transports: TransportFactory = proxied,
    host: HostActions | None = None,
    pulls: PullRequests | None = None,
    noop_health_window: timedelta = timedelta(0),
    noop_healthy: bool = True,
    host_health_window: timedelta = HOST_HEALTH_WINDOW,
    forge_hosts: str = "github.com=github",
    forge_timeout: float = 20.0,
    forge_rollback_window: timedelta = ROLLBACK_WINDOW,
) -> ActionRegistry:
    forge = OpenPullRequest(
        forge_hosts=forge_hosts, timeout=forge_timeout, rollback_window=forge_rollback_window
    )
    actions: list[Action] = [
        NoopAction(health_window=noop_health_window, health_check=fixed_health(noop_healthy)),
        forge,
        SecretValidateAction(transports),
        CredentialRevokeAction(REVOKE, transports),
        CredentialRevokeAction(ROTATE, transports),
        *host_actions(host_health_window),
        *sensor_actions(),
    ]
    if host is not None:
        actions.append(IndicatorBlockAction(host, health_window=host_health_window))
    actions.append(
        PackagePinAction(
            pulls if pulls is not None else ForgePullRequests(forge),
            rollback_window=forge_rollback_window,
        )
    )
    return ActionRegistry(actions)
