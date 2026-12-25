from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import timedelta
from typing import TYPE_CHECKING, Any, ClassVar

if TYPE_CHECKING:
    from athena_executor.credentials import ApplyContext


@dataclass(frozen=True)
class ActionRequest:
    target: str
    parameters: Mapping[str, Any] = field(default_factory=dict)
    context: ApplyContext | None = field(default=None, compare=False, repr=False)


class HealthUnknown(Exception):
    """The health check got no answer, which says nothing about the change."""


class Action(ABC):
    name: ClassVar[str]
    reversible: ClassVar[bool] = True
    health_window: timedelta = timedelta(0)
    health_interval: timedelta = timedelta(0)

    @abstractmethod
    def plan(self, request: ActionRequest) -> Any: ...

    @abstractmethod
    def apply(self, request: ActionRequest, plan: Any) -> Any: ...

    @abstractmethod
    def verify(self, request: ActionRequest, plan: Any, applied: Any) -> bool: ...

    @abstractmethod
    def rollback(self, request: ActionRequest, plan: Any, applied: Any) -> None: ...

    def reference(
        self, request: ActionRequest, plan: Any, applied: Any
    ) -> Mapping[str, Any] | None:
        """Identify what a verified apply left behind, so it can be followed up later."""
        return None

    def health(self, request: ActionRequest, plan: Any) -> bool:
        return True

    def observation(self, request: ActionRequest, plan: Any, applied: Any) -> Any:
        return None
