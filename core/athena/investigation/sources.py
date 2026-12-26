from __future__ import annotations

from typing import Any, Protocol

from sqlalchemy.orm import Session

NO_SOURCE = "none"

FOUND = "found"
NOT_FOUND = "not_found"
UNKNOWN = "unknown"

ABSENCE_IS_NOT_CLEAN = (
    "No source answered, so nothing was looked at. This is not evidence that there is "
    "nothing to find: treat the question as unknown."
)


class IndicatorSource(Protocol):
    name: str

    def lookup(
        self, session: Session, *, asset_id: str, vulnerability_id: str
    ) -> dict[str, Any]: ...


class EventSource(Protocol):
    name: str

    def query(
        self, session: Session, *, asset_id: str, vulnerability_id: str | None, limit: int
    ) -> dict[str, Any]: ...


class NoIndicatorSource:
    name = NO_SOURCE

    def lookup(self, session: Session, *, asset_id: str, vulnerability_id: str) -> dict[str, Any]:
        return {
            "source": NO_SOURCE,
            "reason": (
                "No indicator source is configured: the threat-intelligence indicator "
                "store (plan item 5.3) does not exist yet."
            ),
            "meaning": ABSENCE_IS_NOT_CLEAN,
        }


class NoEventSource:
    name = NO_SOURCE

    def query(
        self, session: Session, *, asset_id: str, vulnerability_id: str | None, limit: int
    ) -> dict[str, Any]:
        return {
            "source": NO_SOURCE,
            "reason": (
                "No event source is configured: the runtime event store (plan item 5.1) "
                "does not exist yet."
            ),
            "meaning": ABSENCE_IS_NOT_CLEAN,
        }


_indicators: list[IndicatorSource] = []
_events: list[EventSource] = []


def indicator_source() -> IndicatorSource:
    return _indicators[-1] if _indicators else NoIndicatorSource()


def event_source() -> EventSource:
    return _events[-1] if _events else NoEventSource()


def use_indicator_source(source: IndicatorSource | None) -> None:
    _indicators.clear()
    if source is not None:
        _indicators.append(source)


def use_event_source(source: EventSource | None) -> None:
    _events.clear()
    if source is not None:
        _events.append(source)


def answered(answer: Any) -> bool:
    return (
        isinstance(answer, dict)
        and isinstance(answer.get("source"), str)
        and answer["source"] not in ("", NO_SOURCE)
        and answer.get("complete") is True
    )


def outcome(answer: Any, *, key: str) -> str:
    if not answered(answer):
        return UNKNOWN
    rows = answer.get(key)
    if not isinstance(rows, list):
        return UNKNOWN
    return FOUND if rows else NOT_FOUND
