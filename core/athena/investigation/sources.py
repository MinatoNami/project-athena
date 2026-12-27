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
                "No indicator source is configured, so the threat-intelligence "
                "indicator store was not consulted."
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
                "No event source is configured, so the runtime event store was not "
                "consulted."
            ),
            "meaning": ABSENCE_IS_NOT_CLEAN,
        }


_indicators: list[IndicatorSource] = []
_events: list[EventSource] = []


def indicator_source() -> IndicatorSource:
    if _indicators:
        return _indicators[-1]
    from athena.investigation.store_sources import IntelIndicatorSource

    return IntelIndicatorSource()


def event_source() -> EventSource:
    if _events:
        return _events[-1]
    from athena.investigation.store_sources import TelemetryEventSource

    return TelemetryEventSource()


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
