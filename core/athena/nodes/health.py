from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

REPORTING = "reporting"
LATE = "late"
OFFLINE = "offline"
NEVER_REPORTED = "never_reported"
REVOKED = "revoked"
NODE_STATUSES = (REPORTING, LATE, OFFLINE, NEVER_REPORTED, REVOKED)
SILENT_STATUSES = frozenset({LATE, OFFLINE, NEVER_REPORTED})

FRESH = "fresh"
STALE = "stale"
FAILED = "failed"
PARTIAL = "partial"
NOT_OBSERVED = "not_observed"
NOT_REQUESTED = "not_requested"
COLLECTOR_STATES = (FRESH, STALE, FAILED, PARTIAL, NOT_OBSERVED, NOT_REQUESTED)


@dataclass(frozen=True)
class Thresholds:
    late_after: timedelta
    offline_after: timedelta
    collector_stale_after: timedelta

    def __post_init__(self) -> None:
        if self.late_after <= timedelta(0):
            raise ValueError("late_after must be positive")
        if self.offline_after <= self.late_after:
            raise ValueError("offline_after must be longer than late_after")
        if self.collector_stale_after <= timedelta(0):
            raise ValueError("collector_stale_after must be positive")


@dataclass(frozen=True)
class TaskOutcome:
    completed_at: datetime
    succeeded: bool | None
    scan_status: str | None = None
    error: str | None = None


def node_status(
    *,
    last_seen_at: datetime | None,
    revoked_at: datetime | None,
    now: datetime,
    thresholds: Thresholds,
) -> str:
    if revoked_at is not None:
        return REVOKED
    if last_seen_at is None:
        return NEVER_REPORTED
    silence = now - last_seen_at
    if silence > thresholds.offline_after:
        return OFFLINE
    if silence > thresholds.late_after:
        return LATE
    return REPORTING


def collector_state(
    outcome: TaskOutcome | None,
    *,
    requested: bool,
    now: datetime,
    thresholds: Thresholds,
) -> str:
    if not requested:
        return NOT_REQUESTED
    if outcome is None:
        return NOT_OBSERVED
    if outcome.succeeded is False or outcome.scan_status == "failed":
        return FAILED
    if outcome.scan_status in (None, "running"):
        # Uploaded but not ingested: the inventory does not hold this result.
        return NOT_OBSERVED
    if outcome.scan_status == "partial":
        return PARTIAL
    if now - outcome.completed_at > thresholds.collector_stale_after:
        return STALE
    return FRESH


def collection_health(
    outcomes: Mapping[str, TaskOutcome],
    *,
    expected: Iterable[str],
    requested: Mapping[str, bool],
    now: datetime,
    thresholds: Thresholds,
) -> dict[str, Any]:
    collectors: dict[str, dict[str, Any]] = {}
    by_state: dict[str, list[str]] = {state: [] for state in COLLECTOR_STATES}
    for capability in expected:
        outcome = outcomes.get(capability)
        state = collector_state(
            outcome,
            requested=requested.get(capability, True),
            now=now,
            thresholds=thresholds,
        )
        by_state[state].append(capability)
        collectors[capability] = {
            "state": state,
            "completed_at": outcome.completed_at if outcome else None,
            "error": outcome.error if outcome and state in (FAILED, PARTIAL) else None,
        }
    counted = len(collectors) - len(by_state[NOT_REQUESTED])
    return {
        "fresh": len(by_state[FRESH]),
        "expected": counted,
        "failing": by_state[FAILED],
        "partial": by_state[PARTIAL],
        "stale": by_state[STALE],
        "not_observed": by_state[NOT_OBSERVED],
        "collectors": collectors,
    }


_VERSION = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)$")


def parse_version(value: str | None) -> tuple[int, int, int] | None:
    if not value:
        return None
    match = _VERSION.match(value.strip())
    if match is None:
        return None
    return int(match[1]), int(match[2]), int(match[3])


def newest_version(versions: Iterable[str | None]) -> str | None:
    parsed = [(parse_version(v), v) for v in versions]
    known = [(p, v) for p, v in parsed if p is not None]
    if not known:
        return None
    return max(known)[1]


def version_behind(version: str | None, newest: str | None) -> bool | None:
    mine, top = parse_version(version), parse_version(newest)
    if mine is None or top is None:
        return None
    return mine < top


def fleet_summary(statuses: Iterable[str]) -> dict[str, int]:
    counts = dict.fromkeys(NODE_STATUSES, 0)
    total = 0
    for status in statuses:
        counts[status] += 1
        total += 1
    counts["total"] = total
    counts["enrolled"] = total - counts[REVOKED]
    return counts
