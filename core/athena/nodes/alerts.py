"""Pure rules for fleet alerts.

Every alert carries a dedupe key that names the episode it is about, so the sweep can be
re-run, or a worker restarted, without sending the same alert twice:

- ``node.offline`` is keyed on ``(node_id, status_changed_at)`` of the node's offline status,
  which stays fixed for one silence and changes only when the node reports again;
- ``node.back_online`` reuses the silence of the offline alert it answers, so it is sent once
  per offline alert and never for a silence that did not alert;
- ``node.collection_failing`` is keyed on ``(node_id, capability, first failure of the
  streak)``; any completed run that did not fail ends the streak and the next streak has a
  new key.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta

from athena.nodes import health
from athena.notify.message import (
    NODE_BACK_ONLINE_KIND,
    NODE_COLLECTION_FAILING_KIND,
    NODE_OFFLINE_KIND,
)

FAILURE_STREAK = 3


@dataclass(frozen=True)
class NodeState:
    node_id: uuid.UUID
    status: str | None
    status_changed_at: datetime | None
    last_seen_at: datetime | None


@dataclass(frozen=True)
class FailureStreak:
    node_id: uuid.UUID
    capability: str
    failures: int
    started_at: datetime


@dataclass(frozen=True)
class Alert:
    kind: str
    key: str
    node_id: uuid.UUID
    capability: str | None = None


def _stamp(moment: datetime) -> str:
    return moment.isoformat(timespec="microseconds")


def silence_id(node_id: uuid.UUID, status_changed_at: datetime) -> str:
    return f"{uuid.UUID(str(node_id))}:{_stamp(status_changed_at)}"


def offline_key(node_id: uuid.UUID, status_changed_at: datetime) -> str:
    return f"{NODE_OFFLINE_KIND}:{silence_id(node_id, status_changed_at)}"


def back_online_key_for(offline: str) -> str:
    prefix = f"{NODE_OFFLINE_KIND}:"
    if not offline.startswith(prefix):
        raise ValueError("not an offline alert key")
    return f"{NODE_BACK_ONLINE_KIND}:{offline[len(prefix):]}"


def node_of_offline_key(offline: str) -> uuid.UUID:
    prefix = f"{NODE_OFFLINE_KIND}:"
    if not offline.startswith(prefix):
        raise ValueError("not an offline alert key")
    return uuid.UUID(offline[len(prefix):].split(":", 1)[0])


def failing_key(node_id: uuid.UUID, capability: str, started_at: datetime) -> str:
    return (
        f"{NODE_COLLECTION_FAILING_KIND}:{uuid.UUID(str(node_id))}:{capability}:"
        f"{_stamp(started_at)}"
    )


def offline_alert(node: NodeState, *, now: datetime, alert_after: timedelta) -> Alert | None:
    """An offline alert is due once a node that has reported is offline and has been
    unseen longer than ``alert_after``. Never-reported and revoked nodes do not alert."""
    if node.status != health.OFFLINE:
        return None
    if node.last_seen_at is None or node.status_changed_at is None:
        return None
    if now - node.last_seen_at <= alert_after:
        return None
    return Alert(
        kind=NODE_OFFLINE_KIND,
        key=offline_key(node.node_id, node.status_changed_at),
        node_id=node.node_id,
    )


def back_online_alerts(node: NodeState, unanswered_offline: Iterable[str]) -> list[Alert]:
    """A back-online alert answers each offline alert for this node that has none yet, and
    only once the node is reporting again."""
    if node.status != health.REPORTING:
        return []
    return [
        Alert(kind=NODE_BACK_ONLINE_KIND, key=back_online_key_for(key), node_id=node.node_id)
        for key in sorted(unanswered_offline)
        if node_of_offline_key(key) == node.node_id
    ]


def is_failure(succeeded: bool | None, scan_status: str | None) -> bool:
    """The same test ``health.collector_state`` uses for a failed collector."""
    return succeeded is False or scan_status == "failed"


def failure_streak(
    node_id: uuid.UUID, capability: str, outcomes: Iterable[tuple[datetime, bool]]
) -> FailureStreak | None:
    """The run of failures at the end of a collector's history. ``outcomes`` are
    ``(completed_at, failed)`` pairs in any order; any completed run that did not fail,
    partial included, ends the streak."""
    failures = 0
    started_at: datetime | None = None
    for completed_at, failed in sorted(outcomes, key=lambda o: o[0], reverse=True):
        if not failed:
            break
        failures += 1
        started_at = completed_at
    if started_at is None:
        return None
    return FailureStreak(
        node_id=node_id, capability=capability, failures=failures, started_at=started_at
    )


def failing_alert(streak: FailureStreak, *, threshold: int = FAILURE_STREAK) -> Alert | None:
    if streak.failures < threshold:
        return None
    return Alert(
        kind=NODE_COLLECTION_FAILING_KIND,
        key=failing_key(streak.node_id, streak.capability, streak.started_at),
        node_id=streak.node_id,
        capability=streak.capability,
    )


def unsent(alerts: Iterable[Alert], sent_keys: Iterable[str]) -> list[Alert]:
    sent = set(sent_keys)
    out: list[Alert] = []
    for alert in alerts:
        if alert.key in sent:
            continue
        sent.add(alert.key)
        out.append(alert)
    return out
