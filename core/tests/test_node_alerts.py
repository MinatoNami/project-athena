from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import pytest

from athena.nodes import alerts, health, prometheus
from athena.notify.message import (
    KIND_HEADLINES,
    NODE_BACK_ONLINE_KIND,
    NODE_COLLECTION_FAILING_KIND,
    NODE_OFFLINE_KIND,
)

NOW = datetime(2026, 12, 21, 12, 0, tzinfo=UTC)
DAY = timedelta(hours=24)
NODE = uuid.UUID("5f0c3f4e-8a59-4bb5-9d0e-0c8f3cf2a001")
OTHER = uuid.UUID("5f0c3f4e-8a59-4bb5-9d0e-0c8f3cf2a002")


def _state(status, *, seen_ago=None, changed_ago=timedelta(hours=20), node=NODE):
    return alerts.NodeState(
        node_id=node,
        status=status,
        status_changed_at=NOW - changed_ago if changed_ago is not None else None,
        last_seen_at=NOW - seen_ago if seen_ago is not None else None,
    )


def test_the_new_kinds_have_headlines():
    for kind in (NODE_OFFLINE_KIND, NODE_BACK_ONLINE_KIND, NODE_COLLECTION_FAILING_KIND):
        assert kind in KIND_HEADLINES
        assert len(kind) <= 48


def test_offline_alert_waits_until_the_silence_is_longer_than_the_threshold():
    exactly = _state(health.OFFLINE, seen_ago=DAY)
    assert alerts.offline_alert(exactly, now=NOW, alert_after=DAY) is None
    over = _state(health.OFFLINE, seen_ago=DAY + timedelta(seconds=1))
    alert = alerts.offline_alert(over, now=NOW, alert_after=DAY)
    assert alert is not None
    assert alert.kind == NODE_OFFLINE_KIND
    assert alert.key == alerts.offline_key(NODE, over.status_changed_at)


@pytest.mark.parametrize(
    "state",
    [
        _state(health.LATE, seen_ago=2 * DAY),
        _state(health.REPORTING, seen_ago=2 * DAY),
        _state(health.NEVER_REPORTED),
        _state(health.REVOKED, seen_ago=2 * DAY),
        _state(health.OFFLINE, seen_ago=2 * DAY, changed_ago=None),
        _state(health.OFFLINE),
    ],
)
def test_only_an_offline_node_that_has_reported_alerts(state):
    assert alerts.offline_alert(state, now=NOW, alert_after=DAY) is None


def test_the_offline_key_is_stable_across_sweeps_of_one_silence():
    state = _state(health.OFFLINE, seen_ago=2 * DAY)
    first = alerts.offline_alert(state, now=NOW, alert_after=DAY)
    later = alerts.offline_alert(state, now=NOW + timedelta(hours=6), alert_after=DAY)
    assert first == later
    assert alerts.unsent([later], [first.key]) == []


def test_a_new_silence_has_a_new_key():
    first = alerts.offline_alert(
        _state(health.OFFLINE, seen_ago=2 * DAY, changed_ago=timedelta(hours=40)),
        now=NOW,
        alert_after=DAY,
    )
    second = alerts.offline_alert(
        _state(health.OFFLINE, seen_ago=2 * DAY, changed_ago=timedelta(hours=1)),
        now=NOW,
        alert_after=DAY,
    )
    assert first.key != second.key


def test_back_online_only_answers_an_offline_alert_and_only_when_reporting():
    offline = alerts.offline_key(NODE, NOW - DAY)
    assert alerts.back_online_alerts(_state(health.REPORTING, seen_ago=timedelta(0)), []) == []
    assert alerts.back_online_alerts(_state(health.LATE, seen_ago=timedelta(0)), [offline]) == []
    assert alerts.back_online_alerts(_state(health.REVOKED), [offline]) == []
    [back] = alerts.back_online_alerts(_state(health.REPORTING, seen_ago=timedelta(0)), [offline])
    assert back.kind == NODE_BACK_ONLINE_KIND
    assert back.key == alerts.back_online_key_for(offline)
    assert back.key.removeprefix(NODE_BACK_ONLINE_KIND) == offline.removeprefix(NODE_OFFLINE_KIND)


def test_back_online_ignores_another_nodes_offline_alert():
    other = alerts.offline_key(OTHER, NOW - DAY)
    assert alerts.back_online_alerts(_state(health.REPORTING, seen_ago=timedelta(0)), [other]) == []
    assert alerts.node_of_offline_key(other) == OTHER


def test_back_online_key_is_refused_for_a_foreign_key():
    with pytest.raises(ValueError):
        alerts.back_online_key_for("node.collection_failing:x")


def _runs(*failed):
    return [(NOW - timedelta(hours=len(failed) - i), f) for i, f in enumerate(failed)]


def test_failure_classification_matches_collector_state():
    assert alerts.is_failure(False, None)
    assert alerts.is_failure(True, "failed")
    assert not alerts.is_failure(True, "partial")
    assert not alerts.is_failure(None, None)
    assert not alerts.is_failure(True, None)


def test_three_failures_in_a_row_alert_and_two_do_not():
    two = alerts.failure_streak(NODE, "list_packages", _runs(False, True, True))
    assert two.failures == 2
    assert alerts.failing_alert(two) is None
    three = alerts.failure_streak(NODE, "list_packages", _runs(False, True, True, True))
    alert = alerts.failing_alert(three)
    assert alert.kind == NODE_COLLECTION_FAILING_KIND
    assert alert.capability == "list_packages"


def test_a_longer_streak_keeps_its_key():
    three = alerts.failure_streak(NODE, "c", _runs(False, True, True, True))
    four = alerts.failure_streak(NODE, "c", _runs(False, True, True, True) + [(NOW, True)])
    assert alerts.failing_alert(three).key == alerts.failing_alert(four).key


def test_a_success_resets_the_streak_and_the_next_streak_has_a_new_key():
    first = alerts.failure_streak(NODE, "c", _runs(True, True, True))
    assert first.failures == 3
    after_ok = _runs(True, True, True, False)
    assert alerts.failure_streak(NODE, "c", after_ok) is None
    again = after_ok + [(NOW + timedelta(hours=i), True) for i in range(1, 4)]
    second = alerts.failure_streak(NODE, "c", again)
    assert second.failures == 3
    assert alerts.failing_alert(first).key != alerts.failing_alert(second).key


def test_order_of_outcomes_does_not_matter():
    runs = _runs(False, True, True, True)
    assert alerts.failure_streak(NODE, "c", runs) == alerts.failure_streak(
        NODE, "c", list(reversed(runs))
    )


def test_no_runs_means_no_streak():
    assert alerts.failure_streak(NODE, "c", []) is None


def test_unsent_drops_known_and_duplicate_keys():
    a = alerts.Alert(kind=NODE_OFFLINE_KIND, key="k1", node_id=NODE)
    b = alerts.Alert(kind=NODE_OFFLINE_KIND, key="k2", node_id=NODE)
    assert alerts.unsent([a, b, b], ["k1"]) == [b]


def test_prometheus_render_escapes_labels_and_lists_every_status():
    body = prometheus.render(
        nodes=[
            prometheus.NodeSample(node_id=str(NODE), name='web "1"\n', last_seen_at=NOW),
            prometheus.NodeSample(node_id=str(OTHER), name="never", last_seen_at=None),
        ],
        statuses={health.REPORTING: 1, health.NEVER_REPORTED: 1},
        collector_failures={"list_packages": 4},
    )
    assert (
        f'athena_node_last_seen_seconds{{node="web \\"1\\"\\n",node_id="{NODE}"}} '
        f"{NOW.timestamp():.3f}"
    ) in body
    assert 'node="never"' not in body
    for status in health.NODE_STATUSES:
        assert f'athena_nodes{{status="{status}"}}' in body
    assert 'athena_nodes{status="offline"} 0' in body
    assert 'athena_node_collector_failures_total{capability="list_packages"} 4' in body
    assert "# TYPE athena_node_collector_failures_total counter" in body
    assert body.endswith("\n")
