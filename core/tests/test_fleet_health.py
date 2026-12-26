from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from athena.nodes import health

NOW = datetime(2026, 12, 21, 12, 0, tzinfo=UTC)
LIMITS = health.Thresholds(
    late_after=timedelta(minutes=2),
    offline_after=timedelta(minutes=15),
    collector_stale_after=timedelta(hours=12),
)


def status(last_seen=None, revoked=None):
    return health.node_status(
        last_seen_at=last_seen, revoked_at=revoked, now=NOW, thresholds=LIMITS
    )


@pytest.mark.parametrize(
    ("silence", "expected"),
    [
        (timedelta(0), health.REPORTING),
        (timedelta(minutes=2), health.REPORTING),
        (timedelta(minutes=2, seconds=1), health.LATE),
        (timedelta(minutes=15), health.LATE),
        (timedelta(minutes=15, seconds=1), health.OFFLINE),
        (timedelta(days=30), health.OFFLINE),
    ],
)
def test_status_follows_the_silence_thresholds_at_their_edges(silence, expected):
    assert status(last_seen=NOW - silence) == expected


def test_a_node_that_never_polled_is_never_reported_not_offline():
    assert status() == health.NEVER_REPORTED


def test_revocation_wins_over_any_recent_poll():
    assert status(last_seen=NOW, revoked=NOW) == health.REVOKED
    assert status(revoked=NOW) == health.REVOKED


def test_a_clock_ahead_of_core_counts_as_reporting():
    assert status(last_seen=NOW + timedelta(minutes=1)) == health.REPORTING


@pytest.mark.parametrize(
    "kwargs",
    [
        {"late_after": timedelta(0), "offline_after": timedelta(minutes=1)},
        {"late_after": timedelta(minutes=5), "offline_after": timedelta(minutes=5)},
        {"late_after": timedelta(minutes=5), "offline_after": timedelta(minutes=1)},
    ],
)
def test_thresholds_must_be_ordered(kwargs):
    with pytest.raises(ValueError):
        health.Thresholds(collector_stale_after=timedelta(hours=1), **kwargs)


def outcome(age=timedelta(hours=1), succeeded=True, scan="succeeded", error=None):
    return health.TaskOutcome(
        completed_at=NOW - age, succeeded=succeeded, scan_status=scan, error=error
    )


def collector(o, requested=True):
    return health.collector_state(o, requested=requested, now=NOW, thresholds=LIMITS)


def test_collector_states():
    assert collector(None) == health.NOT_OBSERVED
    assert collector(outcome()) == health.FRESH
    assert collector(outcome(succeeded=False, scan=None)) == health.FAILED
    assert collector(outcome(succeeded=False, error="x")) == health.FAILED
    assert collector(outcome(scan="failed")) == health.FAILED
    assert collector(outcome(age=timedelta(hours=13))) == health.STALE
    assert collector(outcome(), requested=False) == health.NOT_REQUESTED
    assert collector(None, requested=False) == health.NOT_REQUESTED


@pytest.mark.parametrize("scan", [None, "running"])
def test_an_upload_without_a_finished_scan_is_not_observed(scan):
    assert collector(outcome(age=timedelta(seconds=1), scan=scan)) == health.NOT_OBSERVED


def test_a_partial_run_is_never_fresh_however_recent():
    assert collector(outcome(age=timedelta(seconds=1), scan="partial")) == health.PARTIAL


def test_an_old_failure_stays_a_failure_rather_than_merely_stale():
    assert collector(outcome(age=timedelta(days=3), succeeded=False)) == health.FAILED


def test_collection_health_counts_only_requested_collectors():
    report = health.collection_health(
        {
            "a": outcome(),
            "b": outcome(succeeded=False, error="journal unreadable"),
            "c": outcome(scan="partial", error="hit the limit"),
            "e": outcome(),
        },
        expected=["a", "b", "c", "d", "e"],
        requested={"e": False},
        now=NOW,
        thresholds=LIMITS,
    )
    assert report["fresh"] == 1
    assert report["expected"] == 4
    assert report["failing"] == ["b"]
    assert report["partial"] == ["c"]
    assert report["not_observed"] == ["d"]
    assert report["collectors"]["b"]["error"] == "journal unreadable"
    assert report["collectors"]["a"]["error"] is None
    assert report["collectors"]["e"]["state"] == health.NOT_REQUESTED


@pytest.mark.parametrize(
    ("value", "parsed"),
    [("0.1.0", (0, 1, 0)), ("v1.12.3", (1, 12, 3)), ("1.2", None), ("dev", None), (None, None)],
)
def test_parse_version(value, parsed):
    assert health.parse_version(value) == parsed


def test_version_comparison_is_numeric_and_unknown_is_not_called_behind():
    newest = health.newest_version(["0.9.0", "0.10.0", "garbage", None])
    assert newest == "0.10.0"
    assert health.version_behind("0.9.0", newest) is True
    assert health.version_behind("0.10.0", newest) is False
    assert health.version_behind("garbage", newest) is None
    assert health.newest_version(["x", None]) is None


def test_fleet_summary_has_a_denominator_and_excludes_revoked_from_enrolled():
    summary = health.fleet_summary(
        [health.REPORTING, health.REPORTING, health.OFFLINE, health.REVOKED]
    )
    assert summary["total"] == 4
    assert summary["enrolled"] == 3
    assert summary[health.REPORTING] == 2
    assert summary[health.LATE] == 0
