from __future__ import annotations

import pytest

from athena.investigation.sources import (
    FOUND,
    NO_SOURCE,
    NOT_FOUND,
    UNKNOWN,
    NoEventSource,
    NoIndicatorSource,
    event_source,
    indicator_source,
    outcome,
    use_event_source,
    use_indicator_source,
)
from athena.investigation.store_sources import IntelIndicatorSource, TelemetryEventSource
from athena.investigation.tools import MAX_ROWS, TOOL_DESCRIPTIONS
from athena.investigation.verdict import MODEL_SIGNAL_NAMES, SYSTEM_SIGNALS, parse_verdict
from athena.risk.scoring import Band, Signals, score


@pytest.fixture(autouse=True)
def _reset_sources():
    yield
    use_indicator_source(None)
    use_event_source(None)


def test_the_default_sources_are_the_phase_5_stores():
    assert isinstance(indicator_source(), IntelIndicatorSource)
    assert isinstance(event_source(), TelemetryEventSource)


def test_the_explicit_no_source_answers_none_with_a_reason():
    indicators = NoIndicatorSource().lookup(None, asset_id="a", vulnerability_id="v")
    events = NoEventSource().query(None, asset_id="a", vulnerability_id=None, limit=MAX_ROWS)
    for answer, item in ((indicators, "indicator store"), (events, "event store")):
        assert answer["source"] == NO_SOURCE
        assert item in answer["reason"]
        assert "not evidence that there is nothing" in answer["meaning"]


def test_the_model_is_told_there_is_no_source_and_that_none_is_not_clean():
    assert "'none' means nothing was checked" in TOOL_DESCRIPTIONS["lookup_indicator"]
    assert "not clean" in TOOL_DESCRIPTIONS["query_events"]
    assert str(MAX_ROWS) in TOOL_DESCRIPTIONS["query_events"]


@pytest.mark.parametrize(
    "answer",
    [
        NoIndicatorSource().lookup(None, asset_id="a", vulnerability_id="v"),
        NoEventSource().query(None, asset_id="a", vulnerability_id=None, limit=1),
        {"source": "intel", "complete": False, "sightings": []},
        {"source": "intel", "sightings": []},
        {"source": "intel", "complete": True},
        {"source": "", "complete": True, "sightings": []},
        None,
        "nothing",
    ],
)
def test_a_none_or_partial_answer_is_unknown_never_not_found(answer):
    assert outcome(answer, key="sightings") == UNKNOWN
    assert outcome(answer, key="events") == UNKNOWN


def test_only_a_complete_answer_from_a_real_source_can_say_not_found():
    assert (
        outcome({"source": "intel", "complete": True, "sightings": []}, key="sightings")
        == NOT_FOUND
    )
    assert (
        outcome({"source": "intel", "complete": True, "sightings": [{"x": 1}]}, key="sightings")
        == FOUND
    )


def test_the_telemetry_signals_belong_to_the_system_not_the_model():
    for name in ("indicator_match", "exploitation_events"):
        assert name in SYSTEM_SIGNALS
        assert name not in MODEL_SIGNAL_NAMES


def test_without_a_source_the_telemetry_signals_are_unknown_whatever_the_model_says():
    verdict = parse_verdict(
        {
            "verdict": "applicable",
            "verdict_confidence": 0.8,
            "rationale": "r",
            "uncertainties": [],
            "signals": {
                "indicator_match": {
                    "value": "not_found",
                    "confidence": 1.0,
                    "evidence": ["lookup_indicator"],
                },
            },
        },
        tools_called={"lookup_indicator", "query_events"},
        established={"indicator_match": UNKNOWN, "exploitation_events": UNKNOWN},
    )
    assert verdict.signals["indicator_match"].value == UNKNOWN
    assert verdict.signals["exploitation_events"].value == UNKNOWN
    assert verdict.signals["indicator_match"].confidence == 0.0


def _sig(**overrides) -> Signals:
    base = dict(
        cvss_score=5.0,
        exposure="internal",
        tier="development",
        criticality=2,
        verdict="applicable",
        verdict_confidence=0.9,
    )
    base.update(overrides)
    return Signals(**base)


@pytest.mark.parametrize("name", ["indicator_match", "exploitation_events"])
def test_unknown_and_not_found_telemetry_never_change_the_score(name):
    baseline = score(_sig())
    for value in (UNKNOWN, NOT_FOUND):
        result = score(_sig(**{name: value}))
        assert (result.band, result.value, result.overrides) == (
            baseline.band,
            baseline.value,
            baseline.overrides,
        )


@pytest.mark.parametrize("name", ["indicator_match", "exploitation_events"])
def test_found_telemetry_floors_the_band_at_high(name):
    assert score(_sig()).band not in (Band.HIGH, Band.CRITICAL)
    result = score(_sig(**{name: FOUND}))
    assert result.band is Band.HIGH
    assert any("signs of exploitation" in o for o in result.overrides)


def test_query_events_never_returns_more_than_max_rows(monkeypatch):
    from athena.investigation import tools

    class Flood:
        name = "flood"

        def query(self, session, *, asset_id, vulnerability_id, limit):
            assert limit == MAX_ROWS
            return {
                "source": "flood",
                "complete": True,
                "events": [{"n": i} for i in range(MAX_ROWS * 3)],
            }

    use_event_source(Flood())
    monkeypatch.setattr(
        tools, "_asset", lambda session, asset_id: type("A", (), {"id": asset_id})()
    )
    answer = tools.query_events(None, asset_id="a")
    assert MAX_ROWS == 50
    assert len(answer["events"]) == MAX_ROWS
    assert answer["truncated"] is True
