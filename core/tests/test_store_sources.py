from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import func, select, text

from athena.db.models import Asset, Finding, IndicatorMatch
from athena.detection import service as detection
from athena.intel.indicators import build, sync_record
from athena.investigation import loop, store_sources
from athena.investigation.sources import FOUND, NOT_FOUND, UNKNOWN, outcome
from athena.investigation.store_sources import IntelIndicatorSource, TelemetryEventSource
from athena.investigation.tools import call_tool
from tests.detection_fixtures import zeek_dns
from tests.test_detection_worker import ingest, shadow

pytestmark = pytest.mark.usefixtures("engine")


@pytest.fixture
def moment():
    return datetime.now(UTC).replace(microsecond=0) - timedelta(minutes=30)


def _asset(session) -> Asset:
    asset = Asset(
        kind="host",
        identity_key=f"ss:{uuid.uuid4()}",
        display_name=f"ss-{uuid.uuid4().hex[:6]}",
        last_inventoried_at=datetime.now(UTC),
    )
    session.add(asset)
    session.flush()
    return asset


def _indicator(session, kind, value, *, labels=()):
    ref = f"ss-{uuid.uuid4().hex}"
    sync_record(
        session,
        "opencti",
        ref,
        [
            build(
                source="opencti",
                source_ref=ref,
                kind=kind,
                value=value,
                valid_from=datetime.now(UTC) - timedelta(days=2),
                confidence=90,
                labels=tuple(labels),
            )
        ],
    )


def _sighting(session, moment, asset):
    domain = f"c2-{uuid.uuid4().hex[:8]}.example"
    _indicator(session, "domain", domain)
    batch = ingest(
        session,
        [zeek_dns(f"x.{domain}", ts=moment.timestamp())],
        fmt="zeek",
        asset_id=asset.id,
        now=moment,
    )
    detection.run_batch(session, batch)
    return domain


def test_an_indicator_sighting_on_the_asset_is_found_and_the_lookup_writes_nothing(session, moment):
    asset = _asset(session)
    domain = _sighting(session, moment, asset)
    before = session.execute(select(func.count()).select_from(IndicatorMatch)).scalar_one()
    answer = IntelIndicatorSource().lookup(session, asset_id=str(asset.id), vulnerability_id="X")
    after = session.execute(select(func.count()).select_from(IndicatorMatch)).scalar_one()
    assert before == after
    assert answer["source"] == "intel.indicators" and answer["complete"] is True
    assert [s["value"] for s in answer["sightings"]] == [domain]
    assert outcome(answer, key="sightings") == FOUND


def test_a_retracted_sighting_no_longer_counts_and_absence_is_unknown(session, moment):
    asset = _asset(session)
    _sighting(session, moment, asset)
    session.execute(
        text(
            "UPDATE indicator_match SET retracted_at = now(), retracted_reason = 'test' "
            "WHERE finding_id IN (SELECT id FROM finding WHERE asset_id = :a)"
        ),
        {"a": asset.id},
    )
    answer = IntelIndicatorSource().lookup(session, asset_id=str(asset.id), vulnerability_id="X")
    assert answer["sightings"] == [] and answer["complete"] is False
    assert "not evidence" in answer["reason"]
    assert outcome(answer, key="sightings") == UNKNOWN


def test_live_indicators_labelled_with_the_advisory_are_listed(session):
    cve = f"CVE-2099-{uuid.uuid4().int % 10**6}"
    _indicator(session, "sha256", "a" * 63 + "b", labels=[cve])
    _indicator(session, "sha256", "c" * 63 + "d", labels=[f"{cve}9"])
    answer = IntelIndicatorSource().lookup(
        session, asset_id=str(_asset(session).id), vulnerability_id=cve.lower()
    )
    assert [i["value"] for i in answer["indicators"]] == ["a" * 63 + "b"]


def test_flagged_events_are_screened_and_found(session, moment):
    asset = _asset(session)
    node = f"ss-{uuid.uuid4().hex[:8]}"
    detection.run_batch(
        session, ingest(session, [shadow(node, moment)], asset_id=asset.id, now=moment)
    )
    finding = session.execute(
        select(Finding).where(Finding.kind == "detection", Finding.asset_id == asset.id)
    ).scalar_one()
    answer = TelemetryEventSource().query(
        session, asset_id=str(asset.id), vulnerability_id=None, limit=50
    )
    assert answer["complete"] is True
    assert [e["id"] for e in answer["events"]] == [
        e["id"] for e in finding.detail["telemetry_events"]
    ]
    assert all("screen" in e for e in answer["events"] + answer["observed"])
    assert answer["observed"]
    assert outcome(answer, key="events") == FOUND


def test_the_tool_snapshot_holds_the_real_indicator_and_event_answers(session, moment):
    asset = _asset(session)
    domain = _sighting(session, moment, asset)
    node = f"ss-{uuid.uuid4().hex[:8]}"
    detection.run_batch(
        session, ingest(session, [shadow(node, moment)], asset_id=asset.id, now=moment)
    )
    vulnerability_id = "CVE-2099-1"
    snapshot = loop.snapshot_tools(
        session,
        asset_id=asset.id,
        component_id=uuid.uuid4(),
        vulnerability_id=vulnerability_id,
    )
    by_asset = {"asset_id": str(asset.id)}
    scoped = {**by_asset, "vulnerability_id": vulnerability_id}

    indicators = snapshot[loop.tool_call_key("lookup_indicator", scoped)]
    assert [s["value"] for s in indicators["sightings"]] == [domain]
    assert indicators == call_tool(session, "lookup_indicator", scoped)
    for arguments in (by_asset, scoped):
        events = snapshot[loop.tool_call_key("query_events", arguments)]
        live = call_tool(session, "query_events", arguments)
        assert events["events"] and events["observed"]
        assert (events["events"], events["observed"]) == (live["events"], live["observed"])
        assert outcome(events, key="events") == FOUND


def test_a_suppressed_detection_is_not_a_flagged_event(session, moment):
    asset = _asset(session)
    node = f"ss-{uuid.uuid4().hex[:8]}"
    detection.run_batch(
        session, ingest(session, [shadow(node, moment)], asset_id=asset.id, now=moment)
    )
    finding = session.execute(
        select(Finding).where(Finding.kind == "detection", Finding.asset_id == asset.id)
    ).scalar_one()
    finding.detail = {**finding.detail, "suppressed_by": str(uuid.uuid4())}
    session.flush()
    answer = TelemetryEventSource().query(
        session, asset_id=str(asset.id), vulnerability_id=None, limit=50
    )
    assert answer["events"] == []
    assert outcome(answer, key="events") == UNKNOWN


def test_gaps_in_coverage_make_absence_unknown(session):
    answer = TelemetryEventSource().query(
        session, asset_id=str(_asset(session).id), vulnerability_id=None, limit=50
    )
    assert answer["complete"] is False and answer["events"] == []
    assert "not clean" in answer["reason"]
    assert "covers_from" not in answer
    assert outcome(answer, key="events") == UNKNOWN


def test_only_complete_coverage_says_not_found(session, monkeypatch):
    class Full:
        complete = True

        def as_dict(self):
            return {"complete": True}

    monkeypatch.setattr(store_sources, "coverage", lambda *a, **k: Full())
    answer = TelemetryEventSource().query(
        session, asset_id=str(_asset(session).id), vulnerability_id=None, limit=50
    )
    assert answer["covers_from"]
    assert outcome(answer, key="events") == NOT_FOUND


def test_the_context_events_keep_their_limit(session, moment):
    asset = _asset(session)
    records = [shadow("ss-many", moment, pid=i, offset=i) for i in range(1, 40)]
    ingest(session, records, asset_id=asset.id, now=moment)
    answer = TelemetryEventSource().query(
        session, asset_id=str(asset.id), vulnerability_id=None, limit=5
    )
    assert len(answer["observed"]) == 5
    full = TelemetryEventSource().query(
        session, asset_id=str(asset.id), vulnerability_id=None, limit=50
    )
    assert len(full["observed"]) == store_sources.MAX_OBSERVED
