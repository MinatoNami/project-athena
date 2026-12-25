from __future__ import annotations

import contextlib
import json
import uuid
from datetime import UTC, datetime
from pathlib import Path

import pytest
from sqlalchemy import event

from athena.codefindings.reachability import (
    NOT_REACHABLE,
    REACHABLE,
    UNKNOWN,
    ReachabilityObservation,
    combine,
    normalise_status,
    parse_osv_scanner,
    reachability_for,
    reachable_in_code,
    record_reachability,
)
from athena.db.models import (
    Asset,
    AuditEvent,
    Component,
    Evidence,
    Finding,
    Vulnerability,
)
from athena.investigation.verdict import parse_verdict
from athena.risk.scoring import BAND_ORDER, NOT_REACHABLE_NOTE, Band, Signals, score

FIXTURE = Path(__file__).parent / "fixtures" / "osv_scanner" / "call_analysis.json"


def _report() -> dict:
    return json.loads(FIXTURE.read_text())


def _by_package(observations):
    return {(o.package, o.ids[0]): o for o in observations}


def test_called_is_reachable_and_uncalled_is_not_reachable():
    seen = _by_package(parse_osv_scanner(_report()))
    assert seen[("golang.org/x/net", "GO-2023-1571")].status == REACHABLE
    assert seen[("golang.org/x/net", "GO-2023-1988")].status == NOT_REACHABLE
    assert seen[("golang.org/x/net", "GO-2023-1571")].ecosystem == "golang"
    assert seen[("golang.org/x/net", "GO-2023-1571")].source_path == "/src/app/go.mod"
    assert "CVE-2022-41723" in seen[("golang.org/x/net", "GO-2023-1571")].ids


def test_a_group_without_call_analysis_is_unknown_never_not_reachable():
    seen = _by_package(parse_osv_scanner(_report()))
    assert seen[("github.com/gin-gonic/gin", "GO-2023-1737")].status == UNKNOWN


def test_a_partly_analysed_group_is_unknown():
    seen = _by_package(parse_osv_scanner(_report()))
    pillow = seen[("Pillow", "GHSA-3f63-hfp8-52jq")]
    assert pillow.status == UNKNOWN
    assert pillow.ecosystem == "pypi"


@pytest.mark.parametrize(
    "raw",
    [True, "reachable", "potentially_reachable", "Potentially reachable", "called"],
)
def test_potentially_reachable_counts_as_reachable(raw):
    assert normalise_status(raw) == REACHABLE


@pytest.mark.parametrize("raw", [None, "", "maybe", 1, {"called": True}])
def test_anything_unrecognised_is_unknown(raw):
    assert normalise_status(raw) == UNKNOWN


def test_one_reachable_analysis_outweighs_any_number_that_say_otherwise():
    assert combine([NOT_REACHABLE, UNKNOWN, REACHABLE]) == REACHABLE
    assert combine([NOT_REACHABLE, NOT_REACHABLE]) == NOT_REACHABLE
    assert combine([NOT_REACHABLE, UNKNOWN]) == UNKNOWN
    assert combine([]) == UNKNOWN


@pytest.mark.parametrize("report", [None, [], {"results": "x"}, {"results": [{"packages": [1]}]}])
def test_malformed_output_yields_nothing(report):
    assert parse_osv_scanner(report) == []


def test_only_a_reachable_answer_feeds_reachable_in_code():
    assert reachable_in_code(REACHABLE) == "likely"
    assert reachable_in_code(NOT_REACHABLE) is None
    assert reachable_in_code(UNKNOWN) is None


def _sig(**overrides) -> Signals:
    base = dict(
        cvss_score=8.1,
        epss=0.04,
        exposure="internal",
        tier="production",
        criticality=4,
        component_role="library",
        verdict="applicable",
        verdict_confidence=0.9,
        match_confidence=1.0,
    )
    base.update(overrides)
    return Signals(**base)


@pytest.mark.parametrize("answer", ["no", "unlikely"])
def test_not_reachable_never_lowers_the_band_on_its_own(answer):
    unknown = score(_sig(reachable_in_code="unknown"))
    negative = score(_sig(reachable_in_code=answer))
    assert negative.band == unknown.band
    assert negative.value < unknown.value
    assert NOT_REACHABLE_NOTE in negative.overrides
    assert NOT_REACHABLE_NOTE not in unknown.overrides


def test_reachable_can_still_raise_the_band():
    unknown = score(_sig(reachable_in_code="unknown", exposure="internet"))
    confirmed = score(_sig(reachable_in_code="confirmed", exposure="internet"))
    assert BAND_ORDER.index(confirmed.band) > BAND_ORDER.index(unknown.band)


def test_a_not_reachable_signal_cannot_take_a_critical_finding_below_critical():
    critical = _sig(cvss_score=9.8, kev=True, exposure="internet", criticality=5)
    assert score(critical).band is Band.CRITICAL
    assert score(Signals(**{**critical.__dict__, "reachable_in_code": "no"})).band is (
        Band.CRITICAL
    )


def test_not_reachable_alone_cannot_dismiss_a_finding():
    verdict = parse_verdict(
        {
            "verdict": "not_applicable",
            "verdict_confidence": 0.9,
            "rationale": "the vulnerable function is never called",
            "uncertainties": [],
            "signals": {
                "reachable_in_code": {
                    "value": "no",
                    "confidence": 0.9,
                    "evidence": ["get_reachability"],
                },
            },
        },
        tools_called={"get_reachability"},
        established={"component_present": True, "version_in_range": True},
        advisory_describes_flaw=True,
    )
    assert verdict.verdict == "uncertain"
    assert verdict.signals["reachable_in_code"].value == "no"


def _estate(session, *, ecosystem="golang", name="golang.org/x/net", version="0.7.0"):
    tag = uuid.uuid4().hex[:8]
    vid = f"CVE-RCH-{tag}"
    asset = Asset(
        kind="image",
        identity_key=f"rch:{tag}",
        display_name="app",
        tier="production",
        exposure="internal",
    )
    component = Component(ecosystem=ecosystem, name=f"{name}-{tag}", version=version)
    vulnerability = Vulnerability(
        id=vid, aliases=[f"GO-{tag}"], content_hash="h", revision=1, cvss_score=7.5
    )
    session.add_all([asset, component, vulnerability])
    session.flush()
    now = datetime.now(UTC)
    finding = Finding(
        group_key=vid,
        vulnerability_id=vid,
        asset_id=asset.id,
        component_id=component.id,
        state="discovered",
        match_method="purl",
        match_confidence=1.0,
        advisory_revision=1,
        first_seen=now,
        state_changed_at=now,
    )
    session.add(finding)
    session.flush()
    return asset, component, vulnerability, finding


def _observation(component, ids, status, *, ecosystem="golang"):
    return ReachabilityObservation(
        ecosystem=ecosystem,
        package=component.name,
        version=component.version,
        ids=tuple(ids),
        status=status,
        source="osv-scanner",
        analysed=tuple(ids[:1]),
        source_path="/src/go.mod",
    )


@pytest.mark.usefixtures("engine")
def test_call_analysis_is_stored_as_evidence_on_the_matching_finding(session):
    asset, component, vulnerability, finding = _estate(session)
    counts = record_reachability(
        session,
        asset=asset,
        tool_version="2.0.0",
        observations=[
            _observation(component, [vulnerability.aliases[0]], REACHABLE),
            _observation(component, ["GO-0000-0000"], NOT_REACHABLE),
        ],
    )
    assert counts["matched"] == 1 and counts["unmatched"] == 1
    evidence = session.query(Evidence).filter_by(finding_id=finding.id, kind="reachability").one()
    assert evidence.value["status"] == REACHABLE
    assert evidence.value["tool_version"] == "2.0.0"
    assert (
        session.query(AuditEvent)
        .filter_by(action="REACHABILITY_RECORDED", subject=f"asset:{asset.id}")
        .count()
        == 1
    )

    answer = reachability_for(
        session, asset_id=asset.id, component_id=component.id, vulnerability_id=vulnerability.id
    )
    assert answer["status"] == REACHABLE
    assert answer["analyses"][0]["source_path"] == "/src/go.mod"


@pytest.mark.usefixtures("engine")
def test_a_new_analysis_replaces_the_last_one_from_the_same_source(session):
    asset, component, vulnerability, finding = _estate(session)
    for status in (REACHABLE, NOT_REACHABLE):
        record_reachability(
            session, asset=asset, observations=[_observation(component, [vulnerability.id], status)]
        )
    answer = reachability_for(
        session, asset_id=asset.id, component_id=component.id, vulnerability_id=vulnerability.id
    )
    assert [a["status"] for a in answer["analyses"]] == [NOT_REACHABLE]
    assert answer["status"] == NOT_REACHABLE
    assert "never rules this finding out" in answer["meaning"]


@pytest.mark.usefixtures("engine")
def test_a_different_ecosystem_or_version_does_not_match(session):
    asset, component, vulnerability, _ = _estate(session)
    wrong_version = ReachabilityObservation(
        ecosystem="golang",
        package=component.name,
        version="9.9.9",
        ids=(vulnerability.id,),
        status=REACHABLE,
        source="osv-scanner",
    )
    wrong_ecosystem = _observation(component, [vulnerability.id], REACHABLE, ecosystem="npm")
    counts = record_reachability(
        session, asset=asset, observations=[wrong_version, wrong_ecosystem]
    )
    assert counts["matched"] == 0 and counts["unmatched"] == 2


@pytest.mark.usefixtures("engine")
def test_no_analysis_reads_as_unknown(session):
    asset, component, vulnerability, _ = _estate(session)
    answer = reachability_for(
        session, asset_id=asset.id, component_id=component.id, vulnerability_id=vulnerability.id
    )
    assert answer == {"status": UNKNOWN, "meaning": answer["meaning"], "analyses": []}
    assert "not unreachable" in answer["meaning"]


@pytest.fixture
def worker_session(session, monkeypatch):
    @contextlib.contextmanager
    def scope():
        yield session
        session.flush()

    import athena.workers.investigate as investigate

    monkeypatch.setattr(investigate, "session_scope", scope)
    return session


@pytest.mark.usefixtures("engine")
def test_reachable_analysis_is_established_for_the_investigation(worker_session):
    from athena.workers.investigate import _load

    session = worker_session
    asset, component, vulnerability, finding = _estate(session)
    record_reachability(
        session, asset=asset, observations=[_observation(component, [vulnerability.id], REACHABLE)]
    )
    context = _load(str(finding.id))
    assert context["established"]["reachable_in_code"] == "likely"
    assert context["established"]["indicator_match"] == "unknown"
    assert context["established"]["exploitation_events"] == "unknown"


@pytest.mark.usefixtures("engine")
def test_not_reachable_analysis_is_not_established_as_a_fact(worker_session):
    from athena.workers.investigate import _load

    session = worker_session
    asset, component, vulnerability, finding = _estate(session)
    before = _load(str(finding.id))
    finding.state = "discovered"
    record_reachability(
        session,
        asset=asset,
        observations=[_observation(component, [vulnerability.id], NOT_REACHABLE)],
    )
    after = _load(str(finding.id))
    assert "reachable_in_code" not in after["established"]
    assert before["fingerprint"] != after["fingerprint"]


@pytest.mark.usefixtures("engine")
def test_a_reachable_path_beyond_the_detail_limit_still_sets_the_status(session):
    from datetime import timedelta

    asset, component, vulnerability, finding = _estate(session)
    statuses = [REACHABLE] + [NOT_REACHABLE] * 60
    record_reachability(
        session,
        asset=asset,
        observations=[
            ReachabilityObservation(
                ecosystem="golang",
                package=component.name,
                version=component.version,
                ids=(vulnerability.id,),
                status=status,
                source="osv-scanner",
                analysed=(vulnerability.id,),
                source_path=f"/src/{i}/go.mod",
            )
            for i, status in enumerate(statuses)
        ],
    )
    rows = session.query(Evidence).filter_by(finding_id=finding.id, kind="reachability").all()
    for row in rows:
        if row.value["status"] == REACHABLE:
            row.observed_at = datetime(2020, 1, 1, tzinfo=UTC)
        else:
            row.observed_at = datetime(2021, 1, 1, tzinfo=UTC) + timedelta(seconds=len(rows))
    session.flush()

    fetched = []

    def count_rows(conn, cursor, statement, parameters, context, executemany):
        if "FROM evidence" in statement:
            fetched.append(cursor.rowcount)

    event.listen(session.get_bind(), "after_cursor_execute", count_rows)
    try:
        answer = reachability_for(
            session, asset_id=asset.id, component_id=component.id,
            vulnerability_id=vulnerability.id,
        )
    finally:
        event.remove(session.get_bind(), "after_cursor_execute", count_rows)
    assert fetched == [50]
    assert len(answer["analyses"]) == 50
    assert REACHABLE not in [a["status"] for a in answer["analyses"]]
    assert answer["status"] == REACHABLE


@pytest.mark.usefixtures("engine")
@pytest.mark.parametrize("order", [(REACHABLE, NOT_REACHABLE), (NOT_REACHABLE, REACHABLE)])
def test_two_manifests_with_conflicting_analyses_stay_reachable_in_either_order(session, order):
    asset, component, vulnerability, finding = _estate(session)
    observations = [
        ReachabilityObservation(
            ecosystem="golang",
            package=component.name,
            version=component.version,
            ids=(vulnerability.id,),
            status=status,
            source="osv-scanner",
            analysed=(vulnerability.id,),
            source_path=f"/src/{i}/go.mod",
        )
        for i, status in enumerate(order)
    ]
    record_reachability(session, asset=asset, observations=observations)
    answer = reachability_for(
        session, asset_id=asset.id, component_id=component.id, vulnerability_id=vulnerability.id
    )
    assert answer["status"] == REACHABLE
    assert len(answer["analyses"]) == 2
