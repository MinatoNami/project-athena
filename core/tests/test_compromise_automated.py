from __future__ import annotations

import secrets
import uuid
from contextlib import contextmanager
from datetime import UTC, date, datetime, timedelta
from types import SimpleNamespace

import pytest
from sqlalchemy import select

from athena.control import set_halt
from athena.db.models import (
    Asset,
    AuditEvent,
    Component,
    Evidence,
    EvidenceRequestRecord,
    Finding,
    InvestigationRecord,
    Job,
    Node,
    NodeTask,
    Notification,
    Vulnerability,
)
from athena.investigation import compromise
from athena.investigation import evidence as evidence_service
from athena.investigation.compromise import (
    ASSESS_JOB,
    AUTOMATED_KIND,
    CASE_QUERIES,
    EVIDENCE_FOUND,
    INSUFFICIENT_TELEMETRY,
    MALICIOUS_PACKAGE,
    NO_EVIDENCE,
    OUTCOMES,
    compromise_assessment_of,
    decide,
    enqueue_automated_assessments,
    evaluate_compromise,
    lookback,
)
from athena.investigation.sources import use_event_source, use_indicator_source
from athena.nodes.protocol import CAPABILITIES, EVIDENCE_CAPABILITY
from athena.notify.service import URGENT

pytestmark = pytest.mark.usefixtures("engine")

LONG_AGO = "2000-01-01T00:00:00+00:00"


class FakeIndicators:
    name = "fake-indicators"

    def __init__(self, answer):
        self.answer = answer

    def lookup(self, session, *, asset_id, vulnerability_id):
        return {"source": self.name, **self.answer}


class FakeEvents:
    name = "fake-events"

    def __init__(self, answer):
        self.answer = answer

    def query(self, session, *, asset_id, vulnerability_id, limit):
        return {"source": self.name, **self.answer}


@pytest.fixture(autouse=True)
def no_sources():
    use_indicator_source(None)
    use_event_source(None)
    yield
    use_indicator_source(None)
    use_event_source(None)


def _complete_sources(*, sightings=(), events=(), indicators=(), covers_from=LONG_AGO):
    use_indicator_source(
        FakeIndicators(
            {"complete": True, "sightings": list(sightings), "indicators": list(indicators)}
        )
    )
    use_event_source(
        FakeEvents({"complete": True, "events": list(events), "covers_from": covers_from})
    )


def _case(
    session,
    *,
    kev=True,
    malicious=False,
    state="confirmed",
    node=True,
    kev_date_added=date(2026, 9, 3),
    ssvc=None,
    published_at=None,
    first_seen=None,
    verdict=None,
):
    prefix = "MAL" if malicious else "CVE"
    vid = f"{prefix}-2099-{uuid.uuid4().int % 10**9}"
    session.add(
        Vulnerability(
            id=vid,
            content_hash=f"h{vid}",
            revision=1,
            kev=kev,
            kev_date_added=kev_date_added if kev else None,
            ssvc_cisa=ssvc,
            malicious=malicious,
            published_at=published_at,
        )
    )
    asset = Asset(kind="host", identity_key=f"cmp-{uuid.uuid4().hex}", display_name="vc-01")
    component = Component(ecosystem="deb", name=f"p-{uuid.uuid4().hex[:6]}", version="1.0")
    session.add_all([asset, component])
    session.flush()
    investigation_id = None
    if verdict is not None:
        answered = InvestigationRecord(
            fingerprint=uuid.uuid4().hex,
            vulnerability_id=vid,
            advisory_revision=1,
            verdict=verdict,
            verdict_confidence=0.9,
            signals={},
            model="fake",
            prompt_hash="test",
        )
        session.add(answered)
        session.flush()
        investigation_id = answered.id
    seen = first_seen or datetime(2026, 10, 1, tzinfo=UTC)
    finding = Finding(
        group_key=vid,
        vulnerability_id=vid,
        asset_id=asset.id,
        component_id=component.id,
        state=state,
        match_method="purl_exact_range",
        match_confidence=0.95,
        advisory_revision=1,
        investigation_id=investigation_id,
        first_seen=seen,
        state_changed_at=seen,
    )
    session.add(finding)
    enrolled = None
    if node:
        enrolled = Node(
            asset_id=asset.id,
            display_name="cmp-node",
            public_key=secrets.token_bytes(32),
            platform="linux",
            capabilities=sorted(CAPABILITIES),
        )
        session.add(enrolled)
    session.flush()
    return SimpleNamespace(finding=finding, asset=asset, node=enrolled, vulnerability_id=vid)


def _jobs(session, case) -> list[Job]:
    return list(
        session.execute(
            select(Job).where(
                Job.kind == ASSESS_JOB, Job.payload["finding_id"].astext == str(case.finding.id)
            )
        ).scalars()
    )


def _assessments(session, case) -> list[Evidence]:
    return list(
        session.execute(
            select(Evidence)
            .where(Evidence.finding_id == case.finding.id, Evidence.kind == AUTOMATED_KIND)
            .order_by(Evidence.observed_at, Evidence.id)
        ).scalars()
    )


def _audited(session, case, action) -> list[AuditEvent]:
    return list(
        session.execute(
            select(AuditEvent).where(
                AuditEvent.subject == f"finding:{case.finding.id}", AuditEvent.action == action
            )
        ).scalars()
    )


def _requests(session, case) -> list[EvidenceRequestRecord]:
    return list(
        session.execute(
            select(EvidenceRequestRecord).where(EvidenceRequestRecord.finding_id == case.finding.id)
        ).scalars()
    )


def _complete_all(session, case, *, rows=None, overrides=None):
    for row in _requests(session, case):
        data = (overrides or {}).get(row.query_id) or {"status": "ok", "rows": rows or []}
        evidence_service.complete(session, row, data=data, actor="node:test")


def _gap_sources(result) -> set[str]:
    return {gap["source"] for gap in result["automated"]["gaps"]}


def test_an_applicable_kev_finding_is_queued_once(session):
    case = _case(session)
    assert enqueue_automated_assessments(session, finding_id=case.finding.id) == 1
    assert enqueue_automated_assessments(session, finding_id=case.finding.id) == 0
    [job] = _jobs(session, case)
    assert job.key == f"{case.finding.id}:1"
    [audit] = _audited(session, case, "COMPROMISE_AUTOMATED_QUEUED")
    assert audit.detail["case"] == "applicable_kev"


def test_a_finished_assessment_is_not_queued_again_until_the_advisory_revises(session):
    case = _case(session)
    enqueue_automated_assessments(session, finding_id=case.finding.id)
    evaluate_compromise(session, case.finding.id)
    for job in _jobs(session, case):
        job.finished_at = datetime.now(UTC)
    session.flush()
    assert enqueue_automated_assessments(session, finding_id=case.finding.id) == 0

    case.finding.advisory_revision = 2
    session.flush()
    assert enqueue_automated_assessments(session, finding_id=case.finding.id) == 1
    assert {job.key for job in _jobs(session, case)} == {
        f"{case.finding.id}:1",
        f"{case.finding.id}:2",
    }


def test_an_applicable_verdict_qualifies_even_after_the_finding_moves_on(session):
    case = _case(session, state="resolved", verdict="applicable")
    assert enqueue_automated_assessments(session, finding_id=case.finding.id) == 1


@pytest.mark.parametrize(
    "kwargs",
    [
        {"state": "discovered"},
        {"state": "discovered", "verdict": "uncertain"},
        {"kev": False},
        {"state": "false_positive"},
    ],
)
def test_a_finding_that_is_not_applicable_or_not_kev_is_not_queued(session, kwargs):
    case = _case(session, **kwargs)
    assert enqueue_automated_assessments(session, finding_id=case.finding.id) == 0
    assert evaluate_compromise(session, case.finding.id)["status"] == "skipped"
    assert _assessments(session, case) == []


def test_a_malicious_package_match_is_queued_whatever_the_verdict(session):
    case = _case(session, kev=False, malicious=True, state="discovered")
    assert enqueue_automated_assessments(session, finding_id=case.finding.id) == 1
    [audit] = _audited(session, case, "COMPROMISE_AUTOMATED_QUEUED")
    assert audit.detail["case"] == MALICIOUS_PACKAGE


def test_a_malicious_package_marked_false_positive_is_not_queued(session):
    case = _case(session, kev=False, malicious=True, state="false_positive")
    assert enqueue_automated_assessments(session, finding_id=case.finding.id) == 0


def test_the_lookback_starts_at_the_kev_date_when_that_is_all_there_is(session):
    case = _case(session)
    window = lookback(session, case.finding, session.get(Vulnerability, case.vulnerability_id))
    assert window["set_by"] == "kev_date_added"
    assert window["start"] == "2026-09-03T00:00:00+00:00"
    assert window["start_known"] is True


def test_an_earlier_vendor_exploitation_date_wins(session):
    case = _case(
        session,
        ssvc={"exploitation": "active", "timestamp": "2026-08-15T00:00:00Z"},
    )
    window = lookback(session, case.finding, session.get(Vulnerability, case.vulnerability_id))
    assert window["set_by"] == "cisa_ssvc_exploitation_active"
    assert window["start"].startswith("2026-08-15")
    assert set(window["candidates"]) == {"kev_date_added", "cisa_ssvc_exploitation_active"}


def test_a_poc_only_vendor_assessment_is_not_an_exploitation_date(session):
    case = _case(session, ssvc={"exploitation": "poc", "timestamp": "2026-01-01T00:00:00Z"})
    window = lookback(session, case.finding, session.get(Vulnerability, case.vulnerability_id))
    assert window["set_by"] == "kev_date_added"


def test_malware_starts_at_the_earlier_of_install_sighting_and_publication(session):
    seen = datetime(2026, 11, 2, tzinfo=UTC)
    case = _case(
        session,
        kev=False,
        malicious=True,
        published_at=datetime(2026, 11, 20, tzinfo=UTC),
        first_seen=seen,
    )
    window = lookback(session, case.finding, session.get(Vulnerability, case.vulnerability_id))
    assert window["set_by"] == "component_first_seen"
    assert window["start"] == seen.isoformat()

    early = _case(
        session,
        kev=False,
        malicious=True,
        published_at=datetime(2026, 10, 1, tzinfo=UTC),
        first_seen=seen,
    )
    window = lookback(session, early.finding, session.get(Vulnerability, early.vulnerability_id))
    assert window["set_by"] == "malware_advisory_published"


def test_an_unknown_start_widens_to_the_first_sighting_and_is_a_gap(session):
    seen = datetime(2026, 7, 1, tzinfo=UTC)
    case = _case(session, kev_date_added=None, first_seen=seen)
    window = lookback(session, case.finding, session.get(Vulnerability, case.vulnerability_id))
    assert window["set_by"] == "unknown_start"
    assert window["widened_to"] == "component_first_seen"
    assert window["start"] == seen.isoformat()

    _complete_sources()
    evaluate_compromise(session, case.finding.id)
    _complete_all(session, case)
    evaluate_compromise(session, case.finding.id)
    result = compromise_assessment_of(session, case.finding)
    assert result["automated"]["outcome"] == INSUFFICIENT_TELEMETRY
    assert any(
        gap["source"] == "window" and "unknown start" in gap["reason"]
        for gap in result["automated"]["gaps"]
    )


def test_without_a_node_or_sources_the_outcome_is_insufficient_and_names_every_gap(session):
    case = _case(session, node=False)
    assert evaluate_compromise(session, case.finding.id)["outcome"] == INSUFFICIENT_TELEMETRY
    assert _requests(session, case) == []
    result = compromise_assessment_of(session, case.finding)
    assert result["status"] == "automated" and result["questions"] == []
    sources = _gap_sources(result)
    assert {"node", "indicators", "events"} <= sources
    assert {f"evidence:{q}" for q in CASE_QUERIES["applicable_kev"]} <= sources
    assert "clean" not in result["automated"]["claim"].lower().replace("not a clean", "")
    [audit] = _audited(session, case, "COMPROMISE_ASSESSMENT_EVALUATED")
    assert audit.detail["outcome"] == INSUFFICIENT_TELEMETRY


def test_the_requests_go_through_policy_as_the_compromise_system(session):
    case = _case(session)
    evaluate_compromise(session, case.finding.id)
    requests = _requests(session, case)
    assert {r.query_id for r in requests} == set(CASE_QUERIES["applicable_kev"])
    assert {r.requested_by for r in requests} == {"system:compromise"}
    assert {r.status for r in requests} == {"dispatched"}
    assert len(_audited(session, case, "EVIDENCE_REQUEST_FILED")) == len(requests)


def test_every_source_complete_for_the_whole_window_gives_no_evidence(session):
    case = _case(session)
    _complete_sources()
    assert evaluate_compromise(session, case.finding.id)["outcome"] == INSUFFICIENT_TELEMETRY
    _complete_all(session, case, rows=[{"path": "/usr/sbin/sshd"}])
    assert evaluate_compromise(session, case.finding.id)["outcome"] == NO_EVIDENCE
    result = compromise_assessment_of(session, case.finding)["automated"]
    assert result["gaps"] == [] and result["found"] == []
    assert set(result["queries"].values()) == {"ok"}


def test_a_missing_indicator_source_is_insufficient_telemetry(session):
    case = _case(session)
    use_event_source(FakeEvents({"complete": True, "events": [], "covers_from": LONG_AGO}))
    evaluate_compromise(session, case.finding.id)
    _complete_all(session, case)
    assert evaluate_compromise(session, case.finding.id)["outcome"] == INSUFFICIENT_TELEMETRY
    result = compromise_assessment_of(session, case.finding)
    assert _gap_sources(result) == {"indicators"}


def test_an_unavailable_query_is_insufficient_telemetry(session):
    case = _case(session)
    _complete_sources()
    evaluate_compromise(session, case.finding.id)
    _complete_all(
        session,
        case,
        overrides={"ssh_authorized_keys": {"status": "error", "reason": "osquery missing"}},
    )
    assert evaluate_compromise(session, case.finding.id)["outcome"] == INSUFFICIENT_TELEMETRY
    result = compromise_assessment_of(session, case.finding)
    assert _gap_sources(result) == {"evidence:ssh_authorized_keys"}
    assert result["automated"]["queries"]["ssh_authorized_keys"] == "unavailable"


def test_an_incomplete_query_is_insufficient_telemetry(session):
    case = _case(session)
    _complete_sources()
    evaluate_compromise(session, case.finding.id)
    _complete_all(
        session,
        case,
        overrides={"setuid_binaries": {"status": "ok", "rows": [], "truncated": True}},
    )
    evaluate_compromise(session, case.finding.id)
    result = compromise_assessment_of(session, case.finding)
    assert _gap_sources(result) == {"evidence:setuid_binaries"}


def test_an_event_source_that_does_not_reach_the_window_start_is_a_gap(session):
    case = _case(session)
    _complete_sources(covers_from="2026-12-01T00:00:00Z")
    evaluate_compromise(session, case.finding.id)
    _complete_all(session, case)
    assert evaluate_compromise(session, case.finding.id)["outcome"] == INSUFFICIENT_TELEMETRY
    assert _gap_sources(compromise_assessment_of(session, case.finding)) == {"window"}


def test_an_indicator_sighting_is_evidence_found_and_notifies_urgently(session):
    case = _case(session, node=False)
    _complete_sources(sightings=[{"indicator": "203.0.113.9"}])
    assert evaluate_compromise(session, case.finding.id)["outcome"] == EVIDENCE_FOUND
    [notification] = (
        session.execute(
            select(Notification).where(
                Notification.group_key == f"finding.compromise_evidence:{case.finding.id}"
            )
        )
        .scalars()
        .all()
    )
    assert notification.urgency == URGENT
    assert notification.kind == "finding.compromise_evidence"
    incident = session.execute(
        select(Finding).where(Finding.kind == "incident", Finding.asset_id == case.finding.asset_id)
    ).scalar_one()
    assert incident.detail["related_findings"] == [str(case.finding.id)]
    assert incident.detail["rules"][0]["rule"] == "confirmed_compromise"

    use_event_source(FakeEvents({"complete": True, "events": [{"id": 1}], "covers_from": LONG_AGO}))
    assert evaluate_compromise(session, case.finding.id)["outcome"] == EVIDENCE_FOUND
    assert (
        session.execute(
            select(Notification.occurrence_count).where(
                Notification.group_key == f"finding.compromise_evidence:{case.finding.id}"
            )
        ).scalar_one()
        == 1
    )


def test_a_vendor_indicator_in_an_evidence_result_is_evidence_found(session):
    case = _case(session)
    bad = "/var/lib/.x/kworkerd"
    _complete_sources(indicators=[{"type": "path", "value": bad}])
    evaluate_compromise(session, case.finding.id)
    _complete_all(session, case, rows=[{"path": bad, "name": "kworkerd"}])
    assert evaluate_compromise(session, case.finding.id)["outcome"] == EVIDENCE_FOUND
    found = compromise_assessment_of(session, case.finding)["automated"]["found"]
    assert {item["source"] for item in found} == {
        f"evidence:{q}" for q in CASE_QUERIES["applicable_kev"]
    }


def test_a_halt_holds_dispatch_but_the_pending_state_is_still_computed(session):
    case = _case(session)
    set_halt(session, halted=True, reason="test", actor="test")
    _complete_sources()
    assert evaluate_compromise(session, case.finding.id)["outcome"] == INSUFFICIENT_TELEMETRY
    requests = _requests(session, case)
    assert requests and {r.status for r in requests} == {"queued"}
    assert (
        not session.execute(
            select(NodeTask).where(
                NodeTask.node_id == case.node.id, NodeTask.capability == EVIDENCE_CAPABILITY
            )
        )
        .scalars()
        .all()
    )
    result = compromise_assessment_of(session, case.finding)["automated"]
    assert set(result["queries"].values()) == {"pending"}
    assert all("no result has arrived" in g["reason"] for g in result["gaps"])
    set_halt(session, halted=False, reason=None, actor="test")


def test_a_paused_investigation_holds_dispatch_too(session):
    from athena.control import pause_investigation

    case = _case(session)
    pause_investigation(session, case.finding.id, actor="test")
    evaluate_compromise(session, case.finding.id)
    assert {r.status for r in _requests(session, case)} == {"queued"}


def test_arriving_results_queue_a_reevaluation_that_updates_the_outcome(session):
    case = _case(session)
    _complete_sources()
    evaluate_compromise(session, case.finding.id)
    [first] = _assessments(session, case)
    assert first.value["outcome"] == INSUFFICIENT_TELEMETRY

    assert evaluate_compromise(session, case.finding.id)["status"] == "unchanged"
    assert len(_assessments(session, case)) == 1

    _complete_all(session, case)
    keys = {job.key for job in _jobs(session, case)}
    assert {f"{case.finding.id}:evidence:{r.id}" for r in _requests(session, case)} <= keys
    assert (
        not session.execute(
            select(Job).where(
                Job.kind == "investigate.finding",
                Job.payload["finding_id"].astext == str(case.finding.id),
            )
        )
        .scalars()
        .all()
    )

    from athena.workers import compromise_jobs

    @contextmanager
    def same_session():
        yield session
        session.flush()

    original = compromise_jobs.session_scope
    compromise_jobs.session_scope = same_session
    try:
        outcome = compromise_jobs.assess_compromise({"finding_id": str(case.finding.id)})
    finally:
        compromise_jobs.session_scope = original
    assert outcome["outcome"] == NO_EVIDENCE
    latest = _assessments(session, case)[-1]
    assert latest.value["previous_outcome"] == INSUFFICIENT_TELEMETRY
    assert len(_requests(session, case)) == len(CASE_QUERIES["applicable_kev"])
    outcomes = [
        a.detail["outcome"] for a in _audited(session, case, "COMPROMISE_ASSESSMENT_EVALUATED")
    ]
    assert outcomes == [INSUFFICIENT_TELEMETRY, NO_EVIDENCE]


def test_compromise_requests_do_not_spend_the_investigations_evidence_budget(session):
    case = _case(session)
    evaluate_compromise(session, case.finding.id)
    ids, budget = evidence_service.evidence_scope(
        session, asset_id=case.asset.id, finding_id=case.finding.id
    )
    assert ids and budget == evidence_service.MAX_EVIDENCE_REQUESTS


def test_the_human_questions_and_the_automated_outcome_sit_side_by_side(session):
    case = _case(session, kev=False, malicious=True, state="discovered")
    compromise.open_compromise_assessments(session, vulnerability_id=case.vulnerability_id)
    evaluate_compromise(session, case.finding.id)
    result = compromise_assessment_of(session, case.finding)
    assert result["status"] == "open"
    assert [q["key"] for q in result["questions"]] == ["code_ran", "credentials", "network_reach"]
    assert result["automated"]["outcome"] == INSUFFICIENT_TELEMETRY
    assert result["automated"]["case"] == MALICIOUS_PACKAGE
    assert set(result["automated"]["queries"]) == set(CASE_QUERIES[MALICIOUS_PACKAGE])


def test_kev_ingest_queues_assessments_for_applicable_findings(session, monkeypatch):
    from athena.intel import feeds
    from athena.workers import intel_jobs

    case = _case(session, kev=False)

    @contextmanager
    def same_session():
        yield session
        session.flush()

    monkeypatch.setattr(intel_jobs, "session_scope", same_session)
    monkeypatch.setattr(
        feeds, "fetch_kev", lambda: [{"cveID": case.vulnerability_id, "dateAdded": "2026-09-03"}]
    )
    result = intel_jobs.poll_kev({})
    assert result["automated_compromise_assessments"] >= 1
    assert len(_jobs(session, case)) == 1


def test_an_applied_applicable_verdict_queues_the_assessment(session, monkeypatch):
    from athena.investigation.verdict import Verdict
    from athena.workers import investigate

    case = _case(session, state="investigating")

    @contextmanager
    def same_session():
        yield session
        session.flush()

    monkeypatch.setattr(investigate, "session_scope", same_session)
    monkeypatch.setattr(investigate, "publish", lambda *a, **kw: None)
    monkeypatch.setattr(investigate, "_notify_if_worth_it", lambda *a, **kw: None)
    verdict = Verdict(
        signals={},
        verdict="applicable",
        verdict_confidence=0.9,
        rationale="applies",
        uncertainties=[],
        corrections=[],
    )
    investigate._apply(
        str(case.finding.id),
        verdict,
        model="fake",
        investigation_id=None,
        tokens=0,
        from_cache=False,
        advisory_revision=1,
    )
    assert case.finding.state == "confirmed"
    assert len(_jobs(session, case)) == 1


def test_the_job_kind_is_registered_with_the_worker_and_the_api():
    from athena.api.routers import jobs  # noqa: F401
    from athena.queue import known_kinds
    from athena.workers import worker  # noqa: F401

    assert ASSESS_JOB in known_kinds()


def test_the_outcome_is_one_of_three_and_never_clean():
    window = {"start": LONG_AGO, "start_known": True}
    complete = {
        "source": "x",
        "complete": True,
        "sightings": [],
        "events": [],
        "covers_from": LONG_AGO,
    }
    clean, gaps, found = decide(
        node_present=True,
        queries={"q": "ok"},
        indicators=complete,
        events=complete,
        window=window,
        ioc_hits=[],
    )
    assert (clean, gaps, found) == (NO_EVIDENCE, [], [])
    assert set(OUTCOMES) == {EVIDENCE_FOUND, NO_EVIDENCE, INSUFFICIENT_TELEMETRY}
    assert "clean" not in OUTCOMES
    for status in ("pending", "denied", "unavailable", "incomplete", "missing"):
        result, gaps, _ = decide(
            node_present=True,
            queries={"q": status},
            indicators=complete,
            events=complete,
            window=window,
            ioc_hits=[],
        )
        assert result == INSUFFICIENT_TELEMETRY and gaps[0]["source"] == "evidence:q"
    partial = {**complete, "complete": False}
    for indicators, events in ((partial, complete), (complete, partial)):
        result, _, _ = decide(
            node_present=True,
            queries={"q": "ok"},
            indicators=indicators,
            events=events,
            window=window,
            ioc_hits=[],
        )
        assert result == INSUFFICIENT_TELEMETRY
    result, _, _ = decide(
        node_present=True,
        queries={"q": "ok"},
        indicators=complete,
        events={**complete, "covers_from": (datetime.now(UTC) - timedelta(days=1)).isoformat()},
        window=window,
        ioc_hits=[],
    )
    assert result == INSUFFICIENT_TELEMETRY
