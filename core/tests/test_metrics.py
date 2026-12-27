from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select

from athena.db.models import Asset, Finding, IntelSource, Vulnerability
from athena.metrics import all_metrics, sla_report
from athena.metrics.service import (
    MIN_FOR_LATENCY,
    MIN_FOR_PERCENTILE,
    MIN_FOR_RATE,
    Status,
    detection_latency,
    false_positive_rate,
    investigation_quality,
    mean_time_to_remediation,
    patch_success_rate,
    time_to_mitigate,
)

pytestmark = pytest.mark.usefixtures("engine")


def _by_id(session):
    return {m["id"]: m for m in all_metrics(session)}


def test_unbuilt_features_report_as_unimplemented_never_as_zero(session):
    for metric in (patch_success_rate(session),):
        assert metric.status is Status.NOT_IMPLEMENTED
        assert metric.value is None, "an unbuilt feature must not report a number"
        assert metric.note, "it must say why"


def test_investigation_quality_admits_it_needs_ground_truth(session):
    m = investigation_quality(session)
    assert m.status is Status.UNKNOWN
    assert m.value is None
    assert "ground truth" in m.note or "known independently" in m.note


def test_a_rate_over_a_tiny_denominator_is_refused(session):
    m = false_positive_rate(session)
    if m.denominator < MIN_FOR_RATE:
        assert m.value is None
        assert str(m.denominator) in m.note


def test_every_metric_states_its_denominator(session):
    for metric in all_metrics(session):
        assert metric["denominator_label"], f"{metric['id']} has no denominator label"
        if metric["value"] is not None:
            assert metric["denominator"] > 0, f"{metric['id']} reported a value over nothing"


def test_every_metric_says_which_direction_is_good(session):
    for metric in all_metrics(session):
        assert isinstance(metric["lower_is_better"], bool)


def test_nothing_reports_a_value_without_a_status(session):
    valid = {str(s) for s in Status}
    for metric in all_metrics(session):
        assert metric["status"] in valid, metric


def test_latency_ignores_advisories_older_than_the_watch(session):
    source = session.get(IntelSource, "osv") or IntelSource(name="osv")
    source.first_success_at = datetime.now(UTC) - timedelta(days=1)
    source.last_success_at = datetime.now(UTC)
    session.merge(source)
    session.flush()

    asset = Asset(
        kind="host", identity_key=f"m:{uuid.uuid4()}", display_name="h",
        tier="production", exposure="internal", last_inventoried_at=datetime.now(UTC),
    )
    session.add(asset)
    session.flush()

    ancient = Vulnerability(
        id=f"CVE-OLD-{uuid.uuid4().hex[:6]}", summary="s", content_hash="h",
        published_at=datetime.now(UTC) - timedelta(days=900),
    )
    session.add(ancient)
    session.flush()
    from athena.db.models import Component

    component = Component(ecosystem="deb", name=f"p{uuid.uuid4().hex[:6]}", version="1")
    session.add(component)
    session.flush()
    now = datetime.now(UTC)
    session.add(Finding(
        group_key=ancient.id, vulnerability_id=ancient.id, asset_id=asset.id,
        component_id=component.id, state="discovered", match_method="distro_advisory",
        match_confidence=0.95, advisory_revision=1, first_seen=now, state_changed_at=now,
    ))
    session.flush()

    m = detection_latency(session)
    assert m.value is None or m.value < 24 * 30


def test_latency_says_so_when_nothing_has_ever_been_fetched(session):
    session.execute(select(IntelSource))
    for source in session.execute(select(IntelSource)).scalars().all():
        source.first_success_at = None
    session.flush()
    m = detection_latency(session)
    assert m.value is None
    assert m.note


def test_no_open_findings_is_reported_as_absence_not_compliance(session):
    report = sla_report(session)
    for band in report["bands"]:
        if band["open"] == 0:
            assert band["status"] == "none_open"


def test_sla_targets_are_declared_as_defaults(session):
    report = sla_report(session)
    assert report["targets_are_defaults"] is True
    assert all(b["target_days"] > 0 for b in report["bands"])


def test_a_late_finding_is_counted_late(session):
    asset = Asset(
        kind="host", identity_key=f"m:{uuid.uuid4()}", display_name="late-host",
        tier="production", exposure="internet", last_inventoried_at=datetime.now(UTC),
    )
    vulnerability = Vulnerability(
        id=f"CVE-L-{uuid.uuid4().hex[:6]}", summary="s", content_hash="h",
        published_at=datetime.now(UTC),
    )
    from athena.db.models import Component

    component = Component(ecosystem="deb", name=f"p{uuid.uuid4().hex[:6]}", version="1")
    session.add_all([asset, vulnerability, component])
    session.flush()
    old = datetime.now(UTC) - timedelta(days=400)
    session.add(Finding(
        group_key=vulnerability.id, vulnerability_id=vulnerability.id, asset_id=asset.id,
        component_id=component.id, state="confirmed", match_method="distro_advisory",
        match_confidence=0.95, advisory_revision=1, first_seen=old, state_changed_at=old,
        risk_band="critical", risk_score=90, investigation_id=uuid.uuid4(),
    ))
    session.flush()

    critical = next(b for b in sla_report(session)["bands"] if b["band"] == "critical")
    assert critical["late"] >= 1
    assert critical["status"] == "late"
    assert critical["oldest_days"] >= 399


def test_dismissed_and_unfixable_findings_are_not_late(session):
    asset = Asset(
        kind="host", identity_key=f"m:{uuid.uuid4()}", display_name="nofix-host",
        tier="production", exposure="internal", last_inventoried_at=datetime.now(UTC),
    )
    vulnerability = Vulnerability(
        id=f"CVE-F-{uuid.uuid4().hex[:6]}", summary="s", content_hash="h",
        published_at=datetime.now(UTC),
    )
    from athena.db.models import Component

    component = Component(ecosystem="deb", name=f"p{uuid.uuid4().hex[:6]}", version="1")
    session.add_all([asset, vulnerability, component])
    session.flush()
    before = next(b for b in sla_report(session)["bands"] if b["band"] == "critical")["late"]
    old = datetime.now(UTC) - timedelta(days=400)
    session.add(Finding(
        group_key=vulnerability.id, vulnerability_id=vulnerability.id, asset_id=asset.id,
        component_id=component.id, state="no_fix_available", match_method="distro_advisory",
        match_confidence=0.95, advisory_revision=1, first_seen=old, state_changed_at=old,
        risk_band="critical", risk_score=90, investigation_id=uuid.uuid4(),
    ))
    session.flush()
    after = next(b for b in sla_report(session)["bands"] if b["band"] == "critical")["late"]
    assert after == before


def test_a_withdrawn_advisory_is_not_late(session):
    asset = Asset(
        kind="host", identity_key=f"m:{uuid.uuid4()}", display_name="withdrawn-host",
        tier="production", exposure="internal", last_inventoried_at=datetime.now(UTC),
    )
    vulnerability = Vulnerability(
        id=f"CVE-W-{uuid.uuid4().hex[:6]}", summary="s", content_hash="h",
        published_at=datetime.now(UTC), withdrawn_at=datetime.now(UTC),
    )
    from athena.db.models import Component

    component = Component(ecosystem="deb", name=f"p{uuid.uuid4().hex[:6]}", version="1")
    session.add_all([asset, vulnerability, component])
    session.flush()
    before = next(b for b in sla_report(session)["bands"] if b["band"] == "critical")
    old = datetime.now(UTC) - timedelta(days=400)
    session.add(Finding(
        group_key=vulnerability.id, vulnerability_id=vulnerability.id, asset_id=asset.id,
        component_id=component.id, state="confirmed", match_method="distro_advisory",
        match_confidence=0.95, advisory_revision=1, first_seen=old, state_changed_at=old,
        risk_band="critical", risk_score=90, investigation_id=uuid.uuid4(),
    ))
    session.flush()
    after = next(b for b in sla_report(session)["bands"] if b["band"] == "critical")
    assert (after["open"], after["late"]) == (before["open"], before["late"])


def _closed_episode(session, *, days_open: float, mitigate: bool = False):
    from athena.audit import record
    from athena.findings.kinds import FindingSpec, Subject, record_finding, resolve_absent

    asset = Asset(
        kind="host", identity_key=f"m:{uuid.uuid4()}", display_name="mttr-host",
        tier="production", exposure="internal", last_inventoried_at=datetime.now(UTC),
    )
    session.add(asset)
    session.flush()
    subject = Subject(asset_id=asset.id)
    finding, _ = record_finding(
        session,
        FindingSpec(kind="misconfiguration", subject=subject, key="r", title="t", severity="high"),
    )
    finding.first_seen = datetime.now(UTC) - timedelta(days=days_open)
    session.flush()
    if mitigate:
        record(
            session, actor="system:test", action="FINDING_MITIGATED",
            subject=f"finding:{finding.id}", detail={},
        )
    else:
        resolve_absent(
            session, kind="misconfiguration", subject=subject, present=set(), complete=True
        )
    return finding


def test_mttr_refuses_a_number_over_too_few_resolutions(session):
    before = mean_time_to_remediation(session).denominator
    _closed_episode(session, days_open=3)
    m = mean_time_to_remediation(session)
    assert m.denominator == before + 1
    if m.denominator < MIN_FOR_LATENCY:
        assert m.value is None
        assert m.status is Status.UNKNOWN
        assert "Too few" in m.note


def test_mttr_reports_median_and_p90_once_there_is_enough_data(session):
    for days in range(1, MIN_FOR_PERCENTILE + 1):
        _closed_episode(session, days_open=days)
    m = mean_time_to_remediation(session)
    assert m.denominator >= MIN_FOR_PERCENTILE
    assert m.value is not None and m.value > 0
    assert m.p90 is not None and m.p90 >= m.value
    assert m.status is Status.NO_TARGET
    assert "p90" in m.note


def test_an_open_finding_is_not_counted_as_a_fast_one(session):
    before = mean_time_to_remediation(session).denominator
    from athena.findings.kinds import FindingSpec, Subject, record_finding

    asset = Asset(
        kind="host", identity_key=f"m:{uuid.uuid4()}", display_name="open-host",
        tier="production", exposure="internal", last_inventoried_at=datetime.now(UTC),
    )
    session.add(asset)
    session.flush()
    record_finding(
        session,
        FindingSpec(
            kind="exposure", subject=Subject(asset_id=asset.id), key="k", title="t",
            severity="low",
        ),
    )
    assert mean_time_to_remediation(session).denominator == before


def test_time_to_mitigate_counts_mitigation_and_resolution_but_not_dismissal(session):
    from athena.audit import record
    from athena.findings.kinds import FindingSpec, Subject, record_finding

    before = time_to_mitigate(session).denominator
    before_mttr = mean_time_to_remediation(session).denominator
    _closed_episode(session, days_open=2, mitigate=True)
    _closed_episode(session, days_open=4)
    asset = Asset(
        kind="host", identity_key=f"m:{uuid.uuid4()}", display_name="fp-host",
        tier="production", exposure="internal", last_inventoried_at=datetime.now(UTC),
    )
    session.add(asset)
    session.flush()
    dismissed, _ = record_finding(
        session,
        FindingSpec(
            kind="exposure", subject=Subject(asset_id=asset.id), key="k", title="t",
            severity="low",
        ),
    )
    record(
        session, actor="system:test", action="FINDING_STATE_CHANGED",
        subject=f"finding:{dismissed.id}", detail={"to_state": "false_positive"},
    )
    m = time_to_mitigate(session)
    assert m.denominator == before + 2
    assert mean_time_to_remediation(session).denominator == before_mttr + 1
    if m.denominator < MIN_FOR_LATENCY:
        assert m.value is None


def test_episode_arithmetic_handles_regression_and_dismissal():
    from athena.findings.history import Transition, episodes

    fid = uuid.uuid4()
    t0 = datetime(2026, 1, 1, tzinfo=UTC)

    def at(days, state, *, verified=False, action="X"):
        return Transition(fid, days, t0 + timedelta(days=days), action, state, verified)

    history = [
        at(1, "mitigated"),
        at(2, "resolved", verified=True, action="FINDING_RESOLVED"),
        at(5, "regressed"),
        at(6, "resolved", verified=False),
        at(7, "false_positive"),
        at(9, "regressed"),
    ]
    out = episodes(t0, fid, history)
    assert [(e.opened_at - t0).days for e in out] == [0, 5, 9]
    assert (out[0].mitigated_at - t0).days == 1
    assert (out[0].resolved_at - t0).days == 2
    assert out[1].resolved_at is None and out[1].dismissed_at is not None
    assert (out[1].mitigated_at - t0).days == 6
    assert out[2].open


def test_an_unverified_resolution_is_not_a_remediation():
    from athena.findings.history import Transition, episodes

    fid = uuid.uuid4()
    t0 = datetime(2026, 1, 1, tzinfo=UTC)
    out = episodes(t0, fid, [Transition(fid, 1, t0 + timedelta(days=1), "X", "resolved", False)])
    assert len(out) == 1
    assert out[0].open
    assert out[0].mitigated_at is not None


def test_percentiles_interpolate_like_postgres():
    from athena.metrics.service import _percentile

    assert _percentile([1.0], 0.9) == 1.0
    assert _percentile([1.0, 2.0, 3.0, 4.0], 0.5) == 2.5
    assert round(_percentile([float(i) for i in range(1, 11)], 0.9), 2) == 9.1


def test_the_metrics_list_includes_remediation_speed(session):
    ids = set(_by_id(session))
    assert {"mttr", "time_to_mitigate"} <= ids
