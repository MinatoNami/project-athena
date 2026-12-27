from __future__ import annotations

import contextlib
import uuid
from datetime import UTC, datetime

import pytest

from athena.db.models import Asset, Component, Finding, InvestigationRecord, Vulnerability
from athena.workers import rescore
from athena.workers.scheduler import SCHEDULE

pytestmark = pytest.mark.usefixtures("engine")


@pytest.fixture
def scoped(session, monkeypatch):
    @contextlib.contextmanager
    def scope():
        yield session
        session.flush()

    monkeypatch.setattr(rescore, "session_scope", scope)
    return session


def _finding(session, *, cvss=9.8, kev=False, tier="production", exposure="internet"):
    vid = f"CVE-2099-{uuid.uuid4().int % 10**9}"
    session.add(
        Vulnerability(id=vid, content_hash=f"h{vid}", revision=1, cvss_score=cvss, kev=kev)
    )
    asset = Asset(
        kind="host",
        identity_key=f"h-{uuid.uuid4().hex}",
        display_name="h",
        tier=tier,
        exposure=exposure,
    )
    component = Component(ecosystem="pypi", name=f"p-{uuid.uuid4().hex[:6]}", version="1.0")
    session.add_all([asset, component])
    session.flush()
    finding = Finding(
        group_key=vid,
        vulnerability_id=vid,
        asset_id=asset.id,
        component_id=component.id,
        state="discovered",
        match_method="purl_exact_range",
        match_confidence=0.95,
        fixed_version="2.0",
        advisory_revision=1,
        first_seen=datetime.now(UTC),
        state_changed_at=datetime.now(UTC),
    )
    session.add(finding)
    session.flush()
    return finding


def test_an_unscored_finding_gets_a_baseline_band(scoped):
    finding = _finding(scoped)
    rescore.baseline_unscored()
    scoped.refresh(finding)
    assert finding.risk_band is not None and finding.risk_score is not None
    assert finding.investigation_id is None
    assert finding.state == "discovered"


def test_the_baseline_ranks_a_kev_internet_finding_above_a_low_isolated_one(scoped):
    urgent = _finding(scoped, cvss=9.8, kev=True)
    quiet = _finding(scoped, cvss=2.0, tier="development", exposure="isolated")
    rescore.baseline_unscored()
    scoped.refresh(urgent)
    scoped.refresh(quiet)
    assert urgent.risk_score > quiet.risk_score


def test_a_finding_with_a_band_is_left_alone(scoped):
    finding = _finding(scoped)
    finding.risk_band, finding.risk_score = "low", 1.0
    scoped.flush()
    rescore.baseline_unscored()
    scoped.refresh(finding)
    assert (finding.risk_band, finding.risk_score) == ("low", 1.0)


def test_an_investigated_finding_is_never_rescored_by_the_baseline(scoped):
    finding = _finding(scoped)
    record = InvestigationRecord(
        fingerprint=uuid.uuid4().hex,
        vulnerability_id=finding.vulnerability_id,
        advisory_revision=1,
        verdict="affected",
        verdict_confidence=0.9,
        model="m",
        prompt_hash="p",
        rationale="r",
    )
    scoped.add(record)
    scoped.flush()
    finding.investigation_id = record.id
    scoped.flush()
    rescore.baseline_unscored()
    scoped.refresh(finding)
    assert finding.risk_band is None


def test_the_scheduler_runs_the_baseline_sweep():
    assert any(kind == "rescore.baseline" for _name, _i, kind, _p in SCHEDULE)
