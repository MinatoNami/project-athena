from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import pytest

from athena.db.models import Asset
from athena.findings.history import (
    CHANGE_APPLIED,
    PLAYBOOK_STEP_SUCCEEDED,
    VERIFICATION_PASSED,
    episodes,
    transitions,
)
from athena.findings.kinds import FindingSpec, Subject, record_finding
from athena.metrics.service import mean_time_to_remediation, time_to_mitigate
from tests.action_support import (
    applied_change,
    playbook_run,
    requester,
    verification_run,
)

pytestmark = pytest.mark.usefixtures("engine")


def _finding(session, *, days_open: float = 3):
    asset = Asset(
        kind="host",
        identity_key=f"ah:{uuid.uuid4()}",
        display_name="action-host",
        last_inventoried_at=datetime.now(UTC),
    )
    session.add(asset)
    session.flush()
    finding, _ = record_finding(
        session,
        FindingSpec(
            kind="misconfiguration",
            subject=Subject(asset_id=asset.id),
            key="k",
            title="t",
            severity="high",
        ),
    )
    finding.first_seen = datetime.now(UTC) - timedelta(days=days_open)
    session.flush()
    return finding


def _episode(session, finding):
    history = transitions(session, [finding.id]).get(finding.id, [])
    return history, episodes(finding.first_seen, finding.id, history)


def test_an_applied_change_mitigates_and_a_passing_verification_run_resolves(session):
    finding = _finding(session)
    user = requester(session)
    change = applied_change(session, finding.id, user)
    verification_run(session, change, finding.id, at=datetime.now(UTC) + timedelta(hours=2))
    history, spans = _episode(session, finding)
    assert [t.action for t in history] == [CHANGE_APPLIED, VERIFICATION_PASSED]
    assert len(spans) == 1
    assert spans[0].mitigated_at is not None
    assert spans[0].resolved_at is not None
    assert spans[0].mitigated_at < spans[0].resolved_at


def test_a_rolled_back_change_is_not_a_mitigation(session):
    finding = _finding(session)
    applied_change(session, finding.id, requester(session), state="rolled_back")
    history, spans = _episode(session, finding)
    assert history == []
    assert spans[0].mitigated_at is None and spans[0].open


def test_an_inconclusive_verification_run_is_not_a_verified_resolution(session):
    finding = _finding(session)
    change = applied_change(session, finding.id, requester(session))
    verification_run(session, change, finding.id, state="inconclusive")
    _, spans = _episode(session, finding)
    assert spans[0].mitigated_at is not None
    assert spans[0].resolved_at is None and spans[0].open


def test_only_a_successful_executor_playbook_step_mitigates(session):
    finding = _finding(session)
    user = requester(session)
    playbook_run(session, finding.id, user, kind="human")
    playbook_run(session, finding.id, user, outcome="failure")
    assert _episode(session, finding)[0] == []
    playbook_run(session, finding.id, user)
    history, spans = _episode(session, finding)
    assert [t.action for t in history] == [PLAYBOOK_STEP_SUCCEEDED]
    assert spans[0].mitigated_at is not None


def test_the_metrics_count_action_mitigations_and_verified_resolutions(session):
    before_ttm = time_to_mitigate(session).denominator
    before_mttr = mean_time_to_remediation(session).denominator
    user = requester(session)
    mitigated = _finding(session, days_open=2)
    applied_change(session, mitigated.id, user)
    resolved = _finding(session, days_open=5)
    change = applied_change(session, resolved.id, user)
    verification_run(session, change, resolved.id)
    assert time_to_mitigate(session).denominator == before_ttm + 2
    m = mean_time_to_remediation(session)
    assert m.denominator == before_mttr + 1
    assert "verification run" in m.note
