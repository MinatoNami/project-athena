from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select

from athena.closeout import BareCatalogue, build_report, resolve_scope
from athena.db.models import AuditEvent, Finding
from athena.detection import service as detection
from athena.findings.incidents import (
    CONFIRMED_COMPROMISE,
    MULTIPLE_TACTICS,
    RELATED_KEY,
    SEVERE_DETECTION,
    evaluate_compromise,
    evaluate_detection,
)
from athena.findings.kinds import (
    DETECTION,
    INCIDENT,
    INCIDENT_FINDING,
    FindingSpec,
    Subject,
    record_detection,
    record_finding,
    record_incident,
)
from tests.test_detection_worker import host, ingest, shadow

pytestmark = pytest.mark.usefixtures("engine")


def _subject() -> Subject:
    return Subject(identity_ref=f"host:inc-{uuid.uuid4().hex[:10]}")


def _detection(session, subject, *, severity="low", tactics=(), key=None, suppressed=False):
    finding, _ = record_detection(
        session,
        FindingSpec(
            kind=DETECTION,
            subject=subject,
            key=key or uuid.uuid4().hex,
            title="Suspicious thing",
            severity=severity,
            detail={
                "tactics": list(tactics),
                "suppressed_by": str(uuid.uuid4()) if suppressed else None,
            },
        ),
    )
    return finding


def _incidents(session, subject) -> list[Finding]:
    return list(
        session.execute(
            select(Finding).where(
                Finding.kind == INCIDENT, Finding.identity_ref == subject.identity_ref
            )
        ).scalars()
    )


def _audits(session, finding) -> list[str]:
    return list(
        session.execute(
            select(AuditEvent.action)
            .where(AuditEvent.subject == f"finding:{finding.id}")
            .order_by(AuditEvent.seq)
        ).scalars()
    )


def test_incidents_cannot_be_recorded_through_the_general_path(session):
    with pytest.raises(ValueError, match="reserved"):
        record_finding(
            session,
            FindingSpec(kind=INCIDENT, subject=_subject(), key="k", title="t", severity="high"),
        )
    with pytest.raises(ValueError, match="incident findings only"):
        record_incident(
            session,
            FindingSpec(kind=DETECTION, subject=_subject(), key="k", title="t", severity="high"),
        )


def test_a_low_detection_with_one_tactic_opens_nothing(session):
    subject = _subject()
    assert evaluate_detection(session, _detection(session, subject, tactics=["impact"])) is None
    assert _incidents(session, subject) == []


def test_a_severe_detection_opens_an_audited_incident(session):
    subject = _subject()
    finding = _detection(session, subject, severity="high", tactics=["impact"])
    incident = evaluate_detection(session, finding)
    assert incident.kind == INCIDENT and incident.class_uid == INCIDENT_FINDING
    assert incident.identity_ref == subject.identity_ref
    assert incident.severity == "high"
    assert incident.detail[RELATED_KEY] == [str(finding.id)]
    assert [r["rule"] for r in incident.detail["rules"]] == [SEVERE_DETECTION]
    assert _audits(session, incident) == ["INCIDENT_OPENED"]


def test_a_suppressed_detection_never_opens_an_incident(session):
    subject = _subject()
    finding = _detection(session, subject, severity="critical", suppressed=True)
    assert evaluate_detection(session, finding) is None


def test_three_tactics_on_one_subject_open_an_incident_linking_all_of_them(session):
    subject = _subject()
    first = _detection(session, subject, tactics=["discovery"])
    assert evaluate_detection(session, first) is None
    second = _detection(session, subject, tactics=["credential-access"])
    assert evaluate_detection(session, second) is None
    _detection(session, _subject(), tactics=["impact"])
    third = _detection(session, subject, severity="medium", tactics=["exfiltration"])
    incident = evaluate_detection(session, third)
    assert sorted(incident.detail[RELATED_KEY]) == sorted(str(f.id) for f in (first, second, third))
    (rule,) = incident.detail["rules"]
    assert rule["rule"] == MULTIPLE_TACTICS
    assert rule["tactics"] == ["credential-access", "discovery", "exfiltration"]
    assert incident.severity == "medium"


def test_old_detections_fall_outside_the_tactic_window(session):
    subject = _subject()
    for tactic in ("discovery", "credential-access"):
        old = _detection(session, subject, tactics=[tactic])
        old.last_evaluated_at = datetime.now(UTC) - timedelta(days=2)
    session.flush()
    assert evaluate_detection(session, _detection(session, subject, tactics=["impact"])) is None


def test_a_later_detection_extends_the_open_incident_once(session):
    subject = _subject()
    incident = evaluate_detection(session, _detection(session, subject, severity="high"))
    later = _detection(session, subject, severity="critical")
    assert evaluate_detection(session, later).id == incident.id
    assert evaluate_detection(session, later).id == incident.id
    assert str(later.id) in incident.detail[RELATED_KEY]
    assert incident.severity == "critical"
    assert _audits(session, incident) == ["INCIDENT_OPENED", "INCIDENT_EXTENDED"]
    assert len(_incidents(session, subject)) == 1


def test_a_closed_incident_is_not_extended_and_a_new_one_opens(session):
    subject = _subject()
    first = evaluate_detection(session, _detection(session, subject, severity="high"))
    first.state = "resolved"
    session.flush()
    second = evaluate_detection(session, _detection(session, subject, severity="high"))
    assert second.id != first.id
    assert len(_incidents(session, subject)) == 2


def test_only_found_compromise_evidence_opens_an_incident(session):
    subject = _subject()
    finding = _detection(session, subject)
    assert evaluate_compromise(session, finding, "insufficient_telemetry") is None
    assert evaluate_compromise(session, finding, "no_evidence") is None
    incident = evaluate_compromise(session, finding, "evidence_found")
    assert incident.severity == "critical"
    assert incident.detail["rules"][0]["rule"] == CONFIRMED_COMPROMISE


def test_the_closeout_report_covers_the_linked_findings(session):
    subject = _subject()
    first = _detection(session, subject, severity="high")
    incident = evaluate_detection(session, first)
    second = _detection(session, subject, severity="high")
    evaluate_detection(session, second)
    scope = resolve_scope(session, incident)
    assert scope.basis == "incident"
    assert {f.id for f in scope.findings} == {incident.id, first.id, second.id}
    report = build_report(session, scope, catalogue=BareCatalogue())
    assert {f["id"] for f in report["findings"]} >= {str(first.id), str(second.id)}


def test_a_severe_sigma_hit_opens_an_incident_through_the_worker(session):
    moment = datetime.now(UTC).replace(microsecond=0) - timedelta(minutes=30)
    node = host()
    result = detection.run_batch(session, ingest(session, [shadow(node, moment)], now=moment))
    assert result.incidents == 1
    (incident,) = _incidents(session, Subject(identity_ref=f"host:{node}"))
    (finding,) = session.execute(
        select(Finding).where(Finding.kind == DETECTION, Finding.identity_ref == f"host:{node}")
    ).scalars()
    assert incident.detail[RELATED_KEY] == [str(finding.id)]
