from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import delete, select

from athena.api import auth as A
from athena.api.deps import STEP_UP_REQUIRED
from athena.config import Settings, get_settings
from athena.db.models import (
    Asset,
    AuditEvent,
    Component,
    Finding,
    Notification,
    RegulatoryEvent,
    RegulatoryReport,
    User,
    Vulnerability,
)
from athena.reporting import (
    DISCLAIMER,
    ReportingConfig,
    ReportingConfigError,
    ReportingError,
    edit_draft,
    mark_ready,
    mark_submitted,
    open_event,
    record_corrective_measure,
    regenerate_draft,
    remind,
)
from athena.reporting.drafts import TO_COMPLETE, draft_text
from athena.reporting.regimes import (
    CRA,
    EARLY_WARNING,
    EXPLOITED_VULNERABILITY,
    FINAL_REPORT,
    NIS2,
    NOTIFICATION,
    SEVERE_INCIDENT,
    SIGNIFICANT_INCIDENT,
    add_months,
    deadlines,
    parse_products,
    parse_reminder_hours,
)
from athena.reporting.service import DRAFTER, NOTIFY_KIND

PASSWORD = "correct-horse-battery"  # noqa: S105
T0 = datetime(2026, 1, 30, 9, 0, tzinfo=UTC)


def _config(*, nis2=True, products="fw=Widget firmware", hours="12,3", destination=""):
    return ReportingConfig.from_settings(
        Settings(
            reporting_nis2_enabled=nis2,
            reporting_cra_manufacturer_products=products,
            reporting_reminder_hours=hours,
            reporting_cra_destination=destination,
            reporting_nis2_destination=destination,
        )
    )


def test_both_regimes_are_off_by_default():
    config = ReportingConfig.from_settings(Settings())
    assert not config.enabled(CRA)
    assert not config.enabled(NIS2)
    assert [r["enabled"] for r in config.as_dict()["regimes"]] == [False, False]
    assert config.as_dict()["disclaimer"] == DISCLAIMER
    assert "not legal advice" in DISCLAIMER


def test_cra_is_on_only_for_declared_products():
    config = _config(nis2=False, products="fw=Widget firmware, gateway")
    assert config.enabled(CRA) and not config.enabled(NIS2)
    assert [(p.key, p.name) for p in config.cra_products] == [
        ("fw", "Widget firmware"),
        ("gateway", "gateway"),
    ]
    for bad in ("Has Space", "fw,fw", "../x"):
        with pytest.raises(ReportingConfigError):
            parse_products(bad)


def test_reminder_leads_parse_descending_and_refuse_nonsense():
    assert parse_reminder_hours("3, 12,3") == (12.0, 3.0)
    assert parse_reminder_hours("") == ()
    for bad in ("soon", "0", "-1", "9999"):
        with pytest.raises(ReportingConfigError):
            parse_reminder_hours(bad)


def test_cra_exploited_vulnerability_deadlines():
    due = deadlines(trigger=EXPLOITED_VULNERABILITY, aware_at=T0)
    assert due[EARLY_WARNING] == T0 + timedelta(hours=24)
    assert due[NOTIFICATION] == T0 + timedelta(hours=72)
    assert due[FINAL_REPORT] is None
    fixed = T0 + timedelta(days=5)
    due = deadlines(trigger=EXPLOITED_VULNERABILITY, aware_at=T0, corrective_measure_at=fixed)
    assert due[FINAL_REPORT] == fixed + timedelta(days=14)


@pytest.mark.parametrize("trigger", [SIGNIFICANT_INCIDENT, SEVERE_INCIDENT])
def test_incident_final_report_runs_a_month_from_the_notification(trigger):
    due = deadlines(trigger=trigger, aware_at=T0)
    assert due[EARLY_WARNING] == T0 + timedelta(hours=24)
    assert due[NOTIFICATION] == datetime(2026, 2, 2, 9, 0, tzinfo=UTC)
    assert due[FINAL_REPORT] == datetime(2026, 3, 2, 9, 0, tzinfo=UTC)
    submitted = T0 + timedelta(hours=30)
    due = deadlines(trigger=trigger, aware_at=T0, notification_submitted_at=submitted)
    assert due[FINAL_REPORT] == datetime(2026, 2, 28, 15, 0, tzinfo=UTC)


def test_add_months_clamps_to_the_end_of_a_short_month():
    assert add_months(datetime(2026, 1, 31, tzinfo=UTC), 1) == datetime(2026, 2, 28, tzinfo=UTC)
    assert add_months(datetime(2028, 1, 31, tzinfo=UTC), 1) == datetime(2028, 2, 29, tzinfo=UTC)
    assert add_months(datetime(2026, 12, 15, tzinfo=UTC), 1) == datetime(2027, 1, 15, tzinfo=UTC)


def test_drafts_are_deterministic_and_leave_judgement_to_a_person():
    kwargs = dict(
        stage=NOTIFICATION,
        regime=NIS2,
        trigger=SIGNIFICANT_INCIDENT,
        title="Ransomware on the build farm",
        summary="Encrypted CI runners.",
        aware_at=T0,
        due_at=T0 + timedelta(hours=72),
        product_name=None,
        destination="National CSIRT portal",
        corrective_measure_at=None,
        finding=None,
    )
    first, second = draft_text(**kwargs), draft_text(**kwargs)
    assert first == second
    assert "Indicators of compromise, where available: " + TO_COMPLETE in first
    assert "Destination: National CSIRT portal" in first
    assert DISCLAIMER in first


@pytest.fixture
def finding(session):
    asset = Asset(kind="host", identity_key=f"h-{uuid.uuid4().hex}", display_name="edge-gw-1")
    component = Component(ecosystem="pypi", name=f"lib-{uuid.uuid4().hex[:8]}", version="1.0")
    vid = f"CVE-2099-{uuid.uuid4().int % 10**6:06d}"
    vulnerability = Vulnerability(
        id=vid, content_hash=f"h{vid}", kev=True, severity="critical", cvss_score=9.8
    )
    session.add_all([asset, component, vulnerability])
    session.flush()
    row = Finding(
        group_key=vid,
        vulnerability_id=vid,
        asset_id=asset.id,
        component_id=component.id,
        state="discovered",
        match_method="purl_exact_range",
        match_confidence=0.95,
        fixed_version="1.1",
        advisory_revision=1,
    )
    session.add(row)
    session.flush()
    return row


def _open(session, config, **overrides):
    args = dict(
        regime=NIS2,
        trigger=SIGNIFICANT_INCIDENT,
        title="Credential theft",
        summary="",
        aware_at=T0,
        actor="user:op",
        now=T0 + timedelta(minutes=10),
    )
    args.update(overrides)
    return open_event(session, config=config, **args)


def _reports(session, event):
    rows = session.execute(
        select(RegulatoryReport).where(RegulatoryReport.event_id == event.id)
    ).scalars()
    return {r.stage: r for r in rows}


def _audit(session, action, subject):
    return (
        session.execute(
            select(AuditEvent).where(AuditEvent.action == action, AuditEvent.subject == subject)
        )
        .scalars()
        .all()
    )


@pytest.mark.usefixtures("engine")
def test_opening_is_refused_while_a_regime_is_off(session):
    off = ReportingConfig.from_settings(Settings())
    for regime, trigger, product in (
        (NIS2, SIGNIFICANT_INCIDENT, None),
        (CRA, EXPLOITED_VULNERABILITY, "fw"),
    ):
        with pytest.raises(ReportingError) as caught:
            _open(session, off, regime=regime, trigger=trigger, product_key=product)
        assert caught.value.kind == "disabled"


@pytest.mark.usefixtures("engine")
def test_cra_reports_need_a_product_the_operator_manufactures(session):
    config = _config(nis2=False)
    for product in (None, "someone-elses"):
        with pytest.raises(ReportingError) as caught:
            _open(session, config, regime=CRA, trigger=EXPLOITED_VULNERABILITY, product_key=product)
        assert caught.value.kind == "disabled"
    with pytest.raises(ReportingError):
        _open(session, config, regime=CRA, trigger=SIGNIFICANT_INCIDENT, product_key="fw")
    with pytest.raises(ReportingError) as caught:
        _open(session, _config(), product_key="fw")
    assert caught.value.kind == "invalid"
    event = _open(session, config, regime=CRA, trigger=EXPLOITED_VULNERABILITY, product_key="fw")
    assert "- Product: Widget firmware" in _reports(session, event)[EARLY_WARNING].draft


@pytest.mark.usefixtures("engine")
def test_opening_drafts_every_stage_with_its_deadline_and_audits(session, finding):
    config = _config(destination="CSIRT portal, form NIS-1")
    event = _open(session, config, finding_id=finding.id)
    reports = _reports(session, event)
    assert {s: r.due_at for s, r in reports.items()} == {
        EARLY_WARNING: T0 + timedelta(hours=24),
        NOTIFICATION: T0 + timedelta(hours=72),
        FINAL_REPORT: add_months(T0 + timedelta(hours=72), 1),
    }
    assert all(r.state == "draft" and r.drafted_by == DRAFTER for r in reports.values())
    early = reports[EARLY_WARNING].draft
    assert finding.vulnerability_id in early
    assert "Known Exploited Vulnerabilities" in early
    assert "Affected asset: edge-gw-1" in early
    assert "Destination: CSIRT portal, form NIS-1" in early
    assert event.destination == "CSIRT portal, form NIS-1"
    [opened] = _audit(session, "REGULATORY_EVENT_OPENED", f"regulatory_event:{event.id}")
    assert opened.detail["regime"] == NIS2
    assert opened.detail["finding_id"] == str(finding.id)


@pytest.mark.usefixtures("engine")
def test_a_future_awareness_time_or_missing_finding_is_refused(session):
    config = _config()
    with pytest.raises(ReportingError):
        _open(session, config, aware_at=T0 + timedelta(days=1))
    with pytest.raises(ReportingError) as caught:
        _open(session, config, finding_id=uuid.uuid4())
    assert caught.value.kind == "missing"


def _notifications(session, report):
    return (
        session.execute(
            select(Notification)
            .where(Notification.kind == NOTIFY_KIND)
            .where(Notification.group_key.like(f"regulatory:{report.id}:%"))
            .order_by(Notification.created_at)
        )
        .scalars()
        .all()
    )


@pytest.mark.usefixtures("engine")
def test_reminders_fire_once_at_each_lead_and_when_overdue(session):
    config = _config(hours="12,3")
    event = _open(session, config)
    early = _reports(session, event)[EARLY_WARNING]

    remind(session, config=config, now=T0 + timedelta(hours=1))
    assert _notifications(session, early) == []

    remind(session, config=config, now=T0 + timedelta(hours=12))
    remind(session, config=config, now=T0 + timedelta(hours=13))
    [first] = _notifications(session, early)
    assert first.urgency == "urgent"
    assert first.title == "NIS2 early warning due soon"
    assert "does not submit" in first.body

    remind(session, config=config, now=T0 + timedelta(hours=21, minutes=30))
    remind(session, config=config, now=T0 + timedelta(hours=25))
    titles = [n.title for n in _notifications(session, early)]
    assert titles == [
        "NIS2 early warning due soon",
        "NIS2 early warning due soon",
        "Overdue: NIS2 early warning deadline has passed",
    ]
    remind(session, config=config, now=T0 + timedelta(hours=30))
    assert len(_notifications(session, early)) == 3


@pytest.mark.usefixtures("engine")
def test_a_late_first_look_raises_one_reminder_not_a_burst(session):
    config = _config(hours="12,3")
    event = _open(session, config)
    early = _reports(session, event)[EARLY_WARNING]
    remind(session, config=config, now=T0 + timedelta(hours=26))
    [only] = _notifications(session, early)
    assert only.title.startswith("Overdue")
    assert len(early.reminders_sent) == 3


@pytest.mark.usefixtures("engine")
def test_submitted_reports_and_unstarted_clocks_get_no_reminders(session):
    config = _config()
    event = _open(session, config, regime=CRA, trigger=EXPLOITED_VULNERABILITY, product_key="fw")
    reports = _reports(session, event)
    mark_ready(session, reports[EARLY_WARNING], actor="user:op", now=T0 + timedelta(hours=1))
    mark_submitted(
        session,
        event,
        reports[EARLY_WARNING],
        config=config,
        actor="user:approver",
        reference="ENISA-SRP-1",
        submitted_at=T0 + timedelta(hours=2),
        now=T0 + timedelta(hours=2),
    )
    remind(session, config=config, now=T0 + timedelta(days=60))
    assert _notifications(session, reports[EARLY_WARNING]) == []
    assert _notifications(session, reports[FINAL_REPORT]) == []
    assert len(_notifications(session, reports[NOTIFICATION])) == 1


@pytest.mark.usefixtures("engine")
def test_a_human_marks_submission_and_it_is_audited(session):
    config = _config()
    event = _open(session, config)
    reports = _reports(session, event)
    notification = reports[NOTIFICATION]
    now = T0 + timedelta(hours=30)

    with pytest.raises(ReportingError) as caught:
        mark_submitted(
            session,
            event,
            notification,
            config=config,
            actor="user:approver",
            reference="CSIRT-77",
            submitted_at=now,
            now=now,
        )
    assert caught.value.kind == "conflict"

    mark_ready(session, notification, actor="user:op", now=now)
    for reference, when in (
        ("  ", now),
        ("CSIRT-77", now + timedelta(hours=1)),
        ("CSIRT-77", T0 - timedelta(hours=1)),
    ):
        with pytest.raises(ReportingError):
            mark_submitted(
                session,
                event,
                notification,
                config=config,
                actor="user:approver",
                reference=reference,
                submitted_at=when,
                now=now,
            )

    mark_submitted(
        session,
        event,
        notification,
        config=config,
        actor="user:approver",
        reference="CSIRT-77",
        submitted_at=now,
        now=now,
    )
    assert notification.state == "submitted"
    assert notification.submitted_by == "user:approver"
    assert notification.submission_reference == "CSIRT-77"
    assert reports[FINAL_REPORT].due_at == add_months(now, 1)

    [audit] = _audit(session, "REGULATORY_REPORT_SUBMITTED", f"regulatory_report:{notification.id}")
    assert audit.actor == "user:approver"
    assert audit.detail["reference"] == "CSIRT-77"
    assert audit.detail["submitted_at"] == now.isoformat()
    assert audit.detail["ready_by"] == "user:op"
    assert audit.detail["late"] is False

    for action in (
        lambda: mark_ready(session, notification, actor="user:op", now=now),
        lambda: edit_draft(session, notification, text="changed", actor="user:op", now=now),
        lambda: regenerate_draft(
            session, event, notification, config=config, actor="user:op", now=now
        ),
        lambda: mark_submitted(
            session,
            event,
            notification,
            config=config,
            actor="user:approver",
            reference="again",
            submitted_at=now,
            now=now,
        ),
    ):
        with pytest.raises(ReportingError):
            action()


@pytest.mark.usefixtures("engine")
def test_a_late_submission_is_recorded_as_late(session):
    config = _config()
    event = _open(session, config)
    early = _reports(session, event)[EARLY_WARNING]
    now = T0 + timedelta(hours=40)
    mark_ready(session, early, actor="user:op", now=now)
    mark_submitted(
        session,
        event,
        early,
        config=config,
        actor="user:a",
        reference="R1",
        submitted_at=now,
        now=now,
    )
    [audit] = _audit(session, "REGULATORY_REPORT_SUBMITTED", f"regulatory_report:{early.id}")
    assert audit.detail["late"] is True


@pytest.mark.usefixtures("engine")
def test_a_corrective_measure_starts_the_cra_final_report_clock(session):
    config = _config()
    event = _open(session, config, regime=CRA, trigger=EXPLOITED_VULNERABILITY, product_key="fw")
    reports = _reports(session, event)
    assert reports[FINAL_REPORT].due_at is None
    assert "not yet running" in reports[FINAL_REPORT].draft

    edit_draft(
        session,
        reports[NOTIFICATION],
        text="Human wording",
        actor="user:op",
        now=T0 + timedelta(hours=2),
    )
    available = T0 + timedelta(days=3)
    record_corrective_measure(
        session,
        event,
        config=config,
        available_at=available,
        actor="user:op",
        now=T0 + timedelta(days=3, hours=1),
    )
    assert reports[FINAL_REPORT].due_at == available + timedelta(days=14)
    assert "not yet running" not in reports[FINAL_REPORT].draft
    assert reports[NOTIFICATION].draft == "Human wording"
    assert _audit(session, "REGULATORY_CORRECTIVE_MEASURE_RECORDED", f"regulatory_event:{event.id}")

    nis2 = _open(session, config)
    with pytest.raises(ReportingError):
        record_corrective_measure(
            session,
            nis2,
            config=config,
            available_at=T0,
            actor="user:op",
            now=T0 + timedelta(hours=1),
        )


def _submit(session, event, report, config, *, submitted_at, now):
    mark_ready(session, report, actor="user:op", now=now)
    mark_submitted(
        session,
        event,
        report,
        config=config,
        actor="user:approver",
        reference="REF-1",
        submitted_at=submitted_at,
        now=now,
    )


@pytest.mark.usefixtures("engine")
def test_a_final_report_waits_for_the_notification_it_runs_from(session):
    config = _config()
    event = _open(session, config)
    reports = _reports(session, event)
    final, notification = reports[FINAL_REPORT], reports[NOTIFICATION]
    provisional = final.due_at
    notified = T0 + timedelta(hours=10)
    sent = provisional - timedelta(hours=1)

    with pytest.raises(ReportingError, match="notification's submission first") as caught:
        _submit(session, event, final, config, submitted_at=sent, now=sent)
    assert caught.value.kind == "conflict"
    assert (final.state, final.submitted_at) == ("ready", None)

    _submit(session, event, notification, config, submitted_at=notified, now=sent)
    _submit(session, event, final, config, submitted_at=sent, now=sent)

    assert final.due_at == add_months(notified, 1) < sent < provisional
    [audit] = _audit(session, "REGULATORY_REPORT_SUBMITTED", f"regulatory_report:{final.id}")
    assert audit.detail["due_at"] == final.due_at.isoformat()
    assert audit.detail["late"] is True


@pytest.mark.usefixtures("engine")
def test_a_cra_final_report_waits_for_the_corrective_measure(session):
    config = _config()
    event = _open(session, config, regime=CRA, trigger=EXPLOITED_VULNERABILITY, product_key="fw")
    final = _reports(session, event)[FINAL_REPORT]
    fixed = T0 + timedelta(days=3)
    sent = fixed + timedelta(days=15)

    with pytest.raises(ReportingError, match="corrective measure") as caught:
        _submit(session, event, final, config, submitted_at=sent, now=sent)
    assert caught.value.kind == "conflict"

    record_corrective_measure(
        session, event, config=config, available_at=fixed, actor="user:op", now=sent
    )
    _submit(session, event, final, config, submitted_at=sent, now=sent)
    assert final.due_at == fixed + timedelta(days=14)
    [audit] = _audit(session, "REGULATORY_REPORT_SUBMITTED", f"regulatory_report:{final.id}")
    assert audit.detail["late"] is True


@pytest.mark.usefixtures("engine")
def test_editing_a_ready_draft_sends_it_back_to_draft(session):
    config = _config()
    event = _open(session, config)
    early = _reports(session, event)[EARLY_WARNING]
    mark_ready(session, early, actor="user:op", now=T0)
    edit_draft(session, early, text="Revised", actor="user:op2", now=T0)
    assert (early.state, early.ready_by, early.drafted_by) == ("draft", None, "user:op2")
    regenerate_draft(session, event, early, config=config, actor="user:op", now=T0)
    assert early.drafted_by == DRAFTER and early.draft != "Revised"


@pytest.fixture
def app(engine):
    from athena.api.app import create_app

    return create_app()


@pytest.fixture
def people(engine, session):
    made: list[uuid.UUID] = []
    yield made
    session.rollback()
    actors = [f"user:{u}" for u in made]
    session.execute(delete(RegulatoryEvent).where(RegulatoryEvent.created_by.in_(actors)))
    session.execute(delete(User).where(User.id.in_(made)))
    session.commit()


def _signed_in(app, session, people, role, *, step_up=True):
    from fastapi.testclient import TestClient

    user = User(
        email=f"{role}-{uuid.uuid4().hex[:12]}@example.com",
        password_hash=A.hash_password(PASSWORD),
        role=role,
    )
    session.add(user)
    session.commit()
    people.append(user.id)
    client = TestClient(app, base_url="https://testserver")
    body = {"email": user.email, "password": PASSWORD}
    assert client.post("/api/v1/auth/login", json=body).status_code == 200
    if step_up:
        assert client.post("/api/v1/auth/step-up", json=body).status_code == 200
    return client


NIS2_BODY = {"regime": "nis2", "trigger": "significant_incident", "title": "Phishing wave"}


def test_routes_refuse_while_regimes_are_off(app, session, people):
    operator = _signed_in(app, session, people, "operator")
    config = operator.get("/api/v1/reports/config").json()
    assert all(not r["enabled"] for r in config["regimes"])
    assert "not legal advice" in config["disclaimer"]
    assert operator.post("/api/v1/reports", json=NIS2_BODY).status_code == 409


def test_route_roles_and_step_up_for_submission(app, session, people, monkeypatch):
    monkeypatch.setattr(get_settings(), "reporting_nis2_enabled", True)
    monkeypatch.setattr(get_settings(), "reporting_nis2_destination", "CSIRT portal")
    viewer = _signed_in(app, session, people, "viewer")
    operator = _signed_in(app, session, people, "operator")
    approver_no_step = _signed_in(app, session, people, "approver", step_up=False)
    approver = _signed_in(app, session, people, "approver")

    assert viewer.post("/api/v1/reports", json=NIS2_BODY).status_code == 403
    created = operator.post("/api/v1/reports", json=NIS2_BODY)
    assert created.status_code == 201, created.text
    event = created.json()
    assert event["destination"] == "CSIRT portal"
    assert [r["stage"] for r in event["reports"]] == [EARLY_WARNING, NOTIFICATION, FINAL_REPORT]
    base = f"/api/v1/reports/{event['id']}"

    assert viewer.get("/api/v1/reports").status_code == 200
    assert viewer.get(base).json()["id"] == event["id"]
    assert viewer.post(f"{base}/stages/early_warning/ready").status_code == 403
    assert (
        operator.post(f"{base}/stages/early_warning/draft", json={"text": "Our words"}).status_code
        == 200
    )
    assert operator.post(f"{base}/stages/early_warning/ready").status_code == 200
    assert operator.post(f"{base}/stages/nonsense/ready").status_code == 404

    submission = {"reference": "CSIRT-2026-0042"}
    path = f"{base}/stages/early_warning/submitted"
    assert operator.post(path, json=submission).status_code == 403
    refused = approver_no_step.post(path, json=submission)
    assert refused.status_code == 403
    assert refused.json()["detail"] == STEP_UP_REQUIRED
    done = approver.post(path, json=submission)
    assert done.status_code == 200, done.text
    early = done.json()["reports"][0]
    assert early["state"] == "submitted"
    assert early["submission_reference"] == "CSIRT-2026-0042"
    assert early["submitted_by"] == f"user:{people[-1]}"
    assert approver.post(path, json=submission).status_code == 409
    assert (
        operator.post(f"{base}/stages/notification/submitted", json=submission).status_code == 403
    )
    assert viewer.get(f"/api/v1/reports/{uuid.uuid4()}").status_code == 404
    assert viewer.get("/api/v1/reports/not-a-uuid").status_code == 404
