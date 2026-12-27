from __future__ import annotations

import base64
import os
import uuid

import pytest
from sqlalchemy import delete, select

from athena.api import auth as A
from athena.api.deps import STEP_UP_REQUIRED
from athena.config import get_settings
from athena.db.models import (
    AuditEvent,
    Job,
    Notification,
    NotificationChannel,
    NotificationDelivery,
    User,
)
from athena.notify import dispatch, emit, outbound
from athena.notify.outbound import DELIVER_JOB, DeliveryFailed, create_channel, deliver
from athena.notify.transport import MailOutcome, mail_outcome
from tests.test_notify_message import (
    CONFIGS,
    HOSTILE_BODY,
    HOSTILE_SUBJECT,
    HOSTILE_TITLE,
    JIRA_REPLY,
    SECRETS,
    SN_REPLY,
    SN_SYS_ID,
    FakeTransport,
)

PASSWORD = "correct-horse-battery"  # noqa: S105

pytestmark = pytest.mark.usefixtures("engine")


@pytest.fixture(autouse=True)
def master_key(monkeypatch):
    key = base64.b64encode(os.urandom(32)).decode()
    monkeypatch.setattr(get_settings(), "master_key", key, raising=False)
    monkeypatch.setattr(get_settings(), "notify_dashboard_url", "https://athena.example.com")


@pytest.fixture
def cleanup(engine):
    from sqlalchemy.orm import Session

    channel_ids: list[uuid.UUID] = []
    notification_ids: list[uuid.UUID] = []
    yield channel_ids, notification_ids
    with Session(engine) as s:
        delivery_ids = [
            str(d)
            for d in s.execute(
                select(NotificationDelivery.id).where(
                    NotificationDelivery.channel_id.in_(channel_ids)
                )
            ).scalars()
        ]
        s.execute(delete(Job).where(Job.kind == DELIVER_JOB, Job.key.in_(delivery_ids)))
        s.execute(delete(NotificationChannel).where(NotificationChannel.id.in_(channel_ids)))
        s.execute(delete(Notification).where(Notification.id.in_(notification_ids)))
        s.commit()


def _committed_channel(engine, cleanup, kind="webhook", min_urgency="routine"):
    from sqlalchemy.orm import Session

    with Session(engine) as s:
        channel = create_channel(
            s,
            name=f"{kind}-{uuid.uuid4().hex[:8]}",
            kind=kind,
            min_urgency=min_urgency,
            raw=CONFIGS[kind],
            actor="user:test",
        )
        s.commit()
        cleanup[0].append(channel.id)
        return channel.id


def _committed_delivery(engine, cleanup, channel_id, *, max_attempts=3):
    from sqlalchemy.orm import Session

    with Session(engine) as s:
        notification = emit(
            s,
            kind="finding.assessed",
            group_key=f"finding.assessed:{uuid.uuid4()}",
            title=HOSTILE_TITLE,
            body=HOSTILE_BODY,
            subject=HOSTILE_SUBJECT,
            urgency="urgent",
        )
        notification.state = "sent"
        delivery = NotificationDelivery(
            id=uuid.uuid4(),
            channel_id=channel_id,
            notification_id=notification.id,
            purpose="notification",
            max_attempts=max_attempts,
        )
        s.add(delivery)
        s.commit()
        cleanup[1].append(notification.id)
        return delivery.id


def _delivery(engine, delivery_id):
    from sqlalchemy.orm import Session

    with Session(engine) as s:
        return s.get(NotificationDelivery, delivery_id)


def test_the_secret_is_sealed_at_rest(session):
    channel = create_channel(
        session,
        name=f"slack-{uuid.uuid4().hex[:8]}",
        kind="slack",
        min_urgency="urgent",
        raw=CONFIGS["slack"],
        actor="user:test",
    )
    session.flush()
    stored = b"".join([channel.ciphertext, channel.wrapped_dek, str(channel.settings).encode()])
    assert b"slacksecretvalue123" not in stored
    assert outbound._open_secret(channel) == {"webhook_url": CONFIGS["slack"]["webhook_url"]}


def test_dispatch_fans_out_to_enabled_channels_that_want_the_urgency(session, monkeypatch):
    # Notifications that other test modules sent count towards the window too.
    monkeypatch.setattr(get_settings(), "notify_max_per_window", 1000, raising=False)
    loud = create_channel(
        session,
        name=f"loud-{uuid.uuid4().hex[:8]}",
        kind="slack",
        min_urgency="routine",
        raw=CONFIGS["slack"],
        actor="user:test",
    )
    quiet = create_channel(
        session,
        name=f"quiet-{uuid.uuid4().hex[:8]}",
        kind="slack",
        min_urgency="urgent",
        raw=CONFIGS["slack"],
        actor="user:test",
    )
    off = create_channel(
        session,
        name=f"off-{uuid.uuid4().hex[:8]}",
        kind="slack",
        min_urgency="routine",
        raw=CONFIGS["slack"],
        actor="user:test",
    )
    from datetime import UTC, datetime

    off.disabled_at = datetime.now(UTC)
    routine = emit(
        session,
        kind="finding.assessed",
        group_key=f"g:{uuid.uuid4()}",
        title="t",
        body="b",
        urgency="routine",
    )
    urgent = emit(
        session,
        kind="finding.assessed",
        group_key=f"g:{uuid.uuid4()}",
        title="t",
        body="b",
        urgency="urgent",
    )
    session.flush()

    outcome = dispatch(session)
    assert outcome["outbound_queued"] >= 3

    def channels_for(notification):
        return set(
            session.execute(
                select(NotificationDelivery.channel_id).where(
                    NotificationDelivery.notification_id == notification.id
                )
            ).scalars()
        )

    assert channels_for(urgent) >= {loud.id, quiet.id}
    assert off.id not in channels_for(urgent)
    assert loud.id in channels_for(routine) and quiet.id not in channels_for(routine)

    deliveries = (
        session.execute(
            select(NotificationDelivery).where(NotificationDelivery.channel_id == loud.id)
        )
        .scalars()
        .all()
    )
    jobs = (
        session.execute(select(Job.key).where(Job.kind == DELIVER_JOB, Job.finished_at.is_(None)))
        .scalars()
        .all()
    )
    assert {str(d.id) for d in deliveries} <= set(jobs)

    assert outbound.fan_out(session, urgent) == 0


def test_a_delivery_succeeds_and_logs_only_a_digest(engine, cleanup):
    channel_id = _committed_channel(engine, cleanup)
    delivery_id = _committed_delivery(engine, cleanup, channel_id)
    transport = FakeTransport(status=204)

    result = deliver(str(delivery_id), transport=transport)

    assert result["delivered"] is True
    row = _delivery(engine, delivery_id)
    assert row.state == "delivered"
    assert row.attempts == 1
    assert row.last_status == 204
    assert len(row.payload_sha256) == 64
    body = transport.posts[0]["body"].decode()
    for fragment in (HOSTILE_TITLE, HOSTILE_BODY, HOSTILE_SUBJECT, *SECRETS):
        assert fragment not in body
    assert deliver(str(delivery_id), transport=transport) == {"skipped": "delivery is delivered"}
    assert len(transport.posts) == 1


def test_a_failing_delivery_retries_then_gives_up(engine, cleanup):
    channel_id = _committed_channel(engine, cleanup)
    delivery_id = _committed_delivery(engine, cleanup, channel_id, max_attempts=2)
    transport = FakeTransport(status=503)

    with pytest.raises(DeliveryFailed) as first:
        deliver(str(delivery_id), transport=transport)
    for secret in SECRETS:
        assert secret not in str(first.value)
    row = _delivery(engine, delivery_id)
    assert (row.state, row.attempts, row.last_error) == ("pending", 1, "http status 503")

    with pytest.raises(DeliveryFailed):
        deliver(str(delivery_id), transport=transport)
    row = _delivery(engine, delivery_id)
    assert (row.state, row.attempts) == ("failed", 2)
    assert row.finished_at is not None


class PartialMailTransport:
    def __init__(self, *outcomes: MailOutcome):
        self.outcomes = list(outcomes)
        self.sent: list[tuple[str, ...]] = []

    def post(self, **_):
        raise AssertionError("email does not post")

    def send_mail(self, mail):
        self.sent.append(mail.recipients)
        return self.outcomes.pop(0)


def test_partly_refused_email_retries_only_the_deferred_recipients(engine, cleanup):
    from sqlalchemy.orm import Session

    with Session(engine) as s:
        channel = create_channel(
            s,
            name=f"mail-{uuid.uuid4().hex[:8]}",
            kind="email",
            min_urgency="routine",
            raw={
                **CONFIGS["email"],
                "recipients": ["a@example.com", "b@example.com", "c@example.com"],
            },
            actor="user:test",
        )
        s.commit()
        cleanup[0].append(channel.id)
        channel_id = channel.id
    delivery_id = _committed_delivery(engine, cleanup, channel_id, max_attempts=3)
    transport = PartialMailTransport(
        MailOutcome(
            accepted=("a@example.com",),
            deferred=("b@example.com",),
            refused=("c@example.com",),
        ),
        MailOutcome(accepted=("b@example.com",)),
    )

    with pytest.raises(DeliveryFailed):
        deliver(str(delivery_id), transport=transport)
    row = _delivery(engine, delivery_id)
    assert row.state == "pending"
    assert row.undelivered_recipients == ["b@example.com"]
    assert row.last_error == "smtp accepted 1 recipient(s), deferred 1, refused 1"

    outcome = deliver(str(delivery_id), transport=transport)
    assert outcome["delivered"] is False
    assert outcome["state"] == "partial"
    row = _delivery(engine, delivery_id)
    assert row.state == "partial"
    assert row.undelivered_recipients is None
    assert row.refused_recipients == ["c@example.com"]
    assert "refused" in row.last_error
    assert transport.sent == [
        ("a@example.com", "b@example.com", "c@example.com"),
        ("b@example.com",),
    ]


def test_smtp_421_mid_envelope_defers_every_recipient_not_refused_outright(monkeypatch):
    import smtplib

    from athena.notify import transport as transport_module
    from athena.notify.transport import MailEnvelope, StdlibTransport

    recipients = ("a@example.com", "b@example.com", "c@example.com")

    class Server:
        def __init__(self, *a, **k):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def starttls(self, **k):
            pass

        def send_message(self, message):
            raise smtplib.SMTPRecipientsRefused({"b@example.com": (421, b"shutting down")})

    monkeypatch.setattr(transport_module, "_PinnedSMTP", Server)
    outcome = StdlibTransport(resolver=lambda h, p: ["93.184.216.34"]).send_mail(
        MailEnvelope(
            host="smtp.example.com", port=587, tls_mode="starttls", username=None,
            password=None, sender="s@example.com", recipients=recipients,
            subject="s", body="b",
        )
    )

    assert outcome == MailOutcome(accepted=(), deferred=recipients, refused=())


def test_email_refused_for_every_recipient_fails_without_retrying(engine, cleanup):
    channel_id = _committed_channel(engine, cleanup, kind="email")
    delivery_id = _committed_delivery(engine, cleanup, channel_id)
    transport = PartialMailTransport(MailOutcome(accepted=(), refused=("oncall@example.com",)))

    result = deliver(str(delivery_id), transport=transport)

    assert result["refused"] is True
    row = _delivery(engine, delivery_id)
    assert row.state == "failed"
    assert row.undelivered_recipients is None


def test_smtp_refusals_are_split_into_deferred_and_permanent():
    recipients = ("a@example.com", "b@example.com", "c@example.com")
    outcome = mail_outcome(
        recipients, {"b@example.com": (451, b"try later"), "c@example.com": (550, b"no such user")}
    )
    assert outcome == MailOutcome(
        accepted=("a@example.com",), deferred=("b@example.com",), refused=("c@example.com",)
    )


def test_a_disabled_channel_sends_nothing(engine, cleanup):
    from datetime import UTC, datetime

    from sqlalchemy.orm import Session

    channel_id = _committed_channel(engine, cleanup)
    delivery_id = _committed_delivery(engine, cleanup, channel_id)
    with Session(engine) as s:
        s.get(NotificationChannel, channel_id).disabled_at = datetime.now(UTC)
        s.commit()
    transport = FakeTransport()

    assert deliver(str(delivery_id), transport=transport) == {"cancelled": "channel disabled"}
    assert transport.posts == []
    assert _delivery(engine, delivery_id).state == "cancelled"


def test_egress_off_the_channel_host_fails_without_retrying(engine, cleanup):
    from sqlalchemy.orm import Session

    channel_id = _committed_channel(engine, cleanup)
    delivery_id = _committed_delivery(engine, cleanup, channel_id)
    with Session(engine) as s:
        s.get(NotificationChannel, channel_id).host = "elsewhere.example.com"
        s.commit()
    transport = FakeTransport()

    result = deliver(str(delivery_id), transport=transport)

    assert result["refused"] is True
    assert transport.posts == []
    row = _delivery(engine, delivery_id)
    assert row.state == "failed"
    assert row.last_error.startswith("egress refused")


@pytest.fixture
def app(engine):
    from athena.api.app import create_app

    return create_app()


def _client(app):
    from fastapi.testclient import TestClient

    return TestClient(app, base_url="https://testserver")


def _signed_in(app, session, role, *, step_up=True):
    user = User(
        email=f"{role}-{uuid.uuid4().hex[:12]}@example.com",
        password_hash=A.hash_password(PASSWORD),
        role=role,
    )
    session.add(user)
    session.commit()
    client = _client(app)
    body = {"email": user.email, "password": PASSWORD}
    assert client.post("/api/v1/auth/login", json=body).status_code == 200
    if step_up:
        assert client.post("/api/v1/auth/step-up", json=body).status_code == 200
    return client


def _create_body(kind="webhook"):
    return {
        "name": f"{kind}-{uuid.uuid4().hex[:8]}",
        "kind": kind,
        "min_urgency": "routine",
        "config": CONFIGS[kind],
    }


@pytest.mark.parametrize("kind", ["slack", "telegram", "email", "webhook", "jira", "servicenow"])
def test_an_admin_adds_a_channel_and_never_sees_the_secret_again(app, session, cleanup, kind):
    client = _signed_in(app, session, "admin")

    created = client.post("/api/v1/notify/channels", json=_create_body(kind))
    assert created.status_code == 201, created.text
    cleanup[0].append(uuid.UUID(created.json()["id"]))
    listed = client.get("/api/v1/notify/channels")
    assert listed.status_code == 200

    for response in (created, listed):
        for secret in SECRETS:
            assert secret not in response.text, (kind, secret)
    assert created.json()["secret_stored"] is True

    session.expire_all()
    audited = (
        session.execute(
            select(AuditEvent.action).where(
                AuditEvent.subject == f"notification_channel:{created.json()['id']}"
            )
        )
        .scalars()
        .all()
    )
    assert audited == ["NOTIFY_CHANNEL_CREATED"]


def test_invalid_config_is_refused_without_echoing_it(app, session):
    client = _signed_in(app, session, "admin")
    body = _create_body("webhook")
    body["config"] = {"url": "https://10.1.2.3/hook?token=urlsecretvalue", "signing_secret": "x"}
    refused = client.post("/api/v1/notify/channels", json=body)
    assert refused.status_code == 422
    assert "urlsecretvalue" not in refused.text


def test_testing_and_disabling_a_channel_are_audited(app, session, cleanup):
    client = _signed_in(app, session, "admin")
    created = client.post("/api/v1/notify/channels", json=_create_body()).json()
    channel_id = created["id"]
    cleanup[0].append(uuid.UUID(channel_id))

    queued = client.post(f"/api/v1/notify/channels/{channel_id}/test")
    assert queued.status_code == 202
    assert queued.json()["purpose"] == "test"
    session.expire_all()
    job = session.execute(
        select(Job).where(Job.kind == DELIVER_JOB, Job.key == queued.json()["id"])
    ).scalar_one()
    assert job.payload == {"delivery_id": queued.json()["id"]}

    transport = FakeTransport()
    assert deliver(queued.json()["id"], transport=transport)["delivered"] is True
    log = client.get(f"/api/v1/notify/channels/{channel_id}/deliveries").json()
    assert [d["state"] for d in log] == ["delivered"]

    disabled = client.post(f"/api/v1/notify/channels/{channel_id}/disable")
    assert disabled.status_code == 200
    assert disabled.json()["enabled"] is False
    assert client.post(f"/api/v1/notify/channels/{channel_id}/test").status_code == 409

    session.expire_all()
    audited = (
        session.execute(
            select(AuditEvent.action)
            .where(AuditEvent.subject == f"notification_channel:{channel_id}")
            .order_by(AuditEvent.seq)
        )
        .scalars()
        .all()
    )
    assert audited == [
        "NOTIFY_CHANNEL_CREATED",
        "NOTIFY_CHANNEL_TEST_QUEUED",
        "NOTIFY_CHANNEL_DISABLED",
    ]


@pytest.mark.parametrize("role", ["viewer", "operator", "approver", "auditor"])
def test_only_admins_manage_channels(app, session, role):
    client = _signed_in(app, session, role)
    some_id = uuid.uuid4()
    assert client.get("/api/v1/notify/channels").status_code == 403
    assert client.post("/api/v1/notify/channels", json=_create_body()).status_code == 403
    assert client.post(f"/api/v1/notify/channels/{some_id}/disable").status_code == 403
    assert client.post(f"/api/v1/notify/channels/{some_id}/test").status_code == 403
    assert client.get(f"/api/v1/notify/channels/{some_id}/deliveries").status_code == 403


def test_channel_mutations_need_a_fresh_step_up(app, session):
    client = _signed_in(app, session, "admin", step_up=False)
    some_id = uuid.uuid4()
    assert client.get("/api/v1/notify/channels").status_code == 200
    for path in (
        "/api/v1/notify/channels",
        f"/api/v1/notify/channels/{some_id}/disable",
        f"/api/v1/notify/channels/{some_id}/test",
    ):
        response = client.post(path, json=_create_body())
        assert response.status_code == 403, path
        assert response.json()["detail"] == STEP_UP_REQUIRED


def test_an_operator_requests_one_ticket_per_finding(app, session, cleanup):
    from tests.test_control import _make_finding

    finding, asset, component, vulnerability = _make_finding(session)
    session.commit()
    channel_id = _committed_channel(session.get_bind(), cleanup, kind="ticket_webhook")
    notify_only = _committed_channel(session.get_bind(), cleanup, kind="webhook")
    client = _signed_in(app, session, "operator")

    connectors = client.get("/api/v1/notify/channels/ticketing").json()
    assert str(channel_id) in {c["id"] for c in connectors}
    assert str(notify_only) not in {c["id"] for c in connectors}

    path = f"/api/v1/notify/channels/{channel_id}/tickets"
    first = client.post(path, json={"finding_id": str(finding.id)})
    assert first.status_code == 202, first.text
    again = client.post(path, json={"finding_id": str(finding.id)})
    assert again.json()["id"] == first.json()["id"]
    assert again.json()["already_requested"] is True
    refused = client.post(
        f"/api/v1/notify/channels/{notify_only}/tickets", json={"finding_id": str(finding.id)}
    )
    assert refused.status_code == 409

    transport = FakeTransport()
    assert deliver(first.json()["id"], transport=transport)["delivered"] is True
    sent = transport.posts[0]["body"].decode()
    assert str(finding.id) in sent
    assert finding.vulnerability_id not in sent

    session.expire_all()
    audited = (
        session.execute(
            select(AuditEvent.action).where(AuditEvent.subject == f"finding:{finding.id}")
        )
        .scalars()
        .all()
    )
    assert audited.count("TICKET_REQUESTED") == 1

    session.delete(asset)
    session.flush()
    session.delete(component)
    session.delete(vulnerability)
    session.commit()


def test_ticket_connectors_get_no_notifications(session):
    create_channel(
        session,
        name=f"tickets-{uuid.uuid4().hex[:8]}",
        kind="ticket_webhook",
        min_urgency="routine",
        raw=CONFIGS["ticket_webhook"],
        actor="user:test",
    )
    notification = emit(
        session,
        kind="finding.assessed",
        group_key=f"g:{uuid.uuid4()}",
        title="t",
        body="b",
        urgency="urgent",
    )
    session.flush()
    assert outbound.fan_out(session, notification) == 0


def test_viewers_cannot_request_tickets(app, session):
    client = _signed_in(app, session, "viewer")
    assert client.get("/api/v1/notify/channels/ticketing").status_code == 403
    path = f"/api/v1/notify/channels/{uuid.uuid4()}/tickets"
    assert client.post(path, json={"finding_id": str(uuid.uuid4())}).status_code == 403


@pytest.mark.parametrize(
    ("kind", "reply", "key", "url"),
    [
        ("jira", JIRA_REPLY, "SEC-17", "https://acme.atlassian.net/browse/SEC-17"),
        (
            "servicenow",
            SN_REPLY,
            "INC0010023",
            f"https://acme.service-now.com/incident.do?sys_id={SN_SYS_ID}",
        ),
    ],
)
def test_a_ticket_connector_records_the_external_ticket_on_the_finding(
    app, session, cleanup, kind, reply, key, url
):
    from tests.test_control import _make_finding

    finding, asset, component, vulnerability = _make_finding(session)
    session.commit()
    channel_id = _committed_channel(session.get_bind(), cleanup, kind=kind)
    client = _signed_in(app, session, "operator")

    connectors = {c["id"]: c for c in client.get("/api/v1/notify/channels/ticketing").json()}
    assert connectors[str(channel_id)]["kind"] == kind

    queued = client.post(
        f"/api/v1/notify/channels/{channel_id}/tickets", json={"finding_id": str(finding.id)}
    )
    assert queued.status_code == 202, queued.text
    assert queued.json()["ticket_key"] is None

    transport = FakeTransport(status=201, reply=reply)
    outcome = deliver(queued.json()["id"], transport=transport)
    assert outcome["delivered"] is True
    assert outcome["ticket_key"] == key
    sent = transport.posts[0]["body"].decode()
    assert str(finding.id) in sent
    assert finding.vulnerability_id not in sent

    detail = client.get(f"/api/v1/findings/{finding.id}")
    assert detail.status_code == 200, detail.text
    [ticket] = detail.json()["tickets"]
    assert ticket["connector"] == kind
    assert ticket["state"] == "delivered"
    assert ticket["key"] == key
    assert ticket["url"] == url

    admin = _signed_in(app, session, "admin")
    [logged] = admin.get(f"/api/v1/notify/channels/{channel_id}/deliveries").json()
    assert (logged["ticket_key"], logged["ticket_url"]) == (key, url)

    session.delete(asset)
    session.flush()
    session.delete(component)
    session.delete(vulnerability)
    session.commit()


def test_a_ticket_created_without_a_readable_reply_is_delivered_once_without_a_key(engine, cleanup):
    from sqlalchemy.orm import Session

    from tests.test_control import _make_finding

    channel_id = _committed_channel(engine, cleanup, kind="jira")
    with Session(engine) as s:
        finding, asset, component, vulnerability = _make_finding(s)
        channel = s.get(NotificationChannel, channel_id)
        delivery, _ = outbound.queue_ticket(s, channel, finding)
        s.commit()
        delivery_id = delivery.id
        owned = [(type(o), o.id) for o in (asset, component, vulnerability)]

    transport = FakeTransport(status=201, reply=b"<html>")
    assert deliver(str(delivery_id), transport=transport)["delivered"] is True
    row = _delivery(engine, delivery_id)
    assert row.state == "delivered"
    assert row.ticket_key is None and row.ticket_url is None
    assert deliver(str(delivery_id), transport=transport) == {"skipped": "delivery is delivered"}

    with Session(engine) as s:
        for index, (model, key) in enumerate(owned):
            s.delete(s.get(model, key))
            if index == 0:
                s.flush()
        s.commit()


def _quiet_now(monkeypatch):
    from datetime import UTC, datetime, timedelta

    now = datetime.now(UTC)
    start = (now - timedelta(hours=1)).strftime("%H:%M")
    end = (now + timedelta(hours=1)).strftime("%H:%M")
    monkeypatch.setattr(get_settings(), "notify_quiet_hours", f"{start}-{end}")


def test_digested_notifications_reach_routine_channels_as_one_digest(session, monkeypatch):
    def make(kind, min_urgency):
        return create_channel(
            session,
            name=f"{kind}-{uuid.uuid4().hex[:8]}",
            kind=kind,
            min_urgency=min_urgency,
            raw=CONFIGS[kind],
            actor="user:test",
        )

    routine_channel = make("slack", "routine")
    urgent_channel = make("webhook", "urgent")
    ticket_channel = make("jira", "routine")
    held = [
        emit(
            session,
            kind="finding.assessed",
            group_key=f"g:{uuid.uuid4()}",
            title=HOSTILE_TITLE,
            body=HOSTILE_BODY,
            urgency="routine",
        )
        for _ in range(2)
    ]
    session.flush()

    _quiet_now(monkeypatch)
    during = dispatch(session)
    assert during["quiet_hours"] is True
    assert during["digest_included"] == 0
    assert all(n.state == "digested" for n in held)
    assert all(n.digest_id is None for n in held)
    held_channels = set(
        session.execute(
            select(NotificationDelivery.channel_id).where(
                NotificationDelivery.notification_id.in_([n.id for n in held])
            )
        ).scalars()
    )
    assert held_channels == set()

    monkeypatch.setattr(get_settings(), "notify_quiet_hours", "")
    after = dispatch(session)
    assert after["digest_included"] >= 2
    assert after["digest_queued"] >= 1
    for n in held:
        session.refresh(n)
    digest_id = held[0].digest_id
    assert digest_id is not None and held[1].digest_id == digest_id

    digests = (
        session.execute(
            select(NotificationDelivery).where(NotificationDelivery.digest_id == digest_id)
        )
        .scalars()
        .all()
    )
    reached = {d.channel_id for d in digests}
    assert routine_channel.id in reached
    assert urgent_channel.id not in reached
    assert ticket_channel.id not in reached
    assert {d.purpose for d in digests} == {"digest"}
    jobs = set(session.execute(select(Job.key).where(Job.kind == DELIVER_JOB)).scalars())
    assert {str(d.id) for d in digests} <= jobs

    again = dispatch(session)
    assert again["digest_included"] == 0
    assert outbound.fan_out_digest(session, digest_id) == 0


def test_a_digest_delivery_sends_the_count_and_never_the_held_text(engine, cleanup):
    from sqlalchemy.orm import Session

    channel_id = _committed_channel(engine, cleanup, kind="slack")
    digest_id = uuid.uuid4()
    with Session(engine) as s:
        for _ in range(3):
            n = emit(
                s,
                kind="finding.assessed",
                group_key=f"g:{uuid.uuid4()}",
                title=HOSTILE_TITLE,
                body=HOSTILE_BODY,
                subject=HOSTILE_SUBJECT,
            )
            n.state = "digested"
            n.digest_id = digest_id
            s.flush()
            cleanup[1].append(n.id)
        assert outbound.fan_out_digest(s, digest_id) >= 1
        delivery_id = s.execute(
            select(NotificationDelivery.id).where(
                NotificationDelivery.channel_id == channel_id,
                NotificationDelivery.digest_id == digest_id,
            )
        ).scalar_one()
        s.commit()

    transport = FakeTransport()
    assert deliver(str(delivery_id), transport=transport)["delivered"] is True
    sent = transport.posts[0]["body"].decode()
    assert str(digest_id) in sent
    assert "Occurrences: 3" in sent
    for fragment in (HOSTILE_TITLE, HOSTILE_BODY, HOSTILE_SUBJECT, *SECRETS):
        assert fragment not in sent


def test_approvers_are_notified_of_a_pending_change_with_ids_and_a_link(session):
    from athena.notify.approvals import notify_approvers
    from athena.notify.message import APPROVAL_KIND, facts_for_notification, render_text

    channel = create_channel(
        session,
        name=f"approvers-{uuid.uuid4().hex[:8]}",
        kind="slack",
        min_urgency="urgent",
        raw=CONFIGS["slack"],
        actor="user:test",
    )
    change_id = uuid.uuid4()

    reach = notify_approvers(session, change_record_id=change_id)

    assert reach.reachable is True
    assert reach.change_record_id == str(change_id)
    notification = session.get(Notification, reach.notification_id)
    assert notification.kind == APPROVAL_KIND
    assert notification.urgency == "urgent"
    assert notification.state == "sent"
    assert f"change_record:{change_id}" in notification.subjects
    delivered_to = set(
        session.execute(
            select(NotificationDelivery.channel_id).where(
                NotificationDelivery.notification_id == notification.id
            )
        ).scalars()
    )
    assert channel.id in delivered_to
    text = render_text(facts_for_notification(notification))
    assert "waiting for an approver" in text
    assert f"https://athena.example.com/?notification={notification.id}" in text


def test_an_unreachable_approver_is_reported(session):
    from datetime import UTC, datetime

    from sqlalchemy import update

    from athena.notify.approvals import notify_approvers

    session.execute(
        update(NotificationChannel)
        .where(NotificationChannel.disabled_at.is_(None))
        .values(disabled_at=datetime.now(UTC), disabled_by="user:test")
    )
    reach = notify_approvers(session, change_record_id=str(uuid.uuid4()))
    assert reach.reachable is False
    assert reach.channels_queued == 0
    assert session.get(Notification, reach.notification_id).state == "sent"


def test_approver_notification_refuses_a_change_id_that_is_not_a_uuid(session):
    from athena.notify.approvals import notify_approvers

    with pytest.raises(ValueError):
        notify_approvers(session, change_record_id="1; DROP TABLE change_record")
