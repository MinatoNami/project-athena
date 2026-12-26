from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import delete, or_, select, update

from athena.db.models import Node, Notification
from athena.nodes import alerts, health
from athena.nodes.fleet import INGEST_KIND
from athena.notify.message import (
    NODE_BACK_ONLINE_KIND,
    NODE_COLLECTION_FAILING_KIND,
    NODE_OFFLINE_KIND,
)
from athena.queue import enqueue, finish
from tests.test_fleet_api import (
    _client,
    _poll,
    _task,
    signing_key,  # noqa: F401
)
from tests.test_fleet_api import _enrol as _fleet_enrol

pytestmark = pytest.mark.usefixtures("engine")


_ENROLLED: list = []


def _enrol(app, session, **kwargs):
    enrolled = _fleet_enrol(app, session, **kwargs)
    _ENROLLED.append(enrolled[0])
    return enrolled


@pytest.fixture(autouse=True)
def isolate_alerts(session):
    """The sweep commits through its own session, so leave nothing behind for other
    modules: their dispatch tests would pick up the pending alerts, and their sweeps would
    alert on these nodes again."""
    yield
    if not _ENROLLED:
        return
    session.rollback()
    ids = list(_ENROLLED)
    _ENROLLED.clear()
    session.execute(
        update(Node).where(Node.id.in_(ids), Node.revoked_at.is_(None))
        .values(revoked_at=datetime.now(UTC))
    )
    session.execute(
        delete(Notification).where(
            Notification.kind.like("node.%"),
            or_(*(Notification.subjects.contains([f"node:{i}"]) for i in ids)),
        )
    )
    session.commit()


@pytest.fixture
def app(engine):
    from athena.api.app import create_app

    return create_app()


@pytest.fixture(autouse=True)
def alert_after(monkeypatch):
    from athena.config import get_settings

    monkeypatch.setattr(get_settings(), "node_alert_after_seconds", 3600)


def _sweep():
    from athena.queue.registry import get_handler
    from athena.workers import node_status_jobs

    return get_handler(node_status_jobs.STATUS_SWEEP_KIND)({})


def _alerts(session, node_id, kind=None):
    session.expire_all()
    query = select(Notification).where(Notification.subjects.contains([f"node:{node_id}"]))
    if kind is not None:
        query = query.where(Notification.kind == kind)
    return session.execute(query.order_by(Notification.created_at)).scalars().all()


def _silence(session, node_id, ago):
    session.expire_all()
    session.get(Node, node_id).last_seen_at = datetime.now(UTC) - ago
    session.commit()


def test_offline_is_sent_once_per_silence_and_back_online_once(app, session):
    node_id, key, _ = _enrol(app, session)
    _poll(app, node_id, key)

    _silence(session, node_id, timedelta(minutes=30))
    result = _sweep()
    assert {"node_id": str(node_id), "from": health.REPORTING, "to": health.OFFLINE} in result[
        "changed"
    ]
    assert _alerts(session, node_id) == []

    _silence(session, node_id, timedelta(hours=2))
    result = _sweep()
    assert [a["kind"] for a in result["alerts"] if a["node_id"] == str(node_id)] == [
        NODE_OFFLINE_KIND
    ]
    [offline] = _alerts(session, node_id, NODE_OFFLINE_KIND)
    node = session.get(Node, node_id)
    assert offline.group_key == alerts.offline_key(node_id, node.status_changed_at)
    assert offline.urgency == "urgent"
    assert offline.state == "pending"

    for _ in range(3):
        again = _sweep()
        assert all(a["node_id"] != str(node_id) for a in again["alerts"])
    assert len(_alerts(session, node_id, NODE_OFFLINE_KIND)) == 1

    _poll(app, node_id, key)
    result = _sweep()
    assert [a["kind"] for a in result["alerts"] if a["node_id"] == str(node_id)] == [
        NODE_BACK_ONLINE_KIND
    ]
    [back] = _alerts(session, node_id, NODE_BACK_ONLINE_KIND)
    assert back.group_key == alerts.back_online_key_for(offline.group_key)
    assert back.urgency == "routine"

    _sweep()
    assert len(_alerts(session, node_id, NODE_BACK_ONLINE_KIND)) == 1


def test_an_offline_alert_already_delivered_is_not_resent(app, session):
    node_id, key, _ = _enrol(app, session)
    _poll(app, node_id, key)
    _silence(session, node_id, timedelta(hours=2))
    _sweep()
    [offline] = _alerts(session, node_id, NODE_OFFLINE_KIND)
    offline.state = "sent"
    offline.sent_at = datetime.now(UTC)
    session.commit()

    _sweep()
    assert len(_alerts(session, node_id, NODE_OFFLINE_KIND)) == 1


def test_a_short_silence_never_sends_back_online(app, session):
    node_id, key, _ = _enrol(app, session)
    _poll(app, node_id, key)
    _silence(session, node_id, timedelta(minutes=30))
    _sweep()
    _poll(app, node_id, key)
    _sweep()
    assert _alerts(session, node_id) == []


def test_a_second_silence_alerts_again(app, session):
    node_id, key, _ = _enrol(app, session)
    _poll(app, node_id, key)
    _silence(session, node_id, timedelta(hours=2))
    _sweep()
    _poll(app, node_id, key)
    _sweep()
    _silence(session, node_id, timedelta(hours=3))
    _sweep()
    offline = _alerts(session, node_id, NODE_OFFLINE_KIND)
    assert len(offline) == 2
    assert offline[0].group_key != offline[1].group_key


def test_never_reported_and_revoked_nodes_do_not_alert(app, session):
    never, _key, _ = _enrol(app, session)
    revoked, key, _ = _enrol(app, session)
    _poll(app, revoked, key)
    session.expire_all()
    node = session.get(Node, revoked)
    node.last_seen_at = datetime.now(UTC) - timedelta(hours=5)
    node.revoked_at = datetime.now(UTC)
    session.commit()
    _sweep()
    assert _alerts(session, never) == []
    assert _alerts(session, revoked) == []


def test_collection_failing_once_per_streak_and_again_after_a_success(app, session):
    node_id, key, _ = _enrol(app, session)
    _poll(app, node_id, key)
    cap = "list_packages"
    for hours in (9, 8):
        _task(session, node_id, cap, succeeded=False, age=timedelta(hours=hours))
    _sweep()
    assert _alerts(session, node_id, NODE_COLLECTION_FAILING_KIND) == []

    _task(session, node_id, cap, succeeded=True, scan_status="failed", age=timedelta(hours=7))
    result = _sweep()
    assert {
        "kind": NODE_COLLECTION_FAILING_KIND,
        "node_id": str(node_id),
        "capability": cap,
    }.items() <= next(a for a in result["alerts"] if a["node_id"] == str(node_id)).items()
    _task(session, node_id, cap, succeeded=False, age=timedelta(hours=6))
    _sweep()
    assert len(_alerts(session, node_id, NODE_COLLECTION_FAILING_KIND)) == 1

    _task(session, node_id, cap, scan_status="succeeded", age=timedelta(hours=5))
    _sweep()
    for hours in (4, 3, 2):
        _task(session, node_id, cap, succeeded=False, age=timedelta(hours=hours))
    _sweep()
    failing = _alerts(session, node_id, NODE_COLLECTION_FAILING_KIND)
    assert len(failing) == 2
    assert failing[0].group_key != failing[1].group_key


def test_uploads_that_are_never_ingested_make_a_streak_and_queued_ones_do_not(app, session):
    node_id, key, _ = _enrol(app, session)
    _poll(app, node_id, key)
    cap = "list_packages"
    for hours in (5, 4):
        _task(session, node_id, cap, age=timedelta(hours=hours))
    queued = _task(session, node_id, cap, age=timedelta(hours=3))
    job = enqueue(session, kind=INGEST_KIND, key=str(queued.id), payload={})
    session.commit()
    _sweep()
    assert _alerts(session, node_id, NODE_COLLECTION_FAILING_KIND) == []

    finish(session, job, succeeded=True)
    session.commit()
    _sweep()
    assert len(_alerts(session, node_id, NODE_COLLECTION_FAILING_KIND)) == 1


def test_failures_of_different_collectors_do_not_make_a_streak(app, session):
    node_id, key, _ = _enrol(app, session)
    _poll(app, node_id, key)
    for hours, cap in ((3, "list_packages"), (2, "list_services"), (1, "list_packages")):
        _task(session, node_id, cap, succeeded=False, age=timedelta(hours=hours))
    _sweep()
    assert _alerts(session, node_id, NODE_COLLECTION_FAILING_KIND) == []


def test_ops_metrics_exports_the_fleet(app, session):
    node_id, key, hostname = _enrol(app, session)
    _poll(app, node_id, key)
    _task(session, node_id, "list_packages", succeeded=False)
    response = _client(app).get("/metrics")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/plain; version=0.0.4")
    body = response.text
    assert f'athena_node_last_seen_seconds{{node="{hostname}",node_id="{node_id}"}}' in body
    assert 'athena_nodes{status="reporting"}' in body
    assert 'athena_node_collector_failures_total{capability="list_packages"}' in body


def test_ops_metrics_is_not_the_product_metrics_route(app, session):
    assert _client(app).get("/api/v1/metrics").status_code == 401


def test_ops_metrics_refuses_requests_forwarded_by_the_bff(app, session):
    client = _client(app)
    assert client.get("/metrics", headers={"x-athena-client-ip": "10.0.0.1"}).status_code == 404
    assert client.get("/metrics", headers={"cookie": "athena_session=x"}).status_code == 404


def test_ops_metrics_can_be_disabled(app, session, monkeypatch):
    from athena.config import get_settings

    monkeypatch.setattr(get_settings(), "ops_metrics_enabled", False)
    assert _client(app).get("/metrics").status_code == 404
