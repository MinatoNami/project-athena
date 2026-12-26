from __future__ import annotations

import base64
import hashlib
import json
import secrets
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from sqlalchemy import delete, func, select, text

from athena.api import auth as A
from athena.db.models import (
    Asset,
    AuditEvent,
    Component,
    Finding,
    Job,
    Node,
    NodeEnrolmentToken,
    NodeTask,
    Outbox,
    ScanRun,
    User,
    Vulnerability,
)
from athena.nodes import fleet, health
from athena.nodes.protocol import canonical_request

PASSWORD = "correct-horse-battery"  # noqa: S105

pytestmark = pytest.mark.usefixtures("engine")


@pytest.fixture(autouse=True)
def signing_key(tmp_path, monkeypatch):
    from cryptography.hazmat.primitives.serialization import NoEncryption, PrivateFormat

    from athena.config import get_settings

    path = tmp_path / "node-signing.pem"
    path.write_bytes(
        Ed25519PrivateKey.generate().private_bytes(
            Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()
        )
    )
    monkeypatch.setattr(get_settings(), "node_signing_key_file", str(path))


@pytest.fixture(autouse=True)
def leave_no_queued_jobs(session):
    """Uploads queue ingestion, and ingestion queues correlation; other modules claim from
    the same queue."""
    before = session.execute(select(func.max(Job.id))).scalar() or 0
    yield
    session.rollback()
    session.execute(delete(Job).where(Job.id > before))
    session.commit()


@pytest.fixture
def app(engine):
    from athena.api.app import create_app

    return create_app()


def _client(app):
    from fastapi.testclient import TestClient

    return TestClient(app, base_url="https://testserver")


def _signed_in(app, session, role, *, step_up=False):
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


def _enrol_request(token, key, hostname, machine_id=None):
    public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return {
        "token": token,
        "public_key": base64.b64encode(public).decode(),
        "hostname": hostname,
        "machine_id": machine_id or uuid.uuid4().hex,
        "platform": "linux",
        "arch": "amd64",
        "agent_version": "0.1.0",
    }


def _enrol(app, session, *, tier="production", token=None, machine_id=None):
    if token is None:
        token = secrets.token_urlsafe(32)
        session.add(
            NodeEnrolmentToken(
                token_hash=hashlib.sha256(token.encode()).digest(),
                tier=tier,
                created_by="user:test",
                expires_at=datetime.now(UTC) + timedelta(minutes=10),
            )
        )
        session.commit()
    key = Ed25519PrivateKey.generate()
    hostname = f"fleet-{uuid.uuid4().hex[:10]}"
    response = _client(app).post(
        "/api/v1/nodes/enrol", json=_enrol_request(token, key, hostname, machine_id)
    )
    assert response.status_code == 201, response.text
    return uuid.UUID(response.json()["node_id"]), key, hostname


def _signed(app, node_id, key, method, path, body=b""):
    timestamp = datetime.now(UTC).isoformat()
    nonce = secrets.token_hex(16)
    message = canonical_request(
        method=method, path=path, timestamp=timestamp, nonce=nonce, body=body
    )
    response = _client(app).request(
        method,
        path,
        content=body,
        headers={
            "Content-Type": "application/json",
            "X-Athena-Node": str(node_id),
            "X-Athena-Timestamp": timestamp,
            "X-Athena-Nonce": nonce,
            "X-Athena-Signature": base64.b64encode(key.sign(message)).decode(),
        },
    )
    assert response.status_code == 200, response.text
    return response.json()


def _poll(app, node_id, key):
    _signed(app, node_id, key, "GET", "/api/v1/nodes/tasks")


def _events(session, node_id) -> int:
    return session.execute(
        select(func.count())
        .select_from(Outbox)
        .where(Outbox.topic == "nodes", Outbox.subject_id == str(node_id))
    ).scalar_one()


def _transitions(session, node_id) -> list[tuple[str, str]]:
    rows = session.execute(
        select(AuditEvent)
        .where(AuditEvent.action == "NODE_STATUS_CHANGED", AuditEvent.subject == f"node:{node_id}")
        .order_by(AuditEvent.seq)
    ).scalars()
    return [(r.detail["from"], r.detail["to"]) for r in rows]


def _listed(client, hostname, **params):
    response = client.get("/api/v1/nodes", params={"q": hostname, **params})
    assert response.status_code == 200, response.text
    return response.json()


def test_a_new_node_is_never_reported_and_announces_itself(app, session):
    node_id, _key, hostname = _enrol(app, session)
    node = session.get(Node, node_id)
    assert node.status == health.NEVER_REPORTED
    assert _events(session, node_id) == 1

    body = _listed(_signed_in(app, session, "viewer"), hostname)
    (listed,) = body["nodes"]
    assert listed["status"] == health.NEVER_REPORTED
    assert listed["offline"] is True
    assert listed["tier"] == "production"
    assert listed["collection"]["fresh"] == 0
    assert listed["collection"]["expected"] >= 10
    assert body["summary"]["total"] >= 1
    assert body["thresholds"] == {
        "late_after_seconds": 120,
        "offline_after_seconds": 900,
        "collector_stale_after_seconds": 12 * 3600,
    }


def test_a_heartbeat_publishes_only_on_the_transition(app, session):
    node_id, key, _hostname = _enrol(app, session)
    before = _events(session, node_id)
    for _ in range(20):
        _poll(app, node_id, key)

    session.expire_all()
    assert session.get(Node, node_id).status == health.REPORTING
    assert _events(session, node_id) == before + 1
    assert _transitions(session, node_id) == [(health.NEVER_REPORTED, health.REPORTING)]


def test_the_sweep_marks_silence_once_and_a_poll_brings_it_back(app, session):
    node_id, key, _hostname = _enrol(app, session)
    _poll(app, node_id, key)

    session.expire_all()
    node = session.get(Node, node_id)
    node.last_seen_at = datetime.now(UTC) - timedelta(minutes=20)
    session.commit()

    changed = fleet.sweep_statuses(session, datetime.now(UTC))
    session.commit()
    assert {"node_id": str(node_id), "from": health.REPORTING, "to": health.OFFLINE} in changed
    events = _events(session, node_id)

    again = fleet.sweep_statuses(session, datetime.now(UTC))
    session.commit()
    assert all(c["node_id"] != str(node_id) for c in again)
    assert _events(session, node_id) == events

    _poll(app, node_id, key)
    session.expire_all()
    assert session.get(Node, node_id).status == health.REPORTING
    assert _transitions(session, node_id)[-2:] == [
        (health.REPORTING, health.OFFLINE),
        (health.OFFLINE, health.REPORTING),
    ]


def test_the_status_sweep_job_runs_through_the_worker_handler(app, session):
    from athena.queue.registry import get_handler
    from athena.workers import node_status_jobs

    node_id, _key, _hostname = _enrol(app, session)
    session.get(Node, node_id).status = health.REPORTING
    session.commit()

    result = get_handler(node_status_jobs.STATUS_SWEEP_KIND)({})
    assert {
        "node_id": str(node_id),
        "from": health.REPORTING,
        "to": health.NEVER_REPORTED,
    } in result["changed"]


def _task(session, node_id, capability, *, succeeded=True, age=timedelta(minutes=5),
          scan_status=None, error=None):
    now = datetime.now(UTC)
    task = NodeTask(
        node_id=node_id,
        capability=capability,
        args={},
        issued_at=now - age - timedelta(seconds=5),
        expires_at=now - age + timedelta(minutes=10),
        nonce=secrets.token_hex(16),
        dispatched_at=now - age - timedelta(seconds=2),
        completed_at=now - age,
        succeeded=succeeded,
        error=error,
    )
    if scan_status is not None:
        node = session.get(Node, node_id)
        run = ScanRun(asset_id=node.asset_id, kind="host", tool=capability, status=scan_status)
        session.add(run)
        session.flush()
        task.scan_run_id = run.id
    session.add(task)
    session.commit()
    return task


def test_collection_health_names_failing_and_partial_collectors(app, session):
    node_id, key, hostname = _enrol(app, session)
    _poll(app, node_id, key)
    _task(session, node_id, "list_packages", scan_status="succeeded", age=timedelta(days=2))
    _task(session, node_id, "list_packages", scan_status="succeeded")
    _task(session, node_id, "list_ports", scan_status="partial")
    _task(session, node_id, "list_auth_events", succeeded=False, error="journal unreadable")

    (listed,) = _listed(_signed_in(app, session, "viewer"), hostname)["nodes"]
    collection = listed["collection"]
    assert listed["status"] == health.REPORTING
    assert collection["fresh"] == 1
    assert collection["failing"] == ["list_auth_events"]
    assert collection["partial"] == ["list_ports"]
    assert collection["collectors"]["list_auth_events"]["error"] == "journal unreadable"
    assert collection["collectors"]["list_packages"]["state"] == health.FRESH


def _upload(app, session, node_id, key, capability, data, *, issued_ago=timedelta(0)):
    """Submit a result the way the agent does, and return its queued ingestion job."""
    now = datetime.now(UTC)
    task = NodeTask(
        node_id=node_id, capability=capability, args={}, issued_at=now - issued_ago,
        expires_at=now + timedelta(minutes=10), nonce=secrets.token_hex(16), dispatched_at=now,
    )
    session.add(task)
    session.commit()
    body = json.dumps(
        {
            "task_id": str(task.id),
            "succeeded": True,
            "result": {"capability": capability, "data": data},
        }
    ).encode()
    assert _signed(app, node_id, key, "POST", "/api/v1/nodes/results", body) == {"accepted": True}
    return session.execute(select(Job).where(Job.key == str(task.id))).scalar_one()


def _run_ingest(session, monkeypatch, job):
    """Run exactly this job through the worker, whatever else is queued."""
    from athena.workers import worker

    def claim_this(s):
        claimed = s.get(Job, job.id)
        claimed.attempts += 1
        s.flush()
        return claimed

    monkeypatch.setattr(worker, "claim", claim_this)
    assert worker._run_one()
    session.expire_all()


def _collector(client, hostname, capability):
    (listed,) = _listed(client, hostname)["nodes"]
    return listed["collection"]["collectors"][capability]


PACKAGES = [{"name": "bash", "version": "5.2", "source": "deb"}]


def _hide(session, node_id):
    _asset_of(session, node_id).tombstoned_at = datetime.now(UTC)
    session.commit()


def test_a_report_from_an_active_node_restores_a_wrongly_hidden_host(app, session, monkeypatch):
    node_id, key, _hostname = _enrol(app, session)
    _hide(session, node_id)
    _run_ingest(session, monkeypatch, _upload(app, session, node_id, key, "list_packages", []))
    assert not _hidden(session, node_id)
    observed = session.execute(
        select(AuditEvent.detail).where(
            AuditEvent.action == "HOST_OBSERVED",
            AuditEvent.subject == f"asset:{_asset_of(session, node_id).id}",
        )
    ).scalar_one()
    assert observed["asset_restored"] is True


def test_a_late_report_from_the_last_revoked_node_leaves_the_host_hidden(
    app, session, monkeypatch
):
    node_id, key, _hostname = _enrol(app, session)
    job = _upload(app, session, node_id, key, "list_packages", [])
    admin = _signed_in(app, session, "admin", step_up=True)
    assert admin.delete(f"/api/v1/nodes/{node_id}").status_code == 200
    _run_ingest(session, monkeypatch, job)
    assert session.get(NodeTask, uuid.UUID(job.key)).scan_run_id is not None
    assert _hidden(session, node_id)


def test_ingestion_that_audits_and_a_revocation_do_not_deadlock(app, session, monkeypatch):
    """Applying packages can write to the audit chain before the asset row is updated."""
    from athena.audit import record
    from athena.workers import node_ingest

    admin = _signed_in(app, session, "admin", step_up=True)
    node_id, key, _hostname = _enrol(app, session)
    job = _upload(app, session, node_id, key, "list_packages", [])
    audited, proceed = threading.Event(), threading.Event()
    evaluate = node_ingest.agent_framework.evaluate

    def auditing(s, asset, **kwargs):
        record(s, actor="system:test", action="TEST_AUDITED", subject=f"asset:{asset.id}")
        audited.set()
        assert proceed.wait(30)
        return evaluate(s, asset, **kwargs)

    monkeypatch.setattr(node_ingest.agent_framework, "evaluate", auditing)
    with ThreadPoolExecutor(2) as pool:
        try:
            ingesting = pool.submit(node_ingest.ingest, dict(job.payload))
            assert audited.wait(20)
            revoking = pool.submit(admin.delete, f"/api/v1/nodes/{node_id}")
            _wait_until_blocked(session)
        finally:
            proceed.set()
        ingested, revoked = ingesting.result(30), revoking.result(30)

    assert (ingested["status"], revoked.status_code) == ("succeeded", 200)
    assert _hidden(session, node_id)


def test_a_queued_upload_is_not_observed_until_it_is_ingested(app, session, monkeypatch):
    node_id, key, hostname = _enrol(app, session)
    viewer = _signed_in(app, session, "viewer")
    job = _upload(app, session, node_id, key, "list_packages", PACKAGES)
    assert _collector(viewer, hostname, "list_packages")["state"] == health.NOT_OBSERVED
    before = _events(session, node_id)

    _run_ingest(session, monkeypatch, job)
    assert _collector(viewer, hostname, "list_packages")["state"] == health.FRESH
    assert _events(session, node_id) == before + 1


def test_a_queued_upload_leaves_the_last_ingested_outcome_standing(app, session):
    node_id, key, hostname = _enrol(app, session)
    viewer = _signed_in(app, session, "viewer")
    _task(session, node_id, "list_packages", scan_status="succeeded", age=timedelta(days=2))
    _upload(app, session, node_id, key, "list_packages", PACKAGES)
    assert _collector(viewer, hostname, "list_packages")["state"] == health.STALE


def test_a_failed_ingestion_is_a_failed_collector(app, session, monkeypatch):
    node_id, key, hostname = _enrol(app, session)
    viewer = _signed_in(app, session, "viewer")
    _task(session, node_id, "list_packages", scan_status="succeeded")
    job = _upload(app, session, node_id, key, "list_packages", {"not": "a list"})
    before = _events(session, node_id)

    _run_ingest(session, monkeypatch, job)
    collector = _collector(viewer, hostname, "list_packages")
    assert collector["state"] == health.FAILED
    assert "carries no package list" in collector["error"]
    assert _events(session, node_id) == before + 1


def test_an_ingestion_job_that_runs_out_of_attempts_is_a_failed_collector(
    app, session, monkeypatch
):
    from athena.workers import node_ingest

    def broken(*args, **kwargs):
        raise RuntimeError("no scan can start")

    monkeypatch.setattr(node_ingest, "start_scan", broken)
    node_id, key, hostname = _enrol(app, session)
    viewer = _signed_in(app, session, "viewer")
    job = _upload(app, session, node_id, key, "list_packages", PACKAGES)
    before = _events(session, node_id)

    for _ in range(job.max_attempts - 1):
        _run_ingest(session, monkeypatch, job)
    assert _collector(viewer, hostname, "list_packages")["state"] == health.NOT_OBSERVED
    assert _events(session, node_id) == before

    _run_ingest(session, monkeypatch, job)
    collector = _collector(viewer, hostname, "list_packages")
    assert collector["state"] == health.FAILED
    assert collector["error"] == fleet.NEVER_INGESTED
    assert _events(session, node_id) == before + 1


def test_a_superseded_upload_is_covered_by_the_newer_run(app, session, monkeypatch):
    node_id, key, hostname = _enrol(app, session)
    viewer = _signed_in(app, session, "viewer")
    newer = _upload(app, session, node_id, key, "list_packages", PACKAGES)
    _run_ingest(session, monkeypatch, newer)
    older = _upload(
        app, session, node_id, key, "list_packages", PACKAGES, issued_ago=timedelta(minutes=5)
    )
    before = _events(session, node_id)
    _run_ingest(session, monkeypatch, older)
    assert session.get(Job, older.id).result["status"] == "skipped"
    assert _collector(viewer, hostname, "list_packages")["state"] == health.FRESH
    assert _events(session, node_id) == before + 1


def test_a_newer_failed_ingestion_does_not_supersede_an_older_good_one(app, session, monkeypatch):
    node_id, key, hostname = _enrol(app, session)
    viewer = _signed_in(app, session, "viewer")
    broken = _upload(app, session, node_id, key, "list_packages", {"not": "a list"})
    _run_ingest(session, monkeypatch, broken)
    older = _upload(
        app, session, node_id, key, "list_packages", PACKAGES, issued_ago=timedelta(minutes=5)
    )
    _run_ingest(session, monkeypatch, older)
    assert session.get(Job, older.id).result["status"] == "succeeded"
    assert _collector(viewer, hostname, "list_packages")["state"] == health.FRESH


def test_redelivering_a_task_or_its_result_does_not_change_collection_health(
    app, session, monkeypatch
):
    node_id, key, hostname = _enrol(app, session)
    viewer = _signed_in(app, session, "viewer")
    now = datetime.now(UTC)
    task = NodeTask(
        node_id=node_id, capability="list_packages", args={}, issued_at=now,
        expires_at=now + timedelta(minutes=10), nonce=secrets.token_hex(16),
    )
    session.add(task)
    session.commit()
    for _ in range(2):
        polled = _signed(app, node_id, key, "GET", "/api/v1/nodes/tasks")
        assert len(polled["tasks"]) == 1
        assert _collector(viewer, hostname, "list_packages")["state"] == health.NOT_OBSERVED

    def submit(data):
        body = {"task_id": str(task.id), "succeeded": True, "result": {"data": data}}
        path = "/api/v1/nodes/results"
        return _signed(app, node_id, key, "POST", path, json.dumps(body).encode())["accepted"]

    assert submit(PACKAGES) is True
    job = session.execute(select(Job).where(Job.key == str(task.id))).scalar_one()
    _run_ingest(session, monkeypatch, job)
    assert _collector(viewer, hostname, "list_packages")["state"] == health.FRESH
    assert submit({"not": "a list"}) is False
    assert _collector(viewer, hostname, "list_packages")["state"] == health.FRESH


def test_interleaved_enrolments_are_reported_against_their_own_token(app, session):
    admin = _signed_in(app, session, "admin", step_up=True)
    minted = [
        admin.post("/api/v1/nodes/enrol-token", json={"tier": "production"}).json()
        for _ in range(2)
    ]
    first, second = minted
    assert first["id"] != second["id"]

    def lookup(entry):
        response = admin.get(f"/api/v1/nodes/enrol-token/{entry['id']}")
        assert response.status_code == 200, response.text
        assert entry["token"] not in response.text
        assert set(response.json()) == {"id", "expires_at", "consumed_at", "consumed_by_node"}
        return response.json()

    second_node, _key, second_host = _enrol(app, session, token=second["token"])
    assert lookup(first)["consumed_by_node"] is None
    assert lookup(first)["consumed_at"] is None
    assert lookup(second)["consumed_by_node"] == {
        "id": str(second_node), "display_name": second_host,
    }

    first_node, _key, first_host = _enrol(app, session, token=first["token"])
    assert lookup(first)["consumed_by_node"] == {"id": str(first_node), "display_name": first_host}
    assert lookup(second)["consumed_by_node"]["id"] == str(second_node)


def _somebody_is_blocked(session) -> bool:
    blocked = session.execute(
        text(
            "SELECT count(*) FROM pg_stat_activity "
            "WHERE datname = current_database() AND cardinality(pg_blocking_pids(pid)) > 0"
        )
    ).scalar_one()
    session.rollback()
    return blocked > 0


def _wait_until_blocked(session) -> None:
    deadline = time.monotonic() + 20
    while not _somebody_is_blocked(session):
        assert time.monotonic() < deadline, "no transaction ever waited for another"
        time.sleep(0.05)


class _PausedEnrolments:
    """Holds every enrolment open after it has accepted its token and written its asset."""

    def __init__(self, monkeypatch):
        from athena.inventory import service

        self.arrived = threading.Semaphore(0)
        self.release = threading.Event()
        register = service.register_asset

        def paused(session, **kwargs):
            result = register(session, **kwargs)
            session.flush()
            self.arrived.release()
            assert self.release.wait(30)
            return result

        monkeypatch.setattr(service, "register_asset", paused)

    def wait_for_arrival_or_block(self, session) -> str:
        """Whether the next request got into the open section or is queued on a row lock."""
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            if self.arrived.acquire(timeout=0.05):
                return "arrived"
            if _somebody_is_blocked(session):
                return "blocked"
        raise AssertionError("the request neither reached the open section nor blocked")


def _mint(admin):
    response = admin.post("/api/v1/nodes/enrol-token", json={"tier": "production"})
    assert response.status_code == 201, response.text
    return response.json()


def _submit(app, token, hostname, machine_id=None):
    return _client(app).post(
        "/api/v1/nodes/enrol",
        json=_enrol_request(token, Ed25519PrivateKey.generate(), hostname, machine_id),
    )


def _nodes_named(session, hostnames):
    session.rollback()
    return session.execute(select(Node).where(Node.display_name.in_(hostnames))).scalars().all()


def test_two_concurrent_enrolments_with_one_token_create_one_node(app, session, monkeypatch):
    admin = _signed_in(app, session, "admin", step_up=True)
    minted = _mint(admin)
    hostnames = [f"race-{uuid.uuid4().hex[:10]}" for _ in range(2)]
    paused = _PausedEnrolments(monkeypatch)

    with ThreadPoolExecutor(2) as pool:
        try:
            winner = pool.submit(_submit, app, minted["token"], hostnames[0])
            assert paused.arrived.acquire(timeout=20)
            loser = pool.submit(_submit, app, minted["token"], hostnames[1])
            outcome = paused.wait_for_arrival_or_block(session)
        finally:
            paused.release.set()
        won, lost = winner.result(30), loser.result(30)

    assert (won.status_code, lost.status_code) == (201, 403), outcome
    assert lost.json()["detail"] == "Invalid or expired enrolment token"
    assert outcome == "blocked"
    nodes = _nodes_named(session, hostnames)
    assert [str(n.id) for n in nodes] == [won.json()["node_id"]]
    status = admin.get(f"/api/v1/nodes/enrol-token/{minted['id']}").json()
    assert status["consumed_by_node"] == {
        "id": won.json()["node_id"], "display_name": hostnames[0],
    }
    rejected = session.execute(
        select(func.count()).select_from(AuditEvent).where(
            AuditEvent.action == "NODE_ENROLMENT_REJECTED",
            AuditEvent.detail["hostname"].astext == hostnames[1],
        )
    ).scalar_one()
    assert rejected == 1


def test_a_burst_on_one_token_is_refused_without_exhausting_the_connection_pool(app, session):
    """More submissions than the pool has connections: each refusal needs a second one for
    its audit record, so it must not hold the token's lock while it waits."""
    from athena.db.base import get_engine

    pool_limit = get_engine().pool.size() + get_engine().pool._max_overflow
    minted = _mint(_signed_in(app, session, "admin", step_up=True))
    hostnames = [f"burst-{uuid.uuid4().hex[:10]}" for _ in range(pool_limit + 5)]
    with ThreadPoolExecutor(len(hostnames)) as pool:
        # Hold the token until the whole pool is queued behind it.
        session.execute(
            select(NodeEnrolmentToken.id)
            .where(NodeEnrolmentToken.id == uuid.UUID(minted["id"]))
            .with_for_update()
        )
        futures = [pool.submit(_submit, app, minted["token"], h) for h in hostnames]
        try:
            deadline = time.monotonic() + 20
            while get_engine().pool.checkedout() < pool_limit:
                assert time.monotonic() < deadline, "the pool never filled"
                time.sleep(0.02)
        finally:
            session.rollback()
        codes = sorted(f.result(60).status_code for f in futures)

    assert codes == [201] + [403] * (len(hostnames) - 1)
    assert len(_nodes_named(session, hostnames)) == 1


def test_re_enrolment_and_revocation_of_the_old_node_do_not_deadlock(app, session, monkeypatch):
    admin = _signed_in(app, session, "admin", step_up=True)
    machine_id = uuid.uuid4().hex
    old_id, _key, _hostname = _enrol(app, session, machine_id=machine_id)
    minted = _mint(admin)
    hostname = f"again-{uuid.uuid4().hex[:10]}"
    paused = _PausedEnrolments(monkeypatch)

    with ThreadPoolExecutor(2) as pool:
        try:
            enrolling = pool.submit(_submit, app, minted["token"], hostname, machine_id)
            assert paused.arrived.acquire(timeout=20)
            revoking = pool.submit(admin.delete, f"/api/v1/nodes/{old_id}")
            assert paused.wait_for_arrival_or_block(session) == "blocked"
        finally:
            paused.release.set()
        enrolled, revoked = enrolling.result(30), revoking.result(30)

    assert (enrolled.status_code, revoked.status_code) == (201, 200)
    assert not _hidden(session, old_id)
    assert [str(n.id) for n in _nodes_named(session, [hostname])] == [enrolled.json()["node_id"]]


def _asset_of(session, node_id):
    session.rollback()
    session.expire_all()
    return session.get(Asset, session.get(Node, node_id).asset_id)


def _hidden(session, node_id):
    return _asset_of(session, node_id).tombstoned_at is not None


def _in_inventory(client, session, node_id):
    listed = client.get("/api/v1/assets", params={"kind": "host", "limit": 500})
    assert listed.status_code == 200, listed.text
    return str(_asset_of(session, node_id).id) in listed.text


def _revocation(session, node_id):
    session.rollback()
    return session.execute(
        select(AuditEvent.detail).where(
            AuditEvent.action == "NODE_REVOKED", AuditEvent.subject == f"node:{node_id}"
        )
    ).scalar_one()


def test_a_shared_host_is_hidden_only_when_its_last_active_node_is_revoked(app, session):
    admin = _signed_in(app, session, "admin", step_up=True)
    machine_id = uuid.uuid4().hex
    first, _key, _host = _enrol(app, session, machine_id=machine_id)
    last, _key, _host = _enrol(app, session, machine_id=machine_id)
    assert _asset_of(session, first).id == _asset_of(session, last).id

    assert admin.delete(f"/api/v1/nodes/{first}").status_code == 200
    assert not _hidden(session, last)
    assert _in_inventory(admin, session, last)
    assert _revocation(session, first)["asset_tombstoned"] is False

    assert admin.delete(f"/api/v1/nodes/{last}").status_code == 200
    assert _hidden(session, last)
    assert not _in_inventory(admin, session, last)
    assert _revocation(session, last)["asset_tombstoned"] is True

    again, _key, _host = _enrol(app, session, machine_id=machine_id)
    assert _asset_of(session, again).id == _asset_of(session, last).id
    assert _in_inventory(admin, session, again)


class _PausedRevocations:
    """Holds every revocation open after it has decided about the asset, before it commits."""

    def __init__(self, monkeypatch):
        self.arrived = threading.Semaphore(0)
        self.release = threading.Event()
        decide = fleet.has_active_node

        def paused(session, asset_id):
            result = decide(session, asset_id)
            self.arrived.release()
            assert self.release.wait(30)
            return result

        monkeypatch.setattr(fleet, "has_active_node", paused)

    wait_for_arrival_or_block = _PausedEnrolments.wait_for_arrival_or_block


def test_two_concurrent_revocations_of_a_hosts_last_nodes_hide_it(app, session, monkeypatch):
    admins = [_signed_in(app, session, "admin", step_up=True) for _ in range(2)]
    machine_id = uuid.uuid4().hex
    nodes = [_enrol(app, session, machine_id=machine_id)[0] for _ in range(2)]
    paused = _PausedRevocations(monkeypatch)

    with ThreadPoolExecutor(2) as pool:
        try:
            first = pool.submit(admins[0].delete, f"/api/v1/nodes/{nodes[0]}")
            assert paused.arrived.acquire(timeout=20)
            second = pool.submit(admins[1].delete, f"/api/v1/nodes/{nodes[1]}")
            outcome = paused.wait_for_arrival_or_block(session)
        finally:
            paused.release.set()
        codes = [first.result(30).status_code, second.result(30).status_code]

    assert codes == [200, 200]
    assert _hidden(session, nodes[0]), outcome
    assert outcome == "blocked"


def test_an_enrolment_during_the_last_revocation_keeps_the_host(app, session, monkeypatch):
    admin = _signed_in(app, session, "admin", step_up=True)
    machine_id = uuid.uuid4().hex
    old_id, _key, _hostname = _enrol(app, session, machine_id=machine_id)
    minted = _mint(admin)
    paused = _PausedRevocations(monkeypatch)

    with ThreadPoolExecutor(2) as pool:
        try:
            revoking = pool.submit(admin.delete, f"/api/v1/nodes/{old_id}")
            assert paused.arrived.acquire(timeout=20)
            enrolling = pool.submit(
                _submit, app, minted["token"], f"again-{uuid.uuid4().hex[:10]}", machine_id
            )
            assert paused.wait_for_arrival_or_block(session) == "blocked"
        finally:
            paused.release.set()
        revoked, enrolled = revoking.result(30), enrolling.result(30)

    assert (revoked.status_code, enrolled.status_code) == (200, 201)
    assert _revocation(session, old_id)["asset_tombstoned"] is True
    assert not _hidden(session, uuid.UUID(enrolled.json()["node_id"]))


def test_enrol_token_status_is_for_admins_and_unknown_ids_are_404(app, session):
    path = f"/api/v1/nodes/enrol-token/{uuid.uuid4()}"
    assert _client(app).get(path).status_code == 401
    assert _signed_in(app, session, "operator").get(path).status_code == 403
    assert _signed_in(app, session, "admin").get(path).status_code == 404


def test_filters_and_an_unknown_status_is_refused(app, session):
    node_id, key, hostname = _enrol(app, session)
    _poll(app, node_id, key)
    client = _signed_in(app, session, "viewer")

    assert len(_listed(client, hostname, status="reporting")["nodes"]) == 1
    assert _listed(client, hostname, status="offline")["nodes"] == []
    assert len(_listed(client, hostname, platform="linux")["nodes"]) == 1
    assert _listed(client, hostname, platform="darwin")["nodes"] == []
    assert client.get("/api/v1/nodes", params={"status": "asleep"}).status_code == 422


def test_open_findings_on_the_node_and_its_asset_are_counted_and_closed_ones_are_not(
    app, session
):
    node_id, _key, hostname = _enrol(app, session)
    node = session.get(Node, node_id)
    for severity, state, owner in [
        ("critical", "confirmed", {"node_id": node_id}),
        ("high", "discovered", {"asset_id": node.asset_id}),
        ("high", "resolved", {"asset_id": node.asset_id}),
    ]:
        session.add(
            Finding(
                group_key=f"fleet-{uuid.uuid4().hex}",
                kind="misconfiguration",
                severity=severity,
                state=state,
                title="test",
                fingerprint=uuid.uuid4().hex,
                **owner,
            )
        )
    session.commit()

    (listed,) = _listed(_signed_in(app, session, "viewer"), hostname)["nodes"]
    assert listed["open_findings"] == {"critical": 1, "high": 1}


def _open_vulnerability(session, asset_id, severity):
    """As correlation files it: on the asset, naming no node."""
    unique = uuid.uuid4().hex[:12]
    vulnerability = Vulnerability(
        id=f"CVE-TEST-{unique}", severity=severity, content_hash="test"
    )
    component = Component(ecosystem="deb", name=f"pkg-{unique}", version="1.0")
    session.add_all([vulnerability, component])
    session.flush()
    session.add(
        Finding(
            group_key=vulnerability.id,
            vulnerability_id=vulnerability.id,
            asset_id=asset_id,
            component_id=component.id,
            match_method="exact",
            match_confidence=1.0,
            advisory_revision=1,
            risk_band=severity,
        )
    )
    session.commit()


def _open_node_finding(session, severity, **owner):
    session.add(
        Finding(
            group_key=f"fleet-{uuid.uuid4().hex}",
            kind="misconfiguration",
            severity=severity,
            title="test",
            fingerprint=uuid.uuid4().hex,
            **owner,
        )
    )
    session.commit()


def _re_enrolled(app, session, names):
    """One host enrolled once per name, oldest first. Names decide the listing order."""
    machine_id, prefix = uuid.uuid4().hex, f"shared-{uuid.uuid4().hex[:10]}"
    nodes = []
    for age, name in zip(range(len(names), 0, -1), names, strict=True):
        node_id, _key, _hostname = _enrol(app, session, machine_id=machine_id)
        node = session.get(Node, node_id)
        node.display_name = f"{prefix}-{name}"
        node.enrolled_at = datetime.now(UTC) - timedelta(days=age)
        nodes.append(node)
    session.commit()
    assert len({n.asset_id for n in nodes}) == 1
    return prefix, nodes


def _findings_by_node(app, session, prefix):
    listed = _listed(_signed_in(app, session, "viewer"), prefix)["nodes"]
    return [n["id"] for n in listed], {n["id"]: n["open_findings"] for n in listed}


@pytest.mark.parametrize("names", [("a", "b"), ("b", "a")], ids=["revoked-first", "active-first"])
def test_asset_findings_of_a_re_enrolled_host_count_for_its_active_node(app, session, names):
    prefix, (old, new) = _re_enrolled(app, session, names)
    old.revoked_at = datetime.now(UTC)
    _open_vulnerability(session, old.asset_id, "high")
    _open_node_finding(session, "critical", asset_id=old.asset_id, node_id=old.id)
    _open_node_finding(session, "low", node_id=new.id)

    order, counts = _findings_by_node(app, session, prefix)
    assert order == [str(n.id) for n in sorted((old, new), key=lambda n: n.display_name)]
    assert counts == {str(old.id): {"critical": 1}, str(new.id): {"high": 1, "low": 1}}
    # The same answer when only one of the two is asked about.
    assert fleet.open_findings(session, [old]) == {old.id: {"critical": 1}}
    assert fleet.open_findings(session, [new]) == {new.id: {"high": 1, "low": 1}}


def test_two_active_nodes_on_one_asset_each_show_its_findings(app, session):
    prefix, (first, second) = _re_enrolled(app, session, ("a", "b"))
    _open_vulnerability(session, first.asset_id, "high")
    _open_node_finding(session, "critical", asset_id=first.asset_id, node_id=first.id)

    _order, counts = _findings_by_node(app, session, prefix)
    assert counts == {str(first.id): {"high": 1, "critical": 1}, str(second.id): {"high": 1}}


@pytest.mark.parametrize("names", [("a", "b"), ("b", "a")])
def test_with_no_active_node_the_last_enrolled_one_keeps_the_asset_findings(app, session, names):
    prefix, (first, last) = _re_enrolled(app, session, names)
    first.revoked_at = last.revoked_at = datetime.now(UTC)
    _open_vulnerability(session, first.asset_id, "high")

    _order, counts = _findings_by_node(app, session, prefix)
    assert counts == {str(first.id): {}, str(last.id): {"high": 1}}


def test_task_history_is_readable_and_carries_no_result_payloads(app, session):
    node_id, _key, _hostname = _enrol(app, session)
    failed = _task(session, node_id, "list_auth_events", succeeded=False, error="denied")
    failed.result = {"secret": "should not be listed"}
    session.commit()

    client = _signed_in(app, session, "viewer")
    response = client.get(f"/api/v1/nodes/{node_id}/tasks")
    assert response.status_code == 200, response.text
    (task,) = response.json()["tasks"]
    assert task["state"] == "failed"
    assert task["error"] == "denied"
    assert "result" not in task
    assert client.get(f"/api/v1/nodes/{uuid.uuid4()}/tasks").status_code == 404
    assert client.get("/api/v1/nodes/not-a-uuid/tasks").status_code == 404


def test_collect_now_and_revoke_publish_and_revoke_sets_the_status(app, session):
    node_id, _key, hostname = _enrol(app, session)
    before = _events(session, node_id)

    operator = _signed_in(app, session, "operator")
    response = operator.post(f"/api/v1/nodes/{node_id}/collect")
    assert response.status_code == 202, response.text
    assert _events(session, node_id) == before + 1

    admin = _signed_in(app, session, "admin", step_up=True)
    assert admin.delete(f"/api/v1/nodes/{node_id}").status_code == 200
    session.expire_all()
    assert session.get(Node, node_id).status == health.REVOKED
    assert _events(session, node_id) == before + 2

    (listed,) = _listed(admin, hostname)["nodes"]
    assert listed["status"] == health.REVOKED
    assert listed["collection"] is None


def test_agent_version_drift_is_flagged_against_the_newest_enrolled_node(app, session):
    old_id, _k1, _h1 = _enrol(app, session)
    new_id, _k2, _h2 = _enrol(app, session)
    session.get(Node, new_id).agent_version = "999.0.0"
    session.commit()

    body = _signed_in(app, session, "viewer").get("/api/v1/nodes").json()
    by_id = {n["id"]: n for n in body["nodes"]}
    assert body["newest_agent_version"] == "999.0.0"
    assert by_id[str(old_id)]["agent_version_behind"] is True
    assert by_id[str(new_id)]["agent_version_behind"] is False
    assert json.dumps(body["agent_versions"])

    session.get(Node, new_id).revoked_at = datetime.now(UTC)
    session.commit()


def test_host_state_reports_the_same_status(app, session):
    node_id, key, _hostname = _enrol(app, session)
    _poll(app, node_id, key)
    body = _signed_in(app, session, "viewer").get(f"/api/v1/nodes/{node_id}/host-state").json()
    assert body["node"]["status"] == health.REPORTING
    assert body["node"]["offline"] is False
    assert session.get(Asset, session.get(Node, node_id).asset_id) is not None
