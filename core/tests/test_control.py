from __future__ import annotations

import uuid
from datetime import UTC, datetime

import pytest
from sqlalchemy import select, text

from athena.control import (
    Halted,
    cancel_investigation,
    halt_state,
    pause_investigation,
    resume_investigation,
    set_halt,
)
from athena.queue import claim, enqueue


@pytest.fixture
def unhalted(session):
    set_halt(session, halted=False, reason=None, actor="test")
    session.commit()
    yield
    session.rollback()
    set_halt(session, halted=False, reason=None, actor="test")
    session.commit()


def _make_finding(session):
    from athena.db.models import Asset, Component, Finding, Vulnerability

    cve = f"CVE-2099-{uuid.uuid4().int % 100000:05d}"
    asset = Asset(
        kind="host",
        identity_key=f"k:{uuid.uuid4()}",
        display_name=f"host-{cve}",
        tier="production",
        exposure="internet",
        last_inventoried_at=datetime.now(UTC),
    )
    component = Component(ecosystem="deb", name=f"lib-{uuid.uuid4().hex[:8]}", version="1.0.0")
    vulnerability = Vulnerability(
        id=cve,
        summary=f"summary for {cve}",
        kev=False,
        content_hash=f"h-{cve}",
        published_at=datetime.now(UTC),
    )
    session.add_all([asset, component, vulnerability])
    session.flush()
    now = datetime.now(UTC)
    finding = Finding(
        group_key=cve,
        vulnerability_id=cve,
        asset_id=asset.id,
        component_id=component.id,
        state="discovered",
        match_method="distro_advisory",
        match_confidence=0.95,
        fixed_version="1.0.1",
        fix_channel="standard",
        advisory_revision=1,
        first_seen=now,
        state_changed_at=now,
    )
    session.add(finding)
    session.flush()
    return finding, asset, component, vulnerability


@pytest.fixture
def finding(session, unhalted):
    from sqlalchemy import delete

    from athena.db.models import Asset, Component, Finding, Vulnerability

    made, asset, component, vulnerability = _make_finding(session)
    session.commit()
    yield made
    session.rollback()
    cancel_investigation(session, made.id)
    session.execute(delete(Finding).where(Finding.id == made.id))
    session.execute(delete(Asset).where(Asset.id == asset.id))
    session.execute(delete(Component).where(Component.id == component.id))
    session.execute(delete(Vulnerability).where(Vulnerability.id == vulnerability.id))
    session.commit()


def _investigation(session, finding_id):
    job = enqueue(
        session,
        kind="investigate.finding",
        key=str(finding_id),
        payload={"finding_id": str(finding_id)},
        priority=0,
    )
    assert job is not None
    return job.id


def _pending(session, job_id) -> bool:
    from athena.db.models import Job

    session.expire_all()
    job = session.get(Job, job_id)
    return job is not None and job.finished_at is None and job.lease_until is None


def test_halt_withholds_investigations_but_other_kinds_still_run(session, finding):
    investigation = _investigation(session, finding.id)
    echo = enqueue(session, kind="system.echo", key=f"halt-{uuid.uuid4()}", priority=0)
    session.commit()

    set_halt(session, halted=True, reason="incident drill", actor="user:test")
    session.commit()

    assert claim(session, kinds=["investigate.finding"]) is None
    assert _pending(session, investigation)
    other = claim(session, kinds=["system.echo"])
    assert other is not None and other.id == echo.id
    session.commit()

    set_halt(session, halted=False, reason=None, actor="user:test")
    session.commit()
    resumed = claim(session, kinds=["investigate.finding"])
    assert resumed is not None and resumed.id == investigation
    session.rollback()
    cancel_investigation(session, finding.id)
    session.commit()


def test_halt_state_records_who_and_why(session, unhalted):
    state = set_halt(session, halted=True, reason="model misbehaving", actor="user:alice")
    assert state.halted is True
    assert state.reason == "model misbehaving"
    assert state.set_by == "user:alice"
    assert state.set_at is not None
    session.commit()
    assert halt_state(session).halted is True


def test_the_gateway_refuses_while_halted_and_logs_the_refusal(session, unhalted, monkeypatch):
    import httpx

    from athena.db.models import EgressLog
    from athena.llm import gateway

    def never(*_args, **_kwargs):
        raise AssertionError("a halted gateway must not reach the model")

    monkeypatch.setattr(httpx.Client, "post", never)
    set_halt(session, halted=True, reason="kill switch test", actor="user:test")
    session.commit()

    marker = f"halt-probe-{uuid.uuid4()}"
    with pytest.raises(Halted):
        gateway.complete(prompt=marker, purpose="investigation")

    digest = gateway._digest(marker)
    session.expire_all()
    rows = (
        session.execute(select(EgressLog).where(EgressLog.payload_hash == digest)).scalars().all()
    )
    assert len(rows) == 1
    assert rows[0].blocked is True
    assert "halted" in rows[0].reason


def test_a_paused_investigation_is_not_claimed_until_unpaused(session, finding):
    investigation = _investigation(session, finding.id)
    assert pause_investigation(session, finding.id, actor="user:test") is True
    assert pause_investigation(session, finding.id, actor="user:test") is False
    session.commit()

    assert claim(session, kinds=["investigate.finding"]) is None
    assert _pending(session, investigation)

    assert resume_investigation(session, finding.id) is True
    session.commit()
    resumed = claim(session, kinds=["investigate.finding"])
    assert resumed is not None and resumed.id == investigation
    session.rollback()
    cancel_investigation(session, finding.id)
    session.commit()


def test_cancel_removes_only_the_pending_investigation(session, finding):
    from athena.db.models import Job

    investigation = _investigation(session, finding.id)
    session.commit()

    removed = cancel_investigation(session, finding.id)
    session.commit()

    assert removed == [investigation]
    assert session.get(Job, investigation) is None
    assert cancel_investigation(session, finding.id) == []


def test_migration_0022_round_trips(engine):
    from alembic import command
    from alembic.config import Config

    from tests.conftest import INTEGRATION_DSN

    cfg = Config("alembic.ini")
    cfg.set_main_option("sqlalchemy.url", INTEGRATION_DSN)

    def tables() -> set[str]:
        with engine.connect() as conn:
            return set(
                conn.execute(
                    text(
                        "SELECT table_name FROM information_schema.tables"
                        " WHERE table_name IN ('control_state', 'investigation_hold')"
                    )
                ).scalars()
            )

    command.downgrade(cfg, "0021")
    assert tables() == set()
    command.upgrade(cfg, "head")
    assert tables() == {"control_state", "investigation_hold"}
    with engine.connect() as conn:
        assert conn.execute(text("SELECT halted FROM control_state")).scalars().all() == [False]


@pytest.fixture
def operator(session):
    import secrets
    from datetime import timedelta

    from sqlalchemy import delete

    from athena.api.auth import hash_token
    from athena.db.models import Session_, User

    user = User(
        email=f"operator-{uuid.uuid4().hex[:8]}@example.test",
        password_hash=secrets.token_hex(16),
        role="operator",
    )
    session.add(user)
    session.flush()
    token = secrets.token_urlsafe(32)
    session.add(
        Session_(
            user_id=user.id,
            token_hash=hash_token(token),
            expires_at=datetime.now(UTC) + timedelta(hours=1),
            step_up_at=datetime.now(UTC),
        )
    )
    session.commit()
    yield user.id, token
    session.rollback()
    session.execute(delete(User).where(User.id == user.id))
    session.commit()


def _operator_client(token: str):
    from fastapi.testclient import TestClient

    from athena.api.app import create_app
    from athena.api.auth import SESSION_COOKIE

    return TestClient(create_app(), cookies={SESSION_COOKIE: token})


def _actions(session, subject: str) -> list[str]:
    from athena.db.models import AuditEvent

    session.expire_all()
    return list(
        session.execute(
            select(AuditEvent.action).where(AuditEvent.subject == subject).order_by(AuditEvent.seq)
        ).scalars()
    )


def test_an_operator_pauses_and_cancels_through_the_api(session, finding, operator):
    from athena.control import is_investigation_paused
    from athena.db.models import Job

    _, token = operator
    client = _operator_client(token)
    base = f"/api/v1/findings/{finding.id}/investigation"

    assert client.post(f"{base}/pause").json()["paused"] is True
    assert is_investigation_paused(session, finding.id)
    assert client.post(f"{base}/unpause").json()["paused"] is False
    assert not is_investigation_paused(session, finding.id)

    investigation = _investigation(session, finding.id)
    session.commit()
    cancelled = client.post(f"{base}/cancel")
    assert cancelled.status_code == 200, cancelled.text
    assert cancelled.json()["removed_jobs"] == 1
    session.expire_all()
    assert session.get(Job, investigation) is None
    assert is_investigation_paused(session, finding.id)

    assert _actions(session, f"finding:{finding.id}") == [
        "INVESTIGATION_PAUSED",
        "INVESTIGATION_UNPAUSED",
        "INVESTIGATION_CANCELLED",
    ]


def test_the_finding_detail_says_whether_its_investigation_is_held(session, finding, operator):
    _, token = operator
    client = _operator_client(token)
    detail = f"/api/v1/findings/{finding.id}"
    base = f"{detail}/investigation"

    assert client.get(detail).json()["investigation_held"] is False
    assert client.post(f"{base}/pause").status_code == 200
    assert client.get(detail).json()["investigation_held"] is True
    assert client.post(f"{base}/unpause").status_code == 200
    assert client.get(detail).json()["investigation_held"] is False


def test_an_operator_cannot_halt(operator):
    _, token = operator
    response = _operator_client(token).post("/api/v1/control/halt", json={"reason": "not mine"})
    assert response.status_code == 403


def _open_jobs(session, finding_id):
    rows = session.execute(
        text("SELECT kind FROM job WHERE payload->>'finding_id' = :fid AND finished_at IS NULL"),
        {"fid": str(finding_id)},
    ).all()
    return sorted(row.kind for row in rows)


def _drop_jobs(session, finding_id):
    session.rollback()
    session.execute(
        text("DELETE FROM job WHERE payload->>'finding_id' = :fid"),
        {"fid": str(finding_id)},
    )
    session.commit()


@pytest.fixture
def sweep_ready(session, finding, monkeypatch):
    from types import SimpleNamespace

    import athena.investigation.priority as priority
    import athena.llm.budget as budget

    monkeypatch.setattr(
        budget,
        "current",
        lambda _session: SimpleNamespace(exhausted=False, remaining=1000, as_dict=dict),
    )
    monkeypatch.setattr(priority, "decide", lambda *_a, **_k: SimpleNamespace(investigate=True))
    session.execute(
        text(
            "UPDATE vulnerability SET malicious = true, kev = true, cvss_score = 10"
            " WHERE id = :v"
        ),
        {"v": finding.vulnerability_id},
    )
    session.commit()
    yield finding
    _drop_jobs(session, finding.id)


def _sweep(session):
    from athena.workers.scheduler import _sweep_triage

    _sweep_triage(session, {}, 10**12)
    session.commit()


def _set_disposition(session, finding, disposition):
    finding.triage_disposition = disposition
    session.commit()


def test_sweep_skips_a_held_finding_until_it_is_resumed(session, sweep_ready):
    finding = sweep_ready
    _set_disposition(session, finding, "investigate")
    pause_investigation(session, finding.id, actor="test")
    session.commit()

    _sweep(session)
    assert _open_jobs(session, finding.id) == []

    resume_investigation(session, finding.id)
    session.commit()
    _sweep(session)
    assert _open_jobs(session, finding.id) == ["investigate.finding"]


def test_sweep_queues_nothing_without_a_model(session, sweep_ready, monkeypatch):
    from athena.config import get_settings

    finding = sweep_ready
    _set_disposition(session, finding, "investigate")
    monkeypatch.setattr(get_settings(), "llm_model", " ")
    _sweep(session)
    assert _open_jobs(session, finding.id) == []

    monkeypatch.setattr(get_settings(), "llm_model", "some-model")
    _sweep(session)
    assert _open_jobs(session, finding.id) == ["investigate.finding"]


def test_sweep_queues_no_investigation_while_halted(session, sweep_ready):
    finding = sweep_ready
    _set_disposition(session, finding, "investigate")
    set_halt(session, halted=True, reason="drill", actor="test")
    session.commit()

    _sweep(session)
    assert _open_jobs(session, finding.id) == []

    set_halt(session, halted=False, reason=None, actor="test")
    session.commit()
    _sweep(session)
    assert _open_jobs(session, finding.id) == ["investigate.finding"]


def test_sweep_queues_no_triage_for_a_held_finding_or_while_halted(session, sweep_ready):
    finding = sweep_ready
    pause_investigation(session, finding.id, actor="test")
    session.commit()
    _sweep(session)
    assert _open_jobs(session, finding.id) == []

    resume_investigation(session, finding.id)
    set_halt(session, halted=True, reason="drill", actor="test")
    session.commit()
    _sweep(session)
    assert _open_jobs(session, finding.id) == []

    set_halt(session, halted=False, reason=None, actor="test")
    session.commit()
    _sweep(session)
    assert _open_jobs(session, finding.id) == ["triage.finding"]


def _triage_job(session, finding_id):
    job = enqueue(
        session,
        kind="triage.finding",
        key=str(finding_id),
        payload={"finding_id": str(finding_id)},
        priority=0,
    )
    assert job is not None
    return job.id


def test_a_queued_triage_is_not_claimed_while_halted_or_held_and_runs_after(session, finding):
    triage_job = _triage_job(session, finding.id)
    set_halt(session, halted=True, reason="drill", actor="test")
    session.commit()
    assert claim(session, kinds=["triage.finding"]) is None
    assert _pending(session, triage_job)

    set_halt(session, halted=False, reason=None, actor="test")
    pause_investigation(session, finding.id, actor="test")
    session.commit()
    assert claim(session, kinds=["triage.finding"]) is None

    resume_investigation(session, finding.id)
    session.commit()
    resumed = claim(session, kinds=["triage.finding"])
    assert resumed is not None and resumed.id == triage_job
    session.rollback()


def test_cancel_removes_a_pending_triage_too(session, finding):
    from athena.db.models import Job

    triage_job = _triage_job(session, finding.id)
    session.commit()
    assert cancel_investigation(session, finding.id) == [triage_job]
    session.commit()
    assert session.get(Job, triage_job) is None


def test_cancel_closes_a_follow_up_job_a_worker_already_claimed(session, finding):
    from athena.db.models import Job

    triage_job = _triage_job(session, finding.id)
    session.commit()
    claimed = claim(session, kinds=["triage.finding"])
    assert claimed is not None and claimed.id == triage_job
    session.commit()

    assert cancel_investigation(session, finding.id) == [triage_job]
    pause_investigation(session, finding.id, actor="test")
    session.commit()

    session.expire_all()
    job = session.get(Job, triage_job)
    assert job.finished_at is not None and job.succeeded is False
    assert job.lease_until is None

    resume_investigation(session, finding.id)
    session.commit()
    assert claim(session, kinds=["triage.finding"]) is None


def test_finish_with_a_stale_job_keeps_a_cancellation_committed_after_the_read(session, finding):
    from athena.db.base import session_scope
    from athena.db.models import Job
    from athena.queue import finish

    triage_job = _triage_job(session, finding.id)
    session.commit()
    claimed = claim(session, kinds=["triage.finding"])
    assert claimed is not None and claimed.id == triage_job
    session.commit()

    stale = session.get(Job, triage_job)
    assert stale.finished_at is None

    with session_scope() as other:
        assert cancel_investigation(other, finding.id) == [triage_job]

    assert stale.finished_at is None
    finish(session, stale, succeeded=True, result={"ok": True})
    session.commit()

    session.expire_all()
    job = session.get(Job, triage_job)
    assert job.succeeded is False
    assert job.result is None
    assert job.finished_at is not None


def test_finish_with_a_stale_job_whose_row_was_deleted_does_nothing(session, finding):
    from athena.db.base import session_scope
    from athena.db.models import Job
    from athena.queue import finish

    triage_job = _triage_job(session, finding.id)
    session.commit()
    stale = session.get(Job, triage_job)

    with session_scope() as other:
        assert cancel_investigation(other, finding.id) == [triage_job]

    finish(session, stale, succeeded=True)
    session.commit()
    session.expire_all()
    assert session.get(Job, triage_job) is None


def test_triage_in_flight_during_cancel_and_resume_records_nothing_and_keeps_the_cancelled_job(
    session, sweep_ready, monkeypatch
):
    from types import SimpleNamespace

    import athena.investigation.triage as triage_module
    from athena.db.base import session_scope
    from athena.db.models import Finding, Job
    from athena.workers import worker

    finding = sweep_ready
    triage_job = _triage_job(session, finding.id)
    session.commit()
    claimed = claim(session, kinds=["triage.finding"])
    assert claimed is not None and claimed.id == triage_job
    session.commit()

    def cancel_then_resume(_facts):
        with session_scope() as other:
            cancel_investigation(other, finding.id)
            pause_investigation(other, finding.id, actor="test")
        with session_scope() as other:
            resume_investigation(other, finding.id)
        return SimpleNamespace(
            disposition="investigate", reason="r", confidence=0.9, forced=False, tokens=0
        )

    monkeypatch.setattr(triage_module, "triage", cancel_then_resume)
    monkeypatch.setattr(worker, "claim", lambda _session: session.get(Job, triage_job))
    worker._run_one()

    session.expire_all()
    job = session.get(Job, triage_job)
    assert job.succeeded is False and job.last_error == "cancelled"
    assert session.get(Finding, finding.id).triage_disposition is None
    assert (
        session.execute(
            text("SELECT count(*) FROM job WHERE kind = 'investigate.finding'")
        ).scalar()
        == 0
    )


def test_triage_whose_lease_expired_before_cancel_records_nothing_and_enqueues_nothing(
    session, sweep_ready, monkeypatch
):
    from types import SimpleNamespace

    import athena.investigation.triage as triage_module
    from athena.db.base import session_scope
    from athena.db.models import Finding, Job
    from athena.workers import worker

    finding = sweep_ready
    triage_job = _triage_job(session, finding.id)
    session.commit()
    claimed = claim(session, kinds=["triage.finding"])
    assert claimed is not None and claimed.id == triage_job
    session.commit()

    def expire_lease_then_cancel_then_resume(_facts):
        with session_scope() as other:
            other.execute(
                text("UPDATE job SET lease_until = now() - interval '1 hour' WHERE id = :id"),
                {"id": triage_job},
            )
        with session_scope() as other:
            cancel_investigation(other, finding.id)
            pause_investigation(other, finding.id, actor="test")
        with session_scope() as other:
            resume_investigation(other, finding.id)
        return SimpleNamespace(
            disposition="investigate", reason="r", confidence=0.9, forced=False, tokens=0
        )

    monkeypatch.setattr(triage_module, "triage", expire_lease_then_cancel_then_resume)
    monkeypatch.setattr(worker, "claim", lambda _session: session.get(Job, triage_job))
    worker._run_one()

    session.expire_all()
    assert session.get(Finding, finding.id).triage_disposition is None
    assert (
        session.execute(
            text("SELECT count(*) FROM job WHERE kind = 'investigate.finding'")
        ).scalar()
        == 0
    )


def test_cancel_removes_a_triage_job_that_is_still_uncommitted_when_cancel_starts(
    session, finding
):
    import threading
    import time

    from athena.control import lock_controls
    from athena.db.base import session_scope
    from athena.db.models import Job

    result: dict = {}

    def cancel() -> None:
        with session_scope() as other:
            result["removed"] = cancel_investigation(other, finding.id)

    with session_scope() as triaging:
        lock_controls(triaging, exclusive=False)
        triage_job = _triage_job(triaging, finding.id)
        worker = threading.Thread(target=cancel)
        worker.start()
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            waiting = session.execute(
                text("SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted")
            ).scalar()
            session.rollback()
            if waiting:
                break
            time.sleep(0.02)
        assert waiting
        assert "removed" not in result
    worker.join(timeout=10)
    assert result["removed"] == [triage_job]
    session.expire_all()
    assert session.get(Job, triage_job) is None


def test_triage_halted_after_claim_writes_no_verdict_and_keeps_the_job(
    session, sweep_ready, monkeypatch
):
    from athena.db.models import Finding, Job
    from athena.workers import worker

    finding = sweep_ready
    triage_job = _triage_job(session, finding.id)
    session.commit()
    claimed = claim(session, kinds=["triage.finding"])
    assert claimed is not None and claimed.id == triage_job
    attempts = claimed.attempts
    session.commit()

    set_halt(session, halted=True, reason="drill", actor="test")
    session.commit()
    monkeypatch.setattr(worker, "claim", lambda _session: session.get(Job, triage_job))
    worker._run_one()

    session.expire_all()
    job = session.get(Job, triage_job)
    assert job.finished_at is None and job.lease_until is None
    assert job.attempts == attempts - 1
    assert session.get(Finding, finding.id).triage_disposition is None


@pytest.mark.parametrize("control", ["halt", "pause"])
def test_a_control_committed_while_triage_computes_blocks_the_verdict(
    session, sweep_ready, monkeypatch, control
):
    from types import SimpleNamespace

    import athena.investigation.triage as triage_module
    from athena.control import Halted
    from athena.db.base import session_scope
    from athena.db.models import Finding

    finding = sweep_ready

    def in_flight(_facts):
        with session_scope() as other:
            if control == "halt":
                set_halt(other, halted=True, reason="drill", actor="test")
            else:
                pause_investigation(other, finding.id, actor="test")
        return SimpleNamespace(
            disposition="investigate", reason="stub", confidence=0.9, forced=False, tokens=0
        )

    monkeypatch.setattr(triage_module, "triage", in_flight)
    with pytest.raises(Halted):
        _run_triage(finding.id)

    session.expire_all()
    assert session.get(Finding, finding.id).triage_disposition is None
    assert _open_jobs(session, finding.id) == []


def _try_lock(function: str) -> bool:
    from athena.control import CONTROL_LOCK_KEY
    from athena.db.base import session_scope

    with session_scope() as other:
        return bool(
            other.execute(
                text(f"SELECT {function}(:key)"), {"key": CONTROL_LOCK_KEY}
            ).scalar()
        )


@pytest.mark.parametrize("control", ["halt", "pause"])
def test_a_control_change_holds_the_lock_until_it_commits(session, sweep_ready, control):
    from athena.db.base import session_scope

    with session_scope() as mutating:
        if control == "halt":
            set_halt(mutating, halted=True, reason="drill", actor="test")
        else:
            pause_investigation(mutating, sweep_ready.id, actor="test")
        assert _try_lock("pg_try_advisory_xact_lock_shared") is False
    assert _try_lock("pg_try_advisory_xact_lock_shared") is True
    session.rollback()
    set_halt(session, halted=False, reason=None, actor="test")
    resume_investigation(session, sweep_ready.id)
    session.commit()


def test_triage_blocks_control_changes_between_its_final_check_and_its_commit(
    session, sweep_ready, triaged_to_investigate, monkeypatch
):
    import athena.workers.investigate as investigate

    seen = {}
    real_record = investigate.record

    def probing_record(*args, **kwargs):
        seen["exclusive"] = _try_lock("pg_try_advisory_xact_lock")
        return real_record(*args, **kwargs)

    monkeypatch.setattr(investigate, "record", probing_record)
    assert _run_triage(triaged_to_investigate.id)["status"] == "triaged"
    assert seen == {"exclusive": False}
    assert _try_lock("pg_try_advisory_xact_lock") is True


@pytest.fixture
def triaged_to_investigate(session, finding, monkeypatch):
    from types import SimpleNamespace

    import athena.investigation.triage as triage_module

    monkeypatch.setattr(
        triage_module,
        "triage",
        lambda _facts: SimpleNamespace(
            disposition="investigate", reason="stub", confidence=0.9, forced=False, tokens=0
        ),
    )
    yield finding
    _drop_jobs(session, finding.id)


def _run_triage(finding_id):
    from athena.workers.investigate import triage_finding

    return triage_finding({"finding_id": str(finding_id)})


def test_triage_waits_for_a_held_finding_and_runs_after_resume(
    session, sweep_ready, triaged_to_investigate
):
    from athena.control import Halted
    from athena.db.models import Finding

    finding = triaged_to_investigate
    pause_investigation(session, finding.id, actor="test")
    session.commit()

    with pytest.raises(Halted):
        _run_triage(finding.id)
    session.expire_all()
    assert session.get(Finding, finding.id).triage_disposition is None
    assert _open_jobs(session, finding.id) == []

    resume_investigation(session, finding.id)
    session.commit()
    assert _run_triage(finding.id)["disposition"] == "investigate"
    assert _open_jobs(session, finding.id) == ["investigate.finding"]


def test_triage_waits_while_halted_and_writes_no_verdict(session, triaged_to_investigate):
    from athena.control import Halted
    from athena.db.models import Finding

    finding = triaged_to_investigate
    set_halt(session, halted=True, reason="drill", actor="test")
    session.commit()

    with pytest.raises(Halted):
        _run_triage(finding.id)
    session.expire_all()
    assert session.get(Finding, finding.id).triage_disposition is None
    assert _open_jobs(session, finding.id) == []


def test_triage_gateway_halt_is_not_turned_into_a_fallback_verdict(session, monkeypatch):
    from athena.control import Halted
    from athena.investigation import triage as triage_module

    def halted(**_kwargs):
        raise Halted("halted")

    monkeypatch.setattr(triage_module, "complete_json", halted)
    monkeypatch.setattr(triage_module, "_hard_gates", lambda _facts: None)
    with pytest.raises(Halted):
        triage_module.triage({"advisory": {}, "asset": {}})


def test_triage_that_lost_its_claim_records_nothing(session, sweep_ready, monkeypatch):
    from types import SimpleNamespace

    import athena.investigation.triage as triage_module
    from athena.db.base import session_scope
    from athena.db.models import Finding, Job
    from athena.workers import worker

    finding = sweep_ready
    triage_job = _triage_job(session, finding.id)
    session.commit()

    def reclaimed_meanwhile(_facts):
        with session_scope() as other:
            other.execute(
                text("UPDATE job SET lease_until = now() - interval '1 hour' WHERE id = :id"),
                {"id": triage_job},
            )
        with session_scope() as other:
            assert claim(other, kinds=["triage.finding"]).id == triage_job
        return SimpleNamespace(
            disposition="investigate", reason="r", confidence=0.9, forced=False, tokens=0
        )

    monkeypatch.setattr(triage_module, "triage", reclaimed_meanwhile)
    monkeypatch.setattr(worker, "claim", lambda other: claim(other, kinds=["triage.finding"]))
    worker._run_one()

    session.expire_all()
    job = session.get(Job, triage_job)
    assert job.finished_at is None and job.lease_until is not None
    assert session.get(Finding, finding.id).triage_disposition is None
    assert (
        session.execute(
            text("SELECT count(*) FROM job WHERE kind = 'investigate.finding'")
        ).scalar()
        == 0
    )
