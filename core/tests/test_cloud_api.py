from __future__ import annotations

import base64
import json
import os
import pathlib
import uuid

import pytest
from sqlalchemy import delete, select

from athena.api import auth as A
from athena.api.deps import STEP_UP_REQUIRED
from athena.config import get_settings
from athena.db.models import (
    Asset,
    AuditEvent,
    CloudAccount,
    Finding,
    Job,
    ScanRun,
    User,
)
from athena.inventory.identity import AssetKind
from athena.scanners import prowler
from athena.scanners.prowler import ProwlerRun
from athena.scanners.sandbox import SandboxError, SandboxResult
from athena.workers import cloud as cloud_worker

PASSWORD = "correct-horse-battery"  # noqa: S105
SECRET_VALUE = "very-secret-value-0123456789"  # noqa: S105
FIXTURES = pathlib.Path(__file__).parent / "fixtures" / "prowler"
BASE = "/api/v1/cloud/accounts"

pytestmark = pytest.mark.usefixtures("engine")


@pytest.fixture(autouse=True)
def master_key(monkeypatch):
    key = base64.b64encode(os.urandom(32)).decode()
    monkeypatch.setattr(get_settings(), "master_key", key, raising=False)


@pytest.fixture
def app(engine):
    from athena.api.app import create_app

    return create_app()


@pytest.fixture
def cleanup(engine):
    from sqlalchemy.orm import Session

    yield
    with Session(engine) as s:
        accounts = s.execute(select(CloudAccount)).scalars().all()
        ids = [str(a.id) for a in accounts]
        refs = [a.account_ref for a in accounts]
        s.execute(delete(Finding).where(Finding.detail["cloud_account_id"].astext.in_(ids)))
        s.execute(
            delete(Asset).where(
                Asset.kind == AssetKind.CLOUD_RESOURCE,
                Asset.attributes["account_ref"].astext.in_(refs),
            )
        )
        s.execute(delete(Job).where(Job.kind == cloud_worker.SCAN_CLOUD))
        s.execute(delete(CloudAccount))
        s.execute(delete(ScanRun).where(ScanRun.kind == cloud_worker.SCAN_KIND))
        s.commit()


def _signed_in(app, session, role, *, step_up=True):
    from fastapi.testclient import TestClient

    user = User(
        email=f"{role}-{uuid.uuid4().hex[:12]}@example.com",
        password_hash=A.hash_password(PASSWORD),
        role=role,
    )
    session.add(user)
    session.commit()
    client = TestClient(app, base_url="https://testserver")
    body = {"email": user.email, "password": PASSWORD}
    assert client.post("/api/v1/auth/login", json=body).status_code == 200
    if step_up:
        assert client.post("/api/v1/auth/step-up", json=body).status_code == 200
    return client


def _body(ref=None, **overrides):
    body = {
        "provider": "aws",
        "account_ref": ref or f"{uuid.uuid4().int % 10**12:012d}",
        "display_name": "Production",
        "regions": ["us-east-1", "eu-west-1"],
        "credential_profile": "prod",
    }
    body.update(overrides)
    return body


def _audited(session, subject):
    session.expire_all()
    return (
        session.execute(
            select(AuditEvent.action).where(AuditEvent.subject == subject).order_by(AuditEvent.seq)
        )
        .scalars()
        .all()
    )


def test_an_admin_manages_a_cloud_account_by_profile_name_only(app, session, cleanup):
    client = _signed_in(app, session, "admin")
    created = client.post(BASE, json=_body())
    assert created.status_code == 201, created.text
    account_id = created.json()["id"]
    assert created.json()["regions"] == ["eu-west-1", "us-east-1"]
    assert created.json()["credential_profile"] == "prod"
    assert created.json()["credential_holder"] == "sandbox-runner"
    assert created.json()["credential_file"] == "cloud_aws_prod"

    patched = client.patch(
        f"{BASE}/{account_id}", json={"enabled": False, "regions": ["us-east-1"]}
    )
    assert patched.status_code == 200
    assert patched.json()["enabled"] is False and patched.json()["regions"] == ["us-east-1"]
    moved = client.put(
        f"{BASE}/{account_id}/credential-profile", json={"credential_profile": "audit"}
    )
    assert moved.status_code == 200 and moved.json()["credential_profile"] == "audit"
    assert (
        client.put(
            f"{BASE}/{account_id}/credential-profile", json={"credential_profile": "../x"}
        ).status_code
        == 422
    )

    deleted = client.delete(f"{BASE}/{account_id}")
    assert deleted.status_code == 200
    assert client.get(f"{BASE}/{account_id}").status_code == 404
    assert _audited(session, f"cloud_account:{account_id}") == [
        "CLOUD_ACCOUNT_CREATED",
        "CLOUD_ACCOUNT_UPDATED",
        "CLOUD_CREDENTIAL_PROFILE_CHANGED",
        "CLOUD_ACCOUNT_DELETED",
    ]


def test_a_credential_value_is_never_accepted(app, session, cleanup):
    client = _signed_in(app, session, "admin")
    body = _body(credential={"access_key_id": "AKIAABCDEFGHIJKLMNOP", "secret_access_key": "x"})
    refused = client.post(BASE, json=body)
    assert refused.status_code == 422
    assert SECRET_VALUE not in refused.text


@pytest.mark.parametrize(
    "overrides",
    [
        {"account_ref": "12345"},
        {"regions": []},
        {"regions": ["mars-north-1"]},
        {"credential_profile": "Prod"},
        {"credential_profile": "a/b"},
        {"credential_profile": "p" * 40},
        {"provider": "azure", "regions": ["us-east-1"]},
    ],
)
def test_invalid_accounts_are_refused_without_echoing_secrets(app, session, cleanup, overrides):
    client = _signed_in(app, session, "admin")
    refused = client.post(BASE, json=_body(**overrides))
    assert refused.status_code == 422
    assert SECRET_VALUE not in refused.text


def test_an_account_is_registered_once(app, session, cleanup):
    client = _signed_in(app, session, "admin")
    assert client.post(BASE, json=_body("123456789012")).status_code == 201
    assert client.post(BASE, json=_body("123456789012")).status_code == 409


@pytest.mark.parametrize("role", ["viewer", "operator", "approver", "auditor"])
def test_only_admins_change_cloud_accounts(app, session, cleanup, role):
    client = _signed_in(app, session, role)
    some = uuid.uuid4()
    assert client.get(BASE).status_code == 200
    assert client.post(BASE, json=_body()).status_code == 403
    assert client.patch(f"{BASE}/{some}", json={"enabled": False}).status_code == 403
    assert (
        client.put(
            f"{BASE}/{some}/credential-profile", json={"credential_profile": "x"}
        ).status_code
        == 403
    )
    assert client.delete(f"{BASE}/{some}").status_code == 403


def test_credential_changes_need_a_fresh_step_up(app, session, cleanup):
    admin = _signed_in(app, session, "admin")
    account_id = admin.post(BASE, json=_body()).json()["id"]
    client = _signed_in(app, session, "admin", step_up=False)
    for method, path, body in (
        ("post", BASE, _body()),
        ("put", f"{BASE}/{account_id}/credential-profile", {"credential_profile": "x"}),
        ("delete", f"{BASE}/{account_id}", None),
    ):
        kwargs = {"json": body} if body is not None else {}
        response = getattr(client, method)(path, **kwargs)
        assert response.status_code == 403, path
        assert response.json()["detail"] == STEP_UP_REQUIRED
    assert client.patch(f"{BASE}/{account_id}", json={"display_name": "Renamed"}).status_code == 200


def test_operators_queue_a_scan_and_disabled_accounts_are_not_scanned(app, session, cleanup):
    admin = _signed_in(app, session, "admin")
    account_id = admin.post(BASE, json=_body()).json()["id"]
    operator = _signed_in(app, session, "operator")
    viewer = _signed_in(app, session, "viewer")
    assert viewer.post(f"{BASE}/{account_id}/scan").status_code == 403

    queued = operator.post(f"{BASE}/{account_id}/scan")
    assert queued.status_code == 202
    session.expire_all()
    job = session.get(Job, queued.json()["job_id"])
    assert job.kind == "scan.cloud"
    assert job.payload == {"cloud_account_id": account_id}

    admin.patch(f"{BASE}/{account_id}", json={"enabled": False})
    assert operator.post(f"{BASE}/{account_id}/scan").status_code == 409
    assert operator.post(f"{BASE}/{uuid.uuid4()}/scan").status_code == 404


def test_post_jobs_still_refuses_the_cloud_scan(app, session, cleanup):
    operator = _signed_in(app, session, "operator")
    refused = operator.post("/api/v1/jobs", json={"kind": "scan.cloud", "payload": {}})
    assert refused.status_code == 403


def _committed_account(app, session, ref="123456789012", **overrides):
    admin = _signed_in(app, session, "admin")
    body = _body(ref, **{"regions": ["us-east-1"], **overrides})
    return admin.post(BASE, json=body).json()["id"]


def _fake_scan(monkeypatch, *, records, complete, problem=None, timed_out=False):
    seen = {}

    def scan(*, provider, account_ref, regions, profile):
        seen.update(provider=provider, account_ref=account_ref, regions=regions, profile=profile)
        return ProwlerRun(
            result=SandboxResult(exit_code=0, stdout="", stderr="", timed_out=timed_out),
            records=records,
            version="5.53.0" if records is not None else None,
            complete=complete,
            problem=problem,
        )

    monkeypatch.setattr(prowler, "scan", scan)
    return seen


def test_the_worker_scans_with_the_profile_name_and_records_the_run(
    app, session, cleanup, monkeypatch
):
    account_id = _committed_account(app, session)
    records = json.loads((FIXTURES / "aws_scan.ocsf.json").read_text())
    seen = _fake_scan(monkeypatch, records=records, complete=True)

    result = cloud_worker.scan_cloud({"cloud_account_id": account_id})

    assert result["status"] == "succeeded"
    assert seen["profile"] == "prod"
    assert seen["regions"] == ["us-east-1"]
    session.expire_all()
    account = session.get(CloudAccount, uuid.UUID(account_id))
    assert account.last_scan_status == "succeeded"
    run = session.get(ScanRun, account.last_scan_run_id)
    assert run.tool == "prowler" and run.tool_version == "5.53.0"
    assert run.stats["complete"] is True and run.stats["created"] > 0
    assert "CLOUD_SCANNED" in _audited(session, f"cloud_account:{account_id}")


def test_a_partial_scan_records_failures_but_resolves_nothing(app, session, cleanup, monkeypatch):
    account_id = _committed_account(app, session)
    scan = json.loads((FIXTURES / "aws_scan.ocsf.json").read_text())
    rescan = json.loads((FIXTURES / "aws_rescan.ocsf.json").read_text())
    _fake_scan(monkeypatch, records=scan, complete=True)
    cloud_worker.scan_cloud({"cloud_account_id": account_id})
    _fake_scan(monkeypatch, records=rescan, complete=False, problem="prowler reported 1 error(s)")

    result = cloud_worker.scan_cloud({"cloud_account_id": account_id})

    assert result["status"] == "partial" and result["resolved"] == 0
    session.expire_all()
    states = {
        f.state
        for f in session.execute(
            select(Finding).where(Finding.detail["cloud_account_id"].astext == account_id)
        ).scalars()
    }
    assert states == {"discovered"}
    assert session.get(CloudAccount, uuid.UUID(account_id)).last_scan_status == "partial"


@pytest.mark.parametrize(
    ("timed_out", "status"),
    [(False, "failed"), (True, "timeout")],
)
def test_a_failed_scan_ingests_nothing(app, session, cleanup, monkeypatch, timed_out, status):
    account_id = _committed_account(app, session)
    _fake_scan(
        monkeypatch, records=None, complete=False, problem="no OCSF output", timed_out=timed_out
    )

    assert cloud_worker.scan_cloud({"cloud_account_id": account_id})["status"] == status
    session.expire_all()
    account = session.get(CloudAccount, uuid.UUID(account_id))
    assert account.last_scan_status == status
    assert session.get(ScanRun, account.last_scan_run_id).error == "no OCSF output"
    assert "CLOUD_SCAN_FAILED" in _audited(session, f"cloud_account:{account_id}")


def test_a_sandbox_error_fails_the_scan(app, session, cleanup, monkeypatch):
    account_id = _committed_account(app, session)

    def broken(**_):
        raise SandboxError("docker is not available")

    monkeypatch.setattr(prowler, "scan", broken)
    assert cloud_worker.scan_cloud({"cloud_account_id": account_id})["status"] == "failed"


def test_a_disabled_account_is_skipped(app, session, cleanup, monkeypatch):
    account_id = _committed_account(app, session)
    session.get(CloudAccount, uuid.UUID(account_id)).enabled = False
    session.commit()
    monkeypatch.setattr(prowler, "scan", lambda **_: pytest.fail("scanned"))
    assert cloud_worker.scan_cloud({"cloud_account_id": account_id})["status"] == "skipped"


def _as_account(records, account_uid):
    moved = json.loads(json.dumps(records))
    for record in moved:
        record["cloud"]["account"]["uid"] = account_uid
    return moved


def test_a_profile_for_another_account_fails_the_scan_and_resolves_nothing(
    app, session, cleanup, monkeypatch
):
    account_id = _committed_account(app, session)
    scan = json.loads((FIXTURES / "aws_scan.ocsf.json").read_text())
    _fake_scan(monkeypatch, records=scan, complete=True)
    cloud_worker.scan_cloud({"cloud_account_id": account_id})
    session.expire_all()
    before = {
        f.id: f.state
        for f in session.execute(
            select(Finding).where(Finding.detail["cloud_account_id"].astext == account_id)
        ).scalars()
    }
    assert before
    foreign = _as_account(scan, "210987654321")
    _fake_scan(monkeypatch, records=foreign, complete=True)

    result = cloud_worker.scan_cloud({"cloud_account_id": account_id})

    assert result["status"] == "failed"
    assert "210987654321" in result["reason"] and "123456789012" in result["reason"]
    session.expire_all()
    account = session.get(CloudAccount, uuid.UUID(account_id))
    assert account.last_scan_status == "failed"
    assert "210987654321" in session.get(ScanRun, account.last_scan_run_id).error
    after = {
        f.id: f.state
        for f in session.execute(
            select(Finding).where(Finding.detail["cloud_account_id"].astext == account_id)
        ).scalars()
    }
    assert after == before
    assert _audited(session, f"cloud_account:{account_id}")[-1] == "CLOUD_SCAN_FAILED"


def test_output_that_names_no_account_cannot_mark_the_account_clean(
    app, session, cleanup, monkeypatch
):
    account_id = _committed_account(app, session)
    _fake_scan(monkeypatch, records=[], complete=True)

    result = cloud_worker.scan_cloud({"cloud_account_id": account_id})

    assert result["status"] == "failed"
    assert "could not be confirmed" in result["reason"]
    session.expire_all()
    assert session.get(CloudAccount, uuid.UUID(account_id)).last_scan_status == "failed"


def test_an_azure_profile_for_another_subscription_fails_the_scan_and_ingests_nothing(
    app, session, cleanup, monkeypatch
):
    target = "0b1c2d3e-4f50-4617-8293-a4b5c6d7e8f9"
    account_id = _committed_account(app, session, ref=target, provider="azure", regions=[])
    records = json.loads((FIXTURES / "azure_scan.ocsf.json").read_text())
    _fake_scan(monkeypatch, records=records, complete=True)

    result = cloud_worker.scan_cloud({"cloud_account_id": account_id})

    assert result["status"] == "failed"
    assert "8f14e45f-ceea-467f-a8f5-1b3c4d5e6f70" in result["reason"]
    assert target in result["reason"]
    session.expire_all()
    assert session.get(CloudAccount, uuid.UUID(account_id)).last_scan_status == "failed"
    assert not session.execute(
        select(Finding.id).where(Finding.detail["cloud_account_id"].astext == account_id)
    ).all()


def _reclaim_during_scan(monkeypatch, app, session, *, newer, stale):
    """Worker A scans; while it does, its lease runs out and worker B runs the same job."""
    from sqlalchemy import text

    from athena.db.base import session_scope
    from athena.queue import claim
    from athena.workers import worker

    account_id = _committed_account(app, session)
    operator = _signed_in(app, session, "operator")
    job_id = operator.post(f"{BASE}/{account_id}/scan").json()["job_id"]
    calls = []

    def scan(**_):
        calls.append(None)
        if len(calls) == 2:
            return newer()
        with session_scope() as other:
            other.execute(
                text("UPDATE job SET lease_until = now() - interval '1 hour' WHERE id = :id"),
                {"id": job_id},
            )
        assert worker._run_one() is True
        return stale()

    monkeypatch.setattr(prowler, "scan", scan)
    monkeypatch.setattr(worker, "claim", lambda s: claim(s, kinds=[cloud_worker.SCAN_CLOUD]))
    assert worker._run_one() is True
    assert len(calls) == 2
    session.expire_all()
    return session.get(CloudAccount, uuid.UUID(account_id)), session.get(Job, job_id)


def _prowler_run(fixture=None, *, problem=None, account=None):
    records = json.loads((FIXTURES / fixture).read_text()) if fixture else None
    if account:
        records = _as_account(records, account)
    return ProwlerRun(
        result=SandboxResult(exit_code=0, stdout="", stderr="", timed_out=False),
        records=records,
        version="5.53.0",
        complete=problem is None,
        problem=problem,
    )


def _cloud_findings(session, account):
    return {
        f.id: f.state
        for f in session.execute(
            select(Finding).where(Finding.detail["cloud_account_id"].astext == str(account.id))
        ).scalars()
    }


def test_a_stale_pass_does_not_resolve_what_the_newer_claim_found(
    app, session, cleanup, monkeypatch
):
    account, job = _reclaim_during_scan(
        monkeypatch, app, session,
        newer=lambda: _prowler_run("aws_scan.ocsf.json"),
        stale=lambda: _prowler_run("aws_rescan.ocsf.json"),
    )

    states = _cloud_findings(session, account)
    assert states and set(states.values()) == {"discovered"}
    runs = session.execute(
        select(ScanRun).where(ScanRun.stats["cloud_account_id"].astext == str(account.id))
    ).scalars().all()
    assert [run.id for run in runs] == [account.last_scan_run_id]
    assert _audited(session, f"cloud_account:{account.id}").count("CLOUD_SCANNED") == 1
    assert job.succeeded is True and job.claim_generation == 2
    assert job.result["created"] == len(states) and job.result["resolved"] == 0


def _sandbox_error():
    raise SandboxError("docker is not available")


@pytest.mark.parametrize(
    "stale",
    [
        _sandbox_error,
        lambda: _prowler_run(problem="no OCSF output"),
        lambda: _prowler_run("aws_scan.ocsf.json", account="210987654321"),
    ],
    ids=["sandbox-error", "no-output", "wrong-account"],
)
def test_a_stale_failure_does_not_stamp_over_the_newer_scan(
    app, session, cleanup, monkeypatch, stale
):
    account, job = _reclaim_during_scan(
        monkeypatch, app, session,
        newer=lambda: _prowler_run("aws_scan.ocsf.json"),
        stale=stale,
    )

    assert account.last_scan_status == "succeeded"
    assert session.get(ScanRun, account.last_scan_run_id).status == "succeeded"
    assert "CLOUD_SCAN_FAILED" not in _audited(session, f"cloud_account:{account.id}")
    assert job.succeeded is True


def test_a_claim_cannot_move_while_cloud_results_are_being_committed(
    app, session, cleanup, monkeypatch
):
    from sqlalchemy import text

    from athena.db.base import session_scope
    from athena.queue import claim
    from athena.workers import worker

    account_id = _committed_account(app, session)
    operator = _signed_in(app, session, "operator")
    job_id = operator.post(f"{BASE}/{account_id}/scan").json()["job_id"]
    ingest = cloud_worker.ingest
    reclaimed = []

    def expired_scan(**_):
        with session_scope() as other:
            other.execute(
                text("UPDATE job SET lease_until = now() - interval '1 hour' WHERE id = :id"),
                {"id": job_id},
            )
        return _prowler_run("aws_scan.ocsf.json")

    def ingest_while_another_worker_polls(*args, **kwargs):
        with session_scope() as other:
            reclaimed.append(claim(other, kinds=[cloud_worker.SCAN_CLOUD]))
        return ingest(*args, **kwargs)

    monkeypatch.setattr(prowler, "scan", expired_scan)
    monkeypatch.setattr(cloud_worker, "ingest", ingest_while_another_worker_polls)
    monkeypatch.setattr(worker, "claim", lambda s: claim(s, kinds=[cloud_worker.SCAN_CLOUD]))
    worker._run_one()

    assert reclaimed == [None]
    session.expire_all()
    assert session.get(Job, job_id).succeeded is True
