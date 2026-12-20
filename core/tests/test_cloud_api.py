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
    CloudCredential,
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
        s.execute(delete(CloudCredential))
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
        "credential": {
            "access_key_id": "AKIAABCDEFGHIJKLMNOP",
            "secret_access_key": SECRET_VALUE,
        },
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


def test_an_admin_manages_a_cloud_account_and_never_sees_the_credential(app, session, cleanup):
    client = _signed_in(app, session, "admin")
    created = client.post(BASE, json=_body())
    assert created.status_code == 201, created.text
    account_id = created.json()["id"]
    assert created.json()["regions"] == ["eu-west-1", "us-east-1"]
    assert created.json()["credential_access"] == "read_only"

    listed = client.get(BASE)
    one = client.get(f"{BASE}/{account_id}")
    patched = client.patch(
        f"{BASE}/{account_id}", json={"enabled": False, "regions": ["us-east-1"]}
    )
    assert patched.status_code == 200
    assert patched.json()["enabled"] is False and patched.json()["regions"] == ["us-east-1"]
    rotated = client.put(
        f"{BASE}/{account_id}/credential",
        json={
            "credential": {
                "access_key_id": "AKIAQRSTUVWXYZ012345",
                "secret_access_key": SECRET_VALUE + "-rotated",
            }
        },
    )
    assert rotated.status_code == 200
    for response in (created, listed, one, patched, rotated):
        assert SECRET_VALUE not in response.text

    session.expire_all()
    account = session.get(CloudAccount, uuid.UUID(account_id))
    assert session.execute(select(CloudCredential)).scalars().all() == [
        session.get(CloudCredential, account.credential_id)
    ]
    credential = session.get(CloudCredential, account.credential_id)
    assert SECRET_VALUE.encode() not in credential.ciphertext
    assert credential.rotated_at is not None

    deleted = client.delete(f"{BASE}/{account_id}")
    assert deleted.status_code == 200
    assert client.get(f"{BASE}/{account_id}").status_code == 404
    session.expire_all()
    assert session.execute(select(CloudCredential)).scalars().all() == []
    assert _audited(session, f"cloud_account:{account_id}") == [
        "CLOUD_ACCOUNT_CREATED",
        "CLOUD_ACCOUNT_UPDATED",
        "CLOUD_CREDENTIAL_REPLACED",
        "CLOUD_ACCOUNT_DELETED",
    ]


@pytest.mark.parametrize(
    "overrides",
    [
        {"account_ref": "12345"},
        {"regions": []},
        {"regions": ["mars-north-1"]},
        {"credential": {"access_key_id": "nope", "secret_access_key": SECRET_VALUE}},
        {"credential": {"access_key_id": "AKIAABCDEFGHIJKLMNOP"}},
        {"credential": {"extra": SECRET_VALUE}},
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
    assert client.put(f"{BASE}/{some}/credential", json={"credential": {}}).status_code == 403
    assert client.delete(f"{BASE}/{some}").status_code == 403


def test_credential_changes_need_a_fresh_step_up(app, session, cleanup):
    admin = _signed_in(app, session, "admin")
    account_id = admin.post(BASE, json=_body()).json()["id"]
    client = _signed_in(app, session, "admin", step_up=False)
    for method, path, body in (
        ("post", BASE, _body()),
        ("put", f"{BASE}/{account_id}/credential", {"credential": {}}),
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


def _committed_account(app, session):
    admin = _signed_in(app, session, "admin")
    return admin.post(BASE, json=_body("123456789012", regions=["us-east-1"])).json()["id"]


def _fake_scan(monkeypatch, *, records, complete, problem=None, timed_out=False):
    seen = {}

    def scan(*, provider, account_ref, regions, secret):
        seen.update(provider=provider, account_ref=account_ref, regions=regions, secret=secret)
        return ProwlerRun(
            result=SandboxResult(exit_code=0, stdout="", stderr="", timed_out=timed_out),
            records=records,
            version="5.53.0" if records is not None else None,
            complete=complete,
            problem=problem,
        )

    monkeypatch.setattr(prowler, "scan", scan)
    return seen


def test_the_worker_scans_with_the_unsealed_credential_and_records_the_run(
    app, session, cleanup, monkeypatch
):
    account_id = _committed_account(app, session)
    records = json.loads((FIXTURES / "aws_scan.ocsf.json").read_text())
    seen = _fake_scan(monkeypatch, records=records, complete=True)

    result = cloud_worker.scan_cloud({"cloud_account_id": account_id})

    assert result["status"] == "succeeded"
    assert seen["secret"].values["secret_access_key"] == SECRET_VALUE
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
