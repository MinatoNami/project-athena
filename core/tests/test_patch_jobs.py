from __future__ import annotations

import json
import secrets
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from test_patch_workspace import NPM_PACKAGE, FakeSandbox, _lock, install, make_repo

from athena.api.deps import ROLES
from athena.remediation import workspace as ws
from athena.scanners.sandbox import SandboxResult


@pytest.fixture
def staff(engine):
    from sqlalchemy import delete
    from sqlalchemy.orm import Session

    from athena.api.auth import hash_token
    from athena.db.models import Session_, User

    created: dict[str, tuple[uuid.UUID, str]] = {}
    with Session(engine) as s:
        for role in ROLES:
            user = User(
                email=f"patch-{role}-{uuid.uuid4().hex[:8]}@example.test",
                password_hash=secrets.token_hex(16),
                role=role,
            )
            s.add(user)
            s.flush()
            token = secrets.token_urlsafe(32)
            s.add(
                Session_(
                    user_id=user.id,
                    token_hash=hash_token(token),
                    expires_at=datetime.now(UTC) + timedelta(hours=1),
                )
            )
            created[role] = (user.id, token)
        s.commit()
    yield created
    with Session(engine) as s:
        s.execute(delete(User).where(User.id.in_([u for u, _ in created.values()])))
        s.commit()


def _client(token: str):
    from fastapi.testclient import TestClient

    from athena.api.app import create_app
    from athena.api.auth import SESSION_COOKIE

    return TestClient(create_app(), cookies={SESSION_COOKIE: token})


@pytest.fixture
def estate(engine):
    from sqlalchemy import delete
    from sqlalchemy.orm import Session

    from athena.db.models import (
        Asset,
        AssetComponent,
        Component,
        Finding,
        Job,
        PatchWorkspace,
        Vulnerability,
    )

    made: dict[str, list] = {"assets": [], "components": [], "vulns": []}

    def make(*, fixed: str | None = "4.17.21", scope: str = "runtime") -> dict:
        package = f"lodash{uuid.uuid4().hex[:6]}"
        with Session(engine) as s:
            asset = Asset(
                kind="repository",
                identity_key=f"patch-{uuid.uuid4().hex}",
                display_name="github.com/acme/app",
                attributes={
                    "clone_url": "https://github.com/acme/app.git",
                    "default_branch": "main",
                },
            )
            component = Component(ecosystem="npm", name=package, version="4.17.20")
            vulnerability = Vulnerability(
                id=f"CVE-P-{uuid.uuid4().hex[:8]}",
                summary="a flaw",
                cvss_score=7.0,
                kev=False,
                revision=3,
                content_hash="h",
                published_at=datetime.now(UTC),
            )
            s.add_all([asset, component, vulnerability])
            s.flush()
            s.add(
                AssetComponent(
                    asset_id=asset.id,
                    component_id=component.id,
                    scope=scope,
                    install_path="/package-lock.json",
                    scan_run_id=uuid.uuid4(),
                )
            )
            now = datetime.now(UTC)
            finding = Finding(
                group_key=vulnerability.id,
                vulnerability_id=vulnerability.id,
                asset_id=asset.id,
                component_id=component.id,
                state="discovered",
                match_method="ecosystem_range",
                match_confidence=0.95,
                fixed_version=fixed,
                advisory_revision=3,
                first_seen=now,
                state_changed_at=now,
            )
            s.add(finding)
            s.commit()
            made["assets"].append(asset.id)
            made["components"].append(component.id)
            made["vulns"].append(vulnerability.id)
            return {"finding_id": finding.id, "asset_id": asset.id, "package": package}

    yield make
    with Session(engine) as s:
        s.execute(delete(PatchWorkspace).where(PatchWorkspace.asset_id.in_(made["assets"])))
        s.execute(delete(Job).where(Job.kind == "remediation.prepare_patch"))
        s.execute(delete(Asset).where(Asset.id.in_(made["assets"])))
        s.execute(delete(Component).where(Component.id.in_(made["components"])))
        s.execute(delete(Vulnerability).where(Vulnerability.id.in_(made["vulns"])))
        s.commit()


@pytest.fixture
def repo_for(tmp_path):
    def make(package: str):
        manifest = {**NPM_PACKAGE, "dependencies": {package: "^4.17.20"}}
        lock = _lock("4.17.20")
        lock["packages"][f"node_modules/{package}"] = lock["packages"].pop("node_modules/lodash")
        return make_repo(
            tmp_path / f"fixture-{package}",
            {
                "package.json": json.dumps(manifest, indent=2) + "\n",
                "package-lock.json": json.dumps(lock, indent=2) + "\n",
            },
        )

    return make


def _lock_for(package: str):
    def handle(spec, workdir):
        lock = _lock("4.17.21")
        lock["packages"][f"node_modules/{package}"] = lock["packages"].pop("node_modules/lodash")
        (workdir / "package-lock.json").write_text(json.dumps(lock, indent=2) + "\n")
        return SandboxResult(0, "", "")

    return handle


@pytest.fixture
def work(tmp_path, monkeypatch):
    from athena.config import get_settings

    directory = tmp_path / "work"
    directory.mkdir()
    monkeypatch.setattr(get_settings(), "work_dir", str(directory))
    return directory


def _sandbox(monkeypatch, work, repo, package, *, test_exit=0):
    sandbox = install(monkeypatch, FakeSandbox(work, repo))
    sandbox.on("npm", "install", handler=_lock_for(package))
    sandbox.on("npm", "test", handler=lambda s, w: SandboxResult(test_exit, "ok", ""))
    return sandbox


def _audit_actions(engine, subject: str) -> list[str]:
    from sqlalchemy import select
    from sqlalchemy.orm import Session

    from athena.db.models import AuditEvent

    with Session(engine) as s:
        return list(
            s.execute(
                select(AuditEvent.action)
                .where(AuditEvent.subject == subject)
                .order_by(AuditEvent.seq)
            ).scalars()
        )


def test_patch_target_reads_the_finding_and_its_source(engine, estate):
    from sqlalchemy.orm import Session

    from athena.db.models import Finding

    made = estate()
    with Session(engine) as s:
        target = ws.patch_target(s, s.get(Finding, made["finding_id"]))
    assert target.upgrade.package == made["package"]
    assert (target.upgrade.from_version, target.upgrade.to_version) == ("4.17.20", "4.17.21")
    assert target.clone_url == "https://github.com/acme/app.git"
    assert target.base_branch == "main"
    assert target.manifest_hint == "/package-lock.json"
    assert target.advisory_revision == 3


@pytest.mark.parametrize(
    ("kwargs", "reason"),
    [({"fixed": None}, "no fixed version"), ({"scope": "transitive"}, "has to move first")],
)
def test_patch_target_refuses_findings_a_manifest_edit_cannot_fix(engine, estate, kwargs, reason):
    from sqlalchemy.orm import Session

    from athena.db.models import Finding

    made = estate(**kwargs)
    with Session(engine) as s, pytest.raises(ws.NotPatchable, match=reason):
        ws.patch_target(s, s.get(Finding, made["finding_id"]))


def _workspaces(engine, finding_id):
    from sqlalchemy import select
    from sqlalchemy.orm import Session

    from athena.db.models import PatchWorkspace

    with Session(engine) as s:
        return list(
            s.execute(
                select(PatchWorkspace).where(PatchWorkspace.finding_id == finding_id)
            ).scalars()
        )


def test_the_job_stores_a_proposed_workspace_with_its_evidence(
    engine, estate, repo_for, work, monkeypatch
):
    from athena.workers.patch_jobs import prepare_patch

    made = estate()
    _sandbox(monkeypatch, work, repo_for(made["package"]), made["package"])
    result = prepare_patch(
        {"finding_id": str(made["finding_id"]), "requested_by": "user:op", "job_id": "41"}
    )

    assert result["status"] == ws.PROPOSED, result
    [row] = _workspaces(engine, made["finding_id"])
    assert row.status == ws.PROPOSED
    assert row.job_id == 41
    assert row.requested_by == "user:op"
    assert row.scope_ok is True
    assert row.changed_files == ["package-lock.json", "package.json"]
    assert row.test_outcome == ws.PASSED
    assert row.diff_sha256 == ws.diff_digest(row.diff)
    assert row.digest == ws.dry_run_digest(
        repository="github.com/acme/app", branch=row.branch, diff_sha256=row.diff_sha256
    )
    assert row.dry_run["action"] == ws.ACTION
    assert row.advisory_revision == 3
    assert row.evidence[0]["step"] == "plan"
    assert row.finished_at is not None
    assert _audit_actions(engine, f"patch_workspace:{row.id}") == [
        "PATCH_WORKSPACE_STARTED",
        "PATCH_WORKSPACE_PREPARED",
    ]


def test_a_worker_that_lost_its_claim_closes_its_workspace_as_failed(
    engine, estate, repo_for, work, monkeypatch
):
    from sqlalchemy import text

    from athena.db.base import session_scope
    from athena.db.models import Job
    from athena.queue import claim, enqueue
    from athena.workers import patch_jobs, worker

    made = estate()
    _sandbox(monkeypatch, work, repo_for(made["package"]), made["package"])
    with session_scope() as s:
        job_id = enqueue(
            s,
            kind=patch_jobs.PREPARE_JOB,
            key=patch_jobs.prepare_job_key(made["finding_id"]),
            payload={"finding_id": str(made["finding_id"]), "requested_by": "user:op"},
        ).id

    def claim_prepare(session):
        return claim(session, kinds=[patch_jobs.PREPARE_JOB])

    prepare = patch_jobs.prepare_workspace
    stalled = []

    def prepare_while_another_worker_takes_over(target, **kwargs):
        outcome = prepare(target, **kwargs)
        if not stalled:
            stalled.append(outcome.status)
            with session_scope() as s:
                s.execute(
                    text("UPDATE job SET lease_until = now() - interval '1 second' WHERE id = :id"),
                    {"id": job_id},
                )
            assert worker._run_one() is True
        return outcome

    monkeypatch.setattr(worker, "claim", claim_prepare)
    monkeypatch.setattr(patch_jobs, "prepare_workspace", prepare_while_another_worker_takes_over)
    assert worker._run_one() is True

    assert stalled == [ws.PROPOSED], "the stale worker must have had something to store"
    rows = sorted(_workspaces(engine, made["finding_id"]), key=lambda row: row.created_at)
    assert [row.status for row in rows] == [ws.FAILED, ws.PROPOSED]
    lost = rows[0]
    assert "claim" in lost.reason
    assert lost.finished_at is not None and lost.digest is None and lost.diff is None
    with session_scope() as s:
        job = s.get(Job, job_id)
        assert job.succeeded is True
        assert job.result["workspace_id"] == str(rows[1].id)


def test_the_job_stores_a_blocked_workspace_when_tests_fail(
    engine, estate, repo_for, work, monkeypatch
):
    from athena.workers.patch_jobs import prepare_patch

    made = estate()
    _sandbox(monkeypatch, work, repo_for(made["package"]), made["package"], test_exit=2)
    assert prepare_patch({"finding_id": str(made["finding_id"])})["status"] == ws.BLOCKED
    [row] = _workspaces(engine, made["finding_id"])
    assert row.test_outcome == "failed"
    assert row.test_exit_code == 2
    assert row.digest is None


def test_the_job_links_an_equivalent_open_pr(engine, estate, repo_for, work, monkeypatch):
    from athena.remediation.dedupe import OpenPullRequest
    from athena.workers import patch_jobs

    made = estate()
    sandbox = _sandbox(monkeypatch, work, repo_for(made["package"]), made["package"])

    class Forge:
        def open_pull_requests(self, repository):
            return [
                OpenPullRequest(
                    8,
                    f"Update dependency {made['package']} to v4.17.21",
                    f"renovate/{made['package']}-4.x",
                    url="https://github.com/acme/app/pull/8",
                    base_branch="main",
                    head_commit="a" * 40,
                )
            ]

        def read_file(self, repository, commit, path):
            lock = _lock("4.17.21")
            lock["packages"][f"node_modules/{made['package']}"] = {"version": "4.17.21"}
            manifest = {"dependencies": {made["package"]: "^4.17.21"}}
            return json.dumps(lock if path.endswith("lock.json") else manifest)

        def path_kind(self, repository, commit, path):
            return None

    monkeypatch.setattr(patch_jobs, "forge_reader", Forge)
    assert patch_jobs.prepare_patch({"finding_id": str(made["finding_id"])})["status"] == "linked"
    [row] = _workspaces(engine, made["finding_id"])
    assert row.linked_pr["number"] == 8
    assert row.dedupe_checked is True
    assert not sandbox.ran("npm")


def test_the_job_refuses_an_unpatchable_finding_and_audits_it(engine, estate):
    from athena.workers.patch_jobs import prepare_patch

    made = estate(fixed=None)
    assert prepare_patch({"finding_id": str(made["finding_id"])})["status"] == "refused"
    assert _workspaces(engine, made["finding_id"]) == []
    assert _audit_actions(engine, f"finding:{made['finding_id']}") == ["PATCH_WORKSPACE_REFUSED"]


def test_the_job_waits_while_athena_is_halted(engine, estate, monkeypatch):
    from athena.control import Halted
    from athena.workers import patch_jobs

    made = estate()
    monkeypatch.setattr(patch_jobs, "is_halted", lambda session: True)
    with pytest.raises(Halted):
        patch_jobs.prepare_patch({"finding_id": str(made["finding_id"])})
    assert _workspaces(engine, made["finding_id"]) == []


def test_a_proposal_without_checks_is_rejected_by_the_database(engine, estate):
    from sqlalchemy.exc import IntegrityError
    from sqlalchemy.orm import Session

    from athena.db.models import PatchWorkspace

    made = estate()
    with Session(engine) as s:
        s.add(
            PatchWorkspace(
                finding_id=made["finding_id"],
                asset_id=made["asset_id"],
                requested_by="x",
                status="proposed",
                repository="r",
                branch="b",
                ecosystem="npm",
                package="p",
                from_version="1",
                to_version="2",
                scope_ok=True,
                test_outcome="failed",
                digest="0" * 64,
                diff_sha256="0" * 64,
            )
        )
        with pytest.raises(IntegrityError):
            s.flush()


@pytest.mark.parametrize(
    ("role", "statement", "allowed"),
    [
        ("athena_api", "SELECT count(*) FROM patch_workspace", True),
        ("athena_api", "UPDATE patch_workspace SET status = 'failed'", False),
        ("athena_worker", "UPDATE patch_workspace SET status = status", True),
        ("athena_worker", "DELETE FROM patch_workspace", False),
        ("athena_executor", "SELECT count(*) FROM patch_workspace", False),
    ],
)
def test_patch_workspace_grants(engine, role, statement, allowed):
    from sqlalchemy import text
    from sqlalchemy.exc import ProgrammingError

    with engine.connect() as conn:
        trans = conn.begin()
        try:
            conn.execute(text(f'SET LOCAL ROLE "{role}"'))
            if allowed:
                conn.execute(text(statement))
            else:
                with pytest.raises(ProgrammingError, match="permission denied"):
                    conn.execute(text(statement))
        finally:
            trans.rollback()


def test_only_an_operator_may_enqueue_a_patch_workspace(engine, staff, estate):
    made = estate()
    body = {"kind": "remediation.prepare_patch", "payload": {"finding_id": str(made["finding_id"])}}
    for role in ROLES:
        response = _client(staff[role][1]).post("/api/v1/jobs", json=body)
        if role == "operator":
            assert response.status_code == 202, response.text
            assert response.json()["key"] == f"patch:{made['finding_id']}"
            assert response.json()["deduplicated"] is False
        else:
            assert response.status_code == 403, (role, response.text)


def test_the_enqueued_job_carries_the_requester(engine, staff, estate):
    from sqlalchemy.orm import Session

    from athena.db.models import Job

    made = estate()
    user_id, token = staff["operator"]
    response = _client(token).post(
        "/api/v1/jobs",
        json={
            "kind": "remediation.prepare_patch",
            "payload": {"finding_id": str(made["finding_id"])},
        },
    )
    with Session(engine) as s:
        job = s.get(Job, response.json()["id"])
        assert job.payload == {
            "finding_id": str(made["finding_id"]),
            "requested_by": f"user:{user_id}",
        }


@pytest.mark.parametrize(
    ("payload", "code"),
    [
        ({"finding_id": "nope"}, 422),
        ({"finding_id": str(uuid.uuid4())}, 404),
        ({"finding_id": str(uuid.uuid4()), "requested_by": "user:someone"}, 422),
    ],
)
def test_enqueue_refuses_bad_patch_payloads(staff, payload, code):
    response = _client(staff["operator"][1]).post(
        "/api/v1/jobs", json={"kind": "remediation.prepare_patch", "payload": payload}
    )
    assert response.status_code == code


def test_enqueue_refuses_an_unpatchable_finding(staff, estate):
    made = estate(fixed=None)
    response = _client(staff["operator"][1]).post(
        "/api/v1/jobs",
        json={
            "kind": "remediation.prepare_patch",
            "payload": {"finding_id": str(made["finding_id"])},
        },
    )
    assert response.status_code == 422
    assert "no fixed version" in response.json()["detail"]


def test_workspace_results_are_readable(engine, staff, estate, repo_for, work, monkeypatch):
    from athena.workers.patch_jobs import prepare_patch

    made = estate()
    _sandbox(monkeypatch, work, repo_for(made["package"]), made["package"])
    workspace_id = prepare_patch({"finding_id": str(made["finding_id"])})["workspace_id"]

    client = _client(staff["viewer"][1])
    listed = client.get(f"/api/v1/remediation/workspaces?finding_id={made['finding_id']}")
    assert listed.status_code == 200
    [summary] = listed.json()["workspaces"]
    assert summary["id"] == workspace_id
    assert summary["status"] == "proposed"
    assert "diff" not in summary

    detail = client.get(f"/api/v1/remediation/workspaces/{workspace_id}")
    assert detail.status_code == 200
    body = detail.json()
    assert body["digest"] == summary["digest"]
    assert body["diff"].startswith("diff --git a/package-lock.json")
    assert body["dry_run"]["diff_sha256"] == body["diff_sha256"]
    assert client.get(f"/api/v1/remediation/workspaces/{uuid.uuid4()}").status_code == 404


def test_workspace_results_need_a_session():
    from fastapi.testclient import TestClient

    from athena.api.app import create_app

    assert TestClient(create_app()).get("/api/v1/remediation/workspaces").status_code == 401
