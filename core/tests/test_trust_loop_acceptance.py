from __future__ import annotations

import contextlib
import http.client
import json
import pathlib
import sys
import time
import uuid
from datetime import timedelta

import pytest
from athena_executor.actions.forge import OpenPullRequest
from athena_executor.credentials import CredentialUnavailable, context_factory
from athena_executor.grants import GrantVerifier
from athena_executor.registry import ActionRegistry
from athena_executor.service import Executor
from sqlalchemy import select, text
from sqlalchemy.orm import Session, sessionmaker

from athena.approvals.verification import sweep
from athena.audit import verify_chain
from athena.db.models import Asset, Finding, PatchWorkspace
from athena.db.roles import EXECUTOR, SCHEDULER, WORKER
from athena.inventory.identity import AssetKind
from athena.inventory.service import ObservedComponent, register_asset
from athena.notify.transport import StdlibTransport
from athena.remediation import workspace as ws
from athena.remediation.forge import MAX_REPLY_BYTES, ForgeClient
from athena.remediation.source import link_image_source
from athena.scanners.sandbox import SandboxResult
from athena.workers import verify_jobs
from tests import test_approvals_api as shared
from tests.signer_support import wipe_signer_state
from tests.test_inventory import _absence_scan
from tests.test_patch_workspace import NPM_PACKAGE, FakeSandbox, _lock, install, make_repo

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2] / "executor" / "tests"))

from fake_github import TOKEN, FakeGitHub  # noqa: E402

api = shared.api
authenticators = shared.authenticators
grant_key = shared.grant_key
mandate_key = shared.mandate_key
signer_http = shared.signer_http
signer_service = shared.signer_service
users = shared.users
_client = shared._client

ACTION = "forge.open_pull_request"
CREDENTIAL = "forge.github.com"
PROXY = "executor-egress:3129"


class Vault:
    def __init__(self) -> None:
        self.opened: list[str] = []

    def open(self, name: str) -> bytes:
        self.opened.append(name)
        if name != CREDENTIAL:
            raise CredentialUnavailable(name)
        return TOKEN.encode()


@pytest.fixture
def estate(engine):
    package = f"lodash{uuid.uuid4().hex[:6]}"
    image_name = f"acme/app-{uuid.uuid4().hex[:6]}"
    made: dict[str, object] = {"package": package, "image_name": image_name}
    yield made
    with engine.begin() as connection:
        wipe_signer_state(connection)
        assets = [made[k] for k in ("image", "repo") if k in made]
        connection.execute(
            text("DELETE FROM patch_workspace WHERE asset_id = ANY(:a)"), {"a": assets}
        )
        connection.execute(
            text("DELETE FROM job WHERE payload->>'asset_id' = ANY(:a)"),
            {"a": [str(a) for a in assets]},
        )
        connection.execute(text("DELETE FROM finding WHERE asset_id = ANY(:a)"), {"a": assets})
        connection.execute(text("DELETE FROM asset WHERE id = ANY(:a)"), {"a": assets})
        connection.execute(
            text("DELETE FROM action_autonomy WHERE action_class = :a"), {"a": ACTION}
        )
        connection.execute(text("DELETE FROM notification WHERE group_key LIKE 'change.%'"))


@contextlib.contextmanager
def _as_role(monkeypatch, role_engine):
    import athena.db.base as base

    previous = base._engine, base._factory
    monkeypatch.setattr(base, "_engine", role_engine)
    monkeypatch.setattr(
        base, "_factory", sessionmaker(bind=role_engine, expire_on_commit=False, future=True)
    )
    try:
        yield
    finally:
        monkeypatch.setattr(base, "_engine", previous[0])
        monkeypatch.setattr(base, "_factory", previous[1])


def _advisory(session, package: str) -> str:
    from athena.intel.ingest import upsert_advisory
    from athena.intel.osv import parse

    advisory_id = f"GHSA-{uuid.uuid4().hex[:4]}-{uuid.uuid4().hex[:4]}-{uuid.uuid4().hex[:4]}"
    upsert_advisory(
        session,
        parse(
            {
                "id": advisory_id,
                "summary": "prototype pollution",
                "affected": [
                    {
                        "package": {"ecosystem": "npm", "name": package},
                        "ranges": [
                            {
                                "type": "SEMVER",
                                "events": [{"introduced": "0"}, {"fixed": "4.17.21"}],
                            }
                        ],
                    }
                ],
                "modified": "2026-12-01T00:00:00Z",
            }
        ),
    )
    return advisory_id


def _component(package: str, version: str) -> ObservedComponent:
    return ObservedComponent(
        ecosystem="npm",
        name=package,
        version=version,
        scope="runtime",
        install_path="/app/package-lock.json",
    )


def _vulnerable_image(engine, estate) -> tuple[Asset, Finding]:
    from athena.correlation.engine import correlate_asset

    package = estate["package"]
    with Session(engine, expire_on_commit=False) as session:
        _advisory(session, package)
        repo, _ = register_asset(
            session,
            kind=AssetKind.REPOSITORY,
            identity_key=f"github.com/acme/app-{package}",
            display_name="github.com/acme/app",
            attributes={
                "clone_url": "https://github.com/acme/app.git",
                "default_branch": "main",
                "builds": [estate["image_name"]],
            },
        )
        image, _ = register_asset(
            session,
            kind=AssetKind.IMAGE,
            identity_key=f"sha256:{uuid.uuid4().hex * 2}",
            display_name=f"{estate['image_name']}:1.0.0",
            attributes={"repository": estate["image_name"], "tag": "1.0.0"},
        )
        session.flush()
        assert link_image_source(session, image) is not None
        estate["repo"], estate["image"] = repo.id, image.id
        _absence_scan(session, image, [_component(package, "4.17.20")], tool="trivy")
        correlate_asset(session, image)
        session.commit()
        finding = session.execute(select(Finding).where(Finding.asset_id == image.id)).scalar_one()
        return image, finding


def _source_repo(tmp_path, package: str) -> tuple[pathlib.Path, dict[str, bytes]]:
    manifest = {**NPM_PACKAGE, "dependencies": {package: "^4.17.20"}}
    lock = _lock("4.17.20")
    lock["packages"][""]["dependencies"] = {package: "^4.17.20"}
    lock["packages"][f"node_modules/{package}"] = lock["packages"].pop("node_modules/lodash")
    files = {
        "package.json": json.dumps(manifest, indent=2) + "\n",
        "package-lock.json": json.dumps(lock, indent=2) + "\n",
        "test.js": "process.exit(0)\n",
    }
    return make_repo(tmp_path / "source", files), {k: v.encode() for k, v in files.items()}


def _relock(package: str):
    def handle(spec, workdir):
        lock = _lock("4.17.21")
        lock["packages"][""]["dependencies"] = {package: "^4.17.21"}
        lock["packages"][f"node_modules/{package}"] = lock["packages"].pop("node_modules/lodash")
        (workdir / "package-lock.json").write_text(json.dumps(lock, indent=2) + "\n")
        return SandboxResult(0, "", "")

    return handle


def _sweep(role_engines) -> dict[str, int]:
    with Session(role_engines[SCHEDULER], expire_on_commit=False) as session:
        session.execute(text("UPDATE verification_run SET next_due_at = now()"))
        out = sweep(session)
        session.commit()
    return out


def _run_id(engine) -> str:
    with engine.connect() as connection:
        return str(connection.execute(text("SELECT id FROM verification_run")).scalar_one())


def _observe_merge(engine, role_engines, monkeypatch) -> dict:
    with _as_role(monkeypatch, role_engines[WORKER]):
        return verify_jobs.observe_merge({"verification_run_id": _run_id(engine)})


def _image_scan(engine, image_id, package: str, *, run_id: str):
    with Session(engine, expire_on_commit=False) as session:
        run = _absence_scan(
            session,
            session.get(Asset, image_id),
            [_component(package, "4.17.21")],
            kind="image",
            stats={"verification_run_id": run_id},
        )
        session.commit()
        return run


def _transport(github) -> StdlibTransport:
    port = github.server.server_address[1]
    return StdlibTransport(
        resolver=lambda _host, _port: ["140.82.112.6"],
        connector=lambda _address, _host, _port, timeout: http.client.HTTPConnection(
            "127.0.0.1", port, timeout=timeout
        ),
        max_reply_bytes=MAX_REPLY_BYTES,
        timeout=5,
    )


def _audit(engine, subject: str) -> list[str]:
    with engine.connect() as connection:
        return [
            row.action
            for row in connection.execute(
                text("SELECT action FROM audit_event WHERE subject = :s ORDER BY seq"),
                {"s": subject},
            )
        ]


def test_a_vulnerable_image_is_patched_approved_applied_and_verified_resolved(
    engine,
    role_engines,
    api,
    users,
    authenticators,
    grant_key,
    estate,
    tmp_path,
    monkeypatch,
):
    from athena.config import get_settings
    from athena.workers.patch_jobs import prepare_patch

    image, finding = _vulnerable_image(engine, estate)
    assert finding.state == "discovered"
    assert finding.fixed_version == "4.17.21"

    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.setattr(get_settings(), "work_dir", str(work))
    source, files = _source_repo(tmp_path, estate["package"])
    sandbox = install(monkeypatch, FakeSandbox(work, source))
    sandbox.on("npm", "install", handler=_relock(estate["package"]))
    sandbox.on("npm", "test", handler=lambda s, w: SandboxResult(0, "1 passing", ""))
    with _as_role(monkeypatch, role_engines[WORKER]):
        prepared = prepare_patch(
            {"finding_id": str(finding.id), "requested_by": "user:operator", "job_id": "7"}
        )
    assert prepared["status"] == ws.PROPOSED, prepared
    with Session(engine) as session:
        [workspace] = session.execute(
            select(PatchWorkspace).where(PatchWorkspace.finding_id == finding.id)
        ).scalars()
        workspace_id, base_commit = workspace.id, workspace.base_commit
    assert sandbox.step("npm", "test").network == "none"

    admin = _client(api, users, "admin")
    assert admin.post(f"/api/v1/approvals/autonomy/{ACTION}", json={"level": 1}).status_code == 200
    operator = _client(api, users, "operator")
    proposed = operator.post(f"/api/v1/approvals/proposals/from-workspace/{workspace_id}")
    assert proposed.status_code == 201, proposed.text
    change = proposed.json()["change_record"]
    assert (change["action"], change["finding_id"]) == (ACTION, str(finding.id))

    approver = _client(api, users, "approver")
    issued = approver.post(f"/api/v1/change-records/{change['id']}/approval-challenge")
    assert issued.status_code == 200, issued.text
    challenge = issued.json()
    granted = approver.post(
        f"/api/v1/change-records/{change['id']}/approvals",
        json={
            "challenge_id": challenge["challenge_id"],
            "credential": authenticators["approver"].assertion(challenge["challenge"]),
        },
    )
    assert granted.status_code == 200, granted.text
    grant_id = granted.json()["grant_id"]

    github = FakeGitHub(files)
    try:
        github.commits[base_commit] = github.commits[github.base_commit]
        github.refs["main"] = github.base_commit = base_commit
        vault = Vault()
        executor = Executor(
            role_engines[EXECUTOR],
            GrantVerifier(grant_key.public_key),
            ActionRegistry(
                [
                    OpenPullRequest(
                        http_factory=github.http, rollback_window=timedelta(milliseconds=50)
                    )
                ]
            ),
            contexts=context_factory(vault, PROXY),
        )
        outcome = executor.run_once()
        assert outcome is not None and outcome.record_state == "verified", outcome
        assert str(outcome.grant_id) == grant_id
        assert set(vault.opened) == {CREDENTIAL}
        [pull] = github.open_pulls()
        assert pull["head"]["ref"] == workspace.branch
        upgraded = json.loads(github.file_at(workspace.branch, "package.json"))
        assert upgraded["dependencies"][estate["package"]] == "^4.17.21"
        assert _sweep(role_engines) == {"started": 0, "finished": 0}, "the rollback window is open"
        time.sleep(0.1)
        assert [o.result for o in executor.watch()] == ["health_passed"]

        reader = ForgeClient({"github.com": "github"}, TOKEN, transport=_transport(github))
        monkeypatch.setattr(verify_jobs, "forge_client", lambda: reader)
        assert _sweep(role_engines) == {"started": 1, "finished": 0}
        assert _observe_merge(engine, role_engines, monkeypatch)["status"] == "waiting"
        _image_scan(engine, image.id, estate["package"], run_id=_run_id(engine))
        assert _sweep(role_engines) == {"started": 0, "finished": 0}, "the pull request is open"

        github.merge(pull["number"], delete_branch=True)
        assert _observe_merge(engine, role_engines, monkeypatch)["status"] == "merged"
        assert _sweep(role_engines) == {"started": 0, "finished": 0}
    finally:
        github.close()

    with engine.connect() as connection:
        queued = (
            connection.execute(
                text(
                    "SELECT kind FROM job WHERE payload->>'asset_id' = :a AND key LIKE 'verify:%'"
                ),
                {"a": str(image.id)},
            )
            .scalars()
            .all()
        )
    assert queued and set(queued) == {"scan.image"}
    with Session(engine) as session:
        assert session.get(Finding, finding.id).state == "verifying"

    rescan = _image_scan(engine, image.id, estate["package"], run_id=_run_id(engine))
    assert _sweep(role_engines) == {"started": 0, "finished": 1}

    record_id = change["id"]
    shown = approver.get(f"/api/v1/change-records/{record_id}")
    assert shown.status_code == 200
    body = shown.json()
    assert body["state"] == "verified"
    assert [(v["state"], v["scan_run_id"]) for v in body["verifications"]] == [
        ("resolved", str(rescan.id))
    ]
    with Session(engine) as session:
        resolved = session.get(Finding, finding.id)
        assert resolved.state == "resolved"
        evidence = (
            session.execute(
                text(
                    "SELECT source_ref FROM evidence "
                    "WHERE finding_id = :f AND kind = 'verification'"
                ),
                {"f": finding.id},
            )
            .scalars()
            .all()
        )
    assert evidence == [f"change_record:{record_id}"]
    assert _audit(engine, f"change_record:{record_id}") == [
        "APPROVAL_PROPOSED",
        "APPROVERS_NOTIFIED",
        "APPROVAL_CHALLENGE_ISSUED",
        "APPROVAL_CHALLENGE_REQUESTED",
        "GRANT_ISSUED",
        "APPROVAL_SUBMITTED",
        "GRANT_CLAIMED",
        "CHANGE_APPLIED",
        "CHANGE_HEALTH_PASSED",
        "CHANGE_MERGE_OBSERVED",
    ]
    assert _audit(engine, f"finding:{finding.id}")[-2:] == ["FINDING_VERIFYING", "FINDING_RESOLVED"]
    with Session(engine) as session:
        assert verify_chain(session)["intact"] is True
