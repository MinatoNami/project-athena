from __future__ import annotations

import pathlib
import uuid
from collections.abc import Mapping
from typing import Any

import pytest

from athena.approvals import connector_plans, host_plans
from athena.approvals.plans import IRREVERSIBLE_ACTIONS, OwnAddress, dry_run
from athena.config import get_settings
from athena.remediation import workspace as ws
from athena.remediation.upgrade import Upgrade, npm_edit, requirements_edit

FINDING = "finding:0b6f8c1e-3c1d-4a8e-9d6e-2f1a7b9c0d11"
CODE_FINDING = "code_finding:7a1e2c3d-4b5f-4a6e-8d7c-9b0a1f2e3d4c"
NODE = "node:5d1f0b8e-1c2a-4e3b-9f4d-6a7b8c9d0e1f"
REPO = "https://github.com/example/service"
FORGE_REPO = "github.com/example/service"
PAT = "personal_access_token"  # noqa: S105
UNUSABLE = "!"

GITHUB = {
    "provider": "github",
    "token_kind": PAT,
    "credential": "leaked",
    "credentials": ["leaked"],
    "egress": ["api.github.com:443"],
}
GITLAB = {
    "provider": "gitlab",
    "host": "gitlab.example.com",
    "credential": "leaked",
    "credentials": ["leaked"],
    "egress": ["gitlab.example.com:443"],
}
SLACK = {
    "provider": "slack",
    "credential": "leaked",
    "credentials": ["leaked"],
    "egress": ["slack.com:443"],
}
AWS_VALIDATE = {
    "provider": "aws",
    "credential": "leaked",
    "credentials": ["leaked"],
    "egress": ["sts.amazonaws.com:443"],
}
AWS_REVOKE = {
    "provider": "aws",
    "credential": "leaked",
    "admin_credential": "iam-admin",
    "credentials": ["leaked", "iam-admin"],
    "egress": ["iam.amazonaws.com:443", "sts.amazonaws.com:443"],
    "access_key_id": "AKIAIOSFODNN7EXAMPLE",
    "user_name": "deploy",
    "owner_confirmed_by": "alice",
    "credential_revisions": {"leaked": "a" * 64, "iam-admin": "b" * 64},
}
OWNER = {
    "owner_confirmed_by": "alice (owner)",
    "credential_revisions": {"leaked": "a" * 64},
}
ROTATED = {**OWNER, "replacement_confirmed": True}
PIN = {
    "branch": "athena/pin/pypi/agent-framework-1.26.0",
    "diff_sha256": "a" * 64,
    "ecosystem": "pypi",
    "package": "agent-framework",
    "from_version": "1.26.1",
    "to_version": "1.26.0",
}

VALID: list[tuple[str, str, dict[str, Any]]] = [
    ("secret.validate", FINDING, GITHUB),
    ("secret.validate", FINDING, {**GITHUB, "token_kind": "installation_token"}),
    ("secret.validate", CODE_FINDING, GITLAB),
    ("secret.validate", FINDING, SLACK),
    ("secret.validate", FINDING, AWS_VALIDATE),
    ("credential.revoke", FINDING, {**GITHUB, **OWNER}),
    ("credential.revoke", CODE_FINDING, {**GITLAB, **OWNER}),
    ("credential.revoke", FINDING, {**SLACK, **OWNER}),
    ("credential.revoke", FINDING, AWS_REVOKE),
    ("secret.rotate", FINDING, {**GITHUB, **ROTATED}),
    ("secret.rotate", FINDING, {**AWS_REVOKE, "replacement_confirmed": True}),
    ("indicator.block", NODE, {"indicator": "8.8.4.4", "direction": "outbound"}),
    ("indicator.block", NODE, {"indicator": "2606:4700:4700::/48", "direction": "both"}),
    ("package.pin", REPO, PIN),
]
INVALID: list[tuple[str, str, dict[str, Any]]] = [
    ("secret.validate", "asset:1", GITHUB),
    ("secret.validate", FINDING, {**GITHUB, "egress": ["evil.example:443"]}),
    ("secret.validate", FINDING, {**GITHUB, "token_kind": "oauth"}),
    ("secret.validate", FINDING, {**GITLAB, "host": "127.0.0.1"}),
    ("secret.validate", FINDING, {**SLACK, **OWNER}),
    ("credential.revoke", FINDING, GITHUB),
    ("credential.revoke", FINDING, {**GITHUB, "owner_confirmed_by": "alice"}),
    ("secret.rotate", FINDING, {**GITHUB, **OWNER}),
    ("credential.revoke", FINDING, {**AWS_REVOKE, "credentials": ["leaked"]}),
    ("indicator.block", NODE, {"indicator": "10.0.0.1", "direction": "inbound"}),
    ("indicator.block", NODE, {"indicator": "8.0.0.0/8", "direction": "inbound"}),
    ("indicator.block", "node:x", {"indicator": "8.8.8.8", "direction": "inbound"}),
    ("package.pin", REPO, {**PIN, "to_version": "1.26.1"}),
]


class _Helper:
    def perform(self, node_id: str, verb: str, parameters: Mapping[str, Any]) -> Mapping[str, Any]:
        return {"present": True}


class _Forge:
    def check(self, request: Any) -> None:
        return None

    def open(self, request: Any) -> Mapping[str, Any]:
        return {"number": 1}

    def is_open(self, request: Any, opened: Any) -> bool:
        return True

    def close(self, request: Any, opened: Any) -> None:
        return None


def _executor_runner():
    from athena_executor.registry import default_registry
    from athena_executor.runner import Runner

    return Runner(default_registry(host=_Helper(), pulls=_Forge()))


@pytest.mark.parametrize(("action", "target", "parameters"), VALID)
def test_core_and_executor_plan_the_same_digest(action, target, parameters):
    from athena_executor.actions.base import ActionRequest

    plan, digest = dry_run(action, target, parameters)
    executed = _executor_runner().dry_run(action, ActionRequest(target, parameters))

    assert executed.plan == plan
    assert executed.digest == digest


@pytest.mark.parametrize(("action", "target", "parameters"), INVALID)
def test_core_and_executor_refuse_the_same_parameters(action, target, parameters):
    from athena_executor.actions.base import ActionRequest

    with pytest.raises(ValueError):
        dry_run(action, target, parameters)
    with pytest.raises(ValueError):
        _executor_runner().dry_run(action, ActionRequest(target, parameters))


def test_the_core_planners_are_copies_of_the_executor_planners():
    root = pathlib.Path(__file__).resolve().parents[2]
    executor = root / "executor" / "athena_executor" / "actions"
    for module in (connector_plans, host_plans):
        name = pathlib.Path(module.__file__).name
        assert pathlib.Path(module.__file__).read_bytes() == (executor / name).read_bytes()


def test_revocations_are_irreversible_and_carry_the_owner_confirmation():
    assert {"credential.revoke", "secret.rotate"} == IRREVERSIBLE_ACTIONS
    plan, _ = dry_run("secret.rotate", FINDING, {**GITHUB, **ROTATED})
    assert plan["reversible"] is False
    assert plan["preconditions"] == {
        "owner_confirmed_by": "alice (owner)",
        "replacement_confirmed": True,
    }
    assert plan["credential_revisions"] == {"leaked": "a" * 64}
    assert plan["verify"] == "rejected: GET https://api.github.com/user"
    assert "leaked" == plan["credential"]


def test_an_indicator_covering_athenas_own_address_is_refused(monkeypatch):
    monkeypatch.setattr(get_settings(), "athena_networks", ["8.8.4.0/24", "2606:4700::/32"])
    with pytest.raises(OwnAddress):
        dry_run("indicator.block", NODE, {"indicator": "8.8.4.4", "direction": "inbound"})
    with pytest.raises(OwnAddress):
        dry_run("indicator.block", NODE, {"indicator": "8.8.0.0/16", "direction": "inbound"})
    with pytest.raises(OwnAddress):
        dry_run(
            "indicator.block", NODE, {"indicator": "2606:4700:4700::/48", "direction": "inbound"}
        )
    plan, _ = dry_run("indicator.block", NODE, {"indicator": "1.1.1.1", "direction": "inbound"})
    assert plan["host_action"] == {
        "verb": "host.firewall_block",
        "parameters": {"cidr": "1.1.1.1/32", "direction": "inbound"},
    }


def test_an_exact_pin_never_leaves_a_range_open_to_the_bad_version():
    pin = Upgrade("pypi", "agent-framework", "1.26.1", "1.26.0", exact=True)
    assert requirements_edit("agent-framework>=1.20\n", pin, path="r.txt") == (
        "agent-framework==1.26.0\n"
    )
    npm = Upgrade("npm", "left-pad", "1.3.1", "1.3.0", exact=True)
    text = '{\n  "dependencies": {\n    "left-pad": "^1.3.1"\n  }\n}\n'
    assert '"left-pad": "1.3.0"' in npm_edit(text, npm)
    assert ws.branch_stem(pin) == "athena/pin/pypi/agent-framework-1.26.0"


def test_a_pin_workspace_plans_package_pin(monkeypatch, tmp_path):
    from tests.test_patch_workspace import FakeSandbox, install, make_repo, ok, target

    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.setattr(get_settings(), "work_dir", str(work))
    repo = make_repo(
        tmp_path / "fixture-pin",
        {
            "requirements.txt": "agent-framework>=1.26\n",
            "tests/test_app.py": "def test_ok():\n    assert True\n",
        },
    )
    sandbox = install(monkeypatch, FakeSandbox(work, repo))
    sandbox.on("python", "-m", "pytest", handler=lambda s, w: ok("1 passed"))
    pin = Upgrade("pypi", "agent-framework", "1.26.1", "1.26.0", exact=True)

    outcome = ws.prepare_workspace(target(pin))

    assert outcome.status == ws.PROPOSED, outcome.reason
    assert "-agent-framework>=1.26\n+agent-framework==1.26.0" in outcome.diff
    assert outcome.dry_run["action"] == "package.pin"
    assert outcome.dry_run["refused_versions"] == ["1.26.1"]
    _, digest = dry_run(
        "package.pin",
        "github.com/acme/app",
        ws.pin_parameters(branch=outcome.branch, diff_sha256=outcome.diff_sha256, upgrade=pin),
    )
    assert outcome.digest == digest


def _malicious_finding(session, *, clean_installed_elsewhere: bool = False):
    from athena.db.models import (
        Asset,
        AssetComponent,
        Component,
        Finding,
        ScanRun,
        Vulnerability,
    )

    tag = uuid.uuid4().hex[:8]
    asset = Asset(
        kind="repository",
        identity_key=f"repo:{tag}",
        display_name=f"github.com/acme/{tag}",
        attributes={"clone_url": f"https://github.com/acme/{tag}.git", "default_branch": "main"},
    )
    component = Component(ecosystem="PyPI", name=f"agent-framework-{tag}", version="1.26.1")
    vulnerability = Vulnerability(
        id=f"MAL-2026-{tag}", summary="malware", malicious=True, content_hash=f"h-{tag}"
    )
    session.add_all([asset, component, vulnerability])
    session.flush()
    run = ScanRun(asset_id=asset.id, kind="sbom", tool="fixture", status="succeeded")
    session.add(run)
    session.flush()
    session.add(
        AssetComponent(
            asset_id=asset.id,
            component_id=component.id,
            scope="direct",
            install_path="/r.txt",
            scan_run_id=run.id,
        )
    )
    finding = Finding(
        group_key=vulnerability.id,
        vulnerability_id=vulnerability.id,
        asset_id=asset.id,
        component_id=component.id,
        state="discovered",
        match_method="ecosystem_range",
        match_confidence=1.0,
        advisory_revision=1,
    )
    session.add(finding)
    if clean_installed_elsewhere:
        bad = Component(ecosystem="PyPI", name=component.name, version="1.26.2")
        other = Vulnerability(
            id=f"MAL-2026-{tag}-2", summary="malware", malicious=True, content_hash=f"h2-{tag}"
        )
        session.add_all([bad, other])
        session.flush()
        session.add(
            Finding(
                group_key=other.id,
                vulnerability_id=other.id,
                asset_id=asset.id,
                component_id=bad.id,
                state="discovered",
                match_method="ecosystem_range",
                match_confidence=1.0,
                advisory_revision=1,
            )
        )
    session.flush()
    return finding


def test_a_pin_target_needs_a_malicious_finding_and_a_clean_version(session):
    finding = _malicious_finding(session, clean_installed_elsewhere=True)

    target = ws.pin_target(session, finding, "1.26.0")
    assert target.upgrade.exact is True
    assert target.upgrade.to_version == "1.26.0"
    assert target.manifest_hint == "/r.txt"

    with pytest.raises(ws.NotPatchable, match="installed"):
        ws.pin_target(session, finding, "1.26.1")
    with pytest.raises(ws.NotPatchable, match="known malicious"):
        ws.pin_target(session, finding, "1.26.2")
    with pytest.raises(ws.NotPatchable, match="not a version"):
        ws.pin_target(session, finding, "1.0 && rm")


def test_a_vulnerable_but_not_malicious_finding_is_upgraded_not_pinned(session):
    from tests.test_control import _make_finding

    finding, *_ = _make_finding(session)
    with pytest.raises(ws.NotPatchable, match="malicious"):
        ws.pin_target(session, finding, "1.0.1")


def test_an_irreversible_action_never_gets_standing_approval(session):
    from athena.approvals.controls import configure_autonomy

    with pytest.raises(ValueError, match="irreversible"):
        configure_autonomy(
            session,
            action_class="credential.revoke",
            level=2,
            max_concurrent=None,
            requires_window=False,
            actor="user:admin",
        )
    configured = configure_autonomy(
        session,
        action_class="secret.rotate",
        level=1,
        max_concurrent=1,
        requires_window=False,
        actor="user:admin",
    )
    assert configured.level == 1


def test_a_connector_proposal_targets_its_own_finding(session):
    from athena.approvals.proposals import propose_from_plan
    from athena.db.models import User
    from tests.test_control import _make_finding

    finding, *_ = _make_finding(session)
    requester = User(
        email=f"{uuid.uuid4().hex}@example.invalid", password_hash=UNUSABLE, role="operator"
    )
    session.add(requester)
    session.flush()
    other = FINDING
    with pytest.raises(ValueError, match="same finding"):
        propose_from_plan(
            session,
            action="secret.validate",
            target=other,
            parameters=SLACK,
            finding_id=finding.id,
            requester_id=requester.id,
            requested_by="user:x",
        )
    with pytest.raises(ValueError, match="leaked"):
        propose_from_plan(
            session,
            action="secret.validate",
            target="asset:x",
            parameters=SLACK,
            finding_id=finding.id,
            requester_id=requester.id,
            requested_by="user:x",
        )
    proposal = propose_from_plan(
        session,
        action="secret.validate",
        target=f"finding:{finding.id}",
        parameters=SLACK,
        finding_id=finding.id,
        requester_id=requester.id,
        requested_by="user:x",
    )
    assert proposal is not None


def _applied(session, target: str, observation: dict[str, Any], *, actor: str = "executor"):
    from athena.audit import record

    record(
        session,
        actor=actor,
        action="CHANGE_APPLIED",
        subject=f"change_record:{uuid.uuid4()}",
        detail={
            "action": observation.pop("_action", "secret.validate"),
            "result": "verified",
            "observation": observation,
        },
    )


def test_a_validation_result_is_recorded_on_the_finding(session):
    from athena.approvals.observations import record_observations
    from tests.test_control import _make_finding

    finding, *_ = _make_finding(session)
    target = f"finding:{finding.id}"
    _applied(
        session,
        target,
        {
            "kind": "secret_validation",
            "target": target,
            "provider": "github",
            "token_kind": PAT,
            "live": True,
            "status": 200,
            "identity": "octocat",
            "checked_at": "2026-12-21T12:00:00+00:00",
        },
    )
    _applied(
        session,
        target,
        {"target": target, "provider": "github", "live": None, "status": 500},
    )
    _applied(
        session,
        target,
        {"target": target, "provider": "github", "live": False, "status": 401},
        actor="system:worker",
    )

    counts = record_observations(session)
    session.refresh(finding)

    recorded = finding.detail["secret_validation"]
    assert recorded["live"] is True
    assert recorded["identity"] == "octocat"
    assert recorded["change_record"].startswith("change_record:")
    assert counts["recorded"] == 1
    assert record_observations(session)["recorded"] == 0

    _applied(
        session,
        target,
        {
            "_action": "credential.revoke",
            "kind": "credential_revocation",
            "action": "credential.revoke",
            "target": target,
            "provider": "github",
            "token_kind": PAT,
            "old_credential_rejected": True,
            "revoked_at": "2026-12-21T12:05:00+00:00",
        },
    )
    assert record_observations(session)["recorded"] == 1
    session.refresh(finding)
    assert finding.detail["credential_revocation"]["old_credential_rejected"] is True
    assert finding.detail["secret_validation"]["live"] is True


def test_the_observation_job_is_scheduled_and_not_user_enqueueable():
    from athena.api.routers.jobs import USER_ENQUEUEABLE
    from athena.queue.registry import known_kinds
    from athena.workers.scheduler import SCHEDULE

    assert "connector.observations" in known_kinds()
    assert "connector.observations" in {kind for _, _, kind, _ in SCHEDULE}
    assert "connector.observations" not in USER_ENQUEUEABLE


def test_a_pin_workspace_becomes_a_package_pin_proposal(session):
    from athena.approvals.proposals import get_proposal, propose_from_workspace
    from athena.db.models import PatchWorkspace, User

    finding = _malicious_finding(session)
    requester = User(email=f"{uuid.uuid4().hex}@example.invalid", password_hash=UNUSABLE)
    session.add(requester)
    diff = "--- a/r.txt\n+++ b/r.txt\n-agent-framework>=1.26\n+agent-framework==1.26.0\n"
    pin = Upgrade("pypi", "agent-framework", "1.26.1", "1.26.0", exact=True)
    branch = ws.branch_stem(pin)
    plan = ws.pin_dry_run_plan(
        repository=FORGE_REPO, branch=branch, diff_sha256=ws.diff_digest(diff), upgrade=pin
    )
    row = PatchWorkspace(
        finding_id=finding.id,
        asset_id=finding.asset_id,
        requested_by="user:x",
        status=ws.PROPOSED,
        repository=FORGE_REPO,
        branch=branch,
        ecosystem="pypi",
        package="agent-framework",
        from_version="1.26.1",
        to_version="1.26.0",
        advisory_revision=1,
        diff=diff,
        diff_sha256=ws.diff_digest(diff),
        base_commit="c" * 40,
        test_outcome="passed",
        scope_ok=True,
        dry_run=plan,
        digest=ws.plan_digest(plan),
    )
    session.add(row)
    session.flush()

    proposal = get_proposal(
        session,
        propose_from_workspace(session, row.id, requester_id=requester.id, requested_by="user:x"),
    )

    assert proposal.action == "package.pin"
    assert proposal.dry_run_output["refused_versions"] == ["1.26.1"]
    assert proposal.dry_run_output["rollback"]["reinstall_previous"] is False
    assert proposal.summary.startswith("Pin agent-framework from 1.26.1 to 1.26.0")
    assert proposal.parameters["base_commit"] == "c" * 40
    assert proposal.parameters["diff"] == diff
    assert proposal.parameters["credentials"] == ["forge.github.com"]
    assert proposal.parameters["egress"] == ["api.github.com"]
    assert proposal.parameters["ecosystem"] == "pypi"
