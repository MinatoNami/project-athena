from __future__ import annotations

import hashlib
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import text
from sqlalchemy.orm import sessionmaker

from tests import test_approvals_api as shared
from tests.signer_support import wipe_signer_state

_audited = shared._audited
_client = shared._client
api = shared.api
authenticators = shared.authenticators
grant_key = shared.grant_key
mandate_key = shared.mandate_key
signer_http = shared.signer_http
signer_service = shared.signer_service
users = shared.users

NOOP = {"action": "noop", "target": "asset:fixture"}


@pytest.fixture(autouse=True)
def controls(engine):
    def reset():
        with engine.begin() as connection:
            connection.execute(text("DELETE FROM change_window"))
            connection.execute(text("DELETE FROM action_autonomy WHERE action_class <> 'noop'"))
            connection.execute(
                text(
                    "UPDATE action_autonomy SET level = 1, max_concurrent = NULL, "
                    "requires_window = false WHERE action_class = 'noop'"
                )
            )
            connection.execute(
                text("DELETE FROM notification WHERE group_key LIKE 'change.pending_approval:%'")
            )

    reset()
    yield
    reset()


def _propose(client, **body):
    answer = client.post("/api/v1/approvals/proposals", json={**NOOP, **body})
    assert answer.status_code == 201, answer.text
    return answer.json()


def _challenge(client, record_id):
    return client.post(f"/api/v1/change-records/{record_id}/approval-challenge")


def _approve(client, record_id, authenticator):
    issued = _challenge(client, record_id)
    assert issued.status_code == 200, issued.text
    challenge = issued.json()
    return client.post(
        f"/api/v1/change-records/{record_id}/approvals",
        json={
            "challenge_id": challenge["challenge_id"],
            "credential": authenticator.assertion(challenge["challenge"]),
        },
    )


def _configure(admin, action="noop", **body):
    answer = admin.post(f"/api/v1/approvals/autonomy/{action}", json={"level": 1, **body})
    assert answer.status_code == 200, answer.text
    return answer.json()


def _window(admin, kind, **extra):
    now = datetime.now(UTC)
    body = {
        "kind": kind,
        "starts_at": (now - timedelta(hours=1)).isoformat(),
        "ends_at": (now + timedelta(hours=1)).isoformat(),
        "reason": f"{kind} for the test",
        **extra,
    }
    answer = admin.post("/api/v1/approvals/windows", json=body)
    assert answer.status_code == 201, answer.text
    return answer.json()


def _grants(engine, record_id):
    with engine.connect() as connection:
        return connection.execute(
            text("SELECT count(*) FROM approval_grant WHERE change_record_id = :id"),
            {"id": uuid.UUID(record_id)},
        ).scalar_one()


def _denials(engine, action, record_id):
    with engine.connect() as connection:
        return [
            row.detail
            for row in connection.execute(
                text("SELECT detail FROM audit_event WHERE action = :a AND subject = :s"),
                {"a": action, "s": f"change_record:{record_id}"},
            )
        ]


@pytest.fixture
def finding(engine):
    from tests.test_control import _make_finding

    with sessionmaker(bind=engine, expire_on_commit=False)() as session:
        made, asset, component, vulnerability = _make_finding(session)
        session.commit()
    ids = {
        "finding": made.id,
        "asset": asset.id,
        "component": component.id,
        "vulnerability": vulnerability.id,
    }
    yield ids
    with engine.begin() as connection:
        wipe_signer_state(connection)
        connection.execute(
            text("DELETE FROM patch_workspace WHERE finding_id = :id"), {"id": ids["finding"]}
        )
        connection.execute(text("DELETE FROM finding WHERE id = :id"), {"id": ids["finding"]})
        connection.execute(
            text("DELETE FROM vulnerability WHERE id = :id"), {"id": ids["vulnerability"]}
        )
        connection.execute(text("DELETE FROM component WHERE id = :id"), {"id": ids["component"]})
        connection.execute(text("DELETE FROM asset WHERE id = :id"), {"id": ids["asset"]})


def test_a_proposal_carries_evidence_and_notifies_approvers(engine, api, users):
    operator = _client(api, users, "operator")
    proposed = _propose(operator)
    record_id = proposed["change_record"]["id"]
    assert proposed["state"] == "ready"
    assert proposed["autonomy"]["level"] == 1
    assert proposed["notified_at"] is not None
    assert proposed["change_record"]["dry_run_output"] == {
        "action": "noop",
        "target": "asset:fixture",
        "changes": [],
    }
    assert {
        "kind": "dry_run",
        "digest": proposed["change_record"]["dry_run_digest"],
        "planner": "noop",
    } in proposed["evidence"]
    assert _audited(engine, "APPROVAL_PROPOSED", f"change_record:{record_id}") == 1
    assert _audited(engine, "APPROVERS_NOTIFIED", f"change_record:{record_id}") == 1
    with engine.connect() as connection:
        notified = connection.execute(
            text("SELECT count(*) FROM notification WHERE group_key = :k"),
            {"k": f"change.pending_approval:{record_id}"},
        ).scalar_one()
    assert notified == 1

    viewer = _client(api, users, "viewer", step_up=False)
    listed = viewer.get("/api/v1/approvals/proposals").json()["proposals"]
    assert [p["id"] for p in listed] == [proposed["id"]]
    assert listed[0]["autonomy_level"] == 1
    assert listed[0]["change_record"]["requester_id"] == str(users["operator"][0])
    assert "evidence" not in listed[0]
    detail = viewer.get(f"/api/v1/approvals/proposals/{proposed['id']}").json()
    assert detail["evidence"] == proposed["evidence"]
    assert viewer.post("/api/v1/approvals/proposals", json=NOOP).status_code == 403


def test_the_requester_never_approves_their_own_change(
    engine, api, users, authenticators, monkeypatch
):
    admin = _client(api, users, "admin")
    own = _propose(admin)["change_record"]["id"]

    refused = _challenge(admin, own)
    assert refused.status_code == 403
    assert "own change" in refused.json()["detail"]
    assert _denials(engine, "APPROVAL_CHALLENGE_DENIED", own)[-1]["checked_by"] == "core"
    submitted = admin.post(
        f"/api/v1/change-records/{own}/approvals",
        json={"challenge_id": str(uuid.uuid4()), "credential": {}},
    )
    assert submitted.status_code == 403
    assert _denials(engine, "APPROVAL_DENIED", own)[-1]["code"] == "self_approval"

    from athena.api.routers import approvals

    monkeypatch.setattr(approvals, "separation_of_duties", lambda change, principal: None)
    rechecked = _challenge(admin, own)
    assert rechecked.status_code == 403
    assert "own change" in rechecked.json()["detail"]
    assert _audited(engine, "APPROVAL_CHALLENGE_REFUSED", f"change_record:{own}") == 1
    assert _grants(engine, own) == 0

    monkeypatch.undo()
    operator = _client(api, users, "operator")
    theirs = _propose(operator)["change_record"]["id"]
    approver = _client(api, users, "approver")
    granted = _approve(approver, theirs, authenticators["approver"])
    assert granted.status_code == 200, granted.text
    assert _grants(engine, theirs) == 1


def test_level_zero_recommends_and_level_two_is_refused(engine, api, users, authenticators):
    admin = _client(api, users, "admin")
    _configure(admin, level=0)
    operator = _client(api, users, "operator")
    proposed = _propose(operator)
    assert proposed["autonomy"]["level"] == 0
    assert proposed["notified_at"] is None
    record_id = proposed["change_record"]["id"]

    approver = _client(api, users, "approver")
    refused = _challenge(approver, record_id)
    assert refused.status_code == 403
    assert "level 0" in refused.json()["detail"]
    assert _denials(engine, "APPROVAL_CHALLENGE_DENIED", record_id)[-1]["code"] == (
        "recommend_only"
    )

    deferred = admin.post("/api/v1/approvals/autonomy/noop", json={"level": 2})
    assert deferred.status_code == 422
    assert "deferred" in deferred.json()["detail"]
    assert admin.post("/api/v1/approvals/autonomy/noop", json={"level": 3}).status_code == 422
    assert approver.post("/api/v1/approvals/autonomy/noop", json={"level": 1}).status_code == 403

    _configure(admin, level=1)
    assert _approve(approver, record_id, authenticators["approver"]).status_code == 200

    unknown = admin.get("/api/v1/approvals/autonomy").json()
    assert unknown["default_level"] == 0
    assert _audited(engine, "AUTONOMY_CONFIGURED", "action_class:noop") >= 2


def test_freezes_and_maintenance_windows_gate_approval(engine, api, users, authenticators):
    admin = _client(api, users, "admin")
    operator = _client(api, users, "operator")
    approver = _client(api, users, "approver")
    record_id = _propose(operator)["change_record"]["id"]

    issued = _challenge(approver, record_id).json()
    freeze = _window(admin, "freeze")
    late = approver.post(
        f"/api/v1/change-records/{record_id}/approvals",
        json={
            "challenge_id": issued["challenge_id"],
            "credential": authenticators["approver"].assertion(issued["challenge"]),
        },
    )
    assert late.status_code == 423
    assert "freeze" in late.json()["detail"]
    assert _grants(engine, record_id) == 0
    assert _challenge(approver, record_id).status_code == 423

    other = _window(admin, "freeze", action_class="firewall.block")
    assert admin.post(f"/api/v1/approvals/windows/{freeze['id']}/cancel").status_code == 200
    assert admin.post(f"/api/v1/approvals/windows/{freeze['id']}/cancel").status_code == 404
    assert _challenge(approver, record_id).status_code == 200
    assert other["action_class"] == "firewall.block"

    _configure(admin, requires_window=True)
    outside = _challenge(approver, record_id)
    assert outside.status_code == 423
    assert "maintenance window" in outside.json()["detail"]
    future = datetime.now(UTC) + timedelta(days=1)
    _window(
        admin,
        "maintenance",
        starts_at=future.isoformat(),
        ends_at=(future + timedelta(hours=2)).isoformat(),
    )
    assert _challenge(approver, record_id).status_code == 423
    _window(admin, "maintenance", action_class="noop")
    assert _approve(approver, record_id, authenticators["approver"]).status_code == 200

    listed = approver.get("/api/v1/approvals/windows").json()["windows"]
    assert {w["kind"] for w in listed} == {"freeze", "maintenance"}
    assert operator.post("/api/v1/approvals/windows", json={}).status_code == 403


def test_the_concurrency_limit_holds_back_further_approvals(engine, api, users, authenticators):
    admin = _client(api, users, "admin")
    _configure(admin, max_concurrent=1)
    operator = _client(api, users, "operator")
    first = _propose(operator)["change_record"]["id"]
    second = _propose(operator)["change_record"]["id"]
    approver = _client(api, users, "approver")
    assert _approve(approver, first, authenticators["approver"]).status_code == 200

    held = _challenge(approver, second)
    assert held.status_code == 409
    assert "approved or applying" in held.json()["detail"]
    assert _denials(engine, "APPROVAL_CHALLENGE_DENIED", second)[-1]["code"] == "concurrency"

    _configure(admin, max_concurrent=2)
    assert _approve(approver, second, authenticators["approver"]).status_code == 200


def _end_grant(engine, grant_id, how):
    with engine.begin() as connection:
        if how == "revoked":
            connection.execute(
                text("UPDATE approval_grant SET state = 'revoked' WHERE id = :id"),
                {"id": grant_id},
            )
            return
        connection.execute(text("ALTER TABLE approval_grant DISABLE TRIGGER USER"))
        connection.execute(
            text(
                "UPDATE approval_grant SET issued_at = now() - interval '1 hour', "
                "expires_at = now() - interval '1 second' WHERE id = :id"
            ),
            {"id": grant_id},
        )
        connection.execute(text("ALTER TABLE approval_grant ENABLE TRIGGER USER"))


@pytest.mark.parametrize("how", ["revoked", "expired"])
def test_a_slot_is_held_only_while_a_grant_can_still_run(
    engine, api, users, authenticators, how
):
    admin = _client(api, users, "admin")
    _configure(admin, max_concurrent=1)
    operator = _client(api, users, "operator")
    first = _propose(operator)["change_record"]["id"]
    second = _propose(operator)["change_record"]["id"]
    approver = _client(api, users, "approver")
    grants = []
    for _ in range(2):
        answer = _approve(approver, first, authenticators["approver"])
        assert answer.status_code == 200, answer.text
        grants.append(answer.json()["grant_id"])

    _end_grant(engine, grants[0], how)
    held = _challenge(approver, second)
    assert held.status_code == 409, "one live grant still holds the slot"

    _end_grant(engine, grants[1], how)
    assert _approve(approver, second, authenticators["approver"]).status_code == 200


def test_a_revised_finding_makes_the_proposal_stale(engine, api, users, authenticators, finding):
    operator = _client(api, users, "operator")
    proposed = _propose(operator, finding_id=str(finding["finding"]))
    record_id = proposed["change_record"]["id"]
    assert proposed["change_record"]["advisory_revision"] == 1
    assert proposed["evidence"][0]["kind"] == "finding"
    approver = _client(api, users, "approver")
    assert _challenge(approver, record_id).status_code == 200

    with engine.begin() as connection:
        connection.execute(
            text("UPDATE vulnerability SET revision = 2 WHERE id = :id"),
            {"id": finding["vulnerability"]},
        )
    viewer = _client(api, users, "viewer", step_up=False)
    shown = viewer.get(f"/api/v1/approvals/proposals/{proposed['id']}").json()
    assert shown["state"] == "stale"

    refused = _challenge(approver, record_id)
    assert refused.status_code == 409
    assert "revised" in refused.json()["detail"]
    with engine.connect() as connection:
        stored = connection.execute(
            text("SELECT state, stale_reason FROM approval_proposal WHERE id = :id"),
            {"id": uuid.UUID(proposed["id"])},
        ).one()
    assert stored.state == "stale"
    assert _audited(engine, "PROPOSAL_STALE", f"change_record:{record_id}") == 1

    with engine.begin() as connection:
        connection.execute(
            text("UPDATE vulnerability SET revision = 1 WHERE id = :id"),
            {"id": finding["vulnerability"]},
        )
    still = _challenge(approver, record_id)
    assert still.status_code == 409
    assert operator.post(f"/api/v1/approvals/proposals/{proposed['id']}/withdraw").status_code == (
        409
    )
    assert _grants(engine, record_id) == 0


def test_a_fleet_change_waits_for_its_canaries(engine, api, users, authenticators):
    operator = _client(api, users, "operator")
    group = str(uuid.uuid4())
    canary = _propose(operator, rollout_group=group, rollout_stage="canary")
    fleet = _propose(operator, target="asset:fleet", rollout_group=group, rollout_stage="fleet")
    approver = _client(api, users, "approver")

    waiting = _challenge(approver, fleet["change_record"]["id"])
    assert waiting.status_code == 409
    assert "canary" in waiting.json()["detail"]
    assert _approve(approver, canary["change_record"]["id"], authenticators["approver"]).status_code
    with engine.begin() as connection:
        connection.execute(text("ALTER TABLE change_record DISABLE TRIGGER change_record_guard"))
        connection.execute(
            text("UPDATE change_record SET state = 'verified' WHERE id = :id"),
            {"id": uuid.UUID(canary["change_record"]["id"])},
        )
        connection.execute(text("ALTER TABLE change_record ENABLE TRIGGER change_record_guard"))
    assert _challenge(approver, fleet["change_record"]["id"]).status_code == 200

    unlabelled = operator.post(
        "/api/v1/approvals/proposals", json={**NOOP, "rollout_stage": "fleet"}
    )
    assert unlabelled.status_code == 422


BASE_COMMIT = "c" * 40


def _workspace(
    engine,
    finding,
    *,
    status="proposed",
    advisory_revision=1,
    repository="github.com/example/service",
    base_commit=BASE_COMMIT,
):
    from athena.remediation.workspace import diff_digest, dry_run_digest

    diff = "--- a/requirements.txt\n+++ b/requirements.txt\n-lib==1.0.0\n+lib==1.0.1\n"
    branch = "athena/pypi/lib-1.0.1"
    diff_sha = diff_digest(diff)
    workspace_id = uuid.uuid4()
    with engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO patch_workspace (id, finding_id, asset_id, requested_by, status, "
                "repository, base_branch, base_commit, branch, ecosystem, package, from_version, "
                "to_version, "
                "advisory_revision, changed_files, scope_ok, diff, diff_sha256, test_outcome, "
                "test_exit_code, dry_run, digest, evidence) VALUES (:id, :finding, :asset, "
                "'user:x', :status, :repo, 'main', :base_commit, :branch, 'pypi', 'lib', '1.0.0', "
                "'1.0.1', :revision, "
                "'[\"requirements.txt\"]'::jsonb, true, :diff, :diff_sha, 'passed', 0, "
                '\'{}\'::jsonb, :digest, \'[{"kind": "osv_fix", "fixed": "1.0.1"}]\'::jsonb)'
            ),
            {
                "id": workspace_id,
                "finding": finding["finding"],
                "asset": finding["asset"],
                "status": status,
                "repo": repository,
                "base_commit": base_commit,
                "branch": branch,
                "revision": advisory_revision,
                "diff": diff,
                "diff_sha": diff_sha,
                "digest": dry_run_digest(
                    repository=repository, branch=branch, diff_sha256=diff_sha
                ),
            },
        )
    return workspace_id, diff, diff_sha


def test_a_proposed_patch_workspace_becomes_a_proposal(engine, api, users, finding):
    workspace_id, diff, diff_sha = _workspace(engine, finding)
    operator = _client(api, users, "operator")
    made = operator.post(f"/api/v1/approvals/proposals/from-workspace/{workspace_id}")
    assert made.status_code == 201, made.text
    proposal = made.json()
    change = proposal["change_record"]
    assert proposal["source"] == "patch_workspace"
    assert proposal["patch_workspace_id"] == str(workspace_id)
    assert proposal["diff"] == diff
    assert change["action"] == "forge.open_pull_request"
    assert change["target"] == "github.com/example/service"
    assert change["parameters"] == {
        "branch": "athena/pypi/lib-1.0.1",
        "base": "main",
        "base_commit": BASE_COMMIT,
        "diff": diff,
        "diff_sha256": diff_sha,
        "title": "Update lib from 1.0.0 to 1.0.1",
        "body": change["parameters"]["body"],
        "egress": ["api.github.com"],
        "credentials": ["forge.github.com"],
    }
    assert str(finding["finding"]) in change["parameters"]["body"]
    assert change["finding_id"] == str(finding["finding"])
    with engine.connect() as connection:
        stored = connection.execute(
            text("SELECT digest FROM patch_workspace WHERE id = :id"), {"id": workspace_id}
        ).scalar_one()
    assert change["dry_run_digest"] == stored
    kinds = [e["kind"] for e in proposal["evidence"]]
    assert kinds[:5] == ["finding", "patch_workspace", "scope", "tests", "dry_run"]
    assert {"kind": "osv_fix", "fixed": "1.0.1"} in proposal["evidence"]
    assert proposal["autonomy"]["level"] == 0
    assert proposal["notified_at"] is None

    again = operator.post(f"/api/v1/approvals/proposals/from-workspace/{workspace_id}")
    assert again.status_code == 409
    approver = _client(api, users, "approver")
    assert _challenge(approver, change["id"]).status_code == 403

    blocked, _, _ = _workspace(engine, finding, status="blocked")
    assert operator.post(f"/api/v1/approvals/proposals/from-workspace/{blocked}").status_code == (
        409
    )
    outdated, _, _ = _workspace(engine, finding, advisory_revision=0)
    stale = operator.post(f"/api/v1/approvals/proposals/from-workspace/{outdated}")
    assert stale.status_code == 409
    assert "revised" in stale.json()["detail"]
    unbased, _, _ = _workspace(engine, finding, base_commit=None)
    no_base = operator.post(f"/api/v1/approvals/proposals/from-workspace/{unbased}")
    assert no_base.status_code == 409
    assert "base commit" in no_base.json()["detail"]
    elsewhere, _, _ = _workspace(engine, finding, repository="git.example.org/a/b")
    unknown = operator.post(f"/api/v1/approvals/proposals/from-workspace/{elsewhere}")
    assert unknown.status_code == 409
    assert "not a configured forge" in unknown.json()["detail"]
    missing = operator.post(f"/api/v1/approvals/proposals/from-workspace/{uuid.uuid4()}")
    assert missing.status_code == 404

    direct = operator.post(
        "/api/v1/change-records",
        json={
            "action": "forge.open_pull_request",
            "target": "https://github.com/example/service",
            "parameters": {"branch": "athena/x", "diff_sha256": hashlib.sha256(b"x").hexdigest()},
        },
    )
    assert direct.status_code == 422
    planned = operator.post(
        "/api/v1/approvals/proposals",
        json={"action": "forge.open_pull_request", "target": "https://github.com/x/y"},
    )
    assert planned.status_code == 422


def _pull_request_parameters(**override):
    diff = override.pop("diff", "diff --git a/x b/x\n")
    values = {
        "branch": "athena/x",
        "base": "main",
        "base_commit": BASE_COMMIT,
        "diff": diff,
        "diff_sha256": hashlib.sha256(diff.encode()).hexdigest(),
        "title": "Update x from 1 to 2",
        "body": "body",
        "egress": ["api.github.com"],
        "credentials": ["forge.github.com"],
    }
    values.update(override)
    return values


def test_the_pull_request_planner_matches_the_workspace_digest():
    from athena.approvals.plans import dry_run
    from athena.remediation.workspace import dry_run_digest

    parameters = _pull_request_parameters()
    plan, planned = dry_run("forge.open_pull_request", "github.com/a/b", parameters)
    assert planned == dry_run_digest(
        repository="github.com/a/b", branch="athena/x", diff_sha256=parameters["diff_sha256"]
    )
    for bad in (
        {"branch": "../x"},
        {"diff_sha256": "XYZ"},
        {"diff_sha256": "0" * 64},
        {"base_commit": "abc"},
        {"title": "a\nb"},
        {"egress": []},
        {"credentials": []},
        {"extra": 1},
    ):
        with pytest.raises(ValueError):
            dry_run("forge.open_pull_request", "github.com/a/b", _pull_request_parameters(**bad))
    trimmed = _pull_request_parameters()
    del trimmed["body"]
    with pytest.raises(ValueError):
        dry_run("forge.open_pull_request", "github.com/a/b", trimmed)


def test_core_and_executor_compute_the_same_pull_request_digest():
    from athena_executor.actions.base import ActionRequest
    from athena_executor.actions.forge import OpenPullRequest
    from athena_executor.runner import plan_digest

    from athena.approvals.plans import dry_run
    from athena.remediation.workspace import diff_digest, dry_run_digest

    diff = (
        "diff --git a/requirements.txt b/requirements.txt\n"
        "index 1111111111111111111111111111111111111111..2222222222222222222222222222222222222222"
        " 100644\n"
        "--- a/requirements.txt\n"
        "+++ b/requirements.txt\n"
        "@@ -1 +1 @@\n"
        "-lib==1.0.0\n"
        "+lib==1.0.1\n"
    )
    parameters = _pull_request_parameters(diff=diff, branch="athena/pypi/lib-1.0.1")
    target = "github.com/acme/app"
    core_plan, core_digest = dry_run("forge.open_pull_request", target, parameters)
    executor_plan = OpenPullRequest().plan(ActionRequest(target, parameters))
    assert executor_plan == core_plan
    assert plan_digest(executor_plan) == core_digest
    assert core_digest == dry_run_digest(
        repository=target, branch="athena/pypi/lib-1.0.1", diff_sha256=diff_digest(diff)
    )

def test_core_and_executor_agree_on_a_gitlab_pull_request_digest():
    from athena_executor.actions.base import ActionRequest
    from athena_executor.actions.forge import OpenPullRequest
    from athena_executor.runner import plan_digest

    from athena.approvals.plans import dry_run
    from athena.config import Settings
    from athena.remediation.forge import grant_scope

    target = "gitlab.com/group/sub/app"
    scope = grant_scope(target, Settings())
    diff = (
        "diff --git a/go.mod b/go.mod\n"
        "index 1111111111111111111111111111111111111111..2222222222222222222222222222222222222222"
        " 100644\n"
        "--- a/go.mod\n"
        "+++ b/go.mod\n"
        "@@ -1 +1 @@\n"
        "-require x v1.0.0\n"
        "+require x v1.0.1\n"
    )
    parameters = _pull_request_parameters(
        diff=diff, egress=list(scope.egress), credentials=list(scope.credentials)
    )
    core_plan, core_digest = dry_run("forge.open_pull_request", target, parameters)
    executor = OpenPullRequest(forge_hosts="gitlab.com=gitlab")
    executor_plan = executor.plan(ActionRequest(target, parameters))
    assert executor_plan == core_plan
    assert plan_digest(executor_plan) == core_digest
