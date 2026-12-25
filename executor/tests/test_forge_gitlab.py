from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta

import pytest
from fake_github import make_diff
from fake_gitlab import TOKEN, FakeGitLab

from athena_executor.actions.base import ActionRequest
from athena_executor.actions.forge import (
    ACTION,
    BranchTaken,
    OpenPullRequest,
    RollbackIncomplete,
    locate,
)
from athena_executor.canonical import sha256_hex
from athena_executor.credentials import ApplyContext, CredentialUnavailable, context_factory
from athena_executor.grants import VerifiedGrant
from athena_executor.registry import ActionRegistry
from athena_executor.runner import Runner, RunStatus

HOST = "gitlab.example.com"
TARGET = f"{HOST}/group/sub/app"
GRANT_ID = "1d7c9a52-3b1e-4f0a-9c55-2a7f0e9b6d10"
PROXY = "executor-egress:3129"
CREDENTIAL = f"forge.{HOST}"
HOSTS = f"github.com=github,{HOST}=gitlab"
REQS = b"requests==2.32.3\nidna==3.7\n"
UPGRADED = b"requests==2.32.4\nidna==3.7\n"
NOTICE = b"pinned by athena\n"


class Vault:
    def __init__(self) -> None:
        self.opened: list[str] = []

    def open(self, name: str) -> bytes:
        self.opened.append(name)
        if name != CREDENTIAL:
            raise CredentialUnavailable(name)
        return TOKEN.encode()


@pytest.fixture
def gitlab():
    fake = FakeGitLab({"requirements.txt": REQS, "README": b"hi\n", "old.txt": b"bye\n"})
    yield fake
    fake.close()


def diff_text() -> str:
    return make_diff(
        {
            "requirements.txt": (REQS, UPGRADED),
            "NOTICE": (None, NOTICE),
            "old.txt": (b"bye\n", None),
        }
    )


def parameters(gitlab: FakeGitLab, **override) -> dict:
    diff = override.pop("diff", diff_text())
    values = {
        "branch": "athena/pypi/requests-2.32.4",
        "base": "main",
        "base_commit": gitlab.base_commit,
        "diff": diff,
        "diff_sha256": hashlib.sha256(diff.encode()).hexdigest(),
        "title": "Update requests from 2.32.3 to 2.32.4",
        "body": "Athena upgrades `requests`.",
        "egress": [HOST],
        "credentials": [CREDENTIAL],
    }
    values.update(override)
    return values


def action(gitlab: FakeGitLab) -> OpenPullRequest:
    return OpenPullRequest(forge_hosts=HOSTS, http_factory=gitlab.http)


def applying(params: dict, vault: Vault | None = None) -> ActionRequest:
    context = ApplyContext(GRANT_ID, params, credentials=vault or Vault(), egress_proxy=PROXY)
    return ActionRequest(TARGET, params, context=context)


def grant(params: dict, dry_run_hash: str) -> VerifiedGrant:
    now = datetime(2026, 12, 21, 12, 0, tzinfo=UTC)
    return VerifiedGrant(
        action=ACTION,
        target=TARGET,
        parameters=params,
        dry_run_hash=dry_run_hash,
        key_id="k",
        nonce="n",
        issued_at=now,
        expires_at=now + timedelta(minutes=5),
        payload={"action": ACTION, "target": TARGET, "parameters": params, "grant_id": GRANT_ID},
    )


def test_gitlab_locations_allow_nested_groups():
    from athena_executor.actions.forge import parse_forge_hosts

    location = locate(TARGET, parse_forge_hosts(HOSTS))
    assert (location.kind, location.api_host, location.api_prefix) == ("gitlab", HOST, "/api/v4")
    assert (location.owner, location.repo) == ("group/sub", "app")
    with pytest.raises(ValueError):
        locate("github.com/group/sub/app", parse_forge_hosts(HOSTS))


def test_the_plan_is_the_same_shape_and_needs_the_gitlab_scope(gitlab):
    params = parameters(gitlab)
    plan = action(gitlab).plan(ActionRequest(TARGET, params))
    assert plan == {
        "action": ACTION,
        "target": TARGET,
        "branch": params["branch"],
        "diff_sha256": params["diff_sha256"],
    }
    with pytest.raises(ValueError, match="egress"):
        action(gitlab).plan(ActionRequest(TARGET, parameters(gitlab, egress=["api.github.com"])))
    with pytest.raises(ValueError, match=CREDENTIAL):
        action(gitlab).plan(
            ActionRequest(TARGET, parameters(gitlab, credentials=["forge.github.com"]))
        )
    assert gitlab.requests == []


def test_apply_commits_the_diff_and_opens_the_merge_request(gitlab):
    vault = Vault()
    params = parameters(gitlab)
    request = applying(params, vault)
    forge = action(gitlab)
    plan = forge.plan(request)
    applied = forge.apply(request, plan)

    branch = params["branch"]
    assert gitlab.branches[branch] == applied["commit"]
    assert gitlab.file_at(branch, "requirements.txt") == UPGRADED
    assert gitlab.file_at(branch, "NOTICE") == NOTICE
    assert gitlab.file_at(branch, "old.txt") is None
    assert gitlab.file_at(branch, "README") == b"hi\n"
    commit = gitlab.commits[applied["commit"]]
    assert commit["parent_ids"] == [gitlab.base_commit]
    assert commit["message"].endswith(f"Athena-Plan: {sha256_hex(plan)}\n")
    [merge] = gitlab.open_merges()
    assert (merge["iid"], merge["target_branch"]) == (applied["number"], "main")
    assert merge["description"] == params["body"]
    assert vault.opened and set(vault.opened) == {CREDENTIAL}
    route, host, port = gitlab.tunnels[0]
    assert (route.host, host, port) == ("executor-egress", HOST, 443)
    assert forge.verify(request, plan, applied) is True
    assert forge.verify(request, plan, None) is True


def test_apply_is_idempotent_and_resumes_after_a_failed_merge_request(gitlab):
    params = parameters(gitlab)
    request = applying(params)
    forge = action(gitlab)
    plan = forge.plan(request)
    gitlab.failures[("POST", "/merge_requests")] = 502
    with pytest.raises(Exception, match="502"):
        forge.apply(request, plan)
    pushed = gitlab.branches[params["branch"]]
    gitlab.failures.clear()
    first = forge.apply(request, plan)
    second = forge.apply(request, plan)
    assert first["commit"] == second["commit"] == pushed
    assert len(gitlab.merges) == 1


def test_a_branch_with_other_content_is_refused_and_left_alone(gitlab):
    params = parameters(gitlab)
    gitlab.branches[params["branch"]] = gitlab.base_commit
    request = applying(params)
    forge = action(gitlab)
    plan = forge.plan(request)
    with pytest.raises(BranchTaken):
        forge.apply(request, plan)
    forge.rollback(request, plan, None)
    assert gitlab.branches[params["branch"]] == gitlab.base_commit


def test_a_commit_with_extra_files_is_not_ours(gitlab):
    params = parameters(gitlab)
    request = applying(params)
    forge = action(gitlab)
    plan = forge.plan(request)
    files = dict(gitlab.commits[gitlab.base_commit]["files"])
    files.update({"requirements.txt": UPGRADED, "NOTICE": NOTICE, "evil.sh": b"x\n"})
    files.pop("old.txt")
    message = f"{params['title']}\n\nAthena-Plan: {sha256_hex(plan)}\n"
    gitlab.branches[params["branch"]] = gitlab._commit(files, [gitlab.base_commit], message)
    with pytest.raises(BranchTaken):
        forge.apply(request, plan)


def test_a_base_file_that_differs_from_the_diff_is_refused(gitlab):
    params = parameters(gitlab, diff=make_diff({"requirements.txt": (b"x\n", UPGRADED)}))
    request = applying(params)
    forge = action(gitlab)
    with pytest.raises(Exception, match="not the diffed file"):
        forge.apply(request, forge.plan(request))
    assert params["branch"] not in gitlab.branches


def test_rollback_closes_the_merge_request_and_deletes_the_branch(gitlab):
    params = parameters(gitlab)
    request = applying(params)
    forge = action(gitlab)
    plan = forge.plan(request)
    applied = forge.apply(request, plan)
    forge.rollback(request, plan, applied)
    assert params["branch"] not in gitlab.branches
    assert gitlab.open_merges() == []
    forge.rollback(request, plan, None)
    assert forge.verify(request, plan, None) is False
    assert gitlab.branches["main"] == gitlab.base_commit


def test_verify_fails_on_a_closed_merge_request_or_another_base(gitlab):
    params = parameters(gitlab, base=None)
    request = applying(params)
    forge = action(gitlab)
    plan = forge.plan(request)
    applied = forge.apply(request, plan)
    assert applied["base"] == "main"
    gitlab.merges[0]["target_branch"] = "release"
    assert forge.verify(request, plan, applied) is False
    gitlab.merges[0]["target_branch"] = "main"
    gitlab.merges[0]["state"] = "closed"
    assert forge.verify(request, plan, applied) is False


def test_runner_round_trip_and_recovery(gitlab):
    params = parameters(gitlab)
    forge = action(gitlab)
    runner = Runner(ActionRegistry([forge]), context_factory(Vault(), PROXY))
    plan = forge.plan(ActionRequest(TARGET, params))
    assert runner.run(grant(params, "0" * 64)).status == RunStatus.REFUSED
    assert gitlab.requests == []
    done = runner.run(grant(params, sha256_hex(plan)))
    assert done.status == RunStatus.VERIFIED, done.reason
    assert runner.recover(grant(params, sha256_hex(plan)), plan).status == RunStatus.VERIFIED


def test_runner_rolls_back_a_half_done_apply_on_recovery(gitlab):
    params = parameters(gitlab)
    forge = action(gitlab)
    runner = Runner(ActionRegistry([forge]), context_factory(Vault(), PROXY))
    plan = forge.plan(ActionRequest(TARGET, params))
    gitlab.failures[("GET", "/merge_requests")] = 500
    assert runner.run(grant(params, sha256_hex(plan))).status == RunStatus.ROLLBACK_FAILED
    gitlab.failures.clear()
    assert runner.recover(grant(params, sha256_hex(plan)), plan).status == RunStatus.ROLLED_BACK
    assert params["branch"] not in gitlab.branches


def test_rollback_reports_a_branch_that_remains_and_a_merge_that_landed(gitlab):
    params = parameters(gitlab)
    request = applying(params)
    forge = action(gitlab)
    plan = forge.plan(request)
    applied = forge.apply(request, plan)
    assert forge.reference(request, plan, None) == forge.reference(request, plan, applied)

    gitlab.failures[("DELETE", "/repository/branches/")] = 404
    with pytest.raises(RollbackIncomplete, match="still exists"):
        forge.rollback(request, plan, applied)
    gitlab.failures.clear()

    gitlab.merges[0]["state"] = "merged"
    with pytest.raises(RollbackIncomplete, match="already merged"):
        forge.rollback(request, plan, applied)
