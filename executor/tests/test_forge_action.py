from __future__ import annotations

import base64
import hashlib
import json
from datetime import UTC, datetime, timedelta

import pytest
from fake_github import TOKEN, FakeGitHub, make_diff

from athena_executor.actions.base import ActionRequest
from athena_executor.actions.forge import (
    ACTION,
    BranchTaken,
    ForgeError,
    GitHub,
    OpenPullRequest,
    RollbackIncomplete,
    check_parameters,
    locate,
    parse_forge_hosts,
)
from athena_executor.canonical import sha256_hex
from athena_executor.credentials import ApplyContext, CredentialUnavailable, context_factory
from athena_executor.egress import EgressRefused
from athena_executor.grants import VerifiedGrant
from athena_executor.registry import ActionRegistry
from athena_executor.runner import Runner, RunStatus

TARGET = "github.com/acme/app"
GRANT_ID = "6f1c1b8e-6d55-4b7c-9d0a-1f7e9a0c2b11"
PROXY = "executor-egress:3129"
CREDENTIAL = "forge.github.com"
PACKAGE = b'{\n  "name": "app",\n  "dependencies": {\n    "lodash": "^4.17.20"\n  }\n}\n'
UPGRADED = b'{\n  "name": "app",\n  "dependencies": {\n    "lodash": "^4.17.21"\n  }\n}\n'
LOCK = b'{\n  "lockfileVersion": 3,\n  "lodash": "4.17.20"\n}\n'
RELOCKED = b'{\n  "lockfileVersion": 3,\n  "lodash": "4.17.21"\n}\n'
NOTICE = b"upgraded by athena\n"


@pytest.fixture
def github():
    fake = FakeGitHub({"package.json": PACKAGE, "package-lock.json": LOCK, "README": b"hi\n"})
    yield fake
    fake.close()


def diff_text() -> str:
    return make_diff(
        {
            "package.json": (PACKAGE, UPGRADED),
            "package-lock.json": (LOCK, RELOCKED),
            "NOTICE": (None, NOTICE),
        }
    )


def parameters(github: FakeGitHub, **override) -> dict:
    diff = override.pop("diff", diff_text())
    values = {
        "branch": "athena/npm/lodash-4.17.21",
        "base": "main",
        "base_commit": github.base_commit,
        "diff": diff,
        "diff_sha256": hashlib.sha256(diff.encode()).hexdigest(),
        "title": "Update lodash from 4.17.20 to 4.17.21",
        "body": "Athena upgrades `lodash`.",
        "egress": ["api.github.com"],
        "credentials": [CREDENTIAL],
    }
    values.update(override)
    return values


class Vault:
    def __init__(self) -> None:
        self.opened: list[str] = []

    def open(self, name: str) -> bytes:
        self.opened.append(name)
        if name != CREDENTIAL:
            raise CredentialUnavailable(name)
        return TOKEN.encode()


def action(github: FakeGitHub) -> OpenPullRequest:
    return OpenPullRequest(http_factory=github.http)


def applying(params: dict, vault: Vault | None = None) -> ActionRequest:
    context = ApplyContext(GRANT_ID, params, credentials=vault or Vault(), egress_proxy=PROXY)
    return ActionRequest(TARGET, params, context=context)


def grant(params: dict, dry_run_hash: str) -> VerifiedGrant:
    now = datetime(2026, 12, 21, 12, 0, tzinfo=UTC)
    payload = {"action": ACTION, "target": TARGET, "parameters": params, "grant_id": GRANT_ID}
    return VerifiedGrant(
        action=ACTION,
        target=TARGET,
        parameters=params,
        dry_run_hash=dry_run_hash,
        key_id="k",
        nonce="n",
        issued_at=now,
        expires_at=now + timedelta(minutes=5),
        payload=payload,
    )


def test_plan_is_the_workspace_digest_shape_and_needs_no_network(github):
    params = parameters(github)
    plan = action(github).plan(ActionRequest(TARGET, params))
    assert plan == {
        "action": ACTION,
        "target": TARGET,
        "branch": params["branch"],
        "diff_sha256": params["diff_sha256"],
    }
    assert (
        sha256_hex(plan)
        == hashlib.sha256(
            json.dumps(plan, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
    )
    assert github.requests == []


@pytest.mark.parametrize(
    "change",
    [
        {"diff_sha256": "0" * 64},
        {"branch": "../main"},
        {"branch": "athena/x.lock"},
        {"base_commit": "abc"},
        {"title": "two\nlines"},
        {"egress": []},
        {"egress": ["API.github.com"]},
        {"extra": 1},
    ],
)
def test_plan_refuses_malformed_parameters(github, change):
    params = parameters(github)
    params.update(change)
    with pytest.raises(ValueError):
        action(github).plan(ActionRequest(TARGET, params))


def test_plan_refuses_a_forge_host_outside_the_grants_egress(github):
    params = parameters(github, egress=["registry.npmjs.org"])
    with pytest.raises(ValueError, match="api.github.com is not in the grant's egress list"):
        action(github).plan(ActionRequest(TARGET, params))


def test_plan_refuses_unconfigured_hosts_and_the_wrong_scope_for_gitlab(github):
    with pytest.raises(ValueError, match="not a configured forge"):
        action(github).plan(ActionRequest("example.org/acme/app", parameters(github)))
    gitlab = OpenPullRequest(forge_hosts="gitlab.com=gitlab")
    with pytest.raises(ValueError, match="gitlab.com is not in the grant's egress list"):
        gitlab.plan(ActionRequest("gitlab.com/acme/app", parameters(github)))


def test_forge_locations():
    hosts = parse_forge_hosts("github.com=github, ghe.example.com=github,gitlab.example.com=gitlab")
    assert locate(TARGET, hosts).api_host == "api.github.com"
    enterprise = locate("ghe.example.com/acme/app", hosts)
    assert (enterprise.api_host, enterprise.api_prefix) == ("ghe.example.com", "/api/v3")
    assert locate("gitlab.example.com/a/b", hosts).api_prefix == "/api/v4"
    for bad in ("github.com/acme", "github.com/acme/app/extra", "github.com/../app"):
        with pytest.raises(ValueError):
            locate(bad, hosts)
    with pytest.raises(ValueError):
        parse_forge_hosts("github.com=bitbucket")


def test_apply_pushes_the_diff_and_opens_the_pull_request(github):
    params = parameters(github)
    forge = action(github)
    request = applying(params)
    plan = forge.plan(request)
    applied = forge.apply(request, plan)

    branch = params["branch"]
    assert applied["branch"] == branch
    assert github.refs[branch] == applied["commit"]
    assert github.file_at(branch, "package.json") == UPGRADED
    assert github.file_at(branch, "package-lock.json") == RELOCKED
    assert github.file_at(branch, "NOTICE") == NOTICE
    assert github.file_at(branch, "README") == b"hi\n"
    commit = github.commits[applied["commit"]]
    assert commit["parents"] == [github.base_commit]
    assert f"Athena-Plan: {sha256_hex(plan)}" in commit["message"]
    [pull] = github.open_pulls()
    assert pull["number"] == applied["number"]
    assert pull["base"]["ref"] == "main"
    assert pull["title"] == params["title"]
    assert forge.verify(request, plan, applied) is True
    assert forge.verify(request, plan, None) is True


def test_apply_is_idempotent_on_retry(github):
    params = parameters(github)
    forge = action(github)
    request = applying(params)
    plan = forge.plan(request)
    first = forge.apply(request, plan)
    second = forge.apply(request, plan)
    assert second["commit"] == first["commit"]
    assert second["number"] == first["number"]
    assert len(github.pulls) == 1


def test_retry_after_the_branch_was_pushed_reuses_it_and_opens_one_pull(github):
    params = parameters(github)
    forge = action(github)
    request = applying(params)
    plan = forge.plan(request)
    github.failures[("POST", "/pulls")] = 502
    with pytest.raises(Exception, match="502"):
        forge.apply(request, plan)
    pushed = github.refs[params["branch"]]
    github.failures.clear()
    applied = forge.apply(request, plan)
    assert applied["commit"] == pushed
    assert len(github.pulls) == 1


def test_apply_refuses_a_branch_holding_other_content(github):
    params = parameters(github)
    github.refs[params["branch"]] = github.base_commit
    forge = action(github)
    request = applying(params)
    plan = forge.plan(request)
    with pytest.raises(BranchTaken):
        forge.apply(request, plan)
    forge.rollback(request, plan, None)
    assert github.refs[params["branch"]] == github.base_commit
    assert github.pulls == []


def test_apply_refuses_when_the_base_file_differs_from_the_diff(github):
    other = make_diff({"package.json": (b"{}\n", UPGRADED)})
    params = parameters(github, diff=other)
    forge = action(github)
    request = applying(params)
    plan = forge.plan(request)
    with pytest.raises(Exception, match="not the diffed file"):
        forge.apply(request, plan)
    assert params["branch"] not in github.refs


def test_rollback_closes_the_pull_request_and_deletes_the_branch(github):
    params = parameters(github)
    forge = action(github)
    request = applying(params)
    plan = forge.plan(request)
    applied = forge.apply(request, plan)
    forge.rollback(request, plan, applied)
    assert params["branch"] not in github.refs
    assert github.open_pulls() == []
    assert github.pulls[0]["state"] == "closed"
    forge.rollback(request, plan, None)
    assert forge.verify(request, plan, None) is False
    assert github.refs["main"] == github.base_commit


def test_verify_fails_when_the_pull_request_was_closed(github):
    params = parameters(github)
    forge = action(github)
    request = applying(params)
    plan = forge.plan(request)
    applied = forge.apply(request, plan)
    github.pulls[0]["state"] = "closed"
    assert forge.verify(request, plan, applied) is False


def test_the_token_and_proxy_are_used_only_while_applying(github):
    vault = Vault()
    params = parameters(github)
    request = applying(params, vault)
    forge = action(github)
    plan = forge.plan(request)
    assert vault.opened == []
    forge.apply(request, plan)
    assert set(vault.opened) == {CREDENTIAL}
    route, host, port = github.tunnels[0]
    assert (route.host, route.port, host, port) == ("executor-egress", 3129, "api.github.com", 443)
    assert base64.b64decode(route.authorization.split()[1]).decode() == f"{GRANT_ID}:"
    request.context.close()
    with pytest.raises(ForgeError, match="only while a grant is applying"):
        forge.verify(request, plan, None)
    with pytest.raises(ForgeError):
        forge.apply(ActionRequest(TARGET, params), plan)


def test_the_grant_must_name_the_forge_credential(github):
    params = parameters(github, credentials=["forge.gitlab.com"])
    with pytest.raises(ValueError, match="forge.github.com"):
        action(github).plan(ActionRequest(TARGET, params))
    for bad in ([], ["a", "b"], "forge.github.com"):
        with pytest.raises(ValueError):
            check_parameters(parameters(github, credentials=bad))


def test_the_egress_client_refuses_hosts_outside_the_grant(github):
    http = github.http(frozenset({"api.github.com"}), f"http://{GRANT_ID}:@{PROXY}")
    with pytest.raises(EgressRefused):
        http.request("GET", "https://evil.example.com/x", body=None, headers={})
    with pytest.raises(EgressRefused):
        http.request("GET", "http://api.github.com/x", body=None, headers={})
    with pytest.raises(EgressRefused):
        http.request("GET", "https://u:p@api.github.com/x", body=None, headers={})
    with pytest.raises(EgressRefused):
        github.http(frozenset({"api.github.com"}), "http://executor-egress:3129")
    assert github.tunnels == []


def test_runner_round_trip_verifies_and_a_wrong_digest_is_refused(github):
    params = parameters(github)
    forge = action(github)
    runner = Runner(ActionRegistry([forge]), context_factory(Vault(), PROXY))
    plan = forge.plan(ActionRequest(TARGET, params))

    refused = runner.run(grant(params, "0" * 64))
    assert refused.status == RunStatus.REFUSED
    assert github.requests == []

    done = runner.run(grant(params, sha256_hex(plan)))
    assert done.status == RunStatus.VERIFIED, done.reason
    assert done.steps == ("plan", "apply", "verify")


def test_runner_rolls_back_when_verify_fails(github):
    params = parameters(github, base=None)
    github.default_branch = "main"
    forge = action(github)
    runner = Runner(ActionRegistry([forge]), context_factory(Vault(), PROXY))
    plan = forge.plan(ActionRequest(TARGET, params))
    github.failures[("GET", "/pulls")] = 500
    result = runner.run(grant(params, sha256_hex(plan)))
    assert result.status == RunStatus.ROLLBACK_FAILED
    github.failures.clear()
    recovered = runner.recover(grant(params, sha256_hex(plan)), plan)
    assert recovered.status == RunStatus.ROLLED_BACK
    assert params["branch"] not in github.refs


def test_recovery_after_a_completed_apply_verifies(github):
    params = parameters(github)
    forge = action(github)
    runner = Runner(ActionRegistry([forge]), context_factory(Vault(), PROXY))
    plan = forge.plan(ActionRequest(TARGET, params))
    forge.apply(applying(params), plan)
    recovered = runner.recover(grant(params, sha256_hex(plan)), plan)
    assert recovered.status == RunStatus.VERIFIED


def test_a_runner_refuses_a_grant_whose_host_is_not_allowed(github):
    params = parameters(github, egress=["github.com"])
    runner = Runner(ActionRegistry([action(github)]), context_factory(Vault(), PROXY))
    result = runner.run(grant(params, "0" * 64))
    assert result.status == RunStatus.REFUSED
    assert result.reason == "plan failed: ValueError"
    assert github.requests == []


def test_check_parameters_requires_the_digest_of_the_diff(github):
    params = parameters(github)
    assert check_parameters(params)["diff"] == params["diff"]
    params["diff"] += " "
    with pytest.raises(ValueError, match="not the digest"):
        check_parameters(params)


def _opened(github, **override):
    params = parameters(github, **override)
    forge = action(github)
    request = applying(params)
    plan = forge.plan(request)
    return params, forge, request, plan, forge.apply(request, plan)


def test_rollback_fails_while_a_refused_delete_leaves_the_branch(github):
    params, forge, request, plan, applied = _opened(github)
    github.failures[("DELETE", "/git/refs/heads/")] = 422

    with pytest.raises(RollbackIncomplete, match="still exists"):
        forge.rollback(request, plan, applied)
    assert params["branch"] in github.refs

    result = Runner(ActionRegistry([forge]), context_factory(Vault(), PROXY)).roll_back(
        grant(params, sha256_hex(plan)), plan, "a person requested a rollback", applied=applied
    )
    assert result.status is RunStatus.ROLLBACK_FAILED

    github.failures.clear()
    forge.rollback(request, plan, applied)
    assert params["branch"] not in github.refs


def test_rollback_succeeds_when_the_branch_is_already_gone(github):
    params, forge, request, plan, applied = _opened(github)
    del github.refs[params["branch"]]

    forge.rollback(request, plan, applied)
    assert github.open_pulls() == []

    http = github.http(frozenset({"api.github.com"}), f"http://{GRANT_ID}:@{PROXY}")
    location = locate(TARGET, parse_forge_hosts("github.com=github"))
    GitHub(http, location, TOKEN).delete_ref(params["branch"])
    assert github.requests[-2][0] == "DELETE"


@pytest.mark.parametrize("delete_branch", [False, True])
def test_a_merged_pull_request_is_never_reported_as_rolled_back(github, delete_branch):
    _, forge, request, plan, applied = _opened(github)
    github.merge(1, delete_branch=delete_branch)

    with pytest.raises(RollbackIncomplete, match="already merged"):
        forge.rollback(request, plan, applied)


def test_rollback_does_not_claim_success_over_commits_it_did_not_push(github):
    params, forge, request, plan, applied = _opened(github)
    pushed = github._commit(github.commits[applied["commit"]]["tree"], [applied["commit"]], "more")
    github.refs[params["branch"]] = pushed

    with pytest.raises(RollbackIncomplete, match="did not push"):
        forge.rollback(request, plan, applied)
    assert github.refs[params["branch"]] == pushed


def test_a_verified_apply_and_its_recovery_name_the_same_pull_request(github):
    params = parameters(github)
    forge = action(github)
    runner = Runner(ActionRegistry([forge]), context_factory(Vault(), PROXY))
    plan = forge.plan(ActionRequest(TARGET, params))
    admitted = grant(params, sha256_hex(plan))

    ran = runner.run(admitted)
    recovered = runner.recover(admitted, plan)

    assert ran.reference == {
        "number": 1,
        "url": "https://github.com/acme/app/pull/1",
        "branch": params["branch"],
        "base": "main",
        "commit": github.refs[params["branch"]],
    }
    assert recovered.status is RunStatus.VERIFIED
    assert recovered.reference == ran.reference
