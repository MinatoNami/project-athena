from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta

import pytest
from fake_github import TOKEN, FakeGitHub, make_diff

from athena_executor.actions.base import ActionRequest
from athena_executor.actions.delegated import PackagePinAction
from athena_executor.actions.forge import ROLLBACK_WINDOW, ForgePullRequests, OpenPullRequest
from athena_executor.actions.host_plans import (
    PIN_KEYS,
    PIN_PACKAGE,
    HostPlanError,
    pin_plan,
)
from athena_executor.canonical import sha256_hex
from athena_executor.credentials import CredentialUnavailable, context_factory
from athena_executor.grants import VerifiedGrant
from athena_executor.registry import ActionRegistry, default_registry
from athena_executor.runner import Runner, RunStatus

TARGET = "github.com/acme/app"
GRANT_ID = "0c3f6a51-1d2e-4b7a-8f90-3e4d5c6b7a81"
PROXY = "executor-egress:3129"
CREDENTIAL = "forge.github.com"
REQUIREMENTS = b"requests==2.32.4\nidna==3.7\n"
PINNED = b"requests==2.32.3\nidna==3.7\n"


@pytest.fixture
def github():
    fake = FakeGitHub({"requirements.txt": REQUIREMENTS})
    yield fake
    fake.close()


def parameters(github: FakeGitHub) -> dict:
    diff = make_diff({"requirements.txt": (REQUIREMENTS, PINNED)})
    return {
        "branch": "athena/pin/pypi/requests-2.32.3",
        "diff_sha256": hashlib.sha256(diff.encode()).hexdigest(),
        "ecosystem": "pypi",
        "package": "requests",
        "from_version": "2.32.4",
        "to_version": "2.32.3",
        "base": "main",
        "base_commit": github.base_commit,
        "diff": diff,
        "title": "Pin requests from 2.32.4 to 2.32.3",
        "body": "Athena pins `requests` to a known clean version.",
        "egress": ["api.github.com"],
        "credentials": [CREDENTIAL],
    }


class Vault:
    def open(self, name: str) -> bytes:
        if name != CREDENTIAL:
            raise CredentialUnavailable(name)
        return TOKEN.encode()


def grant(params: dict, dry_run_hash: str) -> VerifiedGrant:
    now = datetime(2026, 12, 21, 12, 0, tzinfo=UTC)
    payload = {
        "action": PIN_PACKAGE,
        "target": TARGET,
        "parameters": params,
        "grant_id": GRANT_ID,
    }
    return VerifiedGrant(
        action=PIN_PACKAGE,
        target=TARGET,
        parameters=params,
        dry_run_hash=dry_run_hash,
        key_id="k",
        nonce="n",
        issued_at=now,
        expires_at=now + timedelta(minutes=5),
        payload=payload,
    )


def runner(github: FakeGitHub) -> Runner:
    pin = PackagePinAction(ForgePullRequests(OpenPullRequest(http_factory=github.http)))
    return Runner(ActionRegistry([pin]), context_factory(Vault(), PROXY))


def test_a_pin_opens_its_pull_request_on_the_forge(github):
    params = parameters(github)
    plan = pin_plan(TARGET, params)
    result = runner(github).run(grant(params, sha256_hex(plan)))

    assert result.status is RunStatus.VERIFIED, result.reason
    assert result.steps == ("plan", "apply", "verify")
    assert result.credentials == (CREDENTIAL,)
    branch = params["branch"]
    assert github.file_at(branch, "requirements.txt") == PINNED
    [pull] = github.open_pulls()
    assert pull["title"] == params["title"]
    assert pull["base"]["ref"] == "main"


def test_the_pin_digest_is_the_workspace_digest_with_or_without_forge_parameters(
    github,
):
    params = parameters(github)
    bare = {k: params[k] for k in PIN_KEYS}
    assert sha256_hex(pin_plan(TARGET, params)) == sha256_hex(pin_plan(TARGET, bare))


def test_a_pin_that_fails_verification_closes_its_pull_request(github):
    params = parameters(github)
    plan = pin_plan(TARGET, params)
    github.failures[("GET", "/pulls")] = 500
    result = runner(github).run(grant(params, sha256_hex(plan)))
    assert result.status is RunStatus.ROLLBACK_FAILED
    github.failures.clear()
    done = runner(github).roll_back(grant(params, sha256_hex(plan)), plan, "operator")
    assert done.status is RunStatus.ROLLED_BACK
    assert params["branch"] not in github.refs
    assert github.open_pulls() == []


def test_a_verified_pin_can_be_rolled_back_by_the_pull_request_it_recorded(github):
    params = parameters(github)
    plan = pin_plan(TARGET, params)
    signed = grant(params, sha256_hex(plan))
    done = runner(github).run(signed)

    assert done.health_window == ROLLBACK_WINDOW
    [pull] = github.open_pulls()
    assert done.reference["number"] == pull["number"]
    assert (done.reference["branch"], done.reference["base"]) == (params["branch"], "main")
    assert runner(github).recover(signed, plan).reference == done.reference

    undone = runner(github).roll_back(signed, plan, "operator", applied=done.reference)
    assert undone.status is RunStatus.ROLLED_BACK, undone.reason
    assert github.open_pulls() == []
    assert params["branch"] not in github.refs


def test_the_default_registry_dispatches_a_pin_through_the_forge(github):
    pin = default_registry().get(PIN_PACKAGE)
    params = parameters(github)
    assert pin.plan(ActionRequest(TARGET, params)) == pin_plan(TARGET, params)
    bare = {k: params[k] for k in PIN_KEYS}
    with pytest.raises(ValueError, match="needs"):
        pin.plan(ActionRequest(TARGET, bare))
    with pytest.raises(ValueError, match="egress"):
        pin.plan(ActionRequest(TARGET, {**params, "egress": ["evil.example.com"]}))
    with pytest.raises(HostPlanError):
        pin.plan(ActionRequest(TARGET, {**params, "surprise": True}))
