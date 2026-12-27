from __future__ import annotations

import pickle
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from athena_executor.actions.base import Action, ActionRequest
from athena_executor.credentials import (
    ApplyContext,
    Credential,
    CredentialUnavailable,
    EgressUnavailable,
    context_factory,
)
from athena_executor.grants import VerifiedGrant
from athena_executor.registry import ActionRegistry
from athena_executor.runner import Runner, RunStatus, plan_digest

NOW = datetime(2026, 12, 21, 12, 0, tzinfo=UTC)
GRANT_ID = "6f1c1b8e-6d55-4b7c-9d0a-1f7e9a0c2b11"
PLAN = {"steps": ["call"]}


class Vault:
    def __init__(self, values: dict[str, bytes]) -> None:
        self.values = values
        self.opened: list[str] = []

    def open(self, name: str) -> bytes:
        self.opened.append(name)
        if name not in self.values:
            raise CredentialUnavailable(name)
        return self.values[name]


class UsesCredential(Action):
    name = "uses_credential"

    def __init__(self, *, in_plan: bool = False, fail_apply: bool = False) -> None:
        self.in_plan = in_plan
        self.fail_apply = fail_apply
        self.seen: dict[str, Any] = {}
        self.kept: ApplyContext | None = None

    def plan(self, request: ActionRequest) -> Any:
        self.seen["plan_context"] = request.context
        if self.in_plan:
            raise AssertionError("never reached")
        return PLAN

    def apply(self, request: ActionRequest, plan: Any) -> Any:
        assert request.context is not None
        self.kept = request.context
        self.seen["apply"] = request.context.credential("vendor-token").reveal()
        self.seen["proxy"] = request.context.egress_proxy_url()
        if self.fail_apply:
            raise RuntimeError("vendor said no")
        return {"ok": True}

    def verify(self, request: ActionRequest, plan: Any, applied: Any) -> bool:
        return True

    def rollback(self, request: ActionRequest, plan: Any, applied: Any) -> None:
        assert request.context is not None
        self.seen["rollback"] = request.context.credential("vendor-token").reveal()


def grant(parameters: dict[str, Any]) -> VerifiedGrant:
    return VerifiedGrant(
        action="uses_credential",
        target="vendor:1",
        parameters=parameters,
        dry_run_hash=plan_digest(PLAN),
        key_id="k",
        nonce="n",
        issued_at=NOW,
        expires_at=NOW + timedelta(minutes=5),
        payload={"grant_id": GRANT_ID},
    )


PARAMETERS = {"credentials": ["vendor-token"], "egress": ["api.vendor.example:443"]}


def runner(action: Action, vault: Vault, proxy: str | None = "executor-egress:3129") -> Runner:
    return Runner(ActionRegistry([action]), context_factory(vault, proxy))


def test_a_credential_is_opened_during_apply_and_never_during_plan():
    vault = Vault({"vendor-token": b"s3cret-value"})
    action = UsesCredential()

    result = runner(action, vault).run(grant(PARAMETERS))

    assert result.status is RunStatus.VERIFIED
    assert action.seen["plan_context"] is None
    assert action.seen["apply"] == b"s3cret-value"
    assert vault.opened == ["vendor-token"]
    assert result.credentials == ("vendor-token",)
    assert "s3cret" not in repr(result)


def test_the_context_closes_when_the_run_ends():
    vault = Vault({"vendor-token": b"v"})
    action = UsesCredential()
    runner(action, vault).run(grant(PARAMETERS))

    assert action.kept is not None and not action.kept.active
    with pytest.raises(CredentialUnavailable, match="only available"):
        action.kept.credential("vendor-token")
    with pytest.raises(EgressUnavailable, match="only available"):
        action.kept.egress_proxy_url()


def test_rollback_still_reaches_the_credential_inside_the_run():
    vault = Vault({"vendor-token": b"v"})
    action = UsesCredential(fail_apply=True)

    result = runner(action, vault).run(grant(PARAMETERS))

    assert result.status is RunStatus.ROLLED_BACK
    assert action.seen["rollback"] == b"v"
    assert action.kept is not None and not action.kept.active


def test_a_plan_mismatch_never_opens_a_credential():
    vault = Vault({"vendor-token": b"v"})
    action = UsesCredential()
    stale = replace(grant(PARAMETERS), dry_run_hash=plan_digest({"other": 1}))

    result = runner(action, vault).run(stale)

    assert result.status is RunStatus.REFUSED
    assert vault.opened == []


def test_a_credential_the_grant_does_not_name_is_refused():
    vault = Vault({"vendor-token": b"v", "other-token": b"o"})
    context = ApplyContext(GRANT_ID, {"credentials": ["vendor-token"]}, credentials=vault)
    with pytest.raises(CredentialUnavailable, match="does not name"):
        context.credential("other-token")
    with pytest.raises(CredentialUnavailable, match="not a credential name"):
        context.credential("../etc/passwd")
    assert vault.opened == []


def test_malformed_credential_lists_name_nothing():
    vault = Vault({"vendor-token": b"v"})
    for parameters in ({"credentials": "vendor-token"}, {"credentials": [1]}, {}):
        context = ApplyContext(GRANT_ID, parameters, credentials=vault)
        with pytest.raises(CredentialUnavailable):
            context.credential("vendor-token")


def test_no_store_means_no_credentials():
    context = ApplyContext(GRANT_ID, PARAMETERS)
    with pytest.raises(CredentialUnavailable, match="no sealed credential store"):
        context.credential("vendor-token")


def test_egress_goes_through_the_proxy_with_the_grant_as_token():
    context = ApplyContext(GRANT_ID, PARAMETERS, egress_proxy="executor-egress:3129")
    assert context.egress_proxy_url() == f"http://{GRANT_ID}:@executor-egress:3129"


@pytest.mark.parametrize(
    ("parameters", "proxy"),
    [
        ({}, "executor-egress:3129"),
        ({"egress": []}, "executor-egress:3129"),
        ({"egress": "api.vendor.example:443"}, "executor-egress:3129"),
        (PARAMETERS, None),
    ],
)
def test_a_grant_without_an_allowlist_gets_no_egress(parameters, proxy):
    context = ApplyContext(GRANT_ID, parameters, egress_proxy=proxy)
    with pytest.raises(EgressUnavailable):
        context.egress_proxy_url()


def test_a_credential_never_prints_or_pickles_its_value():
    credential = Credential("vendor-token", b"s3cret-value")
    assert "s3cret" not in repr(credential)
    assert "s3cret" not in str(credential)
    assert "s3cret" not in f"{credential}"
    with pytest.raises(TypeError):
        pickle.dumps(credential)
