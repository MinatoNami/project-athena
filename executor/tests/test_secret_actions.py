from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from athena_executor.actions.base import ActionRequest
from athena_executor.actions.connector_plans import (
    ConnectorPlanError,
    revoke_plan,
    validate_plan,
)
from athena_executor.actions.secrets import CredentialRevokeAction, SecretValidateAction
from athena_executor.credentials import CredentialUnavailable, context_factory
from athena_executor.grants import VerifiedGrant
from athena_executor.registry import ActionRegistry, default_registry
from athena_executor.runner import Runner, RunStatus, plan_digest
from fake_providers import ACCOUNT, FakeServer, Loopback, Provider

NOW = datetime(2026, 12, 21, 12, 0, tzinfo=UTC)
TARGET = "finding:0b6f8c1e-3c1d-4a8e-9d6e-2f1a7b9c0d11"
PAT = "personal_access_token"  # noqa: S105
LEAKED_AKID = "AKIAIOSFODNN7EXAMPLE"
ADMIN_AKID = "AKIAADMINKEY00000001"


class Vault:
    def __init__(self, values: dict[str, bytes]) -> None:
        self.values = values

    def open(self, name: str, revision: str | None = None) -> bytes:
        if name not in self.values:
            raise CredentialUnavailable(name)
        return self.values[name]


class ReplaceableVault:
    """Append-only like the sealed store: the latest value unless a revision is named."""

    def __init__(self) -> None:
        self.rows: list[tuple[str, str, bytes]] = []

    def submit(self, name: str, value: bytes) -> str:
        revision = hashlib.sha256(b"%d" % len(self.rows) + value).hexdigest()
        self.rows.append((name, revision, value))
        return revision

    def open(self, name: str, revision: str | None = None) -> bytes:
        for stored, known, value in reversed(self.rows):
            if stored == name and revision in (None, known):
                return value
        raise CredentialUnavailable(name)


def grant(action: str, plan: Any, parameters: dict[str, Any]) -> VerifiedGrant:
    return VerifiedGrant(
        action=action,
        target=TARGET,
        parameters=parameters,
        dry_run_hash=plan_digest(plan),
        key_id="k",
        nonce="n",
        issued_at=NOW,
        expires_at=NOW + timedelta(minutes=5),
        payload={"grant_id": "6f1c1b8e-6d55-4b7c-9d0a-1f7e9a0c2b11"},
    )


@pytest.fixture
def provider():
    fake = Provider()
    with FakeServer(fake) as server:
        fake.port = server.port
        yield fake


def run(action, parameters: dict[str, Any], vault: Vault) -> Any:
    plan = action.plan(ActionRequest(TARGET, parameters))
    runner = Runner(ActionRegistry([action]), context_factory(vault, "executor-egress:3129"))
    return runner.run(grant(action.name, plan, parameters))


def validate_parameters(provider: str, **extra: Any) -> dict[str, Any]:
    host = {
        "github": "api.github.com",
        "slack": "slack.com",
        "aws": "sts.amazonaws.com",
        "gitlab": extra.get("host", ""),
    }[provider]
    return {
        "provider": provider,
        "credential": "leaked",
        "credentials": ["leaked"],
        "egress": [f"{host}:443"],
        **extra,
    }


@pytest.mark.parametrize(
    ("provider_name", "extra", "token", "identity"),
    [
        ("github", {"token_kind": "personal_access_token"}, {"kind": "pat", "login": "dev"}, "dev"),
        ("github", {"token_kind": "installation_token"}, {"kind": "inst"}, None),
        ("gitlab", {"host": "gitlab.example.com"}, {"id": 42}, "42"),
        ("slack", {}, {}, "T0001"),
    ],
)
def test_a_live_token_is_reported_live(provider, provider_name, extra, token, identity):
    provider.token("tok-123", **token)
    loopback = Loopback(provider.port)
    action = SecretValidateAction(loopback)
    parameters = validate_parameters(provider_name, **extra)

    result = run(action, parameters, Vault({"leaked": b"tok-123"}))

    assert result.status is RunStatus.VERIFIED
    assert result.observation["live"] is True
    assert result.observation["identity"] == identity
    assert result.observation["target"] == TARGET
    assert "tok-123" not in repr(result)
    assert set(loopback.hosts) == {parameters["egress"][0].removesuffix(":443")}


@pytest.mark.parametrize(
    ("provider_name", "extra"),
    [
        ("github", {"token_kind": "personal_access_token"}),
        ("gitlab", {"host": "gitlab.example.com"}),
        ("slack", {}),
    ],
)
def test_a_dead_token_is_reported_not_live(provider, provider_name, extra):
    action = SecretValidateAction(Loopback(provider.port))
    result = run(action, validate_parameters(provider_name, **extra), Vault({"leaked": b"nope"}))

    assert result.status is RunStatus.VERIFIED
    assert result.observation["live"] is False


def test_an_aws_key_is_checked_with_a_signed_get_caller_identity(provider):
    provider.aws_key(LEAKED_AKID, "leaked-secret")
    action = SecretValidateAction(Loopback(provider.port))

    live = run(
        action, validate_parameters("aws"), Vault({"leaked": b"AKIAIOSFODNN7EXAMPLE:leaked-secret"})
    )
    wrong = run(
        action, validate_parameters("aws"), Vault({"leaked": b"AKIAIOSFODNN7EXAMPLE:other"})
    )
    unknown = run(action, validate_parameters("aws"), Vault({"leaked": b"AKIAUNKNOWN000000000:x"}))

    assert live.observation["live"] is True
    assert live.observation["identity"] == ACCOUNT
    assert wrong.observation["live"] is False
    assert unknown.observation["live"] is False


def test_an_inconclusive_answer_is_never_recorded_as_not_live(provider):
    provider.fail_with = 500
    action = SecretValidateAction(Loopback(provider.port))

    result = run(
        action,
        validate_parameters("github", token_kind=PAT),
        Vault({"leaked": b"tok"}),
    )

    assert result.status is RunStatus.ROLLED_BACK
    assert result.observation is None


def test_validation_only_reaches_the_provider_host_named_in_the_grant(provider):
    provider.token("tok", kind="pat")
    action = SecretValidateAction(Loopback(provider.port))
    parameters = validate_parameters("github", token_kind=PAT)
    plan = action.plan(ActionRequest(TARGET, parameters))
    smuggled = {**parameters, "egress": ["evil.example:443"]}
    runner = Runner(ActionRegistry([action]), context_factory(Vault({"leaked": b"tok"}), "p:1"))

    result = runner.run(grant(action.name, plan, smuggled))

    assert result.status is RunStatus.REFUSED
    assert provider.calls == []


@pytest.mark.parametrize(
    "parameters",
    [
        {
            "provider": "github",
            "credential": "leaked",
            "credentials": ["leaked"],
            "egress": ["api.github.com:443"],
        },
        {
            **validate_parameters("github", token_kind=PAT),
            "credentials": ["leaked", "x"],
        },
        {
            **validate_parameters("github", token_kind=PAT),
            "egress": ["api.github.com:8443"],
        },
        {**validate_parameters("gitlab", host="10.0.0.1"), "egress": ["10.0.0.1:443"]},
        {**validate_parameters("slack"), "host": "slack.com"},
        {**validate_parameters("slack"), "provider": "bitbucket"},
        {**validate_parameters("slack"), "credential": "Leaked"},
    ],
)
def test_malformed_validation_parameters_are_refused(parameters):
    with pytest.raises(ConnectorPlanError):
        validate_plan(TARGET, parameters)


def test_the_target_must_be_a_finding():
    with pytest.raises(ConnectorPlanError):
        validate_plan("asset:1", validate_parameters("slack"))


def revoke_parameters(provider: str, **extra: Any) -> dict[str, Any]:
    return {
        **validate_parameters(provider, **extra),
        "owner_confirmed_by": "alice (owner)",
        "credential_revisions": {"leaked": "a" * 64},
    }


@pytest.mark.parametrize(
    ("provider_name", "extra", "token"),
    [
        ("github", {"token_kind": "personal_access_token"}, {"kind": "pat"}),
        ("github", {"token_kind": "installation_token"}, {"kind": "inst"}),
        ("gitlab", {"host": "gitlab.example.com"}, {}),
        ("slack", {}, {}),
    ],
)
def test_a_revocation_is_verified_by_the_old_token_being_rejected(
    provider, provider_name, extra, token
):
    provider.token("tok-9", **token)
    action = CredentialRevokeAction("credential.revoke", Loopback(provider.port))

    result = run(action, revoke_parameters(provider_name, **extra), Vault({"leaked": b"tok-9"}))

    assert result.status is RunStatus.VERIFIED
    assert result.steps == ("plan", "apply", "verify")
    assert provider.tokens["tok-9"]["active"] is False
    assert result.observation["old_credential_rejected"] is True
    assert "tok-9" not in repr(result)


@pytest.mark.parametrize("replaced_during", ["approval", "apply"])
def test_a_replaced_credential_never_stands_in_for_the_approved_one(provider, replaced_during):
    provider.token("leaked-token", kind="pat")
    provider.token("replacement", kind="pat")
    vault = ReplaceableVault()
    approved = vault.submit("leaked", b"leaked-token")
    parameters = {
        **revoke_parameters("github", token_kind=PAT),
        "credential_revisions": {"leaked": approved},
    }

    class Replacing(CredentialRevokeAction):
        def apply(self, request, plan):
            applied = super().apply(request, plan)
            if replaced_during == "apply":
                vault.submit("leaked", b"replacement")
            return applied

    action = Replacing("credential.revoke", Loopback(provider.port))
    if replaced_during == "approval":
        vault.submit("leaked", b"replacement")

    result = run(action, parameters, vault)

    assert result.status is RunStatus.VERIFIED
    assert provider.tokens["leaked-token"]["active"] is False
    assert provider.tokens["replacement"]["active"] is True


@pytest.mark.parametrize(
    "revisions",
    [None, {}, {"other": "a" * 64}, {"leaked": "latest"}, {"leaked": "a" * 64, "x": "a" * 64}],
)
def test_a_revocation_must_pin_every_credential(revisions):
    parameters = {**revoke_parameters("slack"), "credential_revisions": revisions}
    with pytest.raises(ConnectorPlanError, match="credential_revisions"):
        revoke_plan("credential.revoke", TARGET, parameters)


def test_a_revocation_the_provider_ignores_needs_a_human(provider):
    provider.token("tok-9", kind="pat")
    provider.ignore_revoke = True
    action = CredentialRevokeAction("credential.revoke", Loopback(provider.port))

    result = run(
        action,
        revoke_parameters("github", token_kind=PAT),
        Vault({"leaked": b"tok-9"}),
    )

    assert result.status is RunStatus.NEEDS_HUMAN
    assert "rollback" not in result.steps


def test_a_failed_revocation_needs_a_human_and_is_never_rolled_back(provider):
    provider.fail_with = 500
    action = CredentialRevokeAction("credential.revoke", Loopback(provider.port))

    result = run(action, revoke_parameters("slack"), Vault({"leaked": b"tok"}))

    assert result.status is RunStatus.NEEDS_HUMAN
    assert result.steps == ("plan", "apply")


def aws_parameters(action: str = "credential.revoke") -> dict[str, Any]:
    parameters = {
        "provider": "aws",
        "credential": "leaked",
        "admin_credential": "iam-admin",
        "credentials": ["leaked", "iam-admin"],
        "egress": ["iam.amazonaws.com:443", "sts.amazonaws.com:443"],
        "access_key_id": LEAKED_AKID,
        "user_name": "deploy",
        "owner_confirmed_by": "alice",
        "credential_revisions": {"leaked": "a" * 64, "iam-admin": "b" * 64},
    }
    if action == "secret.rotate":
        parameters["replacement_confirmed"] = True
    return parameters


def test_an_aws_key_is_deactivated_through_iam_and_rejected_afterwards(provider):
    provider.aws_key(LEAKED_AKID, "leaked-secret", user="deploy")
    provider.aws_key(ADMIN_AKID, "admin-secret", user="security", admin=True)
    loopback = Loopback(provider.port)
    action = CredentialRevokeAction("secret.rotate", loopback)
    vault = Vault(
        {
            "leaked": f"{LEAKED_AKID}:leaked-secret".encode(),
            "iam-admin": f"{ADMIN_AKID}:admin-secret".encode(),
        }
    )

    result = run(action, aws_parameters("secret.rotate"), vault)

    assert result.status is RunStatus.VERIFIED
    assert provider.aws_keys[LEAKED_AKID]["active"] is False
    assert loopback.hosts == ["iam.amazonaws.com", "sts.amazonaws.com"]
    assert result.credentials == ("leaked", "iam-admin")


def test_an_aws_revocation_refuses_a_sealed_key_that_is_not_the_declared_one(provider):
    provider.aws_key(ADMIN_AKID, "admin-secret", user="security", admin=True)
    action = CredentialRevokeAction("credential.revoke", Loopback(provider.port))
    vault = Vault(
        {"leaked": b"AKIAOTHERKEY00000000:s", "iam-admin": f"{ADMIN_AKID}:admin-secret".encode()}
    )

    result = run(action, aws_parameters(), vault)

    assert result.status is RunStatus.NEEDS_HUMAN
    assert provider.calls == []


def test_revocation_needs_the_owner_confirmation_and_a_rotation_the_replacement():
    parameters = revoke_parameters("slack")
    revoke_plan("credential.revoke", TARGET, parameters)
    with pytest.raises(ConnectorPlanError, match="replacement_confirmed"):
        revoke_plan("secret.rotate", TARGET, parameters)
    without = {k: v for k, v in parameters.items() if k != "owner_confirmed_by"}
    with pytest.raises(ConnectorPlanError, match="owner_confirmed_by"):
        revoke_plan("credential.revoke", TARGET, without)
    with pytest.raises(ConnectorPlanError):
        revoke_plan("credential.revoke", TARGET, {**parameters, "owner_confirmed_by": "  "})
    plan = revoke_plan("secret.rotate", TARGET, {**parameters, "replacement_confirmed": True})
    assert plan["preconditions"] == {
        "owner_confirmed_by": "alice (owner)",
        "replacement_confirmed": True,
    }
    assert plan["reversible"] is False


def test_an_aws_revocation_needs_a_separate_iam_credential():
    parameters = aws_parameters()
    with pytest.raises(ConnectorPlanError, match="differ"):
        revoke_plan(
            "credential.revoke",
            TARGET,
            {**parameters, "admin_credential": "leaked", "credentials": ["leaked", "leaked"]},
        )
    with pytest.raises(ConnectorPlanError, match="AKIA"):
        revoke_plan(
            "credential.revoke", TARGET, {**parameters, "access_key_id": "ASIA0000000000000000"}
        )


def test_revocations_are_irreversible_and_registered_by_default():
    registry = default_registry()
    assert {"secret.validate", "credential.revoke", "secret.rotate"} <= registry.names()
    assert registry.get("credential.revoke").reversible is False
    assert registry.get("secret.rotate").reversible is False
    assert registry.get("secret.validate").reversible is True
    for name in ("secret.validate", "credential.revoke", "secret.rotate"):
        assert registry.get(name).health_window == timedelta(0)
    assert "indicator.block" not in registry.names()
    assert "package.pin" in registry.names()


def test_recovery_of_an_interrupted_revocation_goes_to_a_human(provider):
    action = CredentialRevokeAction("credential.revoke", Loopback(provider.port))
    parameters = revoke_parameters("slack")
    plan = action.plan(ActionRequest(TARGET, parameters))
    runner = Runner(ActionRegistry([action]), context_factory(Vault({}), "p:1"))

    result = runner.recover(grant(action.name, plan, parameters), plan)

    assert result.status is RunStatus.NEEDS_HUMAN
    assert provider.calls == []
