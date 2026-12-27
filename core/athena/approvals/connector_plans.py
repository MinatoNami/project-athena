from __future__ import annotations

import re
import uuid
from collections.abc import Mapping
from typing import Any

VALIDATE = "secret.validate"
REVOKE = "credential.revoke"
ROTATE = "secret.rotate"
OBSERVED_ACTIONS = (VALIDATE, REVOKE, ROTATE)

GITHUB = "github"
GITLAB = "gitlab"
SLACK = "slack"
AWS = "aws"
PROVIDERS = (GITHUB, GITLAB, SLACK, AWS)

PERSONAL_ACCESS_TOKEN = "personal_access_token"  # noqa: S105
INSTALLATION_TOKEN = "installation_token"  # noqa: S105
GITHUB_TOKEN_KINDS = (PERSONAL_ACCESS_TOKEN, INSTALLATION_TOKEN)

GITHUB_HOST = "api.github.com"
SLACK_HOST = "slack.com"
STS_HOST = "sts.amazonaws.com"
IAM_HOST = "iam.amazonaws.com"

PROBES: dict[tuple[str, str | None], tuple[str, str]] = {
    (GITHUB, PERSONAL_ACCESS_TOKEN): ("GET", "/user"),
    (GITHUB, INSTALLATION_TOKEN): ("GET", "/installation/repositories?per_page=1"),
    (GITLAB, None): ("GET", "/api/v4/personal_access_tokens/self"),
    (SLACK, None): ("POST", "/api/auth.test"),
    (AWS, None): ("POST", "/"),
}
REVOCATIONS: dict[tuple[str, str | None], tuple[str, str]] = {
    (GITHUB, PERSONAL_ACCESS_TOKEN): ("POST", "/credentials/revoke"),
    (GITHUB, INSTALLATION_TOKEN): ("DELETE", "/installation/token"),
    (GITLAB, None): ("DELETE", "/api/v4/personal_access_tokens/self"),
    (SLACK, None): ("POST", "/api/auth.revoke"),
    (AWS, None): ("POST", "/"),
}

NAME = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,127}$")
HOSTNAME = re.compile(
    r"^(?=.{4,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
ACCESS_KEY_ID = re.compile(r"^AKIA[A-Z0-9]{16}$")
IAM_USER = re.compile(r"^[A-Za-z0-9+=,.@_-]{1,64}$")
REVISION = re.compile(r"^[0-9a-f]{64}$")
CONFIRMER = re.compile(r"^[^\x00-\x1f\x7f]{1,200}$")


class ConnectorPlanError(ValueError):
    pass


FINDING_TABLES = ("finding", "code_finding")


def finding_target(target: str) -> str:
    if not isinstance(target, str):
        raise ConnectorPlanError("the target is finding:<uuid> or code_finding:<uuid>")
    prefix, _, value = target.partition(":")
    if prefix not in FINDING_TABLES:
        raise ConnectorPlanError("the target is finding:<uuid> or code_finding:<uuid>")
    try:
        parsed = uuid.UUID(value)
    except ValueError:
        raise ConnectorPlanError("the target is finding:<uuid> or code_finding:<uuid>") from None
    if str(parsed) != value:
        raise ConnectorPlanError("the finding id is not in canonical form")
    return target


def _name(parameters: Mapping[str, Any], key: str) -> str:
    value = parameters.get(key)
    if not isinstance(value, str) or not NAME.fullmatch(value):
        raise ConnectorPlanError(f"{key} must be a credential name")
    return value


def provider_host(provider: str, parameters: Mapping[str, Any]) -> str:
    if provider == GITHUB:
        return GITHUB_HOST
    if provider == SLACK:
        return SLACK_HOST
    if provider == AWS:
        return STS_HOST
    host = parameters.get("host")
    if (
        not isinstance(host, str)
        or not HOSTNAME.fullmatch(host)
        or host.rsplit(".", 1)[-1].isdigit()
    ):
        raise ConnectorPlanError("a GitLab credential names its lowercase host")
    return host


def _identity(
    parameters: Mapping[str, Any], extra: frozenset[str]
) -> tuple[str, str | None, str, str]:
    provider = parameters.get("provider")
    if provider not in PROVIDERS:
        raise ConnectorPlanError(f"provider must be one of {', '.join(PROVIDERS)}")
    allowed = {"provider", "credential", "credentials", "egress"} | extra
    if provider == GITHUB:
        allowed.add("token_kind")
    if provider == GITLAB:
        allowed.add("host")
    unknown = set(parameters) - allowed
    if unknown:
        raise ConnectorPlanError(f"unexpected parameters: {', '.join(sorted(unknown))}")
    kind = None
    if provider == GITHUB:
        kind = parameters.get("token_kind")
        if kind not in GITHUB_TOKEN_KINDS:
            raise ConnectorPlanError(f"token_kind must be one of {', '.join(GITHUB_TOKEN_KINDS)}")
    credential = _name(parameters, "credential")
    return provider, kind, credential, provider_host(provider, parameters)


def _exact_list(parameters: Mapping[str, Any], key: str, expected: list[str]) -> None:
    if parameters.get(key) != expected:
        raise ConnectorPlanError(f"{key} must be exactly {expected}")


def _revisions(parameters: Mapping[str, Any]) -> dict[str, str]:
    """A name can be submitted again after approval, so the grant pins each sealed value."""
    revisions = parameters.get("credential_revisions")
    if (
        not isinstance(revisions, Mapping)
        or set(revisions) != set(parameters["credentials"])
        or not all(isinstance(r, str) and REVISION.fullmatch(r) for r in revisions.values())
    ):
        raise ConnectorPlanError("credential_revisions must pin every credential to its revision")
    return dict(revisions)


def _call(method: str, host: str, path: str) -> str:
    return f"{method} https://{host}{path}"


def validate_plan(target: str, parameters: Mapping[str, Any]) -> dict[str, Any]:
    finding_target(target)
    provider, kind, credential, host = _identity(parameters, frozenset())
    _exact_list(parameters, "credentials", [credential])
    egress = [f"{host}:443"]
    _exact_list(parameters, "egress", egress)
    method, path = PROBES[(provider, kind)]
    return {
        "action": VALIDATE,
        "target": target,
        "provider": provider,
        "token_kind": kind,
        "host": host,
        "credential": credential,
        "egress": egress,
        "probe": _call(method, host, path),
        "changes": [],
    }


def revoke_plan(action: str, target: str, parameters: Mapping[str, Any]) -> dict[str, Any]:
    if action not in (REVOKE, ROTATE):
        raise ConnectorPlanError(f"{action} is not a revocation")
    finding_target(target)
    extra = {"owner_confirmed_by", "credential_revisions"}
    if action == ROTATE:
        extra.add("replacement_confirmed")
    if parameters.get("provider") == AWS:
        extra |= {"access_key_id", "user_name", "admin_credential"}
    provider, kind, credential, host = _identity(parameters, frozenset(extra))
    confirmer = parameters.get("owner_confirmed_by")
    if (
        not isinstance(confirmer, str)
        or not CONFIRMER.fullmatch(confirmer)
        or not confirmer.strip()
    ):
        raise ConnectorPlanError("owner_confirmed_by names who confirmed with the owner")
    preconditions: dict[str, Any] = {"owner_confirmed_by": confirmer}
    if action == ROTATE:
        if parameters.get("replacement_confirmed") is not True:
            raise ConnectorPlanError("a rotation needs replacement_confirmed: true")
        preconditions["replacement_confirmed"] = True
    aws: dict[str, str] | None = None
    revoke_host = host
    if provider == AWS:
        key_id = parameters.get("access_key_id")
        if not isinstance(key_id, str) or not ACCESS_KEY_ID.fullmatch(key_id):
            raise ConnectorPlanError("access_key_id must be a long-term AKIA access key id")
        user = parameters.get("user_name")
        if not isinstance(user, str) or not IAM_USER.fullmatch(user):
            raise ConnectorPlanError("user_name must be an IAM user name")
        admin = _name(parameters, "admin_credential")
        if admin == credential:
            raise ConnectorPlanError("the IAM credential must differ from the leaked one")
        _exact_list(parameters, "credentials", [credential, admin])
        egress = [f"{IAM_HOST}:443", f"{STS_HOST}:443"]
        aws = {"access_key_id": key_id, "user_name": user, "admin_credential": admin}
        revoke_host = IAM_HOST
    else:
        _exact_list(parameters, "credentials", [credential])
        egress = [f"{host}:443"]
    _exact_list(parameters, "egress", egress)
    revisions = _revisions(parameters)
    probe_method, probe_path = PROBES[(provider, kind)]
    method, path = REVOCATIONS[(provider, kind)]
    return {
        "action": action,
        "target": target,
        "provider": provider,
        "token_kind": kind,
        "host": host,
        "credential": credential,
        "credential_revisions": revisions,
        "egress": egress,
        "aws": aws,
        "preconditions": preconditions,
        "revoke": _call(method, revoke_host, path),
        "verify": "rejected: " + _call(probe_method, host, probe_path),
        "reversible": False,
        "snapshot": "metadata_only",
    }
