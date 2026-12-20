from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import unquote

from athena.cloud.ocsf import FAIL, PASS, CloudResource
from athena.cloud.priority import (
    GITHUB_OIDC,
    RFC_10070,
    WFX_LOOT,
    WFX_LOOT_INDICATORS,
    name_segment,
    wfx_name_indicator,
)

GITHUB_ISSUER = "token.actions.githubusercontent.com"
AZURE_EXCHANGE_AUDIENCE = "api://AzureADTokenExchange"
WEB_IDENTITY_ACTIONS = frozenset({"sts:assumerolewithwebidentity", "sts:*", "*"})
EXACT_OPERATORS = frozenset({"stringequals", "foranyvalue:stringequals"})
UNSAFE_SET_OPERATOR = "forallvalues:"

GITHUB_SUB = "athena_github_oidc_sub_unrestricted"
GITHUB_WIDENED = "athena_wfx_loot_widened_github_trust"
WFX_NAME = "athena_wfx_loot_named_identity"
AUDIENCE = "athena_rfc10070_audience_pinned"
PROVIDER_AUDIENCE = "athena_rfc10070_provider_audience"
AZURE_AUDIENCE = "athena_rfc10070_federated_audience"

TRUST_KEYS = (
    "assume_role_policy",
    "AssumeRolePolicyDocument",
    "assume_role_policy_document",
    "trust_policy",
)
CLIENT_ID_KEYS = ("client_id_list", "ClientIDList", "client_ids")
FEDERATED_KEYS = (
    "federated_identity_credentials",
    "federatedIdentityCredentials",
    "federated_credentials",
)


@dataclass(frozen=True)
class AthenaResult:
    check_id: str
    qualifier: str
    status: str
    severity: str
    title: str
    tags: tuple[str, ...]
    detail: dict[str, Any] = field(default_factory=dict)

    @property
    def key(self) -> str:
        return f"athena:{self.check_id}:{self.qualifier}"


@dataclass(frozen=True)
class Condition:
    operator: str
    key: str
    values: tuple[str, ...]


@dataclass(frozen=True)
class WebIdentityStatement:
    issuer: str
    conditions: tuple[Condition, ...]

    def on(self, claim: str) -> list[Condition]:
        wanted = f"{self.issuer}:{claim}"
        return [c for c in self.conditions if c.key == wanted]


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _decode_policy(value: Any) -> dict[str, Any] | None:
    if isinstance(value, dict):
        return value
    if not isinstance(value, str) or not value.strip():
        return None
    for candidate in (value, unquote(value)):
        try:
            decoded = json.loads(candidate)
        except json.JSONDecodeError:
            continue
        if isinstance(decoded, dict):
            return decoded
    return None


def trust_policy(metadata: dict[str, Any]) -> dict[str, Any] | None:
    for key in TRUST_KEYS:
        if key in metadata:
            return _decode_policy(metadata[key])
    return None


def issuer_of(federated: str) -> str:
    text = federated.strip().lower()
    if ":oidc-provider/" in text:
        text = text.split(":oidc-provider/", 1)[1]
    return text.removeprefix("https://").rstrip("/")


def _conditions(raw: Any) -> tuple[Condition, ...]:
    if not isinstance(raw, dict):
        return ()
    out = []
    for operator, block in raw.items():
        if not isinstance(block, dict):
            continue
        for key, values in block.items():
            out.append(
                Condition(
                    operator=str(operator).strip().lower(),
                    key=str(key).strip().lower(),
                    values=tuple(str(v) for v in _as_list(values)),
                )
            )
    return tuple(out)


def web_identity_statements(policy: dict[str, Any]) -> list[WebIdentityStatement]:
    out = []
    for statement in _as_list(policy.get("Statement")):
        if not isinstance(statement, dict) or statement.get("Effect") != "Allow":
            continue
        actions = {str(a).lower() for a in _as_list(statement.get("Action"))}
        if not actions & WEB_IDENTITY_ACTIONS:
            continue
        principal = statement.get("Principal")
        if not isinstance(principal, dict):
            continue
        for federated in _as_list(principal.get("Federated")):
            if isinstance(federated, str) and federated.strip():
                out.append(
                    WebIdentityStatement(
                        issuer=issuer_of(federated),
                        conditions=_conditions(statement.get("Condition")),
                    )
                )
    return out


def _has_wildcard(value: str) -> bool:
    return "*" in value or "?" in value


def widened_sub(value: str) -> str | None:
    text = value.strip()
    if not text.lower().startswith("repo:"):
        return "any repository" if _has_wildcard(text) else None
    path = text[len("repo:") :].split(":", 1)[0]
    owner, _, repository = path.partition("/")
    if _has_wildcard(owner):
        return "any owner"
    if _has_wildcard(repository):
        return "any repository of the owner"
    return None


def _merge(results: list[AthenaResult]) -> list[AthenaResult]:
    merged: dict[tuple[str, str], AthenaResult] = {}
    for result in results:
        key = (result.check_id, result.qualifier)
        current = merged.get(key)
        if current is None or (current.status == PASS and result.status == FAIL):
            merged[key] = result
    return list(merged.values())


def audience_problem(statement: WebIdentityStatement) -> tuple[str, str] | None:
    conditions = statement.on("aud")
    if not conditions:
        return "medium", "no audience condition: any token the issuer mints for any client fits"
    values = [v for c in conditions for v in c.values]
    for condition in conditions:
        if condition.operator.startswith(UNSAFE_SET_OPERATOR):
            return "high", (
                f"{condition.operator} passes when the token carries no audience at all"
            )
        if condition.operator not in EXACT_OPERATORS:
            return "high", f"{condition.operator} is not an exact audience match"
    if any(_has_wildcard(v) for v in values):
        return "high", "the audience is a wildcard pattern"
    if len(set(values)) != 1:
        return "medium", f"{len(set(values))} audiences are accepted instead of one recipient"
    return None


def evaluate_trust(policy: dict[str, Any]) -> list[AthenaResult]:
    results: list[AthenaResult] = []
    for statement in web_identity_statements(policy):
        problem = audience_problem(statement)
        results.append(
            AthenaResult(
                check_id=AUDIENCE,
                qualifier=statement.issuer,
                status=FAIL if problem else PASS,
                severity=problem[0] if problem else "informational",
                title=f"Federated trust for {statement.issuer} does not pin its token audience",
                tags=(RFC_10070,),
                detail={
                    "issuer": statement.issuer,
                    "reason": problem[1] if problem else None,
                    "rule": "RFC 10070: a token's aud must name exactly the intended recipient",
                },
            )
        )
        if statement.issuer != GITHUB_ISSUER:
            continue
        subs = statement.on("sub")
        results.append(
            AthenaResult(
                check_id=GITHUB_SUB,
                qualifier=statement.issuer,
                status=PASS if subs else FAIL,
                severity="critical" if not subs else "informational",
                title="GitHub OIDC trust has no sub condition: any repository can assume the role",
                tags=(GITHUB_OIDC,),
                detail={"issuer": statement.issuer},
            )
        )
        if not subs:
            continue
        widened = sorted(
            {(v, why) for c in subs for v in c.values if (why := widened_sub(v)) is not None}
        )
        indicator = next(i for i in WFX_LOOT_INDICATORS if i.match == "trust_policy")
        critical = any(why in ("any owner", "any repository") for _, why in widened)
        results.append(
            AthenaResult(
                check_id=GITHUB_WIDENED,
                qualifier=statement.issuer,
                status=FAIL if widened else PASS,
                severity=("critical" if critical else indicator.severity)
                if widened
                else "informational",
                title="GitHub OIDC trust is widened by a wildcard sub condition",
                tags=(GITHUB_OIDC, WFX_LOOT),
                detail={
                    "indicator": indicator.id,
                    "source": indicator.source,
                    "widened": [{"sub": v[:200], "scope": why} for v, why in widened][:10],
                },
            )
        )
    return results


def evaluate_provider(metadata: dict[str, Any], resource: CloudResource) -> list[AthenaResult]:
    present = [k for k in CLIENT_ID_KEYS if k in metadata]
    if not present or "oidc-provider" not in resource.uid.lower():
        return []
    clients = [str(c) for c in _as_list(metadata[present[0]])]
    problem = None
    if not clients:
        problem = "the provider accepts no declared audience list"
    elif any(_has_wildcard(c) for c in clients):
        problem = "the provider's audience list contains a wildcard"
    return [
        AthenaResult(
            check_id=PROVIDER_AUDIENCE,
            qualifier="provider",
            status=FAIL if problem else PASS,
            severity="high" if problem else "informational",
            title="OIDC provider does not restrict the audiences it accepts",
            tags=(RFC_10070,),
            detail={"reason": problem, "audiences": clients[:10]},
        )
    ]


def evaluate_federated(metadata: dict[str, Any]) -> list[AthenaResult]:
    present = [k for k in FEDERATED_KEYS if k in metadata]
    if not present:
        return []
    results = []
    for credential in _as_list(metadata[present[0]]):
        if not isinstance(credential, dict):
            continue
        name = str(credential.get("name") or "").strip()
        if not name:
            continue
        audiences = [str(a) for a in _as_list(credential.get("audiences"))]
        pinned = audiences == [AZURE_EXCHANGE_AUDIENCE]
        results.append(
            AthenaResult(
                check_id=AZURE_AUDIENCE,
                qualifier=name.lower()[:200],
                status=PASS if pinned else FAIL,
                severity="informational" if pinned else "high",
                title=f"Federated credential {name[:80]} does not pin its token audience",
                tags=(RFC_10070,),
                detail={"audiences": audiences[:10], "expected": AZURE_EXCHANGE_AUDIENCE},
            )
        )
        indicator = wfx_name_indicator("azure", name, name)
        results.append(
            AthenaResult(
                check_id=WFX_NAME,
                qualifier=name.lower()[:200],
                status=FAIL if indicator else PASS,
                severity=indicator.severity if indicator else "informational",
                title=f"Federated credential {name[:80]} matches the wfx-loot naming indicator",
                tags=(WFX_LOOT,),
                detail={
                    "indicator": indicator.id if indicator else None,
                    "source": indicator.source if indicator else None,
                    "issuer": str(credential.get("issuer") or "")[:200],
                    "subject": str(credential.get("subject") or "")[:200],
                },
            )
        )
    return results


def evaluate_name(provider: str | None, resource: CloudResource) -> list[AthenaResult]:
    indicator = wfx_name_indicator(provider, resource.uid, resource.name)
    return [
        AthenaResult(
            check_id=WFX_NAME,
            qualifier="resource",
            status=FAIL if indicator else PASS,
            severity=indicator.severity if indicator else "informational",
            title=f"{name_segment(resource.uid, resource.name)[:80]} matches the wfx-loot naming "
            "indicator",
            tags=(WFX_LOOT,),
            detail={
                "indicator": indicator.id if indicator else None,
                "source": indicator.source if indicator else None,
            },
        )
    ]


def evaluate(provider: str | None, resource: CloudResource) -> list[AthenaResult]:
    metadata = resource.metadata or {}
    results = evaluate_name(provider, resource)
    policy = trust_policy(metadata)
    if policy is not None:
        results += evaluate_trust(policy)
    results += evaluate_provider(metadata, resource)
    results += evaluate_federated(metadata)
    return _merge(results)
