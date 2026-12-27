from __future__ import annotations

import re
from dataclasses import dataclass

from athena.findings.kinds import SEVERITIES

GITHUB_OIDC = "github-oidc-trust"
BEDROCK_IDENTITY = "bedrock-identity"
AGENTCORE_IDENTITY = "agentcore-identity"
WFX_LOOT = "wfx-loot"
RFC_10070 = "rfc10070-audience"

PRIORITY_FLOOR = "high"

_IDENTITY_WORDS = r"(?:role|iam|identity|principal|polic|permission|privilege|auth|trust)"


@dataclass(frozen=True)
class PriorityRule:
    tag: str
    pattern: re.Pattern[str]
    source: str


@dataclass(frozen=True)
class Indicator:
    id: str
    provider: str
    match: str
    value: str
    severity: str
    source: str


PRIORITY_RULES: tuple[PriorityRule, ...] = (
    PriorityRule(
        GITHUB_OIDC,
        re.compile(r"(?:github|oidc).*(?:trust|restrict|sub)|(?:trust|restrict).*(?:github|oidc)"),
        "docs/RESEARCH_2026-11.md, Prowler 5.48 to 5.53: GitHub OIDC trust-restriction check",
    ),
    PriorityRule(
        AGENTCORE_IDENTITY,
        re.compile(rf"agent_?core.*{_IDENTITY_WORDS}|{_IDENTITY_WORDS}.*agent_?core"),
        "docs/RESEARCH_2026-11.md, Prowler 5.48 to 5.53: AgentCore identity checks",
    ),
    PriorityRule(
        BEDROCK_IDENTITY,
        re.compile(rf"^bedrock_(?!.*agent_?core).*{_IDENTITY_WORDS}"),
        "docs/RESEARCH_2026-11.md, Prowler 5.48 to 5.53: Bedrock identity checks",
    ),
)

WFX_LOOT_INDICATORS: tuple[Indicator, ...] = (
    Indicator(
        id="wfx-loot.federated-credential-prefix",
        provider="azure",
        match="name_prefix",
        value="wfx-ci-",
        severity="critical",
        source=(
            "docs/SECURITY_AGENT_PLAN.md 2.4: Azure federated credentials prefixed wfx-ci-; "
            "docs/RESEARCH_2026-11.md: wfx-loot CI secret stealer"
        ),
    ),
    Indicator(
        id="wfx-loot.resource-name-prefix",
        provider="*",
        match="name_prefix",
        value="wfx-ci-",
        severity="high",
        source="docs/SECURITY_AGENT_PLAN.md 2.4: wfx-ci- named cloud identities",
    ),
    Indicator(
        id="wfx-loot.widened-github-trust",
        provider="aws",
        match="trust_policy",
        value="github-sub-wildcard",
        severity="high",
        source=(
            "docs/SECURITY_AGENT_PLAN.md 2.4: widened AWS trust policies; "
            "docs/RESEARCH_2026-11.md: wfx-loot CI secret stealer"
        ),
    ),
)


def name_segment(uid: str, name: str | None = None) -> str:
    tail = (uid or "").rstrip("/").rsplit("/", 1)[-1].rsplit(":", 1)[-1]
    return (name or tail or "").strip().lower()


def wfx_name_indicator(provider: str | None, uid: str, name: str | None) -> Indicator | None:
    candidates = {name_segment(uid), name_segment(uid, name)}
    for indicator in WFX_LOOT_INDICATORS:
        if indicator.match != "name_prefix":
            continue
        if indicator.provider not in ("*", provider):
            continue
        if any(c.startswith(indicator.value) for c in candidates):
            return indicator
    return None


def tags_for(check_id: str, *, provider: str | None, uid: str, name: str | None) -> list[str]:
    tags = [rule.tag for rule in PRIORITY_RULES if rule.pattern.search(check_id)]
    if wfx_name_indicator(provider, uid, name) is not None:
        tags.append(WFX_LOOT)
    return sorted(set(tags))


def raise_severity(severity: str) -> str:
    if SEVERITIES.index(severity) < SEVERITIES.index(PRIORITY_FLOOR):
        return PRIORITY_FLOOR
    return severity
