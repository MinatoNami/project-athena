from __future__ import annotations

import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

SET_FIELDS = (
    "asset_ids",
    "component_ids",
    "vulnerability_ids",
    "allowed_tools",
    "evidence_ids",
)
REQUIRED_FIELDS = frozenset(
    {
        "mandate_id",
        "finding_id",
        *SET_FIELDS,
        "max_calls",
        "max_calls_per_tool",
        "max_evidence_requests",
        "issued_at",
        "expires_at",
        "parent_mandate_id",
        "key_id",
    }
)
OPTIONAL_FIELDS = frozenset({"investigation_id"})
MAX_LIST_ITEMS = 64
MAX_ITEM_CHARS = 128
DEFAULT_MAX_CALLS = 8
DEFAULT_MAX_CALLS_PER_TOOL = 3
DEFAULT_MAX_EVIDENCE_REQUESTS = 2
DEFAULT_CLOCK_SKEW = timedelta(seconds=60)


class MandateInvalid(ValueError):
    pass


@dataclass(frozen=True)
class MandatePolicy:
    allowed_tools: frozenset[str]
    evidence_ids: frozenset[str]
    max_calls: int
    max_calls_per_tool: int
    max_ttl: timedelta
    max_evidence_requests: int = DEFAULT_MAX_EVIDENCE_REQUESTS
    clock_skew: timedelta = DEFAULT_CLOCK_SKEW


def registry_tools() -> frozenset[str]:
    from athena.investigation.tools import TOOLS

    return frozenset(TOOLS)


def allowlisted_evidence_ids() -> frozenset[str]:
    from athena.nodes.evidence_queries import EVIDENCE_QUERIES

    return frozenset(EVIDENCE_QUERIES)


def default_policy(*, max_ttl: timedelta = timedelta(hours=1)) -> MandatePolicy:
    return MandatePolicy(
        allowed_tools=registry_tools(),
        evidence_ids=allowlisted_evidence_ids(),
        max_calls=DEFAULT_MAX_CALLS,
        max_calls_per_tool=DEFAULT_MAX_CALLS_PER_TOOL,
        max_ttl=max_ttl,
    )


@dataclass(frozen=True)
class Mandate:
    mandate_id: uuid.UUID
    finding_id: uuid.UUID
    investigation_id: uuid.UUID | None
    parent_mandate_id: uuid.UUID | None
    asset_ids: frozenset[str]
    component_ids: frozenset[str]
    vulnerability_ids: frozenset[str]
    allowed_tools: frozenset[str]
    evidence_ids: frozenset[str]
    max_calls: int
    max_calls_per_tool: int
    max_evidence_requests: int
    issued_at: datetime
    expires_at: datetime
    key_id: str


def _uuid(value: Any, name: str) -> uuid.UUID:
    if not isinstance(value, str):
        raise MandateInvalid(f"{name} must be a UUID string")
    try:
        parsed = uuid.UUID(value)
    except ValueError:
        raise MandateInvalid(f"{name} must be a UUID string") from None
    if str(parsed) != value:
        raise MandateInvalid(f"{name} must be a lower-case hyphenated UUID")
    return parsed


def _keys(value: Any) -> None:
    if not isinstance(value, dict):
        raise MandateInvalid("the mandate must be an object")
    missing = REQUIRED_FIELDS - set(value)
    if missing:
        raise MandateInvalid(f"the mandate is missing {', '.join(sorted(missing))}")
    unknown = set(value) - REQUIRED_FIELDS - OPTIONAL_FIELDS
    if unknown:
        raise MandateInvalid(
            f"the mandate has unknown fields {', '.join(sorted(map(str, unknown)))}"
        )


def _names(value: Any, name: str) -> frozenset[str]:
    if not isinstance(value, list) or len(value) > MAX_LIST_ITEMS:
        raise MandateInvalid(f"{name} must be a list of at most {MAX_LIST_ITEMS} names")
    if not all(isinstance(item, str) and 0 < len(item) <= MAX_ITEM_CHARS for item in value):
        raise MandateInvalid(f"{name} must hold short non-empty strings")
    if len(set(value)) != len(value):
        raise MandateInvalid(f"{name} repeats an entry")
    if value != sorted(value):
        raise MandateInvalid(f"{name} must be sorted")
    return frozenset(value)


def _count(value: Any, name: str, *, minimum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        qualifier = "positive" if minimum > 0 else "non-negative"
        raise MandateInvalid(f"{name} must be a {qualifier} integer")
    return value


def _instant(value: Any, name: str) -> datetime:
    if not isinstance(value, str) or len(value) > 64:
        raise MandateInvalid(f"{name} must be an ISO 8601 timestamp")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        raise MandateInvalid(f"{name} must be an ISO 8601 timestamp") from None
    if parsed.tzinfo is None:
        raise MandateInvalid(f"{name} must carry a time zone")
    return parsed


def _key_id(value: Any) -> str:
    if not isinstance(value, str) or not 0 < len(value) <= MAX_ITEM_CHARS:
        raise MandateInvalid("key_id must be a short non-empty string")
    return value


def parse_mandate(body: Mapping[str, Any]) -> Mandate:
    _keys(body)
    investigation = body.get("investigation_id")
    parent = body["parent_mandate_id"]
    mandate = Mandate(
        mandate_id=_uuid(body["mandate_id"], "mandate_id"),
        finding_id=_uuid(body["finding_id"], "finding_id"),
        investigation_id=None
        if investigation is None
        else _uuid(investigation, "investigation_id"),
        parent_mandate_id=None if parent is None else _uuid(parent, "parent_mandate_id"),
        asset_ids=_names(body["asset_ids"], "asset_ids"),
        component_ids=_names(body["component_ids"], "component_ids"),
        vulnerability_ids=_names(body["vulnerability_ids"], "vulnerability_ids"),
        allowed_tools=_names(body["allowed_tools"], "allowed_tools"),
        evidence_ids=_names(body["evidence_ids"], "evidence_ids"),
        max_calls=_count(body["max_calls"], "max_calls", minimum=1),
        max_calls_per_tool=_count(body["max_calls_per_tool"], "max_calls_per_tool", minimum=1),
        max_evidence_requests=_count(
            body["max_evidence_requests"], "max_evidence_requests", minimum=0
        ),
        issued_at=_instant(body["issued_at"], "issued_at"),
        expires_at=_instant(body["expires_at"], "expires_at"),
        key_id=_key_id(body["key_id"]),
    )
    if mandate.max_calls_per_tool > mandate.max_calls:
        raise MandateInvalid("max_calls_per_tool exceeds max_calls")
    if mandate.parent_mandate_id == mandate.mandate_id:
        raise MandateInvalid("a mandate cannot delegate from itself")
    if mandate.expires_at <= mandate.issued_at:
        raise MandateInvalid("the mandate expires before it is issued")
    return mandate


def check_policy(mandate: Mandate, policy: MandatePolicy, now: datetime) -> None:
    extra_tools = mandate.allowed_tools - policy.allowed_tools
    if extra_tools:
        raise MandateInvalid(f"tools outside the signer policy: {', '.join(sorted(extra_tools))}")
    extra_evidence = mandate.evidence_ids - policy.evidence_ids
    if extra_evidence:
        raise MandateInvalid(
            f"evidence ids outside the signer policy: {', '.join(sorted(extra_evidence))}"
        )
    if mandate.max_calls > policy.max_calls:
        raise MandateInvalid(f"max_calls exceeds the maximum of {policy.max_calls}")
    if mandate.max_calls_per_tool > policy.max_calls_per_tool:
        raise MandateInvalid(
            f"max_calls_per_tool exceeds the maximum of {policy.max_calls_per_tool}"
        )
    if mandate.max_evidence_requests > policy.max_evidence_requests:
        raise MandateInvalid(
            f"max_evidence_requests exceeds the maximum of {policy.max_evidence_requests}"
        )
    if mandate.issued_at > now + policy.clock_skew:
        raise MandateInvalid("the mandate is issued in the future")
    if mandate.issued_at < now - policy.clock_skew:
        raise MandateInvalid("the mandate was issued too long ago to sign now")
    if mandate.expires_at <= now:
        raise MandateInvalid("the mandate has already expired")
    if mandate.expires_at > now + policy.max_ttl:
        raise MandateInvalid(
            f"the mandate expires more than {int(policy.max_ttl.total_seconds())} seconds ahead"
        )


def _own(value: Any) -> frozenset[str]:
    return frozenset({str(value)}) if value is not None else frozenset()


def check_finding_scope(
    mandate: Mandate, asset_id: Any, component_id: Any, vulnerability_id: Any
) -> None:
    if mandate.asset_ids != _own(asset_id) or mandate.component_ids != _own(component_id):
        raise MandateInvalid("the asset scope differs from the finding's own asset and component")
    if mandate.vulnerability_ids != _own(vulnerability_id):
        raise MandateInvalid("the vulnerability scope differs from the finding's own")


def check_narrows(child: Mandate, parent: Mandate) -> None:
    if child.finding_id != parent.finding_id:
        raise MandateInvalid("a delegated mandate must keep its parent's finding")
    if parent.investigation_id is not None and child.investigation_id != parent.investigation_id:
        raise MandateInvalid("a delegated mandate must keep its parent's investigation")
    if child.key_id != parent.key_id:
        raise MandateInvalid("a delegated mandate must keep its parent's key")
    for name in SET_FIELDS:
        if not getattr(child, name) <= getattr(parent, name):
            raise MandateInvalid(f"delegation widens {name}")
    if (
        child.max_calls > parent.max_calls
        or child.max_calls_per_tool > parent.max_calls_per_tool
        or child.max_evidence_requests > parent.max_evidence_requests
    ):
        raise MandateInvalid("delegation widens the budget")
    if child.expires_at > parent.expires_at:
        raise MandateInvalid("delegation outlives its parent")
