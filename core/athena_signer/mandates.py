from __future__ import annotations

import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

REQUIRED_FIELDS = frozenset(
    {
        "mandate_id",
        "finding_id",
        "asset_scope",
        "allowed_tools",
        "evidence_ids",
        "budget",
        "expires_at",
    }
)
OPTIONAL_FIELDS = frozenset({"investigation_id", "parent_mandate_id"})
SCOPE_FIELDS = frozenset({"asset_ids", "component_ids"})
BUDGET_FIELDS = frozenset({"max_calls", "max_calls_per_tool"})
MAX_LIST_ITEMS = 64
MAX_ITEM_CHARS = 128


class MandateInvalid(ValueError):
    pass


@dataclass(frozen=True)
class MandatePolicy:
    allowed_tools: frozenset[str]
    evidence_ids: frozenset[str]
    max_calls: int
    max_calls_per_tool: int
    max_ttl: timedelta


@dataclass(frozen=True)
class Mandate:
    mandate_id: uuid.UUID
    finding_id: uuid.UUID
    investigation_id: uuid.UUID | None
    parent_mandate_id: uuid.UUID | None
    asset_ids: frozenset[str]
    component_ids: frozenset[str]
    allowed_tools: frozenset[str]
    evidence_ids: frozenset[str]
    max_calls: int
    max_calls_per_tool: int
    expires_at: datetime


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


def _keys(value: Any, name: str, required: frozenset[str], optional: frozenset[str]) -> None:
    if not isinstance(value, dict):
        raise MandateInvalid(f"{name} must be an object")
    missing = required - set(value)
    if missing:
        raise MandateInvalid(f"{name} is missing {', '.join(sorted(missing))}")
    unknown = set(value) - required - optional
    if unknown:
        raise MandateInvalid(f"{name} has unknown fields {', '.join(sorted(unknown))}")


def _names(value: Any, name: str) -> frozenset[str]:
    if not isinstance(value, list) or len(value) > MAX_LIST_ITEMS:
        raise MandateInvalid(f"{name} must be a list of at most {MAX_LIST_ITEMS} names")
    if not all(isinstance(item, str) and 0 < len(item) <= MAX_ITEM_CHARS for item in value):
        raise MandateInvalid(f"{name} must hold short non-empty strings")
    if len(set(value)) != len(value):
        raise MandateInvalid(f"{name} repeats an entry")
    return frozenset(value)


def _count(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise MandateInvalid(f"{name} must be a positive integer")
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


def parse_mandate(body: Mapping[str, Any]) -> Mandate:
    _keys(body, "the mandate", REQUIRED_FIELDS, OPTIONAL_FIELDS)
    scope = body["asset_scope"]
    _keys(scope, "asset_scope", SCOPE_FIELDS, frozenset())
    budget = body["budget"]
    _keys(budget, "budget", BUDGET_FIELDS, frozenset())
    investigation = body.get("investigation_id")
    parent = body.get("parent_mandate_id")
    mandate = Mandate(
        mandate_id=_uuid(body["mandate_id"], "mandate_id"),
        finding_id=_uuid(body["finding_id"], "finding_id"),
        investigation_id=None
        if investigation is None
        else _uuid(investigation, "investigation_id"),
        parent_mandate_id=None if parent is None else _uuid(parent, "parent_mandate_id"),
        asset_ids=_names(scope["asset_ids"], "asset_scope.asset_ids"),
        component_ids=_names(scope["component_ids"], "asset_scope.component_ids"),
        allowed_tools=_names(body["allowed_tools"], "allowed_tools"),
        evidence_ids=_names(body["evidence_ids"], "evidence_ids"),
        max_calls=_count(budget["max_calls"], "budget.max_calls"),
        max_calls_per_tool=_count(budget["max_calls_per_tool"], "budget.max_calls_per_tool"),
        expires_at=_instant(body["expires_at"], "expires_at"),
    )
    if mandate.max_calls_per_tool > mandate.max_calls:
        raise MandateInvalid("budget.max_calls_per_tool exceeds budget.max_calls")
    if mandate.parent_mandate_id == mandate.mandate_id:
        raise MandateInvalid("a mandate cannot delegate from itself")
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
        raise MandateInvalid(f"budget.max_calls exceeds the maximum of {policy.max_calls}")
    if mandate.max_calls_per_tool > policy.max_calls_per_tool:
        raise MandateInvalid(
            f"budget.max_calls_per_tool exceeds the maximum of {policy.max_calls_per_tool}"
        )
    if mandate.expires_at <= now:
        raise MandateInvalid("the mandate has already expired")
    if mandate.expires_at > now + policy.max_ttl:
        raise MandateInvalid(
            f"the mandate expires more than {int(policy.max_ttl.total_seconds())} seconds ahead"
        )


def check_finding_scope(mandate: Mandate, asset_id: Any, component_id: Any) -> None:
    assets = frozenset({str(asset_id)}) if asset_id is not None else frozenset()
    components = frozenset({str(component_id)}) if component_id is not None else frozenset()
    if mandate.asset_ids != assets or mandate.component_ids != components:
        raise MandateInvalid("the asset scope differs from the finding's own asset and component")


def check_narrows(child: Mandate, parent: Mandate) -> None:
    if child.finding_id != parent.finding_id:
        raise MandateInvalid("a delegated mandate must keep its parent's finding")
    if parent.investigation_id is not None and child.investigation_id != parent.investigation_id:
        raise MandateInvalid("a delegated mandate must keep its parent's investigation")
    pairs = (
        ("asset_scope.asset_ids", child.asset_ids, parent.asset_ids),
        ("asset_scope.component_ids", child.component_ids, parent.component_ids),
        ("allowed_tools", child.allowed_tools, parent.allowed_tools),
        ("evidence_ids", child.evidence_ids, parent.evidence_ids),
    )
    for name, narrowed, wider in pairs:
        if not narrowed <= wider:
            raise MandateInvalid(f"delegation widens {name}")
    if child.max_calls > parent.max_calls or child.max_calls_per_tool > parent.max_calls_per_tool:
        raise MandateInvalid("delegation widens the budget")
    if child.expires_at > parent.expires_at:
        raise MandateInvalid("delegation outlives its parent")
