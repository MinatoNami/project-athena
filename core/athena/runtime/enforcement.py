from __future__ import annotations

import copy
import uuid
from collections.abc import Mapping, Sequence
from typing import Any, Literal, Protocol, runtime_checkable

from pydantic import BaseModel, ConfigDict, Field, model_validator

from athena.approvals.sensor_plans import (
    ACTION_LISTS,
    ENFORCING_ACTIONS,
    HOOKS,
    POLICY_APPLY,
    POLICY_REMOVE,
)
from athena.runtime import tetragon as t
from athena.runtime.validate import validate_policy

PAYLOAD_VERSION = 1
ACTIONS = {"apply": POLICY_APPLY, "remove": POLICY_REMOVE}
OBSERVE_STATUSES = frozenset({"validated", "observing", "enforcing", "removed"})
# The status is the aggregate over all nodes, so another node may already enforce. Whether this
# node observed the policy is checked separately.
ENFORCE_STATUSES = frozenset({"observing", "enforcing"})
REMOVE_STATUSES = frozenset({"observing", "enforcing"})
APPLICABLE_STATUSES = OBSERVE_STATUSES
MAX_ENFORCE_ACTIONS = 3


class EnforcementUnavailable(PermissionError):
    pass


class VirtualPatchRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    payload_version: Literal[1] = PAYLOAD_VERSION
    action: Literal["sensor.policy_apply", "sensor.policy_remove"]
    operation: Literal["apply", "remove"]
    mode: Literal["observe", "enforce"] = "observe"
    policy_id: uuid.UUID
    policy_name: str
    policy_version: int = Field(ge=1)
    content_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    document: dict[str, Any]
    replaces: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    node_id: uuid.UUID
    grant_id: uuid.UUID
    finding_id: uuid.UUID | None = None

    @model_validator(mode="after")
    def _action_matches(self) -> VirtualPatchRequest:
        if ACTIONS[self.operation] != self.action:
            raise ValueError(f"operation {self.operation} runs as {ACTIONS[self.operation]}")
        return self

    def payload(self) -> dict[str, Any]:
        return self.model_dump(mode="json")

    def grant_parameters(self) -> dict[str, Any]:
        return {
            "policy_id": str(self.policy_id),
            "policy_name": self.policy_name,
            "policy_version": self.policy_version,
            "content_hash": self.content_hash,
            "mode": self.mode,
            "document": self.document,
            "replaces": self.replaces,
        }


class VirtualPatchResult(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    policy_id: uuid.UUID
    content_hash: str
    operation: Literal["apply", "remove"]
    outcome: Literal["applied", "removed", "refused", "failed"]
    observed_hash: str | None = None
    detail: str = ""


@runtime_checkable
class VirtualPatchEnforcer(Protocol):
    def apply(self, request: VirtualPatchRequest) -> VirtualPatchResult: ...

    def remove(self, request: VirtualPatchRequest) -> VirtualPatchResult: ...


def _selectors(spec: Mapping[str, Any]) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    for kind in HOOKS:
        for hook in spec.get(kind) or []:
            if isinstance(hook, dict):
                found.extend(s for s in hook.get("selectors") or [] if isinstance(s, dict))
    return found


def observe_projection(document: Mapping[str, Any]) -> dict[str, Any]:
    projected = copy.deepcopy(dict(document))
    spec = projected.get("spec")
    if not isinstance(spec, dict):
        return projected
    spec.pop("enforcers", None)
    for selector in _selectors(spec):
        for key in ACTION_LISTS:
            entries = selector.get(key)
            if not isinstance(entries, list):
                continue
            kept = [
                e
                for e in entries
                if not (isinstance(e, dict) and e.get("action") in ENFORCING_ACTIONS)
            ]
            if kept:
                selector[key] = kept
            else:
                selector.pop(key)
    return projected


def enforcing_document(
    document: Mapping[str, Any], actions: Sequence[Mapping[str, Any]]
) -> dict[str, Any]:
    if not actions or len(actions) > MAX_ENFORCE_ACTIONS:
        raise EnforcementUnavailable(
            f"name between one and {MAX_ENFORCE_ACTIONS} enforcing actions"
        )
    for entry in actions:
        if not isinstance(entry, Mapping) or entry.get("action") not in ENFORCING_ACTIONS:
            raise EnforcementUnavailable(
                "each enforcing action is one of " + ", ".join(sorted(ENFORCING_ACTIONS))
            )
    enforced = copy.deepcopy(dict(document))
    selectors = _selectors(enforced.get("spec") or {})
    if not selectors:
        raise EnforcementUnavailable("the policy has no selectors to enforce on")
    for selector in selectors:
        current = selector.setdefault("matchActions", [])
        for entry in actions:
            if dict(entry) not in current:
                current.append(copy.deepcopy(dict(entry)))
    report = validate_policy(enforced, enforce=True)
    if not report.ok:
        raise EnforcementUnavailable(
            "the enforcing policy does not validate: " + "; ".join(report.errors)
        )
    if t.content_hash(observe_projection(enforced)) != t.content_hash(document):
        raise EnforcementUnavailable("enforcement may add actions only to the observed policy")
    return enforced


def check_record(record: Any) -> None:
    report = validate_policy(record.document)
    if not report.ok:
        raise EnforcementUnavailable(
            "stored policy no longer validates: " + "; ".join(report.errors)
        )
    if report.content_hash != record.content_hash:
        raise EnforcementUnavailable("stored policy hash does not match its document")


def grant_parameters(
    record: Any,
    *,
    operation: Literal["apply", "remove"],
    mode: Literal["observe", "enforce"] = "observe",
    document: Mapping[str, Any] | None = None,
    observed: bool = False,
    replaces: str | None = None,
) -> dict[str, Any]:
    check_record(record)
    if operation == "remove":
        if record.status not in REMOVE_STATUSES:
            raise EnforcementUnavailable(f"a {record.status} policy is not deployed")
        if document is None:
            raise EnforcementUnavailable("removal names the deployed document")
        if t.content_hash(observe_projection(document)) != record.content_hash:
            raise EnforcementUnavailable("the deployed document is not this policy")
    elif mode == "observe":
        if record.status not in OBSERVE_STATUSES:
            raise EnforcementUnavailable(f"policy status {record.status!r} cannot be applied")
        document = record.document
    else:
        if record.status not in ENFORCE_STATUSES or not observed:
            raise EnforcementUnavailable(
                "enforcement needs the policy observing on this node first"
            )
        if document is None:
            raise EnforcementUnavailable("enforcement names its enforcing document")
        if t.content_hash(observe_projection(document)) != record.content_hash:
            raise EnforcementUnavailable("enforcement may add actions only to the observed policy")
    if mode == "enforce" and not validate_policy(document, enforce=True).ok:
        raise EnforcementUnavailable("the enforcing policy does not validate")
    return {
        "policy_id": str(record.id),
        "policy_name": record.name,
        "policy_version": record.version,
        "content_hash": t.content_hash(document),
        "mode": mode,
        "document": dict(document),
        "replaces": replaces,
    }


def build_request(
    record: Any,
    *,
    operation: Literal["apply", "remove"],
    node_id: uuid.UUID,
    grant_id: uuid.UUID,
    mode: Literal["observe", "enforce"] = "observe",
    document: Mapping[str, Any] | None = None,
    observed: bool = False,
    replaces: str | None = None,
) -> VirtualPatchRequest:
    parameters = grant_parameters(
        record,
        operation=operation,
        mode=mode,
        document=document,
        observed=observed,
        replaces=replaces,
    )
    return VirtualPatchRequest(
        action=ACTIONS[operation],
        operation=operation,
        node_id=node_id,
        grant_id=grant_id,
        finding_id=record.finding_id,
        **parameters,
    )
