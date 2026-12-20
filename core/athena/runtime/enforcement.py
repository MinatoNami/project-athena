from __future__ import annotations

import uuid
from typing import Any, Literal, Protocol, runtime_checkable

from pydantic import BaseModel, ConfigDict, Field

from athena.runtime.validate import validate_policy

VIRTUAL_PATCH_ACTION = "runtime.tracing_policy"
PAYLOAD_VERSION = 1
APPLICABLE_STATUSES = frozenset({"validated", "observing"})


class EnforcementUnavailable(PermissionError):
    pass


class VirtualPatchRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    payload_version: Literal[1] = PAYLOAD_VERSION
    action: Literal["runtime.tracing_policy"] = VIRTUAL_PATCH_ACTION
    operation: Literal["apply", "remove"]
    mode: Literal["observe", "enforce"] = "observe"
    policy_id: uuid.UUID
    policy_name: str
    policy_version: int = Field(ge=1)
    content_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    document: dict[str, Any]
    node_id: uuid.UUID
    grant_id: uuid.UUID
    finding_id: uuid.UUID | None = None

    def payload(self) -> dict[str, Any]:
        return self.model_dump(mode="json")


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


def build_request(
    record: Any,
    *,
    operation: Literal["apply", "remove"],
    node_id: uuid.UUID,
    grant_id: uuid.UUID,
    mode: Literal["observe", "enforce"] = "observe",
) -> VirtualPatchRequest:
    if mode != "observe":
        raise EnforcementUnavailable(
            "enforcing TracingPolicies is not available: it needs a granted executor action"
        )
    if record.status not in APPLICABLE_STATUSES:
        raise EnforcementUnavailable(f"policy status {record.status!r} cannot be applied")
    report = validate_policy(record.document)
    if not report.ok:
        raise EnforcementUnavailable(
            "stored policy no longer validates: " + "; ".join(report.errors)
        )
    if report.content_hash != record.content_hash:
        raise EnforcementUnavailable("stored policy hash does not match its document")
    return VirtualPatchRequest(
        operation=operation,
        mode=mode,
        policy_id=record.id,
        policy_name=record.name,
        policy_version=record.version,
        content_hash=record.content_hash,
        document=record.document,
        node_id=node_id,
        grant_id=grant_id,
        finding_id=record.finding_id,
    )
