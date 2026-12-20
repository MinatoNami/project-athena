from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal, Protocol, runtime_checkable

from pydantic import BaseModel, ConfigDict, Field

from athena.audit import record

LAB_ENVIRONMENT = "lab"
SHIELD_ACTION = "runtime.shirudo_shield"
ATTESTATION_EVENT = "SHIRUDO_ATTESTATION"


class ShirudoGateClosed(PermissionError):
    pass


class ShieldRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    action: Literal["runtime.shirudo_shield"] = SHIELD_ACTION
    node_id: uuid.UUID
    profile: str = Field(pattern=r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?$", max_length=63)
    reason: str = Field(min_length=8, max_length=2000)
    requested_by: str = Field(min_length=1, max_length=200)
    finding_id: uuid.UUID | None = None
    grant_id: uuid.UUID | None = None


class ShieldResult(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    node_id: uuid.UUID
    outcome: Literal["shielded", "refused", "failed"]
    detail: str = ""


@runtime_checkable
class ShieldEnforcer(Protocol):
    def shield(self, request: ShieldRequest) -> ShieldResult: ...


def shirudo_allowed(settings: Any) -> bool:
    return bool(getattr(settings, "shirudo_lab", False)) and (
        getattr(settings, "environment", None) == LAB_ENVIRONMENT
    )


def require_shirudo_lab(settings: Any) -> None:
    if not getattr(settings, "shirudo_lab", False):
        raise ShirudoGateClosed("Shirudo is off: set ATHENA_SHIRUDO_LAB=true in a lab deployment")
    if getattr(settings, "environment", None) != LAB_ENVIRONMENT:
        raise ShirudoGateClosed("Shirudo runs only in a deployment marked lab (ATHENA_ENVIRONMENT)")


def prepare_shield_request(request: ShieldRequest, settings: Any) -> ShieldRequest:
    require_shirudo_lab(settings)
    return request


class ShieldAttestation(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    node_id: uuid.UUID
    profile: str = Field(pattern=r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?$", max_length=63)
    quote_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    pcr_digest: str = Field(pattern=r"^[0-9a-f]{64}$")
    attested_at: datetime
    finding_id: uuid.UUID | None = None
    grant_id: uuid.UUID | None = None


def record_attestation(
    session: Any, attestation: ShieldAttestation, settings: Any, *, actor: str
) -> None:
    require_shirudo_lab(settings)
    record(
        session,
        actor=actor,
        action=ATTESTATION_EVENT,
        subject=f"node:{attestation.node_id}",
        detail={"source": "shirudo attest", **attestation.model_dump(mode="json")},
    )
