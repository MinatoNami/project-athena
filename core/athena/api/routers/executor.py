from __future__ import annotations

import base64
import binascii
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from athena.api.deps import Principal, administer_with_step_up, can_administer, db
from athena.audit import record
from athena.config import get_settings
from athena.executor_credentials import (
    NAME,
    SealingError,
    key_id,
    read_public_key,
    revision_of,
    store_sealed,
)

router = APIRouter(tags=["executor"])


def executor_public_key() -> bytes | None:
    try:
        return read_public_key(get_settings().executor_public_key_file)
    except SealingError:
        return None


def _required(public_key: bytes | None) -> bytes:
    if public_key is None:
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE, "the executor public key is not configured"
        )
    return public_key


class SealedCredentialSubmission(BaseModel):
    name: str = Field(pattern=NAME.pattern)
    sealed: str = Field(min_length=1, max_length=24000)


@router.get("/executor/public-key")
def public_key(
    _: Principal = Depends(can_administer),
    configured: bytes | None = Depends(executor_public_key),
) -> dict[str, Any]:
    key = _required(configured)
    return {
        "algorithm": "x25519-hkdf-sha256-chacha20poly1305",
        "public_key": base64.b64encode(key).decode("ascii"),
        "key_id": key_id(key).hex(),
    }


@router.post("/executor/credentials", status_code=status.HTTP_201_CREATED)
def submit_credential(
    body: SealedCredentialSubmission,
    principal: Principal = Depends(administer_with_step_up),
    session: Session = Depends(db),
    configured: bytes | None = Depends(executor_public_key),
) -> dict[str, Any]:
    key = _required(configured)
    try:
        sealed = base64.b64decode(body.sealed, validate=True)
    except (binascii.Error, ValueError):
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "sealed is not base64") from None
    try:
        fingerprint = store_sealed(
            session,
            name=body.name,
            sealed=sealed,
            recipient_public_key=key,
            submitted_by=principal.user.id,
        )
    except SealingError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc)) from None
    record(
        session,
        actor=principal.actor,
        action="EXECUTOR_CREDENTIAL_SUBMITTED",
        subject=f"executor_credential:{body.name}",
        detail={
            "key_id": fingerprint,
            "sealed_bytes": len(sealed),
            "revision": revision_of(sealed),
        },
    )
    return {"name": body.name, "key_id": fingerprint, "revision": revision_of(sealed)}
