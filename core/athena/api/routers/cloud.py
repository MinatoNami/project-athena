from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from athena.api.deps import (
    Principal,
    administer_with_step_up,
    can_administer,
    can_operate,
    can_read,
    db,
)
from athena.audit import record
from athena.cloud.accounts import (
    InvalidCloudAccount,
    create_account,
    delete_account,
    rotate_credential,
    validate_account_ref,
    validate_regions,
)
from athena.crypto.envelope import MasterKeyUnavailable
from athena.db.models import CloudAccount
from athena.queue import enqueue
from athena.workers.cloud import SCAN_CLOUD

router = APIRouter(prefix="/cloud/accounts", tags=["cloud"])

_NAME = r"^[A-Za-z0-9][A-Za-z0-9 ._()-]*$"


class AccountRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    provider: Literal["aws", "azure", "gcp"]
    account_ref: str = Field(min_length=1, max_length=64)
    display_name: str = Field(min_length=1, max_length=120, pattern=_NAME)
    regions: list[str] = Field(default_factory=list, max_length=32)
    enabled: bool = True
    credential: dict[str, Any]


class AccountUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    display_name: str | None = Field(default=None, min_length=1, max_length=120, pattern=_NAME)
    regions: list[str] | None = Field(default=None, max_length=32)
    enabled: bool | None = None


class CredentialRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    credential: dict[str, Any]


def _view(account: CloudAccount) -> dict[str, Any]:
    return {
        "id": str(account.id),
        "provider": account.provider,
        "account_ref": account.account_ref,
        "display_name": account.display_name,
        "regions": list(account.regions or []),
        "enabled": account.enabled,
        "credential_stored": True,
        "credential_access": "read_only",
        "created_by": account.created_by,
        "created_at": account.created_at,
        "updated_at": account.updated_at,
        "last_scan_at": account.last_scan_at,
        "last_scan_status": account.last_scan_status,
        "last_scan_run_id": str(account.last_scan_run_id) if account.last_scan_run_id else None,
    }


def _account(session: Session, account_id: uuid.UUID, *, lock: bool = False) -> CloudAccount:
    account = session.get(CloudAccount, account_id, with_for_update=lock)
    if account is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such cloud account")
    return account


def _no_master_key() -> HTTPException:
    return HTTPException(
        status.HTTP_503_SERVICE_UNAVAILABLE, "No master key to seal the cloud credential"
    )


@router.get("")
def list_accounts(
    _: Principal = Depends(can_read),
    session: Session = Depends(db),
) -> list[dict[str, Any]]:
    rows = session.execute(
        select(CloudAccount).order_by(CloudAccount.provider, CloudAccount.display_name)
    ).scalars()
    return [_view(a) for a in rows]


@router.get("/{account_id}")
def get_account(
    account_id: uuid.UUID,
    _: Principal = Depends(can_read),
    session: Session = Depends(db),
) -> dict[str, Any]:
    return _view(_account(session, account_id))


@router.post("", status_code=status.HTTP_201_CREATED)
def add_account(
    body: AccountRequest,
    principal: Principal = Depends(administer_with_step_up),
    session: Session = Depends(db),
) -> dict[str, Any]:
    try:
        ref = validate_account_ref(body.provider, body.account_ref)
    except InvalidCloudAccount as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from None
    taken = session.execute(
        select(CloudAccount.id).where(
            CloudAccount.provider == body.provider, CloudAccount.account_ref == ref
        )
    ).first()
    if taken is not None:
        raise HTTPException(status.HTTP_409_CONFLICT, "This cloud account is already registered")
    try:
        account = create_account(
            session,
            provider=body.provider,
            account_ref=body.account_ref,
            display_name=body.display_name,
            regions=body.regions,
            secret_raw=body.credential,
            enabled=body.enabled,
            actor=principal.actor,
        )
    except InvalidCloudAccount as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from None
    except MasterKeyUnavailable:
        raise _no_master_key() from None
    record(
        session,
        actor=principal.actor,
        action="CLOUD_ACCOUNT_CREATED",
        subject=f"cloud_account:{account.id}",
        detail={
            "provider": account.provider,
            "account_ref": account.account_ref,
            "regions": list(account.regions),
            "enabled": account.enabled,
        },
    )
    return _view(account)


@router.patch("/{account_id}")
def update_account(
    account_id: uuid.UUID,
    body: AccountUpdate,
    principal: Principal = Depends(can_administer),
    session: Session = Depends(db),
) -> dict[str, Any]:
    account = _account(session, account_id, lock=True)
    changes: dict[str, Any] = {}
    if body.display_name is not None and body.display_name != account.display_name:
        account.display_name = body.display_name
        changes["display_name"] = body.display_name
    if body.regions is not None:
        try:
            regions = validate_regions(account.provider, body.regions)
        except InvalidCloudAccount as exc:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from None
        if regions != list(account.regions):
            account.regions = regions
            changes["regions"] = regions
    if body.enabled is not None and body.enabled != account.enabled:
        account.enabled = body.enabled
        changes["enabled"] = body.enabled
    if changes:
        account.updated_at = datetime.now(UTC)
        record(
            session,
            actor=principal.actor,
            action="CLOUD_ACCOUNT_UPDATED",
            subject=f"cloud_account:{account.id}",
            detail=changes,
        )
    return _view(account)


@router.put("/{account_id}/credential")
def replace_credential(
    account_id: uuid.UUID,
    body: CredentialRequest,
    principal: Principal = Depends(administer_with_step_up),
    session: Session = Depends(db),
) -> dict[str, Any]:
    account = _account(session, account_id, lock=True)
    try:
        rotate_credential(session, account, body.credential, actor=principal.actor)
    except InvalidCloudAccount as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from None
    except MasterKeyUnavailable:
        raise _no_master_key() from None
    record(
        session,
        actor=principal.actor,
        action="CLOUD_CREDENTIAL_REPLACED",
        subject=f"cloud_account:{account.id}",
        detail={"provider": account.provider},
    )
    return _view(account)


@router.delete("/{account_id}")
def remove_account(
    account_id: uuid.UUID,
    principal: Principal = Depends(administer_with_step_up),
    session: Session = Depends(db),
) -> dict[str, Any]:
    account = _account(session, account_id, lock=True)
    detail = {"provider": account.provider, "account_ref": account.account_ref}
    delete_account(session, account)
    record(
        session,
        actor=principal.actor,
        action="CLOUD_ACCOUNT_DELETED",
        subject=f"cloud_account:{account_id}",
        detail=detail,
    )
    return {"id": str(account_id), "deleted": True}


@router.post("/{account_id}/scan", status_code=status.HTTP_202_ACCEPTED)
def scan_account(
    account_id: uuid.UUID,
    principal: Principal = Depends(can_operate),
    session: Session = Depends(db),
) -> dict[str, Any]:
    account = _account(session, account_id)
    if not account.enabled:
        raise HTTPException(status.HTTP_409_CONFLICT, "This cloud account is disabled")
    key = f"{account.id}:{datetime.now(UTC).isoformat(timespec='seconds')}"
    job = enqueue(
        session,
        kind=SCAN_CLOUD,
        key=key,
        payload={"cloud_account_id": str(account.id)},
        priority=5,
        max_attempts=1,
    )
    if job is None:
        return {"deduplicated": True, "kind": SCAN_CLOUD, "key": key}
    record(
        session,
        actor=principal.actor,
        action="JOB_ENQUEUED",
        subject=f"job:{job.id}",
        detail={"kind": SCAN_CLOUD, "key": key, "cloud_account_id": str(account.id)},
    )
    return {"deduplicated": False, "job_id": job.id, "kind": SCAN_CLOUD, "key": key}
