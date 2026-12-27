from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any, NoReturn

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy import text
from sqlalchemy.orm import Session

from athena.api.deps import (
    Principal,
    administer_with_step_up,
    approve_with_step_up,
    can_read,
    db,
    operate_with_step_up,
)
from athena.approvals.controls import approval_refusal
from athena.approvals.plans import RUNTIME_POLICY_ACTIONS, WORKSPACE_ACTIONS, UnplannableAction
from athena.approvals.proposals import mark_stale, proposal_for_record
from athena.approvals.records import create_change_record, get_change_record, load_change_record
from athena.approvals.verification import runs_for
from athena.audit import record, record_isolated
from athena.db.base import session_scope
from athena.db.models import Finding
from athena.signing.client import SignerClient, SignerError

router = APIRouter(tags=["approvals"])


def signer_client() -> SignerClient:
    return SignerClient()


class ChangeRecordCreate(BaseModel):
    action: str = Field(pattern=r"^[a-z][a-z0-9_.-]{0,63}$")
    target: str = Field(min_length=1, max_length=512)
    parameters: dict[str, Any] = Field(default_factory=dict)
    finding_id: uuid.UUID | None = None


class ApprovalSubmission(BaseModel):
    challenge_id: uuid.UUID
    credential: dict[str, Any]


class EnrolmentChallengeRequest(BaseModel):
    user_id: uuid.UUID
    role: str = Field(pattern="^(approver|admin)$")
    registration: dict[str, Any]
    label: str | None = Field(default=None, max_length=200)


class EnrolmentSubmission(BaseModel):
    challenge_id: uuid.UUID
    credential: dict[str, Any]


class GrantRevocation(BaseModel):
    reason: str = Field(min_length=1, max_length=500)


def _refused(principal: Principal, action: str, subject: str, error: SignerError) -> None:
    record_isolated(
        actor=principal.actor,
        action=action,
        subject=subject,
        detail={"status": error.status, "reason": error.detail},
    )
    raise HTTPException(error.status, error.detail)


SELF_APPROVAL = "the requester cannot approve their own change"


def _deny(
    principal: Principal, action: str, subject: str, status_code: int, reason: str, code: str
) -> NoReturn:
    record_isolated(
        actor=principal.actor,
        action=action,
        subject=subject,
        detail={"status": status_code, "reason": reason, "code": code, "checked_by": "core"},
    )
    raise HTTPException(status_code, reason)


def _persist_stale(principal: Principal, record_id: uuid.UUID, reason: str) -> None:
    with session_scope() as isolated:
        if mark_stale(isolated, record_id, reason):
            record(
                isolated,
                actor=principal.actor,
                action="PROPOSAL_STALE",
                subject=f"change_record:{record_id}",
                detail={"reason": reason},
            )


def separation_of_duties(change: Any, principal: Principal) -> str | None:
    if change.requester_id == principal.user.id:
        return SELF_APPROVAL
    return None


def gate_approval(
    session: Session, principal: Principal, record_id: uuid.UUID, denied_action: str
) -> None:
    subject = f"change_record:{record_id}"
    change = load_change_record(session, record_id)
    if change is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Change record not found")
    session.execute(
        text("SELECT pg_advisory_xact_lock(hashtext(:key))"), {"key": f"approval:{change.action}"}
    )
    duty = separation_of_duties(change, principal)
    if duty is not None:
        _deny(principal, denied_action, subject, status.HTTP_403_FORBIDDEN, duty, "self_approval")
    proposal = proposal_for_record(session, record_id)
    refusal = approval_refusal(session, change, proposal, now=datetime.now(UTC))
    if refusal is None:
        return
    if refusal.code == "stale":
        _persist_stale(principal, record_id, refusal.reason)
    _deny(principal, denied_action, subject, refusal.status, refusal.reason, refusal.code)


@router.post("/change-records", status_code=status.HTTP_201_CREATED)
def create(
    body: ChangeRecordCreate,
    principal: Principal = Depends(operate_with_step_up),
    session: Session = Depends(db),
) -> dict[str, Any]:
    if body.action in WORKSPACE_ACTIONS:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT,
            f"{body.action} is proposed from its patch workspace",
        )
    if body.action in RUNTIME_POLICY_ACTIONS:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT,
            f"{body.action} is requested from its runtime policy",
        )
    advisory_revision = None
    if body.finding_id is not None:
        finding = session.get(Finding, body.finding_id)
        if finding is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Finding not found")
        advisory_revision = finding.advisory_revision
    try:
        created = create_change_record(
            session,
            action=body.action,
            target=body.target,
            parameters=body.parameters,
            requester_id=principal.user.id,
            finding_id=body.finding_id,
            advisory_revision=advisory_revision,
        )
    except UnplannableAction:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, "No deterministic dry run exists for that action"
        ) from None
    except ValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from None
    record(
        session,
        actor=principal.actor,
        action="CHANGE_RECORD_CREATED",
        subject=f"change_record:{created['id']}",
        detail={
            "action": created["action"],
            "target": created["target"],
            "finding_id": created["finding_id"],
            "advisory_revision": created["advisory_revision"],
            "dry_run_digest": created["dry_run_digest"],
        },
    )
    return created


@router.get("/change-records/{record_id}")
def read(
    record_id: uuid.UUID,
    _: Principal = Depends(can_read),
    session: Session = Depends(db),
) -> dict[str, Any]:
    found = get_change_record(session, record_id)
    if found is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Change record not found")
    found["verifications"] = runs_for(session, record_id)
    return found


@router.post("/change-records/{record_id}/approval-challenge")
def approval_challenge(
    record_id: uuid.UUID,
    principal: Principal = Depends(approve_with_step_up),
    session: Session = Depends(db),
    signer: SignerClient = Depends(signer_client),
) -> dict[str, Any]:
    subject = f"change_record:{record_id}"
    gate_approval(session, principal, record_id, "APPROVAL_CHALLENGE_DENIED")
    try:
        issued = signer.request_approval_challenge(record_id, principal.user.id)
    except SignerError as error:
        _refused(principal, "APPROVAL_CHALLENGE_DENIED", subject, error)
    record(
        session,
        actor=principal.actor,
        action="APPROVAL_CHALLENGE_REQUESTED",
        subject=subject,
        detail={"challenge_id": issued.get("challenge_id")},
    )
    return issued


@router.post("/change-records/{record_id}/approvals")
def submit_approval(
    record_id: uuid.UUID,
    body: ApprovalSubmission,
    principal: Principal = Depends(approve_with_step_up),
    session: Session = Depends(db),
    signer: SignerClient = Depends(signer_client),
) -> dict[str, Any]:
    subject = f"change_record:{record_id}"
    gate_approval(session, principal, record_id, "APPROVAL_DENIED")
    try:
        granted = signer.submit_approval(body.challenge_id, record_id, body.credential)
    except SignerError as error:
        _refused(principal, "APPROVAL_DENIED", subject, error)
    record(
        session,
        actor=principal.actor,
        action="APPROVAL_SUBMITTED",
        subject=subject,
        detail={"challenge_id": str(body.challenge_id), "grant_id": granted.get("grant_id")},
    )
    return {
        "grant_id": granted.get("grant_id"),
        "change_record_id": granted.get("change_record_id"),
        "key_id": granted.get("key_id"),
        "expires_at": granted.get("expires_at"),
    }


@router.post("/signer/enrolments/challenge")
def enrolment_challenge(
    body: EnrolmentChallengeRequest,
    principal: Principal = Depends(administer_with_step_up),
    session: Session = Depends(db),
    signer: SignerClient = Depends(signer_client),
) -> dict[str, Any]:
    subject = f"user:{body.user_id}"
    try:
        issued = signer.request_enrolment_challenge(
            admin_id=principal.user.id,
            user_id=body.user_id,
            role=body.role,
            registration=body.registration,
            label=body.label,
        )
    except SignerError as error:
        _refused(principal, "ENROLMENT_CHALLENGE_DENIED", subject, error)
    record(
        session,
        actor=principal.actor,
        action="ENROLMENT_CHALLENGE_REQUESTED",
        subject=subject,
        detail={"challenge_id": issued.get("challenge_id"), "role": body.role},
    )
    return issued


@router.post("/signer/enrolments")
def enrolment(
    body: EnrolmentSubmission,
    principal: Principal = Depends(administer_with_step_up),
    session: Session = Depends(db),
    signer: SignerClient = Depends(signer_client),
) -> dict[str, Any]:
    subject = f"signer_challenge:{body.challenge_id}"
    try:
        enrolled = signer.submit_enrolment(body.challenge_id, body.credential)
    except SignerError as error:
        _refused(principal, "ENROLMENT_DENIED", subject, error)
    record(
        session,
        actor=principal.actor,
        action="ENROLMENT_SUBMITTED",
        subject=f"user:{enrolled.get('user_id')}",
        detail={"credential": enrolled.get("credential"), "role": enrolled.get("role")},
    )
    return enrolled


@router.post("/grants/{grant_id}/revoke")
def revoke_grant(
    grant_id: uuid.UUID,
    body: GrantRevocation,
    principal: Principal = Depends(approve_with_step_up),
    session: Session = Depends(db),
    signer: SignerClient = Depends(signer_client),
) -> dict[str, Any]:
    subject = f"approval_grant:{grant_id}"
    try:
        revoked = signer.revoke_grant(grant_id, principal.user.id, body.reason)
    except SignerError as error:
        _refused(principal, "GRANT_REVOCATION_DENIED", subject, error)
    record(
        session,
        actor=principal.actor,
        action="GRANT_REVOCATION_REQUESTED",
        subject=subject,
        detail={"change_record_id": revoked.get("change_record_id"), "reason": body.reason},
    )
    return revoked
