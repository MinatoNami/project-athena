from __future__ import annotations

import re
import uuid
from datetime import UTC, datetime
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from athena.api.deps import (
    Principal,
    administer_with_step_up,
    can_read,
    db,
    operate_with_step_up,
)
from athena.approvals.controls import (
    ONE_CLICK,
    DeferredLevel,
    autonomy_for,
    cancel_window,
    configure_autonomy,
    create_window,
    list_autonomy,
    list_windows,
)
from athena.approvals.plans import UnplannableAction
from athena.approvals.proposals import (
    ProposalConflict,
    ProposalNotFound,
    get_proposal,
    list_proposals,
    mark_notified,
    proposal_dict,
    propose_from_plan,
    propose_from_workspace,
    withdraw,
)
from athena.audit import record
from athena.notify.approvals import notify_approvers

router = APIRouter(prefix="/approvals", tags=["approvals"])

ACTION_PATTERN = r"^[a-z][a-z0-9_.-]{0,63}$"


class PlannedProposal(BaseModel):
    action: str = Field(pattern=ACTION_PATTERN)
    target: str = Field(min_length=1, max_length=512)
    parameters: dict[str, Any] = Field(default_factory=dict)
    finding_id: uuid.UUID | None = None
    rollout_group: uuid.UUID | None = None
    rollout_stage: Literal["single", "canary", "fleet"] = "single"


class AutonomySetting(BaseModel):
    level: int = Field(ge=0, le=9)
    max_concurrent: int | None = Field(default=None, ge=1, le=1000)
    requires_window: bool = False


class WindowCreate(BaseModel):
    kind: Literal["maintenance", "freeze"]
    action_class: str | None = Field(default=None, pattern=ACTION_PATTERN)
    starts_at: datetime
    ends_at: datetime
    reason: str = Field(min_length=1, max_length=2000)


def _created(session: Session, principal: Principal, proposal_id: uuid.UUID) -> dict[str, Any]:
    row = get_proposal(session, proposal_id)
    autonomy = autonomy_for(session, row.action)
    record(
        session,
        actor=principal.actor,
        action="APPROVAL_PROPOSED",
        subject=f"change_record:{row.change_record_id}",
        detail={
            "proposal_id": str(proposal_id),
            "source": row.source,
            "patch_workspace_id": str(row.patch_workspace_id) if row.patch_workspace_id else None,
            "action": row.action,
            "target": row.target,
            "dry_run_digest": row.dry_run_digest.strip(),
            "autonomy_level": autonomy.level,
            "rollout_stage": row.rollout_stage,
        },
    )
    if autonomy.level >= ONE_CLICK:
        reach = notify_approvers(session, change_record_id=row.change_record_id)
        mark_notified(session, proposal_id)
        record(
            session,
            actor=principal.actor,
            action="APPROVERS_NOTIFIED",
            subject=f"change_record:{row.change_record_id}",
            detail={"proposal_id": str(proposal_id), "channels_queued": reach.channels_queued},
        )
    out = proposal_dict(session, get_proposal(session, proposal_id), detail=True)
    out["autonomy"] = autonomy.as_dict()
    return out


@router.get("/proposals")
def proposals(
    state: Literal["ready", "stale", "withdrawn"] | None = None,
    limit: int = Query(default=100, ge=1, le=500),
    _: Principal = Depends(can_read),
    session: Session = Depends(db),
) -> dict[str, Any]:
    rows = list_proposals(session, state=state, limit=limit)
    levels: dict[str, int] = {}
    out = []
    for row in rows:
        if row.action not in levels:
            levels[row.action] = autonomy_for(session, row.action).level
        item = proposal_dict(session, row, detail=False)
        item["autonomy_level"] = levels[row.action]
        out.append(item)
    return {"proposals": out}


@router.get("/proposals/{proposal_id}")
def proposal(
    proposal_id: uuid.UUID,
    _: Principal = Depends(can_read),
    session: Session = Depends(db),
) -> dict[str, Any]:
    row = get_proposal(session, proposal_id)
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Proposal not found")
    out = proposal_dict(session, row, detail=True)
    out["autonomy"] = autonomy_for(session, row.action).as_dict()
    return out


@router.post("/proposals", status_code=status.HTTP_201_CREATED)
def propose(
    body: PlannedProposal,
    principal: Principal = Depends(operate_with_step_up),
    session: Session = Depends(db),
) -> dict[str, Any]:
    try:
        proposal_id = propose_from_plan(
            session,
            action=body.action,
            target=body.target,
            parameters=body.parameters,
            finding_id=body.finding_id,
            requester_id=principal.user.id,
            requested_by=principal.actor,
            rollout_group=body.rollout_group,
            rollout_stage=body.rollout_stage,
        )
    except ProposalNotFound as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(exc)) from None
    except UnplannableAction:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, "No deterministic dry run exists for that action"
        ) from None
    except ValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from None
    return _created(session, principal, proposal_id)


@router.post("/proposals/from-workspace/{workspace_id}", status_code=status.HTTP_201_CREATED)
def propose_workspace(
    workspace_id: uuid.UUID,
    principal: Principal = Depends(operate_with_step_up),
    session: Session = Depends(db),
) -> dict[str, Any]:
    try:
        proposal_id = propose_from_workspace(
            session, workspace_id, requester_id=principal.user.id, requested_by=principal.actor
        )
    except ProposalNotFound as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(exc)) from None
    except ProposalConflict as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from None
    return _created(session, principal, proposal_id)


@router.post("/proposals/{proposal_id}/withdraw")
def withdraw_proposal(
    proposal_id: uuid.UUID,
    principal: Principal = Depends(operate_with_step_up),
    session: Session = Depends(db),
) -> dict[str, Any]:
    row = get_proposal(session, proposal_id)
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Proposal not found")
    if not withdraw(session, proposal_id):
        raise HTTPException(status.HTTP_409_CONFLICT, f"the proposal is {row.state}")
    record(
        session,
        actor=principal.actor,
        action="APPROVAL_PROPOSAL_WITHDRAWN",
        subject=f"change_record:{row.change_record_id}",
        detail={"proposal_id": str(proposal_id)},
    )
    return proposal_dict(session, get_proposal(session, proposal_id), detail=False)


@router.get("/autonomy")
def autonomy(
    _: Principal = Depends(can_read),
    session: Session = Depends(db),
) -> dict[str, Any]:
    return {"action_classes": [a.as_dict() for a in list_autonomy(session)], "default_level": 0}


@router.post("/autonomy/{action_class}")
def set_autonomy(
    action_class: str,
    body: AutonomySetting,
    principal: Principal = Depends(administer_with_step_up),
    session: Session = Depends(db),
) -> dict[str, Any]:
    if not _valid_action(action_class):
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "not an action class")
    try:
        configured = configure_autonomy(
            session,
            action_class=action_class,
            level=body.level,
            max_concurrent=body.max_concurrent,
            requires_window=body.requires_window,
            actor=principal.actor,
        )
    except (DeferredLevel, ValueError) as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from None
    record(
        session,
        actor=principal.actor,
        action="AUTONOMY_CONFIGURED",
        subject=f"action_class:{action_class}",
        detail=configured.as_dict(),
    )
    return configured.as_dict()


@router.get("/windows")
def windows(
    include_past: bool = False,
    _: Principal = Depends(can_read),
    session: Session = Depends(db),
) -> dict[str, Any]:
    return {"windows": list_windows(session, now=datetime.now(UTC), include_past=include_past)}


@router.post("/windows", status_code=status.HTTP_201_CREATED)
def add_window(
    body: WindowCreate,
    principal: Principal = Depends(administer_with_step_up),
    session: Session = Depends(db),
) -> dict[str, Any]:
    if body.starts_at.tzinfo is None or body.ends_at.tzinfo is None:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "times need a UTC offset")
    try:
        created = create_window(
            session,
            kind=body.kind,
            action_class=body.action_class,
            starts_at=body.starts_at,
            ends_at=body.ends_at,
            reason=body.reason,
            actor=principal.actor,
        )
    except ValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from None
    record(
        session,
        actor=principal.actor,
        action="CHANGE_WINDOW_CREATED",
        subject=f"change_window:{created['id']}",
        detail={
            "kind": created["kind"],
            "action_class": created["action_class"],
            "starts_at": created["starts_at"],
            "ends_at": created["ends_at"],
        },
    )
    return created


@router.post("/windows/{window_id}/cancel")
def end_window(
    window_id: uuid.UUID,
    principal: Principal = Depends(administer_with_step_up),
    session: Session = Depends(db),
) -> dict[str, Any]:
    cancelled = cancel_window(session, window_id, actor=principal.actor)
    if cancelled is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No open window with that id")
    record(
        session,
        actor=principal.actor,
        action="CHANGE_WINDOW_CANCELLED",
        subject=f"change_window:{window_id}",
        detail={"kind": cancelled["kind"]},
    )
    return cancelled


def _valid_action(value: str) -> bool:
    return re.match(ACTION_PATTERN, value) is not None
