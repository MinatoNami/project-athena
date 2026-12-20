from __future__ import annotations

import uuid
from typing import Any, Literal

from fastapi import APIRouter, Body, Depends, HTTPException, Path, Query, status
from pydantic import BaseModel, Field, model_validator
from sqlalchemy.orm import Session

from athena.api.deps import (
    Principal,
    administer_with_step_up,
    can_read,
    db,
    operate_with_step_up,
)
from athena.audit import record, record_isolated
from athena.notify.transport import DeliveryError, EgressRefused
from athena.playbooks.engine import (
    FindingMissing,
    RunConflict,
    RunNotFound,
    advance,
    complete_task,
    start_run,
    supply_parameters,
)
from athena.playbooks.model import (
    PlaybookError,
    d3fend_catalogue,
    parse_playbook,
    shipped_playbooks,
)
from athena.playbooks.store import (
    catalogue,
    get_run,
    get_version,
    latest_version,
    list_runs,
    run_dict,
    store_version,
    version_dict,
)
from athena.playbooks.tracecat import TracecatClient, TracecatDisabled, TracecatError, enabled

router = APIRouter(prefix="/playbooks", tags=["playbooks"])

PLAYBOOK_ID = r"^playbook--[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
STEP_ID = r"^[a-z][a-z0-9-]*--[0-9a-f-]{36}$"
OUTPUT_NAME = r"^[a-z][a-z0-9_]{0,63}$"


class RunStart(BaseModel):
    finding_id: uuid.UUID
    playbook_id: str | None = Field(default=None, pattern=PLAYBOOK_ID)
    playbook_version_id: uuid.UUID | None = None

    @model_validator(mode="after")
    def one_playbook(self) -> RunStart:
        if (self.playbook_id is None) == (self.playbook_version_id is None):
            raise ValueError("name either playbook_id or playbook_version_id")
        return self


class TaskCompletion(BaseModel):
    outcome: Literal["success", "failure"]
    output: dict[str, bool] = Field(default_factory=dict, max_length=8)
    note: str | None = Field(default=None, max_length=500)


class StepParameters(BaseModel):
    parameters: dict[str, Any] = Field(max_length=16)


def _version_for(session: Session, body: RunStart, principal: Principal) -> uuid.UUID:
    if body.playbook_version_id is not None:
        return body.playbook_version_id
    shipped = shipped_playbooks().get(body.playbook_id or "")
    if shipped is not None:
        row, created = store_version(session, shipped, origin="shipped", actor=principal.actor)
        if created:
            _imported(session, principal, row, origin="shipped")
    row = latest_version(session, body.playbook_id or "")
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Playbook not found")
    return row.id


def _imported(session: Session, principal: Principal, row: Any, *, origin: str) -> None:
    record(
        session,
        actor=principal.actor,
        action="PLAYBOOK_IMPORTED",
        subject=f"playbook_version:{row.id}",
        detail={
            "playbook_id": row.playbook_id,
            "version": row.version,
            "sha256": row.sha256.strip(),
            "origin": origin,
        },
    )


def _run_out(session: Session, run_id: uuid.UUID) -> dict[str, Any]:
    return run_dict(session, get_run(session, run_id), detail=True)


@router.get("")
def playbooks(
    _: Principal = Depends(can_read),
    session: Session = Depends(db),
) -> dict[str, Any]:
    d3fend = d3fend_catalogue()
    return {
        "playbooks": catalogue(session),
        "d3fend": {k: d3fend[k] for k in ("source", "version", "url", "licence")}
        | {"techniques": d3fend["techniques"]},
        "tracecat_enabled": enabled(),
    }


@router.get("/versions/{version_id}")
def playbook_version(
    version_id: uuid.UUID,
    _: Principal = Depends(can_read),
    session: Session = Depends(db),
) -> dict[str, Any]:
    row = get_version(session, version_id)
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Playbook version not found")
    return version_dict(row, detail=True)


@router.post("/import", status_code=status.HTTP_201_CREATED)
def import_playbook(
    document: dict[str, Any] = Body(...),
    principal: Principal = Depends(administer_with_step_up),
    session: Session = Depends(db),
) -> dict[str, Any]:
    try:
        playbook = parse_playbook(document)
    except PlaybookError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from None
    row, created = store_version(session, playbook, origin="imported", actor=principal.actor)
    if created:
        _imported(session, principal, row, origin="imported")
    out = version_dict(row, detail=False)
    out["created"] = created
    return out


@router.get("/runs")
def runs(
    finding_id: uuid.UUID | None = None,
    state: Literal["active", "completed", "failed"] | None = None,
    limit: int = Query(default=100, ge=1, le=500),
    _: Principal = Depends(can_read),
    session: Session = Depends(db),
) -> dict[str, Any]:
    rows = list_runs(session, finding_id=finding_id, state=state, limit=limit)
    return {"runs": [run_dict(session, row, detail=False) for row in rows]}


@router.get("/runs/{run_id}")
def run(
    run_id: uuid.UUID,
    _: Principal = Depends(can_read),
    session: Session = Depends(db),
) -> dict[str, Any]:
    row = get_run(session, run_id)
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Playbook run not found")
    return run_dict(session, row, detail=True)


@router.post("/runs", status_code=status.HTTP_201_CREATED)
def start(
    body: RunStart,
    principal: Principal = Depends(operate_with_step_up),
    session: Session = Depends(db),
) -> dict[str, Any]:
    try:
        version_id = _version_for(session, body, principal)
        run_id = start_run(
            session,
            version_id=version_id,
            finding_id=body.finding_id,
            requester_id=principal.user.id,
            actor=principal.actor,
        )
    except (RunNotFound, FindingMissing) as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(exc)) from None
    except PlaybookError as exc:
        raise HTTPException(
            status.HTTP_409_CONFLICT, f"the stored playbook is invalid: {exc}"
        ) from None
    return _run_out(session, run_id)


@router.post("/runs/{run_id}/advance")
def advance_run(
    run_id: uuid.UUID,
    principal: Principal = Depends(operate_with_step_up),
    session: Session = Depends(db),
) -> dict[str, Any]:
    try:
        advance(session, run_id, actor=principal.actor, requester_id=principal.user.id)
    except (RunNotFound, FindingMissing) as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(exc)) from None
    except RunConflict as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from None
    return _run_out(session, run_id)


@router.post("/runs/{run_id}/steps/{step_id}/complete")
def complete(
    run_id: uuid.UUID,
    body: TaskCompletion,
    step_id: str = Path(pattern=STEP_ID),
    principal: Principal = Depends(operate_with_step_up),
    session: Session = Depends(db),
) -> dict[str, Any]:
    try:
        complete_task(
            session,
            run_id,
            step_id,
            outcome=body.outcome,
            output=body.output,
            note=body.note,
            actor=principal.actor,
            requester_id=principal.user.id,
        )
    except (RunNotFound, FindingMissing) as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(exc)) from None
    except RunConflict as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from None
    except ValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from None
    return _run_out(session, run_id)


@router.post("/runs/{run_id}/steps/{step_id}/parameters")
def parameters(
    run_id: uuid.UUID,
    body: StepParameters,
    step_id: str = Path(pattern=STEP_ID),
    principal: Principal = Depends(operate_with_step_up),
    session: Session = Depends(db),
) -> dict[str, Any]:
    try:
        supply_parameters(
            session,
            run_id,
            step_id,
            parameters=body.parameters,
            actor=principal.actor,
            requester_id=principal.user.id,
        )
    except (RunNotFound, FindingMissing) as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(exc)) from None
    except RunConflict as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from None
    except ValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from None
    return _run_out(session, run_id)


@router.post("/runs/{run_id}/export/tracecat")
def export_tracecat(
    run_id: uuid.UUID,
    principal: Principal = Depends(operate_with_step_up),
    session: Session = Depends(db),
) -> dict[str, Any]:
    row = get_run(session, run_id)
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Playbook run not found")
    try:
        client = TracecatClient.from_settings()
    except (TracecatDisabled, TracecatError) as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from None
    try:
        answered = client.export_run(run_dict(session, row, detail=True))
    except (TracecatError, EgressRefused, DeliveryError) as exc:
        record_isolated(
            actor=principal.actor,
            action="PLAYBOOK_RUN_EXPORT_FAILED",
            subject=f"playbook_run:{run_id}",
            detail={"destination": "tracecat", "host": client.host, "error": str(exc)[:300]},
        )
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, f"export failed: {exc}") from None
    record(
        session,
        actor=principal.actor,
        action="PLAYBOOK_RUN_EXPORTED",
        subject=f"playbook_run:{run_id}",
        detail={"destination": "tracecat", "host": client.host, "status": answered},
    )
    return {"exported": True, "status": answered}
