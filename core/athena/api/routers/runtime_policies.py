from __future__ import annotations

import uuid
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from pydantic import BaseModel, Field, ValidationError, model_validator
from sqlalchemy import select
from sqlalchemy.orm import Session

from athena.api.deps import Principal, can_operate, can_read, db, operate_with_step_up
from athena.approvals.announce import announce_proposal
from athena.approvals.proposals import propose_from_runtime_policy
from athena.audit import record
from athena.db.models import RuntimePolicy
from athena.runtime import tetragon as t
from athena.runtime import yamltext
from athena.runtime.deployments import (
    DEPLOYMENT_REQUESTED,
    DeploymentRefused,
    deployed_on,
    deployment_parameters,
    node_states,
    observed_on,
)
from athena.runtime.policy import PolicyRefused, generate, parse_spec
from athena.runtime.store import (
    PolicyStoreError,
    create_from_document,
    create_from_spec,
    serialise,
    set_status,
    validate_stored,
)
from athena.runtime.validate import validate_policy

router = APIRouter(tags=["runtime-policies"])
PolicyStatus = Literal["draft", "validated", "observing", "enforcing", "removed"]


class SpecBody(BaseModel):
    spec: dict[str, Any]


class DocumentBody(BaseModel):
    document: dict[str, Any]


class CreateBody(BaseModel):
    spec: dict[str, Any] | None = None
    document: dict[str, Any] | None = None
    finding_id: uuid.UUID | None = None

    @model_validator(mode="after")
    def _exactly_one(self) -> CreateBody:
        if (self.spec is None) == (self.document is None):
            raise ValueError("give exactly one of spec or document")
        return self


class StatusBody(BaseModel):
    status: Literal["draft", "validated", "observing"]


class DeploymentBody(BaseModel):
    node_id: uuid.UUID
    operation: Literal["apply", "remove"] = "apply"
    enforce_actions: list[dict[str, Any]] = Field(default_factory=list, max_length=3)
    replaces: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")


def _spec(raw: dict[str, Any]) -> Any:
    try:
        return parse_spec(raw)
    except ValidationError as exc:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT,
            [{"loc": list(e["loc"]), "msg": e["msg"]} for e in exc.errors()],
        ) from exc


def _yaml(document: dict[str, Any]) -> str | None:
    try:
        return yamltext.dump(document, t.YAML_KEY_ORDER)
    except TypeError:
        return None


def _policy(session: Session, policy_id: uuid.UUID) -> RuntimePolicy:
    policy = session.get(RuntimePolicy, policy_id)
    if policy is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such runtime policy")
    return policy


@router.post("/runtime-policies/preview")
def preview(body: SpecBody, _: Principal = Depends(can_operate)) -> dict[str, Any]:
    spec = _spec(body.spec)
    try:
        generated = generate(spec)
    except PolicyRefused as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from exc
    return {
        "name": generated.name,
        "kind": generated.kind,
        "mode": "observe",
        "content_hash": generated.content_hash,
        "document": generated.document,
        "yaml": generated.to_yaml(),
    }


@router.post("/runtime-policies/validate")
def validate_document(body: DocumentBody, _: Principal = Depends(can_operate)) -> dict[str, Any]:
    return {"mode": "observe", **validate_policy(body.document).as_dict()}


@router.post("/runtime-policies")
def create(
    body: CreateBody,
    response: Response,
    principal: Principal = Depends(can_operate),
    session: Session = Depends(db),
) -> dict[str, Any]:
    try:
        if body.spec is not None:
            policy, created = create_from_spec(
                session, _spec(body.spec), actor=principal.actor, finding_id=body.finding_id
            )
        else:
            policy, created = create_from_document(
                session, body.document or {}, actor=principal.actor, finding_id=body.finding_id
            )
    except (PolicyRefused, PolicyStoreError) as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from exc
    response.status_code = status.HTTP_201_CREATED if created else status.HTTP_200_OK
    return {**serialise(policy), "created": created}


@router.get("/runtime-policies")
def list_policies(
    name: str | None = None,
    policy_status: PolicyStatus | None = Query(default=None, alias="status"),
    limit: int = Query(default=100, ge=1, le=500),
    _: Principal = Depends(can_read),
    session: Session = Depends(db),
) -> dict[str, Any]:
    stmt = select(RuntimePolicy).order_by(
        RuntimePolicy.created_at.desc(), RuntimePolicy.name, RuntimePolicy.version.desc()
    )
    if name is not None:
        stmt = stmt.where(RuntimePolicy.name == name)
    if policy_status is not None:
        stmt = stmt.where(RuntimePolicy.status == policy_status)
    rows = session.execute(stmt.limit(limit)).scalars().all()
    return {"policies": [serialise(p, include_document=False) for p in rows]}


@router.get("/runtime-policies/{policy_id}")
def get_policy(
    policy_id: uuid.UUID,
    _: Principal = Depends(can_read),
    session: Session = Depends(db),
) -> dict[str, Any]:
    policy = _policy(session, policy_id)
    return {**serialise(policy), "yaml": _yaml(policy.document)}


@router.post("/runtime-policies/{policy_id}/validate")
def validate_policy_record(
    policy_id: uuid.UUID,
    principal: Principal = Depends(can_operate),
    session: Session = Depends(db),
) -> dict[str, Any]:
    policy = validate_stored(session, _policy(session, policy_id), actor=principal.actor)
    return serialise(policy)


@router.post("/runtime-policies/{policy_id}/status")
def change_status(
    policy_id: uuid.UUID,
    body: StatusBody,
    principal: Principal = Depends(can_operate),
    session: Session = Depends(db),
) -> dict[str, Any]:
    policy = _policy(session, policy_id)
    try:
        set_status(session, policy, body.status, actor=principal.actor)
    except PolicyStoreError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    return serialise(policy)


@router.get("/runtime-policies/{policy_id}/deployments")
def list_deployments(
    policy_id: uuid.UUID,
    _: Principal = Depends(can_read),
    session: Session = Depends(db),
) -> dict[str, Any]:
    policy = _policy(session, policy_id)
    states = node_states(session, policy.id)
    return {
        "policy_id": str(policy.id),
        "status": policy.status,
        "nodes": [
            {key: value for key, value in state.items() if key != "seq"}
            for _, state in sorted(states.items())
        ],
    }


@router.post("/runtime-policies/{policy_id}/deployments", status_code=status.HTTP_201_CREATED)
def request_deployment(
    policy_id: uuid.UUID,
    body: DeploymentBody,
    principal: Principal = Depends(operate_with_step_up),
    session: Session = Depends(db),
) -> dict[str, Any]:
    policy = _policy(session, policy_id)
    try:
        action, parameters = deployment_parameters(
            session,
            policy,
            node_id=body.node_id,
            operation=body.operation,
            enforce_actions=body.enforce_actions,
            replaces=body.replaces,
        )
    except DeploymentRefused as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    target = f"node:{body.node_id}"
    current = deployed_on(session, policy, body.node_id)
    evidence = {
        "kind": "runtime_policy",
        "policy_id": str(policy.id),
        "policy_version": policy.version,
        "policy_status": policy.status,
        "content_hash": parameters["content_hash"],
        "observed_hash": policy.content_hash,
        "mode": parameters["mode"],
        "observed_on_node": observed_on(session, policy, body.node_id),
        "on_node_now": {
            "policy_id": str(current[0].id),
            "policy_version": current[0].version,
            "mode": current[1].get("mode"),
            "content_hash": current[1].get("content_hash"),
        }
        if current
        else None,
    }
    try:
        proposal_id = propose_from_runtime_policy(
            session,
            action=action,
            target=target,
            parameters=parameters,
            finding_id=policy.finding_id,
            requester_id=principal.user.id,
            requested_by=principal.actor,
            evidence=[evidence],
        )
    except ValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from exc
    record(
        session,
        actor=principal.actor,
        action=DEPLOYMENT_REQUESTED,
        subject=f"runtime_policy:{policy.id}",
        detail={**evidence, "action": action, "target": target, "proposal_id": str(proposal_id)},
    )
    return announce_proposal(session, actor=principal.actor, proposal_id=proposal_id)
