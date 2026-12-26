from __future__ import annotations

import uuid
from collections.abc import Mapping, Sequence
from typing import Any, Literal

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from athena.approvals.sensor_plans import POLICY_APPLY, POLICY_REMOVE, SENSOR_ACTIONS
from athena.audit import record
from athena.db.models import Node, RuntimePolicy
from athena.runtime import tetragon as t
from athena.runtime.enforcement import (
    ACTIONS,
    ENFORCE_STATUSES,
    EnforcementUnavailable,
    enforcing_document,
    grant_parameters,
    observe_projection,
)
from athena.runtime.store import ENFORCING, OBSERVING, REMOVED, VALIDATED, settle_status

DEPLOYMENT = "RUNTIME_POLICY_DEPLOYMENT"
DEPLOYMENT_SKIPPED = "RUNTIME_POLICY_DEPLOYMENT_SKIPPED"
DEPLOYMENT_REQUESTED = "RUNTIME_POLICY_DEPLOYMENT_REQUESTED"
EXECUTOR_ACTOR = "executor"
SWEEP_ACTOR = "system:worker"
PRESENT = "present"
ABSENT = "absent"
SUPERSEDED = "superseded"
WINDOW = "2 days"
SEEN_WINDOW = "4 days"
BATCH = 500

_STATES = text(
    "SELECT seq, detail FROM audit_event WHERE action = :action AND subject = :subject ORDER BY seq"
)
# Every event selected here must leave a marker carrying its audit_seq. One that did not
# would be selected again by each sweep, and BATCH of them would hide all later events.
_EXECUTOR_EVENTS = text(
    "SELECT seq, action, subject, detail FROM audit_event "
    "WHERE action IN ('CHANGE_APPLIED', 'CHANGE_RECOVERED', 'CHANGE_ROLLED_BACK') "
    "AND actor = :actor AND at > now() - CAST(:window AS interval) "
    "AND detail ->> 'action' = ANY(:actions) "
    "AND (action = 'CHANGE_ROLLED_BACK' OR (detail ->> 'result' = 'verified' "
    "AND jsonb_typeof(detail -> 'observation') = 'object')) "
    "AND seq NOT IN (SELECT CAST(detail ->> 'audit_seq' AS bigint) FROM audit_event "
    "WHERE action = ANY(:markers) AND at > now() - CAST(:seen AS interval) "
    "AND detail ? 'audit_seq') "
    "ORDER BY seq LIMIT :n"
)
_APPLIED_FOR = text(
    "SELECT seq, detail FROM audit_event "
    "WHERE action IN ('CHANGE_APPLIED', 'CHANGE_RECOVERED') AND actor = :actor "
    "AND subject = :subject AND detail ->> 'result' = 'verified' "
    "AND jsonb_typeof(detail -> 'observation') = 'object' "
    "ORDER BY seq DESC LIMIT 1"
)
_CHANGE_PARAMETERS = text("SELECT parameters FROM change_record WHERE id = :id")


class DeploymentRefused(ValueError):
    pass


def _subject(policy_id: uuid.UUID | str) -> str:
    return f"runtime_policy:{policy_id}"


def deployment_history(session: Session, policy_id: uuid.UUID) -> list[dict[str, Any]]:
    rows = session.execute(_STATES, {"action": DEPLOYMENT, "subject": _subject(policy_id)})
    return [{**dict(row.detail), "seq": row.seq} for row in rows]


def node_states(session: Session, policy_id: uuid.UUID) -> dict[str, dict[str, Any]]:
    latest: dict[str, dict[str, Any]] = {}
    for entry in deployment_history(session, policy_id):
        latest[str(entry.get("node_id"))] = entry
    return latest


def node_state(session: Session, policy_id: uuid.UUID, node_id: uuid.UUID) -> dict | None:
    return node_states(session, policy_id).get(str(node_id))


def _same_name(session: Session, policy: RuntimePolicy) -> Sequence[RuntimePolicy]:
    return (
        session.execute(
            select(RuntimePolicy)
            .where(RuntimePolicy.name == policy.name)
            .order_by(RuntimePolicy.version)
        )
        .scalars()
        .all()
    )


def deployed_on(
    session: Session, policy: RuntimePolicy, node_id: uuid.UUID
) -> tuple[RuntimePolicy, dict[str, Any]] | None:
    """The version of this policy's name that holds the node's single slot for that name."""
    held = [
        (version, state)
        for version in _same_name(session, policy)
        if (state := node_state(session, version.id, node_id)) is not None
        and state.get("state") == PRESENT
    ]
    return max(held, key=lambda entry: entry[1]["seq"], default=None)


def observed_on(session: Session, policy: RuntimePolicy, node_id: uuid.UUID) -> bool:
    state = node_state(session, policy.id, node_id)
    return (
        state is not None
        and state.get("state") == PRESENT
        and state.get("mode") == "observe"
        and state.get("content_hash") == policy.content_hash
    )


def aggregate_status(policy: RuntimePolicy, states: Mapping[str, Mapping[str, Any]]) -> str:
    present = [s for s in states.values() if s.get("state") == PRESENT]
    if any(s.get("mode") == "enforce" for s in present):
        return ENFORCING
    if present:
        return OBSERVING
    if states and policy.status in (OBSERVING, ENFORCING):
        return REMOVED
    return policy.status


def _previous_state(
    history: Sequence[Mapping[str, Any]], node_id: str, change: str
) -> Mapping[str, Any] | None:
    previous = None
    for entry in history:
        if entry.get("node_id") != node_id:
            continue
        if entry.get("change_record") == change and entry.get("operation") != "rollback":
            return previous
        previous = entry
    return previous


def _recorded(history: Sequence[Mapping[str, Any]], node_id: str, change: str) -> bool:
    return any(
        entry.get("node_id") == node_id
        and entry.get("change_record") == change
        and entry.get("operation") in ("apply", "remove")
        for entry in history
    )


def _skip(session: Session, row: Any, reason: str) -> None:
    record(
        session,
        actor=SWEEP_ACTOR,
        action=DEPLOYMENT_SKIPPED,
        subject=str(row.subject),
        detail={"audit_seq": row.seq, "event": row.action, "reason": reason},
    )


def _settle(
    session: Session, policy: RuntimePolicy, source_seq: int, change: str, state: dict
) -> None:
    record(
        session,
        actor=SWEEP_ACTOR,
        action=DEPLOYMENT,
        subject=_subject(policy.id),
        detail={**state, "audit_seq": source_seq, "change_record": change},
    )
    status = aggregate_status(policy, node_states(session, policy.id))
    settle_status(
        session,
        policy,
        status,
        actor=SWEEP_ACTOR,
        reason={"audit_seq": source_seq, "change_record": change},
    )


def _restored(before: Mapping[str, Any] | None, node_id: str) -> dict[str, Any]:
    state = {
        "node_id": node_id,
        "operation": "rollback",
        "state": before.get("state") if before else ABSENT,
        "mode": before.get("mode") if before else None,
        "content_hash": before.get("content_hash") if before else None,
    }
    if before:
        # The restored document came from this change, not from the one rolled back.
        state["document_change_record"] = before.get("document_change_record") or before.get(
            "change_record"
        )
    return state


def _settle_other_versions(
    session: Session, policy: RuntimePolicy, node_id: str, source_seq: int, change: str, kind: str
) -> None:
    for other in _same_name(session, policy):
        if other.id == policy.id:
            continue
        if kind == "rollback":
            history = deployment_history(session, other.id)
            latest = next((e for e in reversed(history) if e.get("node_id") == node_id), None)
            if (
                latest is None
                or latest.get("operation") != SUPERSEDED
                or latest.get("change_record") != change
            ):
                continue
            state = _restored(_previous_state(history, node_id, change), node_id)
        else:
            held = node_states(session, other.id).get(node_id)
            if held is None or held.get("state") != PRESENT:
                continue
            state = {
                "node_id": node_id,
                "operation": SUPERSEDED,
                "state": ABSENT,
                "mode": None,
                "content_hash": None,
                "superseded_by": str(policy.id),
            }
        _settle(session, other, source_seq, change, state)


def _observation(session: Session, row: Any) -> Mapping[str, Any] | None:
    detail = row.detail if isinstance(row.detail, Mapping) else {}
    if row.action != "CHANGE_ROLLED_BACK":
        observation = detail.get("observation")
        return observation if isinstance(observation, Mapping) else None
    applied = session.execute(
        _APPLIED_FOR, {"actor": EXECUTOR_ACTOR, "subject": row.subject}
    ).first()
    if applied is None:
        return None
    observation = applied.detail.get("observation")
    return observation if isinstance(observation, Mapping) else None


def record_deployments(session: Session) -> dict[str, int]:
    counts = {"recorded": 0, "skipped": 0}
    rows = session.execute(
        _EXECUTOR_EVENTS,
        {
            "actor": EXECUTOR_ACTOR,
            "window": WINDOW,
            "seen": SEEN_WINDOW,
            "markers": [DEPLOYMENT, DEPLOYMENT_SKIPPED],
            "actions": sorted(SENSOR_ACTIONS),
            "n": BATCH,
        },
    ).all()
    for row in rows:
        observation = _observation(session, row)
        policy = None
        node_id = None
        if observation is not None:
            try:
                policy = session.get(RuntimePolicy, uuid.UUID(str(observation.get("policy_id"))))
                node_id = str(uuid.UUID(str(observation.get("target", "")).removeprefix("node:")))
            except ValueError:
                policy = None
        if policy is None or node_id is None:
            _skip(session, row, "the event names no known runtime policy and node")
            counts["skipped"] += 1
            continue
        change = str(row.subject)
        history = deployment_history(session, policy.id)
        if row.action == "CHANGE_ROLLED_BACK":
            before = _previous_state(history, node_id, change)
            state = _restored(before, node_id)
        elif _recorded(history, node_id, change):
            _skip(session, row, "the change was already recorded on that node")
            counts["skipped"] += 1
            continue
        else:
            removing = observation.get("operation") == "remove"
            state = {
                "node_id": node_id,
                "operation": observation.get("operation"),
                "state": ABSENT if removing else PRESENT,
                "mode": None if removing else observation.get("mode"),
                "content_hash": None if removing else observation.get("content_hash"),
                "policy_version": observation.get("policy_version"),
            }
        _settle(session, policy, row.seq, change, state)
        if state["operation"] in ("apply", "rollback"):
            _settle_other_versions(
                session, policy, node_id, row.seq, change, str(state["operation"])
            )
        counts["recorded"] += 1
    return counts


def _deployed_document(session: Session, state: Mapping[str, Any]) -> dict[str, Any] | None:
    source = state.get("document_change_record") or state.get("change_record", "")
    change = str(source).removeprefix("change_record:")
    try:
        record_id = uuid.UUID(change)
    except ValueError:
        return None
    parameters = session.execute(_CHANGE_PARAMETERS, {"id": record_id}).scalar_one_or_none()
    document = parameters.get("document") if isinstance(parameters, Mapping) else None
    if not isinstance(document, dict) or t.content_hash(document) != state.get("content_hash"):
        return None
    return document


def deployment_parameters(
    session: Session,
    policy: RuntimePolicy,
    *,
    node_id: uuid.UUID,
    operation: Literal["apply", "remove"],
    enforce_actions: Sequence[Mapping[str, Any]] = (),
    replaces: str | None = None,
) -> tuple[str, dict[str, Any]]:
    node = session.get(Node, node_id)
    if node is None or node.revoked_at is not None:
        raise DeploymentRefused("the node is unknown or revoked")
    state = node_state(session, policy.id, node_id)
    current = deployed_on(session, policy, node_id)
    current_hash = current[1].get("content_hash") if current else None
    try:
        if operation == "remove":
            if replaces is not None:
                raise DeploymentRefused("removal replaces nothing")
            if enforce_actions:
                raise DeploymentRefused("removal takes no enforcing actions")
            if state is None or state.get("state") != PRESENT:
                raise DeploymentRefused("the policy is not deployed on that node")
            document = _deployed_document(session, state)
            if document is None:
                raise DeploymentRefused("the deployed document cannot be traced to its change")
            parameters = grant_parameters(
                policy, operation="remove", mode=state.get("mode") or "observe", document=document
            )
        elif enforce_actions:
            parameters = grant_parameters(
                policy,
                operation="apply",
                mode="enforce",
                document=enforcing_document(policy.document, enforce_actions),
                observed=observed_on(session, policy, node_id),
                replaces=current_hash,
            )
            if replaces not in (None, current_hash):
                raise DeploymentRefused("the policy named in replaces is not on that node")
        else:
            if state is not None and state.get("state") == PRESENT:
                raise DeploymentRefused("the policy is already deployed on that node")
            if replaces != current_hash:
                if current is None:
                    raise DeploymentRefused("no version of this policy is on that node to replace")
                raise DeploymentRefused(
                    f"version {current[0].version} of this policy is deployed on that node "
                    f"({current[1].get('mode')}); to replace it, send its content_hash "
                    f"{current_hash} as replaces"
                )
            parameters = grant_parameters(
                policy, operation="apply", mode="observe", replaces=replaces
            )
    except EnforcementUnavailable as exc:
        raise DeploymentRefused(str(exc)) from exc
    return ACTIONS[operation], parameters


def staleness(session: Session, change: Any) -> str | None:
    if change.action not in SENSOR_ACTIONS:
        return None
    parameters = change.parameters if isinstance(change.parameters, Mapping) else {}
    try:
        policy = session.get(RuntimePolicy, uuid.UUID(str(parameters.get("policy_id"))))
        node_id = uuid.UUID(str(change.target).removeprefix("node:"))
    except ValueError:
        return "the runtime policy request is malformed"
    if policy is None:
        return "the runtime policy no longer exists"
    document = parameters.get("document")
    if not isinstance(document, Mapping):
        return "the runtime policy request carries no document"
    if t.content_hash(observe_projection(document)) != policy.content_hash:
        return "the runtime policy changed since the request"
    state = node_state(session, policy.id, node_id)
    present = state is not None and state.get("state") == PRESENT
    mode = parameters.get("mode")
    if change.action == POLICY_REMOVE:
        if not present or state.get("content_hash") != parameters.get("content_hash"):
            return "the policy on that node is no longer the version this request removes"
        return None
    current = deployed_on(session, policy, node_id)
    if parameters.get("replaces") != (current[1].get("content_hash") if current else None):
        return "the policy on that node is no longer the one this request replaces"
    if change.action == POLICY_APPLY and mode == "enforce":
        if policy.status not in ENFORCE_STATUSES or not observed_on(session, policy, node_id):
            return "enforcement needs the policy observing on that node first"
        return None
    if policy.status not in (VALIDATED, OBSERVING, ENFORCING, REMOVED):
        return f"a {policy.status} policy cannot be deployed"
    if present:
        return "the policy is already deployed on that node"
    return None
