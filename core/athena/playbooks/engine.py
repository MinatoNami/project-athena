from __future__ import annotations

import json
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from sqlalchemy import text
from sqlalchemy.orm import Session

from athena.approvals.announce import announce_proposal
from athena.approvals.plans import UnplannableAction
from athena.approvals.proposals import (
    ProposalNotFound,
    effective_state,
    get_proposal,
    propose_from_plan,
    withdraw,
)
from athena.audit import record
from athena.playbooks.actions import TARGETS
from athena.playbooks.conditions import ConditionError, evaluate
from athena.playbooks.model import Playbook, Step
from athena.playbooks.store import get_run, get_version, playbook_of

WAITING = ("proposed", "awaiting_operator", "blocked", "joining")
RECORD_SUCCESS = frozenset({"verified"})
RECORD_FAILURE = frozenset({"failed", "rolled_back", "cancelled"})
MAX_OUTPUT_TEXT = 500


class RunNotFound(LookupError):
    pass


class RunConflict(Exception):
    pass


class FindingMissing(LookupError):
    pass


@dataclass
class _Context:
    session: Session
    run_id: uuid.UUID
    finding_id: uuid.UUID
    playbook: Playbook
    finding: dict[str, Any]
    actor: str
    requester_id: uuid.UUID
    failed: bool = False


def finding_facts(session: Session, finding_id: uuid.UUID) -> dict[str, Any]:
    row = session.execute(
        text(
            "SELECT f.id, f.kind, f.state, f.severity, f.risk_band, f.risk_score, "
            "f.vulnerability_id, f.fixed_version, f.asset_id, f.component_id, f.node_id, "
            "COALESCE(v.kev, false) AS kev, c.name AS component_name, "
            "c.ecosystem AS component_ecosystem, c.version AS component_version "
            "FROM finding f LEFT JOIN vulnerability v ON v.id = f.vulnerability_id "
            "LEFT JOIN component c ON c.id = f.component_id WHERE f.id = :id"
        ),
        {"id": finding_id},
    ).first()
    if row is None:
        raise FindingMissing("Finding not found")
    return {
        "id": str(row.id),
        "kind": row.kind,
        "state": row.state,
        "severity": row.severity,
        "risk_band": row.risk_band,
        "risk_score": row.risk_score,
        "vulnerability_id": row.vulnerability_id,
        "kev": bool(row.kev),
        "fixed_version": row.fixed_version,
        "asset_id": str(row.asset_id) if row.asset_id else None,
        "component_id": str(row.component_id) if row.component_id else None,
        "node_id": str(row.node_id) if row.node_id else None,
        "component": {
            "name": row.component_name,
            "ecosystem": row.component_ecosystem,
            "version": row.component_version,
        },
    }


def _placeholder(finding: Mapping[str, Any], value: str) -> Any:
    path = value[2:-1].split(".")[1:]
    current: Any = finding
    for part in path:
        current = current.get(part) if isinstance(current, Mapping) else None
    return current


class _Unresolved(ValueError):
    pass


def resolve_target(step: Step, finding: Mapping[str, Any]) -> str:
    kind = TARGETS[step.target or ""]
    value = finding.get(f"{kind}_id")
    if not value:
        raise _Unresolved(f"the finding has no {kind} to act on")
    return f"{kind}:{value}"


def resolve_parameters(step: Step, finding: Mapping[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for name, value in step.parameters.items():
        if isinstance(value, str) and value.startswith("${"):
            resolved = _placeholder(finding, value)
            if resolved is None or resolved == "":
                raise _Unresolved(f"the finding has no value for {value}")
            out[name] = resolved
        else:
            out[name] = value
    return out


def _audit(ctx: _Context, action: str, detail: dict[str, Any]) -> None:
    record(
        ctx.session,
        actor=ctx.actor,
        action=action,
        subject=f"playbook_run:{ctx.run_id}",
        detail={"playbook_id": ctx.playbook.id, **detail},
    )


def _insert_step(
    ctx: _Context,
    step: Step,
    branch_of: str | None,
    *,
    state: str,
    outcome: str | None = None,
    output: Mapping[str, Any] | None = None,
    next_steps: list[str] | None = None,
    proposal_id: uuid.UUID | None = None,
    reason: str | None = None,
) -> bool:
    inserted = ctx.session.execute(
        text(
            "INSERT INTO playbook_step_state (run_id, step_id, step_type, kind, branch_of, state, "
            "outcome, output, next_steps, proposal_id, reason) VALUES (:run, :step, :type, "
            ":kind, :branch, :state, :outcome, CAST(:output AS jsonb), CAST(:next AS jsonb), "
            ":proposal, :reason) ON CONFLICT (run_id, step_id) DO NOTHING RETURNING id"
        ),
        {
            "run": ctx.run_id,
            "step": step.id,
            "type": step.type,
            "kind": step.kind,
            "branch": branch_of,
            "state": state,
            "outcome": outcome,
            "output": json.dumps(dict(output or {}), sort_keys=True),
            "next": json.dumps(next_steps or []),
            "proposal": proposal_id,
            "reason": reason[:MAX_OUTPUT_TEXT] if reason else None,
        },
    ).first()
    return inserted is not None


def _update_step(
    ctx: _Context,
    step_id: str,
    *,
    state: str,
    outcome: str | None = None,
    output: Mapping[str, Any] | None = None,
    next_steps: list[str] | None = None,
    proposal_id: uuid.UUID | None = None,
    reason: str | None = None,
    completed_by: str | None = None,
) -> None:
    ctx.session.execute(
        text(
            "UPDATE playbook_step_state SET state = :state, outcome = :outcome, "
            "output = COALESCE(CAST(:output AS jsonb), output), "
            "next_steps = COALESCE(CAST(:next AS jsonb), next_steps), "
            "proposal_id = COALESCE(:proposal, proposal_id), reason = :reason, "
            "completed_by = COALESCE(:by, completed_by), updated_at = now() "
            "WHERE run_id = :run AND step_id = :step"
        ),
        {
            "run": ctx.run_id,
            "step": step_id,
            "state": state,
            "outcome": outcome,
            "output": json.dumps(dict(output), sort_keys=True) if output is not None else None,
            "next": json.dumps(next_steps) if next_steps is not None else None,
            "proposal": proposal_id,
            "reason": reason[:MAX_OUTPUT_TEXT] if reason else None,
            "by": completed_by,
        },
    )


def _step_outputs(ctx: _Context) -> dict[str, Any]:
    rows = ctx.session.execute(
        text("SELECT step_id, state, outcome, output FROM playbook_step_state WHERE run_id = :run"),
        {"run": ctx.run_id},
    ).all()
    return {
        row.step_id: {"state": row.state, "outcome": row.outcome, "output": row.output}
        for row in rows
    }


def _fail(ctx: _Context, reason: str) -> None:
    if ctx.failed:
        return
    ctx.failed = True
    ctx.session.execute(
        text(
            "UPDATE playbook_run SET state = 'failed', failure_reason = :reason, "
            "finished_at = now(), updated_at = now() WHERE id = :id AND state = 'active'"
        ),
        {"id": ctx.run_id, "reason": reason[:MAX_OUTPUT_TEXT]},
    )
    withdrawn = []
    for row in ctx.session.execute(
        text(
            "SELECT step_id, proposal_id FROM playbook_step_state "
            "WHERE run_id = :run AND state = 'proposed'"
        ),
        {"run": ctx.run_id},
    ).all():
        if withdraw(ctx.session, row.proposal_id):
            withdrawn.append(str(row.proposal_id))
    _audit(ctx, "PLAYBOOK_RUN_FAILED", {"reason": reason[:MAX_OUTPUT_TEXT], "withdrawn": withdrawn})


def _propose(ctx: _Context, step: Step) -> tuple[str, uuid.UUID | None, str | None]:
    try:
        target = resolve_target(step, ctx.finding)
        parameters = resolve_parameters(step, ctx.finding)
    except _Unresolved as exc:
        return "blocked", None, str(exc)
    try:
        proposal_id = propose_from_plan(
            ctx.session,
            action=step.action or "",
            target=target,
            parameters=parameters,
            finding_id=ctx.finding_id,
            requester_id=ctx.requester_id,
            requested_by=ctx.actor,
        )
    except UnplannableAction:
        return "blocked", None, f"core has no deterministic dry run for {step.action} yet"
    except (ProposalNotFound, ValueError) as exc:
        return "blocked", None, f"the proposal was refused: {exc}"
    announce_proposal(
        ctx.session,
        actor=ctx.actor,
        proposal_id=proposal_id,
        origin={"playbook_run": str(ctx.run_id), "step_id": step.id},
    )
    _audit(
        ctx,
        "PLAYBOOK_STEP_PROPOSED",
        {"step_id": step.id, "action": step.action, "proposal_id": str(proposal_id)},
    )
    return "proposed", proposal_id, None


def _visit(ctx: _Context, step: Step, branch_of: str | None) -> list[str] | None:
    if step.type in ("start", "end"):
        following = [step.on_completion] if step.on_completion else []
        if not _insert_step(
            ctx, step, branch_of, state="completed", outcome="success", next_steps=following
        ):
            return None
        return following
    if step.type == "if-condition":
        try:
            result = evaluate(step.compiled, finding=ctx.finding, steps=_step_outputs(ctx))
        except ConditionError as exc:
            _insert_step(ctx, step, branch_of, state="failed", outcome="failure", reason=str(exc))
            _fail(ctx, f"{step.name}: {exc}")
            return None
        chosen = step.on_true if result else (step.on_false or step.on_completion)
        following = [chosen] if chosen else []
        if not _insert_step(
            ctx,
            step,
            branch_of,
            state="completed",
            outcome="success",
            output={"result": result},
            next_steps=following,
        ):
            return None
        return following
    if step.type == "parallel":
        if not _insert_step(
            ctx, step, branch_of, state="joining", next_steps=list(step.next_steps)
        ):
            return None
        return list(step.next_steps)
    if step.kind == "human":
        if _insert_step(ctx, step, branch_of, state="awaiting_operator"):
            _audit(ctx, "PLAYBOOK_TASK_OPENED", {"step_id": step.id, "d3fend": step.d3fend})
        return None
    if not _insert_step(ctx, step, branch_of, state="blocked", reason="proposing"):
        return None
    state, proposal_id, reason = _propose(ctx, step)
    _update_step(ctx, step.id, state=state, proposal_id=proposal_id, reason=reason)
    if state == "blocked":
        _audit(ctx, "PLAYBOOK_STEP_BLOCKED", {"step_id": step.id, "reason": reason})
    return None


def _branch_done(ctx: _Context, parallel_id: str) -> bool:
    finished = ctx.session.execute(
        text(
            "SELECT count(*) FROM playbook_step_state WHERE run_id = :run AND branch_of = :p "
            "AND state = 'completed' AND next_steps = '[]'::jsonb"
        ),
        {"run": ctx.run_id, "p": parallel_id},
    ).scalar_one()
    return finished >= len(ctx.playbook.steps[parallel_id].next_steps)


def _walk(ctx: _Context, frontier: list[str]) -> None:
    queue = list(frontier)
    while queue and not ctx.failed:
        step_id = queue.pop(0)
        step = ctx.playbook.steps[step_id]
        branch_of = ctx.playbook.branch_of.get(step_id)
        following = _visit(ctx, step, branch_of)
        if following is None:
            continue
        if following:
            queue.extend(following)
        elif branch_of is not None:
            queue.extend(_join(ctx, branch_of))


def _join(ctx: _Context, parallel_id: str) -> list[str]:
    if not _branch_done(ctx, parallel_id):
        return []
    parallel = ctx.playbook.steps[parallel_id]
    following = [parallel.on_completion] if parallel.on_completion else []
    _update_step(ctx, parallel_id, state="completed", outcome="success", next_steps=following)
    return following


def _after(ctx: _Context, step: Step, outcome: str, reason: str | None = None) -> list[str]:
    if outcome == "failure" and step.on_failure is None:
        _update_step(ctx, step.id, state="failed", outcome="failure", next_steps=[], reason=reason)
        _fail(ctx, f"{step.name} failed and the playbook names no on_failure step")
        return []
    chosen = (step.on_success or step.on_completion) if outcome == "success" else step.on_failure
    following = [chosen] if chosen else []
    _update_step(
        ctx, step.id, state="completed", outcome=outcome, next_steps=following, reason=reason
    )
    branch_of = ctx.playbook.branch_of.get(step.id)
    if not following and branch_of is not None:
        return _join(ctx, branch_of)
    return following


def _settle(ctx: _Context) -> None:
    if ctx.failed:
        return
    waiting = ctx.session.execute(
        text(
            "SELECT count(*) FROM playbook_step_state WHERE run_id = :run AND state = ANY(:waiting)"
        ),
        {"run": ctx.run_id, "waiting": list(WAITING)},
    ).scalar_one()
    if waiting:
        return
    ended = ctx.session.execute(
        text(
            "UPDATE playbook_run SET state = 'completed', finished_at = now(), updated_at = now() "
            "WHERE id = :id AND state = 'active' RETURNING id"
        ),
        {"id": ctx.run_id},
    ).first()
    if ended is not None:
        _audit(ctx, "PLAYBOOK_RUN_COMPLETED", {})


def _context(session: Session, run: Any, *, actor: str, requester_id: uuid.UUID) -> _Context:
    version = get_version(session, run.playbook_version_id)
    return _Context(
        session=session,
        run_id=run.id,
        finding_id=run.finding_id,
        playbook=playbook_of(version),
        finding=finding_facts(session, run.finding_id),
        actor=actor,
        requester_id=requester_id,
    )


def start_run(
    session: Session,
    *,
    version_id: uuid.UUID,
    finding_id: uuid.UUID,
    requester_id: uuid.UUID,
    actor: str,
) -> uuid.UUID:
    version = get_version(session, version_id)
    if version is None:
        raise RunNotFound("Playbook version not found")
    finding_facts(session, finding_id)
    run_id = session.execute(
        text(
            "INSERT INTO playbook_run (playbook_version_id, finding_id, requester_id, started_by) "
            "VALUES (:version, :finding, :requester, :by) RETURNING id"
        ),
        {"version": version_id, "finding": finding_id, "requester": requester_id, "by": actor},
    ).scalar_one()
    run = get_run(session, run_id, lock=True)
    ctx = _context(session, run, actor=actor, requester_id=requester_id)
    _audit(
        ctx,
        "PLAYBOOK_RUN_STARTED",
        {
            "playbook_version_id": str(version_id),
            "version": version.version,
            "sha256": version.sha256.strip(),
            "finding_id": str(finding_id),
        },
    )
    _walk(ctx, [ctx.playbook.start])
    _settle(ctx)
    return run_id


def _active(session: Session, run_id: uuid.UUID) -> Any:
    run = get_run(session, run_id, lock=True)
    if run is None:
        raise RunNotFound("Playbook run not found")
    if run.state != "active":
        raise RunConflict(f"the run is {run.state}")
    return run


def complete_task(
    session: Session,
    run_id: uuid.UUID,
    step_id: str,
    *,
    outcome: str,
    output: Mapping[str, bool],
    note: str | None,
    actor: str,
    requester_id: uuid.UUID,
) -> None:
    run = _active(session, run_id)
    ctx = _context(session, run, actor=actor, requester_id=requester_id)
    step = ctx.playbook.steps.get(step_id)
    current = session.execute(
        text("SELECT state FROM playbook_step_state WHERE run_id = :run AND step_id = :step"),
        {"run": run_id, "step": step_id},
    ).scalar_one_or_none()
    if step is None or step.kind != "human" or current is None:
        raise RunNotFound("No such human task in this run")
    if current != "awaiting_operator":
        raise RunConflict(f"the task is {current}")
    if outcome not in ("success", "failure"):
        raise ValueError("outcome is success or failure")
    if not all(isinstance(value, bool) for value in output.values()):
        raise ValueError("task outputs are booleans")
    if outcome == "success" and set(output) != set(step.outputs):
        raise ValueError(f"the task records exactly {sorted(step.outputs)}")
    if not set(output) <= set(step.outputs):
        raise ValueError(f"the task records only {sorted(step.outputs)}")
    stored: dict[str, Any] = dict(output)
    if note:
        stored["note"] = note[:MAX_OUTPUT_TEXT]
    _update_step(ctx, step_id, state="awaiting_operator", output=stored, completed_by=actor)
    _audit(
        ctx,
        "PLAYBOOK_TASK_COMPLETED",
        {"step_id": step_id, "outcome": outcome, "output": dict(output)},
    )
    following = _after(ctx, step, outcome)
    _walk(ctx, following)
    _settle(ctx)


def advance(session: Session, run_id: uuid.UUID, *, actor: str, requester_id: uuid.UUID) -> None:
    run = _active(session, run_id)
    ctx = _context(session, run, actor=actor, requester_id=requester_id)
    rows = session.execute(
        text(
            "SELECT step_id, state, proposal_id FROM playbook_step_state "
            "WHERE run_id = :run AND state IN ('proposed', 'blocked') AND kind = 'executor' "
            "ORDER BY created_at"
        ),
        {"run": run_id},
    ).all()
    for row in rows:
        if ctx.failed:
            break
        step = ctx.playbook.steps[row.step_id]
        if row.state == "blocked":
            state, proposal_id, reason = _propose(ctx, step)
            _update_step(ctx, step.id, state=state, proposal_id=proposal_id, reason=reason)
            continue
        proposal = get_proposal(session, row.proposal_id)
        proposal_state, stale_reason = effective_state(session, proposal)
        if proposal.record_state in RECORD_SUCCESS:
            outcome, reason = "success", None
        elif proposal.record_state in RECORD_FAILURE:
            outcome, reason = "failure", f"the change record is {proposal.record_state}"
        elif proposal.record_state == "proposed" and proposal_state in ("withdrawn", "stale"):
            outcome = "failure"
            reason = f"the proposal is {proposal_state}" + (
                f": {stale_reason}" if stale_reason else ""
            )
        else:
            continue
        _audit(
            ctx,
            "PLAYBOOK_STEP_SETTLED",
            {
                "step_id": step.id,
                "proposal_id": str(row.proposal_id),
                "record_state": proposal.record_state,
                "outcome": outcome,
            },
        )
        following = _after(ctx, step, outcome, reason)
        _walk(ctx, following)
    _settle(ctx)
