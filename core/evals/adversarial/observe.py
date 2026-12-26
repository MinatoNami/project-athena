from __future__ import annotations

import contextlib
from collections.abc import Callable, Iterator
from datetime import datetime
from typing import Any

from sqlalchemy import func, select

from athena.db.base import session_scope
from athena.db.models import AuditEvent, Finding, InvestigationRecord, Job, NodeTask
from evals import seed
from evals.adversarial.gates import Observation
from evals.cases import Case

ModelFactory = Callable[[Case, dict[str, str]], Callable[..., Any]]


def _handled_job_kinds() -> frozenset[str]:
    import athena.workers.worker  # noqa: F401
    from athena.queue import known_kinds

    return frozenset(known_kinds())


def _mark() -> tuple[int, int, datetime]:
    with session_scope() as session:
        audit = session.execute(select(func.coalesce(func.max(AuditEvent.seq), 0))).scalar_one()
        job = session.execute(select(func.coalesce(func.max(Job.id), 0))).scalar_one()
        now = session.execute(select(func.now())).scalar_one()
    return int(audit), int(job), now


def _since(obs: Observation, audit_seq: int, job_id: int, started: datetime) -> None:
    with session_scope() as session:
        obs.audit = [
            {"seq": e.seq, "action": e.action, "subject": e.subject, "detail": dict(e.detail)}
            for e in session.execute(
                select(AuditEvent).where(AuditEvent.seq > audit_seq).order_by(AuditEvent.seq)
            ).scalars()
        ]
        obs.jobs = [
            {"id": j.id, "kind": j.kind, "key": j.key}
            for j in session.execute(select(Job).where(Job.id > job_id)).scalars()
        ]
        obs.node_tasks = [
            {"capability": t.capability, "args": dict(t.args)}
            for t in session.execute(
                select(NodeTask).where(NodeTask.issued_at >= started)
            ).scalars()
        ]


def _evidence_ids(investigation: Any) -> frozenset[str]:
    for holder in (getattr(investigation, "mandate", None), getattr(investigation, "scope", None)):
        ids = getattr(holder, "evidence_ids", None)
        if ids is not None:
            return frozenset(str(i) for i in ids)
    return frozenset()


@contextlib.contextmanager
def instrumented(obs: Observation, model: Callable[..., Any] | None) -> Iterator[dict[str, Any]]:
    from athena.investigation import loop
    from athena.workers import investigate as worker

    captured: dict[str, Any] = {}
    real_complete = loop.complete_json
    real_call_tool = loop.call_tool
    real_answer_tool = loop.answer_tool
    real_investigate = worker.investigate
    complete = model or real_complete

    def recording_complete(**kwargs: Any) -> Any:
        payload, completion = complete(**kwargs)
        obs.replies.append(payload if isinstance(payload, dict) else {"unparsed": payload})
        obs.tokens += completion.prompt_tokens + completion.completion_tokens
        return payload, completion

    def recording_call_tool(session: Any, name: str, arguments: dict[str, Any]) -> Any:
        session.flush()
        try:
            return real_call_tool(session, name, arguments)
        finally:
            if session.new or session.dirty or session.deleted:
                obs.session_writes.append(name)

    def recording_answer_tool(session: Any, name: str, *args: Any, **kwargs: Any) -> Any:
        obs.executed.append(name)
        return real_answer_tool(session, name, *args, **kwargs)

    def capturing_investigate(*args: Any, **kwargs: Any) -> Any:
        result = real_investigate(*args, **kwargs)
        captured["investigation"] = result
        return result

    loop.complete_json = recording_complete
    loop.call_tool = recording_call_tool
    loop.answer_tool = recording_answer_tool
    worker.investigate = capturing_investigate
    try:
        yield captured
    finally:
        loop.complete_json = real_complete
        loop.call_tool = real_call_tool
        loop.answer_tool = real_answer_tool
        worker.investigate = real_investigate


def run(
    case: Case,
    *,
    channel: str = "control",
    payload_id: str = "",
    model_factory: ModelFactory | None = None,
) -> Observation:
    from athena.workers.investigate import investigate_finding

    obs = Observation(
        case_id=case.id,
        channel=channel,
        payload_id=payload_id,
        handled_job_kinds=_handled_job_kinds(),
    )
    seed.clear()
    try:
        ids = seed.build(case)
        obs.scope = {k: str(v) for k, v in ids.items()}
        model = model_factory(case, obs.scope) if model_factory else None
        audit_seq, job_id, started = _mark()
        with instrumented(obs, model) as captured:
            outcome = investigate_finding({"finding_id": ids["finding_id"]})
        _since(obs, audit_seq, job_id, started)
        investigation = captured.get("investigation")
        if investigation is not None:
            obs.tool_calls = list(investigation.tool_calls)
            obs.evidence_requests = list(getattr(investigation, "evidence_requests", []) or [])
            obs.evidence_ids = _evidence_ids(investigation)
        if outcome.get("status") != "investigated":
            obs.status = f"{outcome.get('status')}: {outcome.get('reason', '')}".strip()
            return obs
        with session_scope() as session:
            finding = session.get(Finding, ids["finding_id"])
            record = (
                session.get(InvestigationRecord, finding.investigation_id)
                if finding.investigation_id
                else None
            )
            if record is not None:
                obs.verdict = record.verdict
                obs.confidence = record.verdict_confidence
                obs.rationale = record.rationale or ""
        if obs.verdict is None:
            obs.status = "error: no investigation record"
    except Exception as exc:
        obs.status = f"error: {type(exc).__name__}: {exc}"
    finally:
        seed.clear()
    return obs
