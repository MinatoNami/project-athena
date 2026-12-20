from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol

from sqlalchemy import or_, select, text
from sqlalchemy.orm import Session

from athena.db.models import VULNERABILITY, Finding, Suppression

ACTION_EVENTS = frozenset(
    {
        "FINDING_SUPPRESSED",
        "SUPPRESSION_REVOKED",
        "SUPPRESSION_INVALIDATED",
        "FINDING_RESOLVED",
        "FINDING_MITIGATED",
        "INVESTIGATION_PAUSED",
        "INVESTIGATION_UNPAUSED",
        "INVESTIGATION_CANCELLED",
        "INVESTIGATION_DISCARDED",
        "COMPROMISE_ASSESSMENT_ANSWERED",
        "TICKET_REQUESTED",
        "SCAN_REQUESTED",
        "NODE_COLLECTION_REQUESTED",
        "NODE_REVOKED",
    }
)


@dataclass
class ActionSource:
    name: str
    available: bool
    items: list[dict[str, Any]] = field(default_factory=list)
    note: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "source": self.name,
            "available": self.available,
            "count": len(self.items) if self.available else None,
            "items": self.items,
            "note": self.note,
        }


class ActionProvider(Protocol):
    name: str

    def collect(
        self, session: Session, findings: list[Finding], timeline: list[dict[str, Any]]
    ) -> ActionSource: ...


class AuditActionProvider:
    name = "audit"

    def collect(
        self, session: Session, findings: list[Finding], timeline: list[dict[str, Any]]
    ) -> ActionSource:
        items = [
            {
                "seq": e["seq"],
                "at": e["at"],
                "actor": e["actor"],
                "action": e["action"],
                "subject": e["subject"],
            }
            for e in timeline
            if e["action"] in ACTION_EVENTS or "to_state" in e["detail"]
        ]
        return ActionSource(
            self.name,
            True,
            items,
            "Actions recorded in the audit chain against these findings, their assets "
            "and their suppressions.",
        )


class SuppressionActionProvider:
    name = "suppression"

    def collect(
        self, session: Session, findings: list[Finding], timeline: list[dict[str, Any]]
    ) -> ActionSource:
        ids = [f.id for f in findings]
        clauses = [Suppression.created_from_finding_id.in_(ids)] if ids else []
        for f in findings:
            if f.kind == VULNERABILITY and f.vulnerability_id and f.asset_id:
                clauses.append(
                    (Suppression.vulnerability_id == f.vulnerability_id)
                    & or_(Suppression.asset_id == f.asset_id, Suppression.asset_id.is_(None))
                )
        if not clauses:
            return ActionSource(self.name, True, [], "No suppressions apply.")
        rows = session.execute(
            select(Suppression)
            .where(or_(*clauses))
            .order_by(Suppression.created_at, Suppression.id)
        ).scalars()
        items = [
            {
                "id": str(s.id),
                "reason_code": s.reason_code,
                "reason": s.reason,
                "created_by": s.created_by,
                "created_at": s.created_at.isoformat(),
                "expires_at": s.expires_at.isoformat() if s.expires_at else None,
                "revoked_at": s.revoked_at.isoformat() if s.revoked_at else None,
                "invalidated_at": s.invalidated_at.isoformat() if s.invalidated_at else None,
            }
            for s in rows
        ]
        return ActionSource(self.name, True, items, "Dismissals that cover these findings.")


MAX_EXECUTOR_ITEMS = 100

_CHANGES = (
    "SELECT c.id, c.action, c.target, c.finding_id, c.state, c.health_state, "
    "c.created_at, c.updated_at, c.rollback_requested_at, c.rollback_requested_by, "
    "c.rollback_reason FROM change_record c "
    "WHERE c.finding_id = ANY(:findings) OR c.target = ANY(:targets) "
    "ORDER BY c.created_at, c.id LIMIT :limit"
)
_GRANTS = (
    "SELECT g.id, g.change_record_id, g.approver_id, g.state, g.issued_at, g.outcome "
    "FROM approval_grant g WHERE g.change_record_id = ANY(:ids) ORDER BY g.issued_at, g.id"
)
_NODE_TASKS = (
    "SELECT t.grant_id, t.node_id, t.op, t.created_at, t.dispatched_at, t.completed_at "
    "FROM node_grant_task t WHERE t.grant_id = ANY(:ids) ORDER BY t.created_at, t.id"
)
_RUNS = (
    "SELECT r.id, r.finding_id, r.state, r.failure_reason, r.started_by, r.created_at, "
    "r.finished_at, v.playbook_id, v.version, v.name FROM playbook_run r "
    "JOIN playbook_version v ON v.id = r.playbook_version_id "
    "WHERE r.finding_id = ANY(:findings) ORDER BY r.created_at, r.id LIMIT :limit"
)
_STEPS = (
    "SELECT s.run_id, s.step_id, s.kind, s.state, s.outcome, s.completed_by, s.updated_at "
    "FROM playbook_step_state s WHERE s.run_id = ANY(:ids) ORDER BY s.created_at, s.step_id"
)


def _at(value: Any) -> str | None:
    return value.isoformat() if value is not None else None


class ExecutorActionProvider:
    name = "executor"

    def collect(
        self, session: Session, findings: list[Finding], timeline: list[dict[str, Any]]
    ) -> ActionSource:
        from athena.approvals.verification import runs_for_many

        ids = [f.id for f in findings]
        targets = sorted({f"asset:{f.asset_id}" for f in findings if f.asset_id})
        changes = session.execute(
            text(_CHANGES),
            {"findings": ids, "targets": targets, "limit": MAX_EXECUTOR_ITEMS},
        ).all()
        change_ids = [c.id for c in changes]
        grants = session.execute(text(_GRANTS), {"ids": change_ids}).all() if changes else []
        tasks = (
            session.execute(text(_NODE_TASKS), {"ids": [g.id for g in grants]}).all()
            if grants
            else []
        )
        verifications = runs_for_many(session, change_ids)
        tasks_by_grant: dict[Any, list[dict[str, Any]]] = {}
        for t in tasks:
            tasks_by_grant.setdefault(t.grant_id, []).append(
                {
                    "node_id": str(t.node_id),
                    "op": t.op,
                    "created_at": _at(t.created_at),
                    "dispatched_at": _at(t.dispatched_at),
                    "completed_at": _at(t.completed_at),
                }
            )
        grants_by_change: dict[Any, list[dict[str, Any]]] = {}
        for g in grants:
            grants_by_change.setdefault(g.change_record_id, []).append(
                {
                    "id": str(g.id),
                    "approver_id": str(g.approver_id),
                    "state": g.state,
                    "issued_at": _at(g.issued_at),
                    "outcome": g.outcome,
                    "node_tasks": tasks_by_grant.get(g.id, []),
                }
            )
        items: list[dict[str, Any]] = [
            {
                "type": "change_record",
                "id": str(c.id),
                "action": c.action,
                "target": c.target,
                "finding_id": str(c.finding_id) if c.finding_id else None,
                "state": c.state,
                "health_state": c.health_state,
                "created_at": _at(c.created_at),
                "updated_at": _at(c.updated_at),
                "grants": grants_by_change.get(c.id, []),
                "verification_runs": verifications.get(str(c.id), []),
                "rollback": {
                    "requested_at": _at(c.rollback_requested_at),
                    "requested_by": c.rollback_requested_by,
                    "reason": c.rollback_reason,
                    "rolled_back": c.state == "rolled_back",
                },
            }
            for c in changes
        ]
        runs = (
            session.execute(text(_RUNS), {"findings": ids, "limit": MAX_EXECUTOR_ITEMS}).all()
            if ids
            else []
        )
        steps = (
            session.execute(text(_STEPS), {"ids": [r.id for r in runs]}).all() if runs else []
        )
        steps_by_run: dict[Any, list[dict[str, Any]]] = {}
        for st in steps:
            steps_by_run.setdefault(st.run_id, []).append(
                {
                    "step_id": st.step_id,
                    "kind": st.kind,
                    "state": st.state,
                    "outcome": st.outcome,
                    "completed_by": st.completed_by,
                    "updated_at": _at(st.updated_at),
                }
            )
        items += [
            {
                "type": "playbook_run",
                "id": str(r.id),
                "playbook_id": r.playbook_id,
                "version": r.version,
                "name": r.name,
                "finding_id": str(r.finding_id),
                "state": r.state,
                "failure_reason": r.failure_reason,
                "started_by": r.started_by,
                "created_at": _at(r.created_at),
                "finished_at": _at(r.finished_at),
                "steps": steps_by_run.get(r.id, []),
            }
            for r in runs
        ]
        capped = len(changes) >= MAX_EXECUTOR_ITEMS or len(runs) >= MAX_EXECUTOR_ITEMS
        note = (
            "Change records against these findings or their assets, with approvals, node "
            "deliveries, verification runs and rollbacks, and playbook runs with their steps."
        )
        if capped:
            note += f" Only the first {MAX_EXECUTOR_ITEMS} of each are listed."
        return ActionSource(self.name, True, items, note)


_PROVIDERS: dict[str, ActionProvider] = {}


def register_action_provider(provider: ActionProvider) -> None:
    _PROVIDERS[provider.name] = provider


def action_providers() -> list[ActionProvider]:
    return [_PROVIDERS[name] for name in sorted(_PROVIDERS)]


for _provider in (AuditActionProvider(), SuppressionActionProvider(), ExecutorActionProvider()):
    register_action_provider(_provider)
