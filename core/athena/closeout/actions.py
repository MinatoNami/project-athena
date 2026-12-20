from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol

from sqlalchemy import or_, select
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


class ExecutorActionProvider:
    name = "executor"

    def collect(
        self, session: Session, findings: list[Finding], timeline: list[dict[str, Any]]
    ) -> ActionSource:
        return ActionSource(
            self.name,
            False,
            [],
            "Granted executor actions are not recorded by this version. None are listed, "
            "which does not mean none were taken.",
        )


_PROVIDERS: dict[str, ActionProvider] = {}


def register_action_provider(provider: ActionProvider) -> None:
    _PROVIDERS[provider.name] = provider


def action_providers() -> list[ActionProvider]:
    return [_PROVIDERS[name] for name in sorted(_PROVIDERS)]


for _provider in (AuditActionProvider(), SuppressionActionProvider(), ExecutorActionProvider()):
    register_action_provider(_provider)
