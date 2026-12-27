from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sqlalchemy import text
from sqlalchemy.orm import Session

from athena.approvals.plans import IRREVERSIBLE_ACTIONS, RUNTIME_POLICY_ACTIONS

RECOMMEND_ONLY = 0
ONE_CLICK = 1
STANDING = 2
LEVELS = (RECOMMEND_ONLY, ONE_CLICK)
DEFAULT_LEVEL = RECOMMEND_ONLY
MAINTENANCE = "maintenance"
FREEZE = "freeze"
WINDOW_KINDS = (MAINTENANCE, FREEZE)
STALE_REVISION = "the finding or advisory was revised since the dry run"
STALE_FINDING = "the finding no longer exists"
ISOLATE_CONTAINER = "host.container_isolate"
LEVEL_CAPS: dict[str, int] = {
    ISOLATE_CONTAINER: ONE_CLICK,
    **{action: ONE_CLICK for action in sorted(RUNTIME_POLICY_ACTIONS)},
}


class DeferredLevel(ValueError):
    pass


@dataclass(frozen=True)
class Autonomy:
    action_class: str
    level: int
    max_concurrent: int | None
    requires_window: bool
    configured: bool

    def as_dict(self) -> dict[str, Any]:
        return {
            "action_class": self.action_class,
            "level": self.level,
            "max_concurrent": self.max_concurrent,
            "requires_window": self.requires_window,
            "configured": self.configured,
        }


@dataclass(frozen=True)
class Refusal:
    code: str
    reason: str
    status: int


def autonomy_for(session: Session, action_class: str) -> Autonomy:
    row = session.execute(
        text(
            "SELECT level, max_concurrent, requires_window FROM action_autonomy "
            "WHERE action_class = :a"
        ),
        {"a": action_class},
    ).first()
    if row is None:
        return Autonomy(action_class, DEFAULT_LEVEL, None, False, False)
    return Autonomy(action_class, row.level, row.max_concurrent, row.requires_window, True)


def list_autonomy(session: Session) -> list[Autonomy]:
    rows = session.execute(
        text(
            "SELECT action_class, level, max_concurrent, requires_window FROM action_autonomy "
            "ORDER BY action_class"
        )
    ).all()
    return [
        Autonomy(r.action_class, r.level, r.max_concurrent, r.requires_window, True) for r in rows
    ]


def configure_autonomy(
    session: Session,
    *,
    action_class: str,
    level: int,
    max_concurrent: int | None,
    requires_window: bool,
    actor: str,
) -> Autonomy:
    cap = LEVEL_CAPS.get(action_class)
    if cap is not None and level > cap:
        raise ValueError(
            f"{action_class} is capped at level {cap}: it runs only under a grant an approver "
            "signs, never automatically (decision 6.3)"
        )
    if action_class in IRREVERSIBLE_ACTIONS and level > ONE_CLICK:
        raise ValueError(f"{action_class} is irreversible: autonomy level 0 or 1 only")
    if level == STANDING:
        raise DeferredLevel(
            "level 2 standing approval is deferred until the signer can verify a scoped "
            "standing approval; use level 1"
        )
    if level not in LEVELS:
        raise ValueError("autonomy level must be 0 (recommend only) or 1 (one-click approval)")
    if max_concurrent is not None and max_concurrent < 1:
        raise ValueError("max_concurrent must be at least 1")
    session.execute(
        text(
            "INSERT INTO action_autonomy (action_class, level, max_concurrent, requires_window, "
            "updated_by) VALUES (:a, :level, :limit, :window, :actor) "
            "ON CONFLICT (action_class) DO UPDATE SET level = EXCLUDED.level, "
            "max_concurrent = EXCLUDED.max_concurrent, "
            "requires_window = EXCLUDED.requires_window, updated_by = EXCLUDED.updated_by, "
            "updated_at = now()"
        ),
        {
            "a": action_class,
            "level": level,
            "limit": max_concurrent,
            "window": requires_window,
            "actor": actor,
        },
    )
    return autonomy_for(session, action_class)


_WINDOW_COLUMNS = (
    "id, kind, action_class, starts_at, ends_at, reason, created_by, created_at, "
    "cancelled_at, cancelled_by"
)


def window_dict(row: Any) -> dict[str, Any]:
    return {
        "id": str(row.id),
        "kind": row.kind,
        "action_class": row.action_class,
        "starts_at": row.starts_at.isoformat(),
        "ends_at": row.ends_at.isoformat(),
        "reason": row.reason,
        "created_by": row.created_by,
        "created_at": row.created_at.isoformat(),
        "cancelled_at": row.cancelled_at.isoformat() if row.cancelled_at else None,
        "cancelled_by": row.cancelled_by,
    }


def create_window(
    session: Session,
    *,
    kind: str,
    action_class: str | None,
    starts_at: datetime,
    ends_at: datetime,
    reason: str,
    actor: str,
) -> dict[str, Any]:
    if kind not in WINDOW_KINDS:
        raise ValueError("a window is a maintenance window or a freeze")
    if ends_at <= starts_at:
        raise ValueError("a window must end after it starts")
    row = session.execute(
        text(
            "INSERT INTO change_window (kind, action_class, starts_at, ends_at, reason, "  # noqa: S608
            f"created_by) VALUES (:kind, :a, :start, :end, :reason, :actor) "
            f"RETURNING {_WINDOW_COLUMNS}"
        ),
        {
            "kind": kind,
            "a": action_class,
            "start": starts_at,
            "end": ends_at,
            "reason": reason,
            "actor": actor,
        },
    ).one()
    return window_dict(row)


def cancel_window(session: Session, window_id: uuid.UUID, *, actor: str) -> dict[str, Any] | None:
    row = session.execute(
        text(
            "UPDATE change_window SET cancelled_at = now(), cancelled_by = :actor "  # noqa: S608
            f"WHERE id = :id AND cancelled_at IS NULL RETURNING {_WINDOW_COLUMNS}"
        ),
        {"id": window_id, "actor": actor},
    ).first()
    return window_dict(row) if row is not None else None


def list_windows(session: Session, *, now: datetime, include_past: bool) -> list[dict[str, Any]]:
    clause = "" if include_past else "WHERE cancelled_at IS NULL AND ends_at > :now "
    rows = session.execute(
        text(f"SELECT {_WINDOW_COLUMNS} FROM change_window {clause}ORDER BY starts_at, id"),  # noqa: S608
        {"now": now},
    ).all()
    return [window_dict(r) for r in rows]


def _active(session: Session, kind: str, action_class: str, now: datetime) -> list[Any]:
    return session.execute(
        text(
            "SELECT id, reason FROM change_window WHERE kind = :kind AND cancelled_at IS NULL "
            "AND starts_at <= :now AND ends_at > :now "
            "AND (action_class IS NULL OR action_class = :a) ORDER BY starts_at, id"
        ),
        {"kind": kind, "now": now, "a": action_class},
    ).all()


def staleness(session: Session, change: Any) -> str | None:
    if getattr(change, "action", None) in RUNTIME_POLICY_ACTIONS:
        from athena.runtime.deployments import staleness as runtime_staleness

        stale = runtime_staleness(session, change)
        if stale is not None:
            return stale
    if change.finding_id is None:
        return None
    row = session.execute(
        text(
            "SELECT f.advisory_revision AS finding_revision, v.revision AS advisory_revision "
            "FROM finding f LEFT JOIN vulnerability v ON v.id = f.vulnerability_id "
            "WHERE f.id = :id"
        ),
        {"id": change.finding_id},
    ).first()
    if row is None:
        return STALE_FINDING
    expected = change.advisory_revision
    if row.advisory_revision != expected or row.finding_revision != expected:
        return STALE_REVISION
    return None


def _occupied(session: Session, action_class: str, record_id: uuid.UUID) -> int:
    """Count changes that hold a slot: applying, or approved with a grant that can still run."""
    return session.execute(
        text(
            "SELECT count(*) FROM change_record c WHERE c.action = :a AND c.id <> :id "
            "AND (c.state = 'applying' OR (c.state = 'approved' AND EXISTS ("
            "SELECT 1 FROM approval_grant g WHERE g.change_record_id = c.id "
            "AND g.state = 'issued' AND g.expires_at > now())))"
        ),
        {"a": action_class, "id": record_id},
    ).scalar_one()


def _canaries_pending(session: Session, proposal: Any) -> bool:
    if proposal is None or proposal.rollout_stage != "fleet":
        return False
    rows = session.execute(
        text(
            "SELECT c.state FROM approval_proposal p JOIN change_record c "
            "ON c.id = p.change_record_id WHERE p.rollout_group = :group "
            "AND p.rollout_stage = 'canary' AND p.state <> 'withdrawn'"
        ),
        {"group": proposal.rollout_group},
    ).all()
    return not rows or any(r.state != "verified" for r in rows)


def approval_refusal(
    session: Session, change: Any, proposal: Any, *, now: datetime
) -> Refusal | None:
    if proposal is not None and proposal.state == "withdrawn":
        return Refusal("withdrawn", "the proposal was withdrawn", 409)
    if proposal is not None and proposal.state == "stale":
        return Refusal("stale", proposal.stale_reason or STALE_REVISION, 409)
    stale = staleness(session, change)
    if stale is not None:
        return Refusal("stale", stale, 409)
    autonomy = autonomy_for(session, change.action)
    if autonomy.level < ONE_CLICK:
        return Refusal(
            "recommend_only",
            f"{change.action} is at autonomy level 0: Athena recommends it, a person applies it",
            403,
        )
    frozen = _active(session, FREEZE, change.action, now)
    if frozen:
        return Refusal("frozen", f"a change freeze is in force: {frozen[0].reason}", 423)
    if autonomy.requires_window and not _active(session, MAINTENANCE, change.action, now):
        return Refusal("outside_window", f"{change.action} runs only in a maintenance window", 423)
    if autonomy.max_concurrent is not None:
        if _occupied(session, change.action, change.id) >= autonomy.max_concurrent:
            return Refusal(
                "concurrency",
                f"{change.action} already has {autonomy.max_concurrent} approved or applying "
                "change(s)",
                409,
            )
    if _canaries_pending(session, proposal):
        return Refusal("canary_pending", "the canary changes in this rollout are not verified", 409)
    return None
