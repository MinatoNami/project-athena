from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy.orm import Session

from athena.approvals.controls import ONE_CLICK, autonomy_for
from athena.approvals.proposals import get_proposal, mark_notified, proposal_dict
from athena.audit import record
from athena.notify.approvals import notify_approvers


def announce_proposal(
    session: Session,
    *,
    actor: str,
    proposal_id: uuid.UUID,
    origin: dict[str, Any] | None = None,
) -> dict[str, Any]:
    row = get_proposal(session, proposal_id)
    autonomy = autonomy_for(session, row.action)
    detail: dict[str, Any] = {
        "proposal_id": str(proposal_id),
        "source": row.source,
        "patch_workspace_id": str(row.patch_workspace_id) if row.patch_workspace_id else None,
        "action": row.action,
        "target": row.target,
        "dry_run_digest": row.dry_run_digest.strip(),
        "autonomy_level": autonomy.level,
        "rollout_stage": row.rollout_stage,
    }
    if origin:
        detail["origin"] = origin
    record(
        session,
        actor=actor,
        action="APPROVAL_PROPOSED",
        subject=f"change_record:{row.change_record_id}",
        detail=detail,
    )
    if autonomy.level >= ONE_CLICK:
        reach = notify_approvers(session, change_record_id=row.change_record_id)
        mark_notified(session, proposal_id)
        record(
            session,
            actor=actor,
            action="APPROVERS_NOTIFIED",
            subject=f"change_record:{row.change_record_id}",
            detail={"proposal_id": str(proposal_id), "channels_queued": reach.channels_queued},
        )
    out = proposal_dict(session, get_proposal(session, proposal_id), detail=True)
    out["autonomy"] = autonomy.as_dict()
    return out
