from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy.orm import Session

from athena.notify.message import (
    APPROVAL_KIND,
    KIND_HEADLINES,
    NEEDS_HUMAN_KIND,
    STUCK_KIND,
    VERIFY_FAILED_KIND,
)
from athena.notify.outbound import fan_out
from athena.notify.service import URGENT, emit

CHANGE_BODIES = {
    APPROVAL_KIND: "Change record {change} needs a decision from an approver.",
    NEEDS_HUMAN_KIND: (
        "Change record {change} ended in needs_human: an approver or admin must reconcile it."
    ),
    VERIFY_FAILED_KIND: (
        "Change record {change} was applied, but the rescan did not confirm the fix; "
        "its finding is open again."
    ),
    STUCK_KIND: (
        "Change record {change} is applying but no executor holds it; "
        "restart the executor so it recovers the change."
    ),
}


@dataclass(frozen=True)
class ApproverReach:
    notification_id: uuid.UUID
    change_record_id: str
    channels_queued: int

    @property
    def reachable(self) -> bool:
        return self.channels_queued > 0


def notify_change(
    session: Session, *, change_record_id: uuid.UUID | str, kind: str
) -> ApproverReach:
    if kind not in CHANGE_BODIES:
        raise ValueError(f"{kind} is not a change notification")
    change = str(uuid.UUID(str(change_record_id)))
    notification = emit(
        session,
        kind=kind,
        group_key=f"{kind}:{change}",
        title=KIND_HEADLINES[kind],
        body=CHANGE_BODIES[kind].format(change=change),
        subject=f"change_record:{change}",
        urgency=URGENT,
    )
    queued = 0
    if notification.state == "pending":
        notification.state = "sent"
        notification.sent_at = datetime.now(UTC)
        notification.channel = "inapp"
        session.flush()
        queued = fan_out(session, notification)
    return ApproverReach(
        notification_id=notification.id, change_record_id=change, channels_queued=queued
    )


def notify_approvers(session: Session, *, change_record_id: uuid.UUID | str) -> ApproverReach:
    return notify_change(session, change_record_id=change_record_id, kind=APPROVAL_KIND)
