from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy.orm import Session

from athena.notify.message import APPROVAL_KIND
from athena.notify.outbound import fan_out
from athena.notify.service import URGENT, emit


@dataclass(frozen=True)
class ApproverReach:
    notification_id: uuid.UUID
    change_record_id: str
    channels_queued: int

    @property
    def reachable(self) -> bool:
        return self.channels_queued > 0


def notify_approvers(session: Session, *, change_record_id: uuid.UUID | str) -> ApproverReach:
    change = str(uuid.UUID(str(change_record_id)))
    notification = emit(
        session,
        kind=APPROVAL_KIND,
        group_key=f"{APPROVAL_KIND}:{change}",
        title="A change is waiting for an approver",
        body=f"Change record {change} needs a decision from an approver.",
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
