from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from athena.api.deps import (
    Principal,
    administer_with_step_up,
    can_administer,
    can_operate,
    db,
)
from athena.audit import record
from athena.crypto.envelope import MasterKeyUnavailable
from athena.db.models import Finding, NotificationChannel, NotificationDelivery
from athena.notify.channels import TICKET_KINDS, InvalidChannel
from athena.notify.outbound import create_channel, queue_test, queue_ticket

router = APIRouter(prefix="/notify/channels", tags=["notifications"])


class ChannelRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=80, pattern=r"^[A-Za-z0-9][A-Za-z0-9 ._-]*$")
    kind: Literal["slack", "telegram", "email", "webhook", "ticket_webhook", "jira", "servicenow"]
    min_urgency: Literal["urgent", "routine"] = "urgent"
    config: dict[str, Any] = Field(default_factory=dict)


def _view(channel: NotificationChannel) -> dict[str, Any]:
    return {
        "id": str(channel.id),
        "name": channel.name,
        "kind": channel.kind,
        "host": channel.host,
        "settings": dict(channel.settings or {}),
        "min_urgency": channel.min_urgency,
        "enabled": channel.disabled_at is None,
        "secret_stored": True,
        "created_by": channel.created_by,
        "created_at": channel.created_at,
        "disabled_by": channel.disabled_by,
        "disabled_at": channel.disabled_at,
    }


class TicketRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    finding_id: uuid.UUID


def _delivery_view(delivery: NotificationDelivery) -> dict[str, Any]:
    return {
        "id": str(delivery.id),
        "notification_id": str(delivery.notification_id) if delivery.notification_id else None,
        "finding_id": str(delivery.finding_id) if delivery.finding_id else None,
        "purpose": delivery.purpose,
        "state": delivery.state,
        "attempts": delivery.attempts,
        "max_attempts": delivery.max_attempts,
        "last_status": delivery.last_status,
        "last_error": delivery.last_error,
        "payload_sha256": delivery.payload_sha256,
        "ticket_key": delivery.ticket_key,
        "ticket_url": delivery.ticket_url,
        "digest_id": str(delivery.digest_id) if delivery.digest_id else None,
        "created_at": delivery.created_at,
        "attempted_at": delivery.attempted_at,
        "finished_at": delivery.finished_at,
    }


def _channel(session: Session, channel_id: uuid.UUID, *, lock: bool = False) -> NotificationChannel:
    channel = session.get(NotificationChannel, channel_id, with_for_update=lock)
    if channel is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such channel")
    return channel


@router.get("")
def list_channels(
    _: Principal = Depends(can_administer),
    session: Session = Depends(db),
) -> list[dict[str, Any]]:
    rows = session.execute(
        select(NotificationChannel).order_by(NotificationChannel.created_at)
    ).scalars()
    return [_view(c) for c in rows]


@router.get("/ticketing")
def list_ticket_connectors(
    _: Principal = Depends(can_operate),
    session: Session = Depends(db),
) -> list[dict[str, Any]]:
    rows = session.execute(
        select(NotificationChannel)
        .where(
            NotificationChannel.kind.in_(TICKET_KINDS),
            NotificationChannel.disabled_at.is_(None),
        )
        .order_by(NotificationChannel.name)
    ).scalars()
    return [{"id": str(c.id), "name": c.name, "kind": c.kind, "host": c.host} for c in rows]


@router.post("", status_code=status.HTTP_201_CREATED)
def add_channel(
    body: ChannelRequest,
    principal: Principal = Depends(administer_with_step_up),
    session: Session = Depends(db),
) -> dict[str, Any]:
    taken = session.execute(
        select(NotificationChannel.id).where(NotificationChannel.name == body.name)
    ).first()
    if taken is not None:
        raise HTTPException(status.HTTP_409_CONFLICT, "A channel with this name exists")
    try:
        channel = create_channel(
            session,
            name=body.name,
            kind=body.kind,
            min_urgency=body.min_urgency,
            raw=body.config,
            actor=principal.actor,
        )
    except InvalidChannel as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from None
    except MasterKeyUnavailable:
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE, "No master key to seal the channel secret"
        ) from None
    record(
        session,
        actor=principal.actor,
        action="NOTIFY_CHANNEL_CREATED",
        subject=f"notification_channel:{channel.id}",
        detail={
            "name": channel.name,
            "kind": channel.kind,
            "host": channel.host,
            "min_urgency": channel.min_urgency,
        },
    )
    return _view(channel)


@router.post("/{channel_id}/disable")
def disable_channel(
    channel_id: uuid.UUID,
    principal: Principal = Depends(administer_with_step_up),
    session: Session = Depends(db),
) -> dict[str, Any]:
    channel = _channel(session, channel_id, lock=True)
    if channel.disabled_at is None:
        channel.disabled_at = datetime.now(UTC)
        channel.disabled_by = principal.actor
        record(
            session,
            actor=principal.actor,
            action="NOTIFY_CHANNEL_DISABLED",
            subject=f"notification_channel:{channel.id}",
            detail={"name": channel.name, "kind": channel.kind},
        )
    return _view(channel)


@router.post("/{channel_id}/test", status_code=status.HTTP_202_ACCEPTED)
def test_channel(
    channel_id: uuid.UUID,
    principal: Principal = Depends(administer_with_step_up),
    session: Session = Depends(db),
) -> dict[str, Any]:
    channel = _channel(session, channel_id)
    if channel.disabled_at is not None:
        raise HTTPException(status.HTTP_409_CONFLICT, "The channel is disabled")
    delivery = queue_test(session, channel)
    record(
        session,
        actor=principal.actor,
        action="NOTIFY_CHANNEL_TEST_QUEUED",
        subject=f"notification_channel:{channel.id}",
        detail={"delivery": str(delivery.id)},
    )
    return _delivery_view(delivery)


@router.get("/{channel_id}/deliveries")
def list_deliveries(
    channel_id: uuid.UUID,
    limit: int = Query(default=50, ge=1, le=200),
    _: Principal = Depends(can_administer),
    session: Session = Depends(db),
) -> list[dict[str, Any]]:
    _channel(session, channel_id)
    rows = session.execute(
        select(NotificationDelivery)
        .where(NotificationDelivery.channel_id == channel_id)
        .order_by(NotificationDelivery.created_at.desc())
        .limit(limit)
    ).scalars()
    return [_delivery_view(d) for d in rows]


@router.post("/{channel_id}/tickets", status_code=status.HTTP_202_ACCEPTED)
def request_ticket(
    channel_id: uuid.UUID,
    body: TicketRequest,
    principal: Principal = Depends(can_operate),
    session: Session = Depends(db),
) -> dict[str, Any]:
    channel = _channel(session, channel_id)
    if channel.kind not in TICKET_KINDS:
        raise HTTPException(status.HTTP_409_CONFLICT, "The channel is not a ticket connector")
    if channel.disabled_at is not None:
        raise HTTPException(status.HTTP_409_CONFLICT, "The channel is disabled")
    finding = session.get(Finding, body.finding_id)
    if finding is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such finding")
    delivery, created = queue_ticket(session, channel, finding)
    if created:
        record(
            session,
            actor=principal.actor,
            action="TICKET_REQUESTED",
            subject=f"finding:{finding.id}",
            detail={"channel": str(channel.id), "delivery": str(delivery.id)},
        )
    return {**_delivery_view(delivery), "already_requested": not created}
