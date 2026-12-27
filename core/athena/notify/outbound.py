from __future__ import annotations

import json
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

import structlog
from sqlalchemy import func, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from athena.config import get_settings
from athena.crypto.envelope import seal, unseal
from athena.db.base import session_scope
from athena.db.models import Finding, Notification, NotificationChannel, NotificationDelivery
from athena.notify import channels
from athena.notify.message import (
    MessageFacts,
    facts_for_digest,
    facts_for_finding,
    facts_for_notification,
    facts_for_test,
)
from athena.notify.transport import DeliveryError, EgressRefused, Transport, get_transport
from athena.queue import enqueue

log = structlog.get_logger(__name__)

DELIVER_JOB = "notify.deliver"
MAX_ERROR_LENGTH = 200


class DeliveryFailed(RuntimeError):
    pass


def _aad(channel_id: uuid.UUID) -> str:
    return f"notification_channel:{channel_id}"


def create_channel(
    session: Session,
    *,
    name: str,
    kind: str,
    min_urgency: str,
    raw: dict[str, Any],
    actor: str,
) -> NotificationChannel:
    config = channels.validate(kind, raw)
    channel_id = uuid.uuid4()
    sealed = seal(json.dumps(config.secret, sort_keys=True), aad=_aad(channel_id))
    channel = NotificationChannel(
        id=channel_id,
        name=name,
        kind=kind,
        host=config.host,
        settings=config.settings,
        min_urgency=min_urgency,
        created_by=actor,
        **sealed,
    )
    session.add(channel)
    session.flush()
    return channel


def _open_secret(channel: NotificationChannel) -> dict[str, str]:
    return json.loads(
        unseal(
            wrapped_dek=channel.wrapped_dek,
            dek_nonce=channel.dek_nonce,
            ciphertext=channel.ciphertext,
            nonce=channel.nonce,
            aad=_aad(channel.id),
        )
    )


def _enqueue_delivery(session: Session, delivery: NotificationDelivery) -> None:
    enqueue(
        session,
        kind=DELIVER_JOB,
        key=str(delivery.id),
        payload={"delivery_id": str(delivery.id)},
        priority=3,
        max_attempts=delivery.max_attempts,
    )


def _qualifies(channel: NotificationChannel, urgency: str) -> bool:
    return channel.min_urgency == "routine" or urgency == "urgent"


def fan_out(session: Session, notification: Notification) -> int:
    enabled = session.execute(
        select(NotificationChannel).where(
            NotificationChannel.disabled_at.is_(None),
            NotificationChannel.kind.in_(channels.NOTIFY_KINDS),
        )
    ).scalars()
    attempts = get_settings().notify_delivery_attempts
    queued = 0
    for channel in enabled:
        if not _qualifies(channel, notification.urgency):
            continue
        delivery_id = session.execute(
            insert(NotificationDelivery)
            .values(
                id=uuid.uuid4(),
                channel_id=channel.id,
                notification_id=notification.id,
                purpose="notification",
                max_attempts=attempts,
            )
            .on_conflict_do_nothing(
                index_elements=["channel_id", "notification_id"],
                index_where=NotificationDelivery.notification_id.is_not(None),
            )
            .returning(NotificationDelivery.id)
        ).scalar_one_or_none()
        if delivery_id is None:
            continue
        _enqueue_delivery(session, session.get(NotificationDelivery, delivery_id))
        queued += 1
    return queued


def fan_out_digest(session: Session, digest_id: uuid.UUID) -> int:
    enabled = session.execute(
        select(NotificationChannel).where(
            NotificationChannel.disabled_at.is_(None),
            NotificationChannel.kind.in_(channels.NOTIFY_KINDS),
            NotificationChannel.min_urgency == "routine",
        )
    ).scalars()
    attempts = get_settings().notify_delivery_attempts
    queued = 0
    for channel in enabled:
        delivery_id = session.execute(
            insert(NotificationDelivery)
            .values(
                id=uuid.uuid4(),
                channel_id=channel.id,
                digest_id=digest_id,
                purpose="digest",
                max_attempts=attempts,
            )
            .on_conflict_do_nothing(
                index_elements=["channel_id", "digest_id"],
                index_where=NotificationDelivery.digest_id.is_not(None),
            )
            .returning(NotificationDelivery.id)
        ).scalar_one_or_none()
        if delivery_id is None:
            continue
        _enqueue_delivery(session, session.get(NotificationDelivery, delivery_id))
        queued += 1
    return queued


def last_digest_at(session: Session) -> datetime | None:
    return session.execute(
        select(func.max(NotificationDelivery.created_at)).where(
            NotificationDelivery.purpose == "digest"
        )
    ).scalar_one()


def flush_digest(session: Session) -> tuple[int, int]:
    digest_id = uuid.uuid4()
    included = session.execute(
        update(Notification)
        .where(Notification.state == "digested", Notification.digest_id.is_(None))
        .values(digest_id=digest_id)
        .returning(Notification.id)
    ).scalars().all()
    if not included:
        return 0, 0
    return len(included), fan_out_digest(session, digest_id)


def queue_test(session: Session, channel: NotificationChannel) -> NotificationDelivery:
    delivery = NotificationDelivery(
        id=uuid.uuid4(),
        channel_id=channel.id,
        purpose="test",
        max_attempts=1,
    )
    session.add(delivery)
    session.flush()
    _enqueue_delivery(session, delivery)
    return delivery


def queue_ticket(
    session: Session, channel: NotificationChannel, finding: Finding
) -> tuple[NotificationDelivery, bool]:
    delivery_id = session.execute(
        insert(NotificationDelivery)
        .values(
            id=uuid.uuid4(),
            channel_id=channel.id,
            finding_id=finding.id,
            purpose="ticket",
            max_attempts=get_settings().notify_delivery_attempts,
        )
        .on_conflict_do_nothing(
            index_elements=["channel_id", "finding_id"],
            index_where=NotificationDelivery.purpose == "ticket",
        )
        .returning(NotificationDelivery.id)
    ).scalar_one_or_none()
    if delivery_id is None:
        existing = session.execute(
            select(NotificationDelivery).where(
                NotificationDelivery.channel_id == channel.id,
                NotificationDelivery.finding_id == finding.id,
                NotificationDelivery.purpose == "ticket",
            )
        ).scalar_one()
        return existing, False
    delivery = session.get(NotificationDelivery, delivery_id)
    _enqueue_delivery(session, delivery)
    return delivery, True


@dataclass(frozen=True)
class _Attempt:
    kind: str
    host: str
    settings: dict[str, Any]
    secret: dict[str, str]
    facts: MessageFacts
    number: int
    final: bool
    pending: tuple[str, ...] | None = None
    refused: tuple[str, ...] = ()


def _finish(delivery: NotificationDelivery, state: str, error: str | None = None) -> None:
    delivery.state = state
    delivery.finished_at = datetime.now(UTC)
    if error is not None:
        delivery.last_error = error


def _prepare(session: Session, delivery_id: uuid.UUID) -> _Attempt | dict[str, Any]:
    delivery = session.get(NotificationDelivery, delivery_id, with_for_update=True)
    if delivery is None:
        return {"skipped": "unknown delivery"}
    if delivery.state != "pending":
        return {"skipped": f"delivery is {delivery.state}"}
    channel = session.get(NotificationChannel, delivery.channel_id)
    if channel is None or channel.disabled_at is not None:
        _finish(delivery, "cancelled", "channel disabled")
        return {"cancelled": "channel disabled"}

    if delivery.purpose == "test":
        facts = facts_for_test(delivery.id)
    elif delivery.purpose == "digest":
        if delivery.digest_id is None:
            _finish(delivery, "cancelled", "digest no longer exists")
            return {"cancelled": "digest no longer exists"}
        count = session.execute(
            select(func.count())
            .select_from(Notification)
            .where(Notification.digest_id == delivery.digest_id)
        ).scalar_one()
        facts = facts_for_digest(delivery.digest_id, count)
    elif delivery.purpose == "ticket":
        finding = session.get(Finding, delivery.finding_id) if delivery.finding_id else None
        if finding is None:
            _finish(delivery, "cancelled", "finding no longer exists")
            return {"cancelled": "finding no longer exists"}
        facts = facts_for_finding(finding)
    else:
        notification = (
            session.get(Notification, delivery.notification_id)
            if delivery.notification_id
            else None
        )
        if notification is None:
            _finish(delivery, "cancelled", "notification no longer exists")
            return {"cancelled": "notification no longer exists"}
        facts = facts_for_notification(notification)

    delivery.attempts += 1
    delivery.attempted_at = datetime.now(UTC)
    return _Attempt(
        kind=channel.kind,
        host=channel.host,
        settings=dict(channel.settings or {}),
        secret=_open_secret(channel),
        facts=facts,
        number=delivery.attempts,
        final=delivery.attempts >= delivery.max_attempts,
        pending=(
            tuple(delivery.undelivered_recipients)
            if delivery.undelivered_recipients is not None
            else None
        ),
        refused=tuple(delivery.refused_recipients or ()),
    )


def _mail_note(result: Any) -> str | None:
    if not (result.deferred or result.refused):
        return None
    return (
        f"smtp accepted {len(result.accepted)} recipient(s), "
        f"deferred {len(result.deferred)}, refused {len(result.refused)}"
    )


def deliver(delivery_id: str, *, transport: Transport | None = None) -> dict[str, Any]:
    delivery_uuid = uuid.UUID(str(delivery_id))
    with session_scope() as session:
        prepared = _prepare(session, delivery_uuid)
    if not isinstance(prepared, _Attempt):
        return prepared

    status: int | None = None
    digest: str | None = None
    ticket: channels.TicketRef | None = None
    error: str | None = None
    refused = False
    note: str | None = None
    pending = prepared.pending
    refused_all = prepared.refused
    try:
        result = channels.send(
            kind=prepared.kind,
            host=prepared.host,
            settings=prepared.settings,
            secret=prepared.secret,
            facts=prepared.facts,
            transport=transport or get_transport(),
            only_recipients=prepared.pending,
        )
        status, digest, ticket = result.status, result.payload_sha256, result.ticket
        note = _mail_note(result)
        if prepared.kind == "email":
            pending = result.deferred or None
            refused_all = tuple(dict.fromkeys((*prepared.refused, *result.refused)))
        if not result.ok:
            error = note or f"http status {status}"
            refused = not result.deferred and bool(result.refused)
    except EgressRefused as exc:
        refused = True
        error = f"egress refused: {exc}"[:MAX_ERROR_LENGTH]
    except DeliveryError as exc:
        error = str(exc)[:MAX_ERROR_LENGTH]
    except Exception as exc:  # noqa: BLE001
        error = f"delivery failed ({type(exc).__name__})"

    with session_scope() as session:
        delivery = session.get(NotificationDelivery, delivery_uuid, with_for_update=True)
        delivery.last_status = status
        delivery.payload_sha256 = digest
        if ticket is not None:
            delivery.ticket_key = ticket.key
            delivery.ticket_url = ticket.url
        delivery.undelivered_recipients = list(pending) if pending else None
        delivery.refused_recipients = list(refused_all) if refused_all else None
        if error is None and refused_all:
            state = "partial"
            _finish(
                delivery,
                "partial",
                f"permanently refused: {len(refused_all)} recipient(s)",
            )
        elif error is None:
            state = "delivered"
            delivery.last_error = note
            _finish(delivery, "delivered")
        elif refused or prepared.final:
            state = "failed"
            _finish(delivery, "failed", error)
        else:
            state = delivery.state
            delivery.last_error = error

    outcome = {
        "delivery_id": str(delivery_uuid),
        "attempt": prepared.number,
        "state": state,
        "delivered": state == "delivered",
    }
    if ticket is not None:
        outcome["ticket_key"] = ticket.key
    if error is None:
        event = "notify.delivered" if state == "delivered" else "notify.partial"
        log.info(event, **outcome)
        return outcome
    log.warning("notify.delivery_failed", error=error, **outcome)
    if refused:
        return {**outcome, "refused": True}
    raise DeliveryFailed(f"delivery {delivery_uuid} attempt {prepared.number}: {error}")
