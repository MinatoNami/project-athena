from __future__ import annotations

import re
import uuid
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import bindparam, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Session

from athena.config import get_settings
from athena.llm.screen import default_rules, screen
from athena.queue import enqueue
from athena.telemetry import watermark
from athena.telemetry.model import OcsfEvent
from athena.telemetry.normalise import FORMATS, normalise_batch
from athena.telemetry.store import (
    EventKey,
    EventQuery,
    EventStore,
    PreparedEvent,
    ScreenSummary,
    StoredEvent,
    default_store,
    scrub,
)

SCREEN_SOURCE = "telemetry"
SOURCE_ID = re.compile(r"^[a-z0-9][a-z0-9._:-]{0,127}$")
HINT = re.compile(r"^[a-z_]{1,32}$")
NODE_SOURCE_PREFIX = "node."
MAX_INVESTIGATION_WINDOW = timedelta(days=1)
MAX_INVESTIGATION_EVENTS = 200


class TelemetryError(ValueError):
    pass


def node_source_id(node_id: uuid.UUID, fmt: str) -> str:
    return f"{NODE_SOURCE_PREFIX}{node_id}.{fmt}"


def validate_source(source_id: str, fmt: str, hint: str | None) -> None:
    if fmt not in FORMATS:
        raise TelemetryError(f"unknown telemetry format; expected one of {', '.join(FORMATS)}")
    if not SOURCE_ID.match(source_id):
        raise TelemetryError("source id must be lowercase letters, digits, '.', '_', ':' or '-'")
    if hint is not None and not HINT.match(hint):
        raise TelemetryError("hint must be a short lowercase log name")


def stage_batch(
    session: Session,
    *,
    source_id: str,
    fmt: str,
    records: Sequence[Any],
    received_by: str,
    hint: str | None = None,
    node_id: uuid.UUID | None = None,
    asset_id: uuid.UUID | None = None,
) -> uuid.UUID:
    validate_source(source_id, fmt, hint)
    limit = get_settings().telemetry_batch_max_records
    if not records:
        raise TelemetryError("batch holds no records")
    if len(records) > limit:
        raise TelemetryError(f"batch holds more than {limit} records")
    batch_id = uuid.uuid4()
    session.execute(
        text(
            "INSERT INTO telemetry_batch "
            "(id, source_id, format, hint, records, record_count, received_by, node_id, asset_id) "
            "VALUES (:id, :source, :fmt, :hint, :records, :count, :by, :node, :asset)"
        ).bindparams(bindparam("records", type_=JSONB)),
        {
            "id": batch_id,
            "source": source_id,
            "fmt": fmt,
            "hint": hint,
            "records": scrub(list(records)),
            "count": len(records),
            "by": received_by,
            "node": node_id,
            "asset": asset_id,
        },
    )
    enqueue(
        session,
        kind="ingest.telemetry",
        key=str(batch_id),
        payload={"batch_id": str(batch_id)},
        priority=4,
    )
    return batch_id


@dataclass
class IngestResult:
    batch_id: uuid.UUID
    source_id: str
    records: int
    events: int
    accepted: int
    duplicates: int
    rejected: int
    out_of_window: int
    over_budget: int
    flagged: int
    flagged_rules: list[str]
    reasons: dict[str, int]

    def as_dict(self) -> dict[str, Any]:
        return {
            "batch_id": str(self.batch_id),
            "source_id": self.source_id,
            "records": self.records,
            "events": self.events,
            "accepted": self.accepted,
            "duplicates": self.duplicates,
            "rejected": self.rejected,
            "out_of_window": self.out_of_window,
            "over_budget": self.over_budget,
            "flagged": self.flagged,
            "flagged_rules": self.flagged_rules,
            "reasons": self.reasons,
        }


def prepare(event: OcsfEvent) -> PreparedEvent:
    document = scrub(event.to_ocsf())
    screening = screen(document, source=SCREEN_SOURCE)
    return PreparedEvent(
        event=event, ocsf=document, raw=scrub(event.raw), screen=ScreenSummary.of(screening)
    )


def _without_duplicates(
    session: Session, store: EventStore, source_id: str, events: Sequence[OcsfEvent]
) -> list[OcsfEvent]:
    unique: dict[EventKey, OcsfEvent] = {}
    for event in events:
        unique.setdefault((event.fingerprint, event.utc_time), event)
    stored = store.existing(session, source_id=source_id, keys=list(unique))
    return [event for key, event in unique.items() if key not in stored]


def ingest_records(
    session: Session,
    *,
    batch_id: uuid.UUID,
    source_id: str,
    fmt: str,
    records: Sequence[Any],
    hint: str | None = None,
    asset_id: uuid.UUID | None = None,
    node_id: uuid.UUID | None = None,
    store: EventStore | None = None,
    now: datetime | None = None,
) -> IngestResult:
    validate_source(source_id, fmt, hint)
    store = store or default_store()
    moment = (now or datetime.now(UTC)).astimezone(UTC)
    settings = get_settings()
    normalised = normalise_batch(fmt, records, hint)

    earliest = watermark.retention_start(moment)
    latest = moment + timedelta(seconds=settings.telemetry_max_future_skew_seconds)
    in_window = [e for e in normalised.events if earliest <= e.utc_time <= latest]
    out_of_window = len(normalised.events) - len(in_window)

    watermark.register_source(session, source_id, fmt=fmt, asset_id=asset_id, node_id=node_id)
    # admit() locks the source's day row, so a concurrent batch cannot store events between
    # the duplicate check and the write.
    allowed = watermark.admit(session, source_id, day=moment.date(), wanted=len(in_window))
    fresh = _without_duplicates(session, store, source_id, in_window)
    kept, over = fresh[:allowed], fresh[allowed:]

    prepared = [prepare(e) for e in kept]
    written = store.write(
        session, batch_id=batch_id, source_id=source_id, asset_id=asset_id, events=prepared
    )
    duplicates = len(in_window) - len(fresh) + written.duplicates
    watermark.record_ingest(
        session,
        source_id,
        day=moment.date(),
        accepted_times=written.inserted_times,
        over_budget_times=[e.utc_time for e in over],
        rejected=normalised.records_rejected,
        duplicates=duplicates,
        out_of_window=out_of_window,
        ingested_at=moment,
    )
    flagged = [p for p in prepared if p.screen.flagged]
    reasons = normalised.reasons()
    if out_of_window:
        reasons["outside the retention window"] = out_of_window
    return IngestResult(
        batch_id=batch_id,
        source_id=source_id,
        records=len(records),
        events=len(normalised.events),
        accepted=written.inserted,
        duplicates=duplicates,
        rejected=normalised.records_rejected,
        out_of_window=out_of_window,
        over_budget=len(over),
        flagged=len(flagged),
        flagged_rules=sorted({r for p in flagged for r in p.screen.rules}),
        reasons=dict(Counter(reasons)),
    )


def ingest_batch(
    session: Session, batch_id: uuid.UUID, *, store: EventStore | None = None
) -> IngestResult | None:
    row = session.execute(
        text(
            "SELECT id, source_id, format, hint, records, node_id, asset_id, processed_at "
            "FROM telemetry_batch WHERE id = :id FOR UPDATE"
        ),
        {"id": batch_id},
    ).first()
    if row is None or row.processed_at is not None:
        return None
    records = row.records if isinstance(row.records, list) else []
    result = ingest_records(
        session,
        batch_id=row.id,
        source_id=row.source_id,
        fmt=row.format,
        records=records,
        hint=row.hint,
        asset_id=row.asset_id,
        node_id=row.node_id,
        store=store,
    )
    session.execute(
        text(
            "UPDATE telemetry_batch SET processed_at = now(), records = '[]'::jsonb, "
            "result = :result WHERE id = :id"
        ).bindparams(bindparam("result", type_=JSONB)),
        {"id": row.id, "result": result.as_dict()},
    )
    return result


@dataclass(frozen=True)
class ScreenedEvent:
    id: int
    time: datetime
    source_id: str
    asset_id: uuid.UUID | None
    class_uid: int
    activity_id: int
    severity_id: int
    product: str
    hostname: str | None
    data: dict[str, Any]
    screen: ScreenSummary

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "time": self.time.isoformat(),
            "source_id": self.source_id,
            "asset_id": str(self.asset_id) if self.asset_id else None,
            "class_uid": self.class_uid,
            "activity_id": self.activity_id,
            "severity_id": self.severity_id,
            "product": self.product,
            "hostname": self.hostname,
            "data": self.data,
            "screen": self.screen.as_dict(),
        }


def _screened(stored: StoredEvent) -> ScreenedEvent:
    summary = stored.screen
    if summary.ruleset_sha256 != default_rules().sha256:
        summary = ScreenSummary.of(screen(stored.ocsf, source=SCREEN_SOURCE))
    return ScreenedEvent(
        id=stored.id,
        time=stored.event_time,
        source_id=stored.source_id,
        asset_id=stored.asset_id,
        class_uid=stored.class_uid,
        activity_id=stored.activity_id,
        severity_id=stored.severity_id,
        product=stored.product,
        hostname=stored.hostname,
        data=stored.ocsf,
        screen=summary,
    )


def investigation_events(
    session: Session,
    *,
    since: datetime,
    until: datetime,
    asset_id: uuid.UUID | None = None,
    hostname: str | None = None,
    source_id: str | None = None,
    class_uids: Sequence[int] = (),
    limit: int = 100,
    after: tuple[datetime, int] | None = None,
    store: EventStore | None = None,
) -> list[ScreenedEvent]:
    if asset_id is None and hostname is None and source_id is None:
        raise TelemetryError("name an asset, a hostname or a source: this is not a log search")
    if until <= since:
        raise TelemetryError("until must be after since")
    if until - since > MAX_INVESTIGATION_WINDOW:
        raise TelemetryError("the window is limited to one day for investigation reads")
    query = EventQuery(
        since=since,
        until=until,
        asset_id=asset_id,
        hostname=hostname,
        source_id=source_id,
        class_uids=tuple(class_uids),
        after=after,
        limit=max(1, min(limit, MAX_INVESTIGATION_EVENTS)),
    )
    return [_screened(e) for e in (store or default_store()).query(session, query)]


MAX_REFERENCED_EVENTS = 100


@dataclass(frozen=True)
class EventRef:
    id: int
    time: datetime

    def as_dict(self) -> dict[str, Any]:
        return {"id": self.id, "time": self.time.isoformat()}

    @classmethod
    def parse(cls, raw: Any) -> EventRef | None:
        if not isinstance(raw, dict):
            return None
        ident, when = raw.get("id"), raw.get("time")
        if isinstance(ident, bool) or not isinstance(ident, int) or ident < 1:
            return None
        if not isinstance(when, str):
            return None
        try:
            parsed = datetime.fromisoformat(when)
        except ValueError:
            return None
        if parsed.tzinfo is None:
            return None
        return cls(id=ident, time=parsed.astimezone(UTC))


def referenced_events(
    session: Session, refs: Sequence[EventRef], *, store: EventStore | None = None
) -> tuple[list[ScreenedEvent], list[EventRef]]:
    wanted = list(dict.fromkeys(refs))[:MAX_REFERENCED_EVENTS]
    found: dict[EventRef, ScreenedEvent] = {}
    for ref in wanted:
        page = (store or default_store()).query(
            session,
            EventQuery(
                since=ref.time,
                until=ref.time + timedelta(microseconds=1),
                ids=(ref.id,),
                limit=1,
            ),
        )
        if page:
            found[ref] = _screened(page[0])
    events = sorted(found.values(), key=lambda e: (e.time, e.id))
    return events, [r for r in wanted if r not in found]


def events_for_batch(
    session: Session, batch_id: uuid.UUID, *, store: EventStore | None = None
) -> list[StoredEvent]:
    row = session.execute(
        text(
            "SELECT min(event_time) AS first, max(event_time) AS last "
            "FROM telemetry_event WHERE batch_id = :id"
        ),
        {"id": batch_id},
    ).one()
    if row.first is None:
        return []
    found: list[StoredEvent] = []
    after: tuple[datetime, int] | None = None
    while True:
        page = (store or default_store()).query(
            session,
            EventQuery(
                since=row.first,
                until=row.last + timedelta(microseconds=1),
                batch_id=batch_id,
                after=after,
                limit=1000,
            ),
        )
        found.extend(page)
        if len(page) < 1000:
            return found
        after = (page[-1].event_time, page[-1].id)


def sweep_retention(
    session: Session, *, now: datetime | None = None, store: EventStore | None = None
) -> dict[str, Any]:
    moment = (now or datetime.now(UTC)).astimezone(UTC)
    store = store or default_store()
    kept_from = watermark.retention_start(moment)
    dropped = store.drop_before(session, kept_from.date())
    ahead = store.ensure_partitions(session, [moment.date(), (moment + timedelta(days=1)).date()])
    swept = watermark.sweep(session, before=kept_from)
    batches = session.execute(
        text(
            "DELETE FROM telemetry_batch WHERE received_at < :before "
            "AND (processed_at IS NOT NULL OR received_at < :abandoned)"
        ),
        {"before": moment - timedelta(days=1), "abandoned": kept_from},
    ).rowcount
    return {
        "retention_days": get_settings().telemetry_retention_days,
        "kept_from": kept_from.isoformat(),
        "dropped_partitions": dropped,
        "ensured_partitions": ahead,
        "batches_removed": batches or 0,
        **swept,
    }
