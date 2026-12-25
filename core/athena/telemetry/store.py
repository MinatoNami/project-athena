from __future__ import annotations

import math
import uuid
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import date, datetime
from typing import Any, Protocol

from sqlalchemy import (
    BigInteger,
    Boolean,
    Column,
    DateTime,
    Integer,
    MetaData,
    String,
    Table,
    Text,
    and_,
    select,
    text,
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB, UUID, insert
from sqlalchemy.orm import Session

from athena.llm.screen import Screening
from athena.telemetry.model import OcsfEvent

MAX_QUERY_LIMIT = 1000
INSERT_CHUNK = 500
PARTITION_PREFIX = "telemetry_event_"
REPLACEMENT = "\ufffd"

# Identifies an event within its source: (fingerprint, event time).
type EventKey = tuple[str, datetime]

_metadata = MetaData()
telemetry_event = Table(
    "telemetry_event",
    _metadata,
    Column(
        "id", BigInteger, primary_key=True, server_default=text("nextval('telemetry_event_id_seq')")
    ),
    Column("event_time", DateTime(timezone=True), primary_key=True),
    Column("received_at", DateTime(timezone=True)),
    Column("batch_id", UUID(as_uuid=True), nullable=False),
    Column("source_id", String(160), nullable=False),
    Column("asset_id", UUID(as_uuid=True)),
    Column("class_uid", Integer, nullable=False),
    Column("category_uid", Integer, nullable=False),
    Column("activity_id", Integer, nullable=False),
    Column("type_uid", BigInteger, nullable=False),
    Column("severity_id", Integer, nullable=False),
    Column("product", String(64), nullable=False),
    Column("log_name", String(64), nullable=False),
    Column("hostname", Text),
    Column("fingerprint", String(64), nullable=False),
    Column("ocsf", JSONB, nullable=False),
    Column("raw", JSONB, nullable=False),
    Column("screen_flagged", Boolean, nullable=False),
    Column("screen_complete", Boolean, nullable=False),
    Column("screen_rules", ARRAY(Text), nullable=False),
    Column("screen", JSONB, nullable=False),
)


def scrub(value: Any) -> Any:
    if isinstance(value, str):
        return value.replace("\x00", REPLACEMENT)
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, dict):
        return {scrub(str(k)): scrub(v) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [scrub(v) for v in value]
    return value


@dataclass(frozen=True)
class ScreenSummary:
    flagged: bool
    complete: bool
    rules: tuple[str, ...]
    ruleset: str
    ruleset_version: str
    ruleset_sha256: str
    matches: tuple[dict[str, Any], ...] = ()

    @classmethod
    def of(cls, screening: Screening) -> ScreenSummary:
        return cls(
            flagged=screening.flagged,
            complete=screening.complete,
            rules=tuple(screening.rule_ids()),
            ruleset=screening.ruleset,
            ruleset_version=screening.ruleset_version,
            ruleset_sha256=screening.ruleset_sha256,
            matches=tuple(scrub(m.as_dict()) for m in screening.matches),
        )

    @classmethod
    def from_row(cls, flagged: bool, complete: bool, data: dict[str, Any]) -> ScreenSummary:
        return cls(
            flagged=flagged,
            complete=complete,
            rules=tuple(data.get("rules") or ()),
            ruleset=str(data.get("ruleset") or ""),
            ruleset_version=str(data.get("ruleset_version") or ""),
            ruleset_sha256=str(data.get("ruleset_sha256") or ""),
            matches=tuple(data.get("matches") or ()),
        )

    def as_dict(self) -> dict[str, Any]:
        return {
            "flagged": self.flagged,
            "complete": self.complete,
            "rules": list(self.rules),
            "ruleset": self.ruleset,
            "ruleset_version": self.ruleset_version,
            "ruleset_sha256": self.ruleset_sha256,
            "matches": list(self.matches),
        }


@dataclass(frozen=True)
class PreparedEvent:
    event: OcsfEvent
    ocsf: dict[str, Any]
    raw: dict[str, Any]
    screen: ScreenSummary


@dataclass
class WriteResult:
    inserted: int = 0
    duplicates: int = 0
    inserted_times: list[datetime] = field(default_factory=list)
    partitions: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class EventQuery:
    since: datetime
    until: datetime
    source_id: str | None = None
    asset_id: uuid.UUID | None = None
    hostname: str | None = None
    batch_id: uuid.UUID | None = None
    class_uids: tuple[int, ...] = ()
    after: tuple[datetime, int] | None = None
    limit: int = 100
    ids: tuple[int, ...] = ()


@dataclass(frozen=True)
class StoredEvent:
    id: int
    event_time: datetime
    received_at: datetime
    batch_id: uuid.UUID
    source_id: str
    asset_id: uuid.UUID | None
    class_uid: int
    activity_id: int
    severity_id: int
    product: str
    log_name: str
    hostname: str | None
    ocsf: dict[str, Any]
    screen: ScreenSummary


class EventStore(Protocol):
    def ensure_partitions(self, session: Session, days: Iterable[date]) -> list[str]: ...

    def existing(
        self, session: Session, *, source_id: str, keys: Sequence[EventKey]
    ) -> set[EventKey]: ...

    def write(
        self,
        session: Session,
        *,
        batch_id: uuid.UUID,
        source_id: str,
        asset_id: uuid.UUID | None,
        events: Sequence[PreparedEvent],
    ) -> WriteResult: ...

    def query(self, session: Session, query: EventQuery) -> list[StoredEvent]: ...

    def drop_before(self, session: Session, cutoff: date) -> list[str]: ...

    def partitions(self, session: Session) -> list[date]: ...


class PostgresEventStore:
    def ensure_partitions(self, session: Session, days: Iterable[date]) -> list[str]:
        made = []
        for day in sorted(set(days)):
            made.append(
                session.execute(
                    text("SELECT telemetry_ensure_partition(:day)"), {"day": day}
                ).scalar_one()
            )
        return made

    def existing(
        self, session: Session, *, source_id: str, keys: Sequence[EventKey]
    ) -> set[EventKey]:
        t = telemetry_event
        found: set[EventKey] = set()
        for start in range(0, len(keys), INSERT_CHUNK):
            chunk = keys[start : start + INSERT_CHUNK]
            times = [when for _, when in chunk]
            rows = session.execute(
                select(t.c.fingerprint, t.c.event_time).where(
                    t.c.source_id == source_id,
                    t.c.fingerprint.in_([fingerprint for fingerprint, _ in chunk]),
                    t.c.event_time.between(min(times), max(times)),
                )
            )
            found.update((row.fingerprint, row.event_time) for row in rows)
        return found

    def write(
        self,
        session: Session,
        *,
        batch_id: uuid.UUID,
        source_id: str,
        asset_id: uuid.UUID | None,
        events: Sequence[PreparedEvent],
    ) -> WriteResult:
        result = WriteResult()
        if not events:
            return result
        result.partitions = self.ensure_partitions(
            session, (p.event.utc_time.date() for p in events)
        )
        rows = [
            self._row(p, batch_id=batch_id, source_id=source_id, asset_id=asset_id) for p in events
        ]
        for start in range(0, len(rows), INSERT_CHUNK):
            chunk = rows[start : start + INSERT_CHUNK]
            statement = (
                insert(telemetry_event)
                .values(chunk)
                .on_conflict_do_nothing(index_elements=["source_id", "fingerprint", "event_time"])
                .returning(telemetry_event.c.event_time)
            )
            inserted = list(session.execute(statement).scalars())
            result.inserted += len(inserted)
            result.inserted_times.extend(inserted)
        result.duplicates = len(rows) - result.inserted
        return result

    @staticmethod
    def _row(
        prepared: PreparedEvent,
        *,
        batch_id: uuid.UUID,
        source_id: str,
        asset_id: uuid.UUID | None,
    ) -> dict[str, Any]:
        event = prepared.event
        hostname = event.hostname
        return {
            "event_time": event.utc_time,
            "batch_id": batch_id,
            "source_id": source_id,
            "asset_id": asset_id,
            "class_uid": event.class_uid,
            "category_uid": event.category_uid,
            "activity_id": event.activity_id,
            "type_uid": event.type_uid,
            "severity_id": event.severity_id,
            "product": event.product[:64],
            "log_name": event.log_name[:64],
            "hostname": scrub(hostname) if hostname else None,
            "fingerprint": event.fingerprint,
            "ocsf": prepared.ocsf,
            "raw": prepared.raw,
            "screen_flagged": prepared.screen.flagged,
            "screen_complete": prepared.screen.complete,
            "screen_rules": list(prepared.screen.rules),
            "screen": prepared.screen.as_dict(),
        }

    def query(self, session: Session, query: EventQuery) -> list[StoredEvent]:
        t = telemetry_event
        conditions = [t.c.event_time >= query.since, t.c.event_time < query.until]
        if query.source_id is not None:
            conditions.append(t.c.source_id == query.source_id)
        if query.asset_id is not None:
            conditions.append(t.c.asset_id == query.asset_id)
        if query.hostname is not None:
            conditions.append(t.c.hostname == query.hostname)
        if query.batch_id is not None:
            conditions.append(t.c.batch_id == query.batch_id)
        if query.class_uids:
            conditions.append(t.c.class_uid.in_(query.class_uids))
        if query.ids:
            conditions.append(t.c.id.in_(query.ids))
        if query.after is not None:
            after_time, after_id = query.after
            conditions.append(
                (t.c.event_time > after_time)
                | and_(t.c.event_time == after_time, t.c.id > after_id)
            )
        limit = max(1, min(query.limit, MAX_QUERY_LIMIT))
        statement = (
            select(
                t.c.id,
                t.c.event_time,
                t.c.received_at,
                t.c.batch_id,
                t.c.source_id,
                t.c.asset_id,
                t.c.class_uid,
                t.c.activity_id,
                t.c.severity_id,
                t.c.product,
                t.c.log_name,
                t.c.hostname,
                t.c.ocsf,
                t.c.screen_flagged,
                t.c.screen_complete,
                t.c.screen,
            )
            .where(and_(*conditions))
            .order_by(t.c.event_time, t.c.id)
            .limit(limit)
        )
        return [
            StoredEvent(
                id=row.id,
                event_time=row.event_time,
                received_at=row.received_at,
                batch_id=row.batch_id,
                source_id=row.source_id,
                asset_id=row.asset_id,
                class_uid=row.class_uid,
                activity_id=row.activity_id,
                severity_id=row.severity_id,
                product=row.product,
                log_name=row.log_name,
                hostname=row.hostname,
                ocsf=row.ocsf,
                screen=ScreenSummary.from_row(row.screen_flagged, row.screen_complete, row.screen),
            )
            for row in session.execute(statement)
        ]

    def drop_before(self, session: Session, cutoff: date) -> list[str]:
        return list(
            session.execute(
                text("SELECT telemetry_drop_partitions_before(:cutoff)"), {"cutoff": cutoff}
            ).scalars()
        )

    def partitions(self, session: Session) -> list[date]:
        names = session.execute(
            text(
                "SELECT c.relname FROM pg_inherits i "
                "JOIN pg_class c ON c.oid = i.inhrelid "
                "WHERE i.inhparent = 'public.telemetry_event'::regclass "
                "ORDER BY c.relname"
            )
        ).scalars()
        days = []
        for name in names:
            suffix = name.removeprefix(PARTITION_PREFIX)
            if len(suffix) == 8 and suffix.isdigit():
                days.append(date(int(suffix[:4]), int(suffix[4:6]), int(suffix[6:])))
        return days


_default: EventStore | None = None


def default_store() -> EventStore:
    global _default
    if _default is None:
        _default = PostgresEventStore()
    return _default
