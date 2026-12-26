from __future__ import annotations

import uuid
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, time, timedelta
from typing import Any

from sqlalchemy import text
from sqlalchemy.orm import Session

from athena.config import get_settings

UNOBSERVED = "unobserved"
SILENCE = "silence"
OVER_BUDGET = "over_budget"
EXPIRED = "expired"

FRESH = "fresh"
STALE = "stale"
NEVER = "never"

STALE_AFTER_BUCKETS = 2


def bucket_seconds() -> int:
    return get_settings().telemetry_coverage_bucket_seconds


def bucket_start(moment: datetime, size: int | None = None) -> datetime:
    size = size or bucket_seconds()
    stamp = int(moment.astimezone(UTC).timestamp())
    return datetime.fromtimestamp(stamp - stamp % size, tz=UTC)


def retention_start(now: datetime | None = None) -> datetime:
    now = (now or datetime.now(UTC)).astimezone(UTC)
    first_day = now.date() - timedelta(days=get_settings().telemetry_retention_days)
    return datetime.combine(first_day, time.min, tzinfo=UTC)


@dataclass(frozen=True)
class Gap:
    start: datetime
    end: datetime
    reason: str
    lost: int = 0

    def as_dict(self) -> dict[str, Any]:
        return {
            "start": self.start.isoformat(),
            "end": self.end.isoformat(),
            "reason": self.reason,
            "lost": self.lost,
        }


@dataclass(frozen=True)
class Freshness:
    source_id: str
    format: str
    asset_id: uuid.UUID | None
    node_id: uuid.UUID | None
    state: str
    first_event_at: datetime | None
    last_event_at: datetime | None
    last_ingest_at: datetime | None
    accepted: int
    rejected: int
    over_budget: int
    duplicates: int
    out_of_window: int
    daily_budget: int

    def as_dict(self) -> dict[str, Any]:
        return {
            "source_id": self.source_id,
            "format": self.format,
            "asset_id": str(self.asset_id) if self.asset_id else None,
            "node_id": str(self.node_id) if self.node_id else None,
            "state": self.state,
            "first_event_at": _iso(self.first_event_at),
            "last_event_at": _iso(self.last_event_at),
            "last_ingest_at": _iso(self.last_ingest_at),
            "accepted": self.accepted,
            "rejected": self.rejected,
            "over_budget": self.over_budget,
            "duplicates": self.duplicates,
            "out_of_window": self.out_of_window,
            "daily_budget": self.daily_budget,
        }


@dataclass(frozen=True)
class SourceCoverage:
    freshness: Freshness
    gaps: list[Gap]

    @property
    def complete(self) -> bool:
        return self.freshness.state == FRESH and not self.gaps


@dataclass(frozen=True)
class Coverage:
    since: datetime
    until: datetime
    sources: list[SourceCoverage] = field(default_factory=list)

    @property
    def observed(self) -> bool:
        return bool(self.sources)

    @property
    def complete(self) -> bool:
        return self.observed and all(s.complete for s in self.sources)

    def as_dict(self) -> dict[str, Any]:
        return {
            "since": self.since.isoformat(),
            "until": self.until.isoformat(),
            "observed": self.observed,
            "complete": self.complete,
            "sources": [
                {
                    **s.freshness.as_dict(),
                    "complete": s.complete,
                    "gaps": [g.as_dict() for g in s.gaps],
                }
                for s in self.sources
            ],
        }


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value else None


def register_source(
    session: Session,
    source_id: str,
    *,
    fmt: str,
    asset_id: uuid.UUID | None = None,
    node_id: uuid.UUID | None = None,
) -> None:
    session.execute(
        text(
            "INSERT INTO telemetry_source (source_id, format, asset_id, node_id) "
            "VALUES (:source, :fmt, :asset, :node) "
            "ON CONFLICT (source_id) DO UPDATE SET "
            "  asset_id = COALESCE(EXCLUDED.asset_id, telemetry_source.asset_id), "
            "  node_id = COALESCE(EXCLUDED.node_id, telemetry_source.node_id)"
        ),
        {"source": source_id, "fmt": fmt, "asset": asset_id, "node": node_id},
    )


def admit(session: Session, source_id: str, *, day: date, wanted: int) -> int:
    if wanted <= 0:
        return 0
    session.execute(
        text(
            "INSERT INTO telemetry_source_day (source_id, day) VALUES (:source, :day) "
            "ON CONFLICT DO NOTHING"
        ),
        {"source": source_id, "day": day},
    )
    row = session.execute(
        text(
            "SELECT d.accepted, COALESCE(s.daily_budget, :default) AS budget "
            "  FROM telemetry_source_day d JOIN telemetry_source s USING (source_id) "
            " WHERE d.source_id = :source AND d.day = :day FOR UPDATE OF d"
        ),
        {"source": source_id, "day": day, "default": get_settings().telemetry_source_daily_budget},
    ).one()
    return max(0, min(wanted, int(row.budget) - int(row.accepted)))


def _bucket_counts(times: Iterable[datetime]) -> Counter[datetime]:
    size = bucket_seconds()
    return Counter(bucket_start(t, size) for t in times)


def record_ingest(
    session: Session,
    source_id: str,
    *,
    day: date,
    accepted_times: list[datetime],
    over_budget_times: list[datetime],
    rejected: int,
    duplicates: int,
    out_of_window: int,
    ingested_at: datetime,
) -> None:
    accepted, over = len(accepted_times), len(over_budget_times)
    session.execute(
        text(
            "INSERT INTO telemetry_source_day (source_id, day, accepted, rejected, over_budget) "
            "VALUES (:source, :day, :accepted, :rejected, :over) "
            "ON CONFLICT (source_id, day) DO UPDATE SET "
            "  accepted = telemetry_source_day.accepted + EXCLUDED.accepted, "
            "  rejected = telemetry_source_day.rejected + EXCLUDED.rejected, "
            "  over_budget = telemetry_source_day.over_budget + EXCLUDED.over_budget"
        ),
        {
            "source": source_id,
            "day": day,
            "accepted": accepted,
            "rejected": rejected + out_of_window,
            "over": over,
        },
    )
    rows = [
        {"source": source_id, "bucket": bucket, "accepted": count, "over": 0}
        for bucket, count in _bucket_counts(accepted_times).items()
    ] + [
        {"source": source_id, "bucket": bucket, "accepted": 0, "over": count}
        for bucket, count in _bucket_counts(over_budget_times).items()
    ]
    if rows:
        session.execute(
            text(
                "INSERT INTO telemetry_coverage (source_id, bucket_start, accepted, over_budget) "
                "VALUES (:source, :bucket, :accepted, :over) "
                "ON CONFLICT (source_id, bucket_start) DO UPDATE SET "
                "  accepted = telemetry_coverage.accepted + EXCLUDED.accepted, "
                "  over_budget = telemetry_coverage.over_budget + EXCLUDED.over_budget"
            ),
            rows,
        )
    observed = accepted_times + over_budget_times
    session.execute(
        text(
            "UPDATE telemetry_source SET "
            "  first_event_at = CASE WHEN CAST(:first AS timestamptz) IS NULL THEN first_event_at "
            "       ELSE LEAST(COALESCE(first_event_at, :first), :first) END, "
            "  last_event_at = CASE WHEN CAST(:last AS timestamptz) IS NULL THEN last_event_at "
            "       ELSE GREATEST(COALESCE(last_event_at, :last), :last) END, "
            "  last_ingest_at = :ingested, "
            "  accepted = accepted + :accepted, "
            "  rejected = rejected + :rejected, "
            "  over_budget = over_budget + :over, "
            "  duplicates = duplicates + :duplicates, "
            "  out_of_window = out_of_window + :out_of_window "
            "WHERE source_id = :source"
        ),
        {
            "source": source_id,
            "first": min(observed) if observed else None,
            "last": max(observed) if observed else None,
            "ingested": ingested_at,
            "accepted": accepted,
            "rejected": rejected,
            "over": over,
            "duplicates": duplicates,
            "out_of_window": out_of_window,
        },
    )


_SELECT_SOURCES = (
    "SELECT source_id, format, asset_id, node_id, daily_budget, first_event_at, last_event_at, "
    "last_ingest_at, accepted, rejected, over_budget, duplicates, out_of_window "
    "FROM telemetry_source "
)


def _freshness(row: Any, now: datetime) -> Freshness:
    stale_after = timedelta(seconds=bucket_seconds() * STALE_AFTER_BUCKETS)
    if row.last_ingest_at is None:
        state = NEVER
    elif now - row.last_ingest_at > stale_after:
        state = STALE
    else:
        state = FRESH
    return Freshness(
        source_id=row.source_id,
        format=row.format,
        asset_id=row.asset_id,
        node_id=row.node_id,
        state=state,
        first_event_at=row.first_event_at,
        last_event_at=row.last_event_at,
        last_ingest_at=row.last_ingest_at,
        accepted=int(row.accepted),
        rejected=int(row.rejected),
        over_budget=int(row.over_budget),
        duplicates=int(row.duplicates),
        out_of_window=int(row.out_of_window),
        daily_budget=int(row.daily_budget or get_settings().telemetry_source_daily_budget),
    )


def freshness(session: Session, source_id: str, *, now: datetime | None = None) -> Freshness | None:
    row = session.execute(
        text(_SELECT_SOURCES + "WHERE source_id = :source"),
        {"source": source_id},
    ).first()
    return None if row is None else _freshness(row, now or datetime.now(UTC))


def sources(
    session: Session, *, asset_id: uuid.UUID | None = None, now: datetime | None = None
) -> list[Freshness]:
    clause = "WHERE asset_id = :asset " if asset_id is not None else ""
    rows = session.execute(
        text(_SELECT_SOURCES + clause + "ORDER BY source_id"),
        {"asset": asset_id},
    ).all()
    moment = now or datetime.now(UTC)
    return [_freshness(row, moment) for row in rows]


def gaps(
    session: Session,
    source_id: str,
    since: datetime,
    until: datetime | None = None,
    *,
    now: datetime | None = None,
) -> list[Gap]:
    moment = (now or datetime.now(UTC)).astimezone(UTC)
    until = min((until or moment).astimezone(UTC), moment)
    since = since.astimezone(UTC)
    if since >= until:
        return []
    size = bucket_seconds()
    step = timedelta(seconds=size)
    source = freshness(session, source_id, now=moment)
    first_seen = source.first_event_at if source else None
    kept_from = retention_start(moment)
    counts = {
        row.bucket_start: (int(row.accepted), int(row.over_budget))
        for row in session.execute(
            text(
                "SELECT bucket_start, accepted, over_budget FROM telemetry_coverage "
                "WHERE source_id = :source AND bucket_start >= :start AND bucket_start < :end"
            ),
            {"source": source_id, "start": bucket_start(since, size), "end": until},
        )
    }
    first_bucket = bucket_start(first_seen, size) if first_seen else None
    found: list[Gap] = []
    cursor = bucket_start(since, size)
    # One gap covers everything before retention, so the walk below stays within the
    # retained buckets however old `since` is.
    expired_until = min(bucket_start(kept_from, size), bucket_start(until, size))
    if cursor < expired_until:
        lost = sum(over for bucket, (_, over) in counts.items() if bucket < expired_until)
        found.append(Gap(since, expired_until, EXPIRED, lost))
        cursor = expired_until
    while cursor + step <= until:
        accepted, over = counts.get(cursor, (0, 0))
        if first_bucket is None or cursor < first_bucket:
            reason = UNOBSERVED
        elif over:
            reason = OVER_BUDGET
        elif not accepted:
            reason = SILENCE
        else:
            reason = None
        if reason is not None:
            start = max(cursor, since)
            end = min(cursor + step, until)
            last = found[-1] if found else None
            if last is not None and last.reason == reason and last.end == start:
                found[-1] = Gap(last.start, end, reason, last.lost + over)
            else:
                found.append(Gap(start, end, reason, over))
        cursor += step
    return found


def coverage(
    session: Session,
    *,
    since: datetime,
    until: datetime | None = None,
    asset_id: uuid.UUID | None = None,
    source_ids: Iterable[str] | None = None,
    now: datetime | None = None,
) -> Coverage:
    moment = (now or datetime.now(UTC)).astimezone(UTC)
    end = min((until or moment).astimezone(UTC), moment)
    wanted = set(source_ids) if source_ids is not None else None
    found = [
        s
        for s in sources(session, asset_id=asset_id, now=moment)
        if wanted is None or s.source_id in wanted
    ]
    return Coverage(
        since=since,
        until=end,
        sources=[
            SourceCoverage(f, gaps(session, f.source_id, since, end, now=moment)) for f in found
        ],
    )


def sweep(session: Session, *, before: datetime) -> dict[str, int]:
    buckets = session.execute(
        text("DELETE FROM telemetry_coverage WHERE bucket_start < :before"), {"before": before}
    ).rowcount
    days = session.execute(
        text("DELETE FROM telemetry_source_day WHERE day < :before"), {"before": before.date()}
    ).rowcount
    return {"coverage_buckets": buckets or 0, "source_days": days or 0}
