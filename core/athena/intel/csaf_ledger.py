from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime

from sqlalchemy import and_, or_, select, text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from athena.audit import record
from athena.db.models import CsafDocument
from athena.intel import csaf
from athena.intel.ingest import lock_vulnerabilities

ACTOR = "system:worker"
REJECTED = "rejected"
UNREADABLE = "unreadable"
FAILED = (REJECTED, UNREADABLE)
RETRY_DIVISOR = 4


@dataclass
class Retraction:
    documents: list[str] = field(default_factory=list)
    outcomes: dict[str, str] = field(default_factory=dict)
    kept: list[str] = field(default_factory=list)


def record_listing(
    session: Session, provider: str, index: list[csaf.IndexEntry], *, cursor: str | None = None
) -> None:
    """Add newly listed documents to the ledger.

    Documents read before the ledger kept revisions have none, so what lies behind the cursor is
    taken as read, once: the whole listing when the ledger is empty, else the rows with a read on
    record. Any other row without a revision stays unread, whatever timestamp it is listed with.
    Before the ledger only the first page of a feed was read, so a later page is never seeded.
    """
    rows = {
        row.url: row
        for row in session.execute(
            select(CsafDocument).where(CsafDocument.provider == provider)
        ).scalars()
    }
    fresh = []
    for entry in sorted(index, key=lambda e: e.url):
        behind = cursor is not None and not csaf.after_cursor(entry, cursor)
        row = rows.get(entry.url)
        if row is None:
            seeded = entry.updated if behind and not rows and not entry.later_page else None
            fresh.append({"provider": provider, "url": entry.url, "read_revision": seeded})
        elif (
            behind
            and row.read_revision is None
            and row.last_read_at is not None
            and row.integrity not in FAILED
        ):
            row.read_revision = entry.updated
    if fresh:
        session.execute(insert(CsafDocument).on_conflict_do_nothing(), fresh)
    session.flush()


def backlog(
    session: Session, provider: str, index: list[csaf.IndexEntry]
) -> tuple[list[csaf.IndexEntry], list[csaf.IndexEntry]]:
    """Listed documents still to read: never tried at their listed revision, and failed at it.

    The ledger decides, not the cursor, so a document listed late with an old timestamp is read.
    Failed documents come back least recently tried first, so none of them blocks the others.
    """
    rows = {
        row.url: row
        for row in session.execute(
            select(
                CsafDocument.url,
                CsafDocument.integrity,
                CsafDocument.read_revision,
                CsafDocument.last_read_at,
                CsafDocument.retracted_at,
            ).where(CsafDocument.provider == provider)
        )
    }
    fresh: list[csaf.IndexEntry] = []
    failed: list[tuple[datetime, csaf.IndexEntry]] = []
    for entry in index:
        row = rows.get(entry.url)
        if row is None or row.read_revision is None or entry.updated > row.read_revision:
            fresh.append(entry)
        elif row.integrity in FAILED:
            failed.append((row.last_read_at or datetime.min.replace(tzinfo=UTC), entry))
        elif row.retracted_at is not None:
            fresh.append(entry)
    failed.sort(key=lambda item: item[0])
    return fresh, [entry for _, entry in failed]


def select_for_poll(
    fresh: list[csaf.IndexEntry], failed: list[csaf.IndexEntry], limit: int
) -> list[csaf.IndexEntry]:
    """Unread documents first; retries get at most a quarter of the poll, and never all of it
    while something unread waits."""
    share = limit // RETRY_DIVISOR
    chosen = fresh[: limit - min(share, len(failed))]
    return chosen + failed[: min(max(1, share), limit - len(chosen))]


def _record_by_filename(session: Session, url: str) -> str | None:
    stem = csaf.url_stem(url)
    if not stem:
        return None
    matches = (
        session.execute(
            text(
                "SELECT DISTINCT source_record FROM advisory_source"
                " WHERE source_record LIKE :prefix"
                "   AND regexp_replace(lower(substr(source_record, :start)), '[^+a-z0-9-]+', '_',"
                "                      'g') = :stem"
            ),
            {"prefix": f"{csaf.SOURCE}:%", "start": len(csaf.SOURCE) + 2, "stem": stem},
        )
        .scalars()
        .all()
    )
    return matches[0] if len(matches) == 1 else None


def _still_published(session: Session, row: CsafDocument, source_record: str) -> bool:
    stem = csaf.url_stem(row.url)
    others = session.execute(
        select(CsafDocument.url, CsafDocument.source_record).where(
            CsafDocument.retracted_at.is_(None),
            ~((CsafDocument.provider == row.provider) & (CsafDocument.url == row.url)),
            or_(
                CsafDocument.source_record == source_record,
                and_(
                    CsafDocument.source_record.is_(None),
                    CsafDocument.url.like(f"%/{stem}.json"),
                ),
            ),
        )
    ).all()
    return any(
        other.source_record == source_record or csaf.url_stem(other.url) == stem for other in others
    )


def retract_missing(
    session: Session, provider: str, index: list[csaf.IndexEntry], *, now: datetime | None = None
) -> Retraction:
    result = Retraction()
    if not index:
        return result
    now = now or datetime.now(UTC)
    listed = {entry.url for entry in index}
    missing = (
        session.execute(
            select(CsafDocument)
            .where(CsafDocument.provider == provider, CsafDocument.retracted_at.is_(None))
            .order_by(CsafDocument.url)
            .with_for_update()
        )
        .scalars()
        .all()
    )
    gone = [
        (row, row.source_record or _record_by_filename(session, row.url))
        for row in missing
        if row.url not in listed
    ]
    # Documents share vulnerabilities, so going document by document would lock them out of order.
    affected: set[str] = set()
    for source_record in {record_ for _, record_ in gone if record_ is not None}:
        affected |= csaf.recorded_vulnerabilities(session, source_record)
    lock_vulnerabilities(session, affected)
    for row, source_record in gone:
        row.retracted_at = now
        if source_record is None:
            continue
        if _still_published(session, row, source_record):
            result.kept.append(row.url)
            continue
        outcomes = csaf.retract_record(session, source_record, at=now)
        result.documents.append(row.url)
        result.outcomes.update(outcomes)
        record(
            session,
            actor=ACTOR,
            action="CSAF_DOCUMENT_RETRACTED",
            subject=f"advisory_source:{source_record}",
            detail={
                "provider": provider,
                "url": row.url,
                "source_record": source_record,
                "reason": "no longer listed by the provider",
                "vulnerabilities": sorted(outcomes),
            },
        )
    return result


def record_read(
    session: Session,
    provider: str,
    url: str,
    *,
    integrity: str,
    detail: str | None,
    source_record: str | None,
    revision: datetime,
) -> None:
    now = datetime.now(UTC)
    values = {
        "integrity": integrity,
        "integrity_detail": (detail or None) and detail[:2000],
        "last_read_at": now,
        "read_revision": revision,
    }
    if source_record is not None:
        values |= {"source_record": source_record, "retracted_at": None}
    session.execute(
        insert(CsafDocument)
        .values(provider=provider, url=url, **values)
        .on_conflict_do_update(index_elements=["provider", "url"], set_=values)
    )


def record_failure(
    session: Session, provider: str, entry: csaf.IndexEntry, *, integrity: str, reason: str
) -> None:
    """Record that a listed revision was tried and failed, so later polls treat it as a retry."""
    previous = session.execute(
        select(CsafDocument.integrity, CsafDocument.integrity_detail).where(
            CsafDocument.provider == provider, CsafDocument.url == entry.url
        )
    ).first()
    record_read(
        session,
        provider,
        entry.url,
        integrity=integrity,
        detail=reason,
        source_record=None,
        revision=entry.updated,
    )
    if integrity != REJECTED:
        return
    if previous is not None and tuple(previous) == (REJECTED, reason[:2000]):
        return
    record(
        session,
        actor=ACTOR,
        action="CSAF_DOCUMENT_REJECTED",
        subject=f"csaf_document:{entry.url}"[:500],
        detail={"provider": provider, "url": entry.url, "reason": reason},
    )
