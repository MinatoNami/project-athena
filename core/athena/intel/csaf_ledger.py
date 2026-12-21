from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime

from sqlalchemy import and_, or_, select, text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from athena.audit import record
from athena.db.models import CsafDocument
from athena.intel import csaf

ACTOR = "system:worker"
RETRY_INTEGRITY = "rejected"


@dataclass
class Retraction:
    documents: list[str] = field(default_factory=list)
    outcomes: dict[str, str] = field(default_factory=dict)
    kept: list[str] = field(default_factory=list)


def record_listing(session: Session, provider: str, index: list[csaf.IndexEntry]) -> set[str]:
    listed = {entry.url for entry in index}
    rows = (
        session.execute(select(CsafDocument).where(CsafDocument.provider == provider))
        .scalars()
        .all()
    )
    known = {row.url for row in rows}
    fresh = [{"provider": provider, "url": url} for url in sorted(listed - known)]
    if fresh:
        session.execute(insert(CsafDocument).on_conflict_do_nothing(), fresh)
    return {
        row.url
        for row in rows
        if row.url in listed and (row.retracted_at is not None or row.integrity == RETRY_INTEGRITY)
    }


def already_read(session: Session, provider: str, index: list[csaf.IndexEntry]) -> set[str]:
    """Listed documents read successfully after their listed revision, so a poll can skip them."""
    listed = {entry.url: entry.updated for entry in index}
    rows = session.execute(
        select(CsafDocument.url, CsafDocument.read_revision).where(
            CsafDocument.provider == provider,
            CsafDocument.retracted_at.is_(None),
            CsafDocument.integrity != RETRY_INTEGRITY,
            CsafDocument.read_revision.is_not(None),
        )
    ).all()
    return {url for url, revision in rows if url in listed and listed[url] <= revision}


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
    for row in missing:
        if row.url in listed:
            continue
        row.retracted_at = now
        source_record = row.source_record or _record_by_filename(session, row.url)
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
    revision: datetime | None = None,
) -> None:
    now = datetime.now(UTC)
    values = {
        "integrity": integrity,
        "integrity_detail": (detail or None) and detail[:2000],
        "last_read_at": now,
    }
    if revision is not None:
        values["read_revision"] = revision
    if source_record is not None:
        values |= {"source_record": source_record, "retracted_at": None}
    session.execute(
        insert(CsafDocument)
        .values(provider=provider, url=url, **values)
        .on_conflict_do_update(index_elements=["provider", "url"], set_=values)
    )


def record_rejection(session: Session, provider: str, url: str, *, reason: str) -> None:
    previous = session.execute(
        select(CsafDocument.integrity, CsafDocument.integrity_detail).where(
            CsafDocument.provider == provider, CsafDocument.url == url
        )
    ).first()
    record_read(
        session, provider, url, integrity=RETRY_INTEGRITY, detail=reason, source_record=None
    )
    if previous is not None and tuple(previous) == (RETRY_INTEGRITY, reason[:2000]):
        return
    record(
        session,
        actor=ACTOR,
        action="CSAF_DOCUMENT_REJECTED",
        subject=f"csaf_document:{url}"[:500],
        detail={"provider": provider, "url": url, "reason": reason},
    )
