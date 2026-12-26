from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import uuid
from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from urllib.parse import urlsplit, urlunsplit

from sqlalchemy import select, tuple_
from sqlalchemy.orm import Session

from athena.db.models import INDICATOR_TYPES, Finding, Indicator
from athena.db.models import IndicatorMatch as IndicatorMatchRow

DEFAULT_TTL: dict[str, timedelta] = {
    "ipv4": timedelta(days=30),
    "ipv6": timedelta(days=30),
    "url": timedelta(days=30),
    "domain": timedelta(days=90),
    "email": timedelta(days=180),
    "process": timedelta(days=180),
    "md5": timedelta(days=365),
    "sha1": timedelta(days=365),
    "sha256": timedelta(days=365),
}

HALF_LIFE: dict[str, timedelta] = {
    "ipv4": timedelta(days=14),
    "ipv6": timedelta(days=14),
    "url": timedelta(days=30),
    "domain": timedelta(days=60),
    "email": timedelta(days=90),
    "process": timedelta(days=180),
    "md5": timedelta(days=365),
    "sha1": timedelta(days=365),
    "sha256": timedelta(days=365),
}

SOURCE_CONFIDENCE: dict[str, int] = {"misp": 50, "opencti": 60, "cisa_stix": 80}
DEFAULT_CONFIDENCE = 40

OPEN_FINDING_STATES = ("discovered", "investigating", "confirmed", "no_fix_available", "regressed")

OBSERVABLE_TYPES = ("ip", "hash", *INDICATOR_TYPES)

NO_LONGER_ASSERTED = "no longer asserted by the source"

_HEX = re.compile(r"^[0-9a-f]+$")
_HASH_LENGTHS = {32: "md5", 40: "sha1", 64: "sha256"}
_LABEL = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")
_EMAIL = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,253}$")
MAX_VALUE_LENGTH = 4096


class IndicatorValueError(ValueError):
    pass


def classify_ip(value: str) -> tuple[str, str]:
    try:
        address = ipaddress.ip_address(value.strip().strip("[]"))
    except ValueError as exc:
        raise IndicatorValueError(f"not an IP address: {value[:80]!r}") from exc
    return ("ipv4" if address.version == 4 else "ipv6"), address.compressed


def hash_type(value: str) -> str:
    candidate = value.strip().lower()
    kind = _HASH_LENGTHS.get(len(candidate))
    if kind is None or not _HEX.match(candidate):
        raise IndicatorValueError("not an MD5, SHA-1 or SHA-256 hex digest")
    return kind


def _domain(value: str) -> str:
    candidate = value.strip().rstrip(".").lower()
    try:
        candidate = candidate.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise IndicatorValueError("not a domain name") from exc
    labels = candidate.split(".")
    if len(candidate) > 253 or len(labels) < 2 or not all(_LABEL.match(x) for x in labels):
        raise IndicatorValueError(f"not a domain name: {value[:80]!r}")
    return candidate


def _url(value: str) -> str:
    parts = urlsplit(value.strip())
    if (
        parts.scheme.lower() not in ("http", "https", "ftp", "ftps", "ws", "wss")
        or not parts.hostname
    ):
        raise IndicatorValueError(f"not an absolute URL: {value[:80]!r}")
    host = parts.hostname
    try:
        host = classify_ip(host)[1]
        host = f"[{host}]" if ":" in host else host
    except IndicatorValueError:
        host = _domain(host)
    netloc = host if parts.port is None else f"{host}:{parts.port}"
    return urlunsplit((parts.scheme.lower(), netloc, parts.path or "/", parts.query, ""))


def normalise(kind: str, value: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise IndicatorValueError("empty value")
    if len(value) > MAX_VALUE_LENGTH:
        raise IndicatorValueError("value too long")
    if kind in ("ipv4", "ipv6"):
        found, address = classify_ip(value)
        if found != kind:
            raise IndicatorValueError(f"not an {kind} address")
        return address
    if kind in ("md5", "sha1", "sha256"):
        if hash_type(value) != kind:
            raise IndicatorValueError(f"not a {kind} digest")
        return value.strip().lower()
    if kind == "domain":
        return _domain(value)
    if kind == "url":
        return _url(value)
    if kind == "email":
        candidate = value.strip().lower()
        if not _EMAIL.match(candidate):
            raise IndicatorValueError("not an email address")
        local, _, domain = candidate.partition("@")
        return f"{local}@{_domain(domain)}"
    if kind == "process":
        return " ".join(value.split())
    raise IndicatorValueError(f"unknown indicator type {kind!r}")


def base_confidence(source: str, supplied: int | float | None) -> int:
    if supplied is None:
        return SOURCE_CONFIDENCE.get(source, DEFAULT_CONFIDENCE)
    try:
        number = int(round(float(supplied)))
    except (TypeError, ValueError):
        return SOURCE_CONFIDENCE.get(source, DEFAULT_CONFIDENCE)
    return max(0, min(100, number))


def effective_confidence(
    confidence: int, kind: str, asserted_at: datetime, at: datetime | None = None
) -> int:
    at = at or datetime.now(UTC)
    age = max(0.0, (at - asserted_at).total_seconds())
    half_life = HALF_LIFE.get(kind, timedelta(days=30)).total_seconds()
    return max(0, min(100, int(round(confidence * 0.5 ** (age / half_life)))))


def default_valid_until(kind: str, valid_from: datetime) -> datetime:
    return valid_from + DEFAULT_TTL.get(kind, timedelta(days=30))


def is_live(indicator: Indicator, at: datetime | None = None) -> bool:
    at = at or datetime.now(UTC)
    return (
        indicator.revoked_at is None and indicator.valid_from <= at and indicator.valid_until > at
    )


def status(indicator: Indicator, at: datetime | None = None) -> str:
    at = at or datetime.now(UTC)
    if indicator.revoked_at is not None:
        return "withdrawn"
    if indicator.valid_from > at:
        return "pending"
    if indicator.valid_until <= at:
        return "expired"
    return "active"


@dataclass(frozen=True)
class NormalisedIndicator:
    source: str
    source_ref: str
    type: str
    value: str
    valid_from: datetime
    valid_until: datetime | None = None
    confidence: int | None = None
    asserted_at: datetime | None = None
    attack_ids: tuple[str, ...] = ()
    labels: tuple[str, ...] = ()
    withdrawn_reason: str | None = None

    def resolved_confidence(self) -> int:
        return base_confidence(self.source, self.confidence)

    def resolved_valid_until(self) -> datetime:
        anchor = max(self.valid_from, self.resolved_asserted_at())
        return self.valid_until or default_valid_until(self.type, anchor)

    def resolved_asserted_at(self) -> datetime:
        return self.asserted_at or self.valid_from

    def content_hash(self) -> str:
        body = [
            self.resolved_confidence(),
            self.valid_from.isoformat(),
            self.resolved_valid_until().isoformat(),
            self.resolved_asserted_at().isoformat(),
            sorted(self.attack_ids),
            sorted(self.labels),
        ]
        return hashlib.sha256(json.dumps(body, separators=(",", ":")).encode()).hexdigest()


def build(
    *,
    source: str,
    source_ref: str,
    kind: str,
    value: str,
    valid_from: datetime,
    **extra,
) -> NormalisedIndicator:
    return NormalisedIndicator(
        source=source,
        source_ref=source_ref,
        type=kind,
        value=normalise(kind, value),
        valid_from=valid_from,
        **extra,
    )


def _audit(session: Session, action: str, subject: str, detail: dict) -> None:
    from athena.audit import record

    record(session, actor="system:intel", action=action, subject=subject, detail=detail)


def withdraw(
    session: Session, indicator: Indicator, reason: str, *, now: datetime | None = None
) -> dict[str, int]:
    now = now or datetime.now(UTC)
    if indicator.revoked_at is not None:
        return {"retracted": 0, "findings_unmatched": 0}
    indicator.revoked_at = now
    indicator.revoked_reason = reason[:500]
    indicator.updated_at = now
    session.flush()
    outcome = retract_matches(
        session, [indicator.id], reason=f"indicator withdrawn: {reason}"[:500]
    )
    _audit(
        session,
        "INDICATOR_WITHDRAWN",
        f"indicator:{indicator.id}",
        {
            "source": indicator.source,
            "source_ref": indicator.source_ref,
            "type": indicator.type,
            "reason": reason[:500],
            **outcome,
        },
    )
    return outcome


def retract_matches(
    session: Session, indicator_ids: Sequence[int], *, reason: str, now: datetime | None = None
) -> dict[str, int]:
    now = now or datetime.now(UTC)
    matches = (
        session.execute(
            select(IndicatorMatchRow)
            .where(
                IndicatorMatchRow.indicator_id.in_(list(indicator_ids)),
                IndicatorMatchRow.retracted_at.is_(None),
            )
            .with_for_update()
        )
        .scalars()
        .all()
    )
    findings: set[uuid.UUID] = set()
    for match in matches:
        match.retracted_at = now
        match.retracted_reason = reason
        if match.raised_finding and match.finding_id is not None:
            findings.add(match.finding_id)
    session.flush()
    unmatched = 0
    for finding_id in sorted(findings, key=str):
        if _unmatch_if_unsupported(session, finding_id, indicator_ids, now):
            unmatched += 1
    return {"retracted": len(matches), "findings_unmatched": unmatched}


def _unmatch_if_unsupported(
    session: Session, finding_id: uuid.UUID, indicator_ids: Sequence[int], now: datetime
) -> bool:
    still_raised = session.execute(
        select(IndicatorMatchRow.id)
        .where(
            IndicatorMatchRow.finding_id == finding_id,
            IndicatorMatchRow.raised_finding.is_(True),
            IndicatorMatchRow.retracted_at.is_(None),
        )
        .limit(1)
    ).first()
    if still_raised is not None:
        return False
    finding = session.execute(
        select(Finding).where(Finding.id == finding_id).with_for_update()
    ).scalar_one_or_none()
    if finding is None or finding.state not in OPEN_FINDING_STATES:
        return False
    finding.state = "unmatched"
    finding.state_changed_at = now
    finding.last_evaluated_at = now
    _audit(
        session,
        "FINDING_UNMATCHED",
        f"finding:{finding.id}",
        {
            "reason": "every indicator match that raised it was withdrawn",
            "indicator_ids": sorted(int(i) for i in indicator_ids),
        },
    )
    return True


def _reopen(session: Session, finding_id: uuid.UUID, indicator_id: int, now: datetime) -> bool:
    finding = session.execute(
        select(Finding).where(Finding.id == finding_id).with_for_update()
    ).scalar_one_or_none()
    if finding is None or finding.state != "unmatched":
        return False
    finding.state = "discovered"
    finding.state_changed_at = now
    finding.last_evaluated_at = now
    _audit(
        session,
        "FINDING_REOPENED",
        f"finding:{finding.id}",
        {"reason": "an indicator match that raised it holds again", "indicator_id": indicator_id},
    )
    return True


def _upsert(session: Session, item: NormalisedIndicator, now: datetime) -> str:
    existing = session.execute(
        select(Indicator)
        .where(
            Indicator.source == item.source,
            Indicator.source_ref == item.source_ref,
            Indicator.type == item.type,
            Indicator.value == item.value,
        )
        .with_for_update()
    ).scalar_one_or_none()

    if item.withdrawn_reason is not None:
        if existing is None:
            return "ignored"
        if existing.revoked_at is not None:
            return "unchanged"
        withdraw(session, existing, item.withdrawn_reason, now=now)
        return "withdrawn"

    digest = item.content_hash()
    fields = {
        "confidence": item.resolved_confidence(),
        "valid_from": item.valid_from,
        "valid_until": item.resolved_valid_until(),
        "asserted_at": item.resolved_asserted_at(),
        "attack_ids": list(dict.fromkeys(item.attack_ids)),
        "labels": list(dict.fromkeys(item.labels)),
        "content_hash": digest,
    }
    if existing is None:
        session.add(
            Indicator(
                source=item.source,
                source_ref=item.source_ref,
                type=item.type,
                value=item.value,
                first_seen=now,
                updated_at=now,
                **fields,
            )
        )
        session.flush()
        return "new"

    reinstated = existing.revoked_at is not None
    if not reinstated and existing.content_hash == digest:
        return "unchanged"
    for name, value in fields.items():
        setattr(existing, name, value)
    existing.updated_at = now
    if reinstated:
        previous = existing.revoked_reason
        existing.revoked_at = None
        existing.revoked_reason = None
        _audit(
            session,
            "INDICATOR_REINSTATED",
            f"indicator:{existing.id}",
            {
                "source": existing.source,
                "source_ref": existing.source_ref,
                "type": existing.type,
                "previous_reason": previous,
            },
        )
        session.flush()
        return "reinstated"
    session.flush()
    return "revised"


def sync_record(
    session: Session,
    source: str,
    source_ref: str,
    indicators: Iterable[NormalisedIndicator],
    *,
    withdrawn_reason: str | None = None,
    now: datetime | None = None,
) -> Counter[str]:
    now = now or datetime.now(UTC)
    outcomes: Counter[str] = Counter()
    asserted: set[tuple[str, str]] = set()
    for item in indicators:
        if item.source != source or item.source_ref != source_ref:
            raise ValueError("an indicator belongs to a different source record")
        if withdrawn_reason is not None and item.withdrawn_reason is None:
            item = NormalisedIndicator(**{**item.__dict__, "withdrawn_reason": withdrawn_reason})
        if item.withdrawn_reason is None:
            asserted.add((item.type, item.value))
        outcomes[_upsert(session, item, now)] += 1

    reason = withdrawn_reason or NO_LONGER_ASSERTED
    leftovers = (
        session.execute(
            select(Indicator)
            .where(
                Indicator.source == source,
                Indicator.source_ref == source_ref,
                Indicator.revoked_at.is_(None),
            )
            .with_for_update()
        )
        .scalars()
        .all()
    )
    for row in leftovers:
        if (row.type, row.value) in asserted:
            continue
        withdraw(session, row, reason, now=now)
        outcomes["withdrawn"] += 1
    return outcomes


@dataclass(frozen=True)
class Observable:
    type: str
    value: str
    evidence_ref: str
    finding_id: uuid.UUID | None = None
    raised_finding: bool = False
    observed_at: datetime | None = None


@dataclass(frozen=True)
class IndicatorMatch:
    match_id: int
    indicator_id: int
    source: str
    source_ref: str
    indicator_type: str
    indicator_value: str
    observable_type: str
    observable_value: str
    match_kind: str
    confidence: int
    attack_ids: tuple[str, ...]
    evidence_ref: str
    finding_id: uuid.UUID | None
    new: bool
    labels: tuple[str, ...] = field(default=())


def _parent_domains(domain: str) -> list[str]:
    labels = domain.split(".")
    return [".".join(labels[i:]) for i in range(1, len(labels) - 1)]


def _host_candidates(host: str, kind: str) -> list[tuple[str, str, str]]:
    try:
        ip_kind, address = classify_ip(host)
        return [(ip_kind, address, kind)]
    except IndicatorValueError:
        pass
    domain = _domain(host)
    out = [("domain", domain, kind)]
    out += [("domain", parent, "parent_domain") for parent in _parent_domains(domain)]
    return out


def candidates(observable_type: str, value: str) -> list[tuple[str, str, str]]:
    kind = observable_type.strip().lower()
    try:
        if kind == "ip":
            ip_kind, address = classify_ip(value)
            return [(ip_kind, address, "exact")]
        if kind == "hash":
            return [(hash_type(value), value.strip().lower(), "exact")]
        if kind == "domain":
            domain = _domain(value)
            return [("domain", domain, "exact")] + [
                ("domain", parent, "parent_domain") for parent in _parent_domains(domain)
            ]
        if kind == "url":
            url = _url(value)
            host = urlsplit(url).hostname or ""
            return [("url", url, "exact")] + _host_candidates(host, "url_host")
        if kind in INDICATOR_TYPES:
            return [(kind, normalise(kind, value), "exact")]
    except IndicatorValueError:
        return []
    return []


def match_indicators(
    session: Session,
    observables: Iterable[Observable],
    *,
    min_confidence: int = 0,
    now: datetime | None = None,
) -> list[IndicatorMatch]:
    now = now or datetime.now(UTC)
    wanted: list[tuple[Observable, list[tuple[str, str, str]]]] = []
    keys: set[tuple[str, str]] = set()
    for observable in observables:
        found = candidates(observable.type, observable.value)
        if found:
            wanted.append((observable, found))
            keys.update((kind, value) for kind, value, _ in found)
    if not keys:
        return []

    rows = (
        session.execute(
            select(Indicator).where(
                tuple_(Indicator.type, Indicator.value).in_(sorted(keys)),
                Indicator.revoked_at.is_(None),
            )
        )
        .scalars()
        .all()
    )
    by_key: dict[tuple[str, str], list[Indicator]] = {}
    for row in rows:
        by_key.setdefault((row.type, row.value), []).append(row)

    results: list[IndicatorMatch] = []
    for observable, found in wanted:
        at = observable.observed_at or now
        seen: set[int] = set()
        observed_value = found[0][1]
        for kind, value, match_kind in found:
            for indicator in by_key.get((kind, value), []):
                if indicator.id in seen or not is_live(indicator, at):
                    continue
                confidence = effective_confidence(
                    indicator.confidence, indicator.type, indicator.asserted_at, at
                )
                if confidence < min_confidence:
                    continue
                seen.add(indicator.id)
                results.append(
                    _record_match(
                        session,
                        indicator,
                        observable,
                        observed_value,
                        match_kind,
                        confidence,
                        at,
                        now,
                    )
                )
    return results


def _record_match(
    session: Session,
    indicator: Indicator,
    observable: Observable,
    value: str,
    match_kind: str,
    confidence: int,
    at: datetime,
    now: datetime,
) -> IndicatorMatch:
    existing = session.execute(
        select(IndicatorMatchRow)
        .where(
            IndicatorMatchRow.indicator_id == indicator.id,
            IndicatorMatchRow.evidence_ref == observable.evidence_ref,
            IndicatorMatchRow.observable_value == value,
        )
        .with_for_update()
    ).scalar_one_or_none()
    new = existing is None
    if existing is None:
        existing = IndicatorMatchRow(
            indicator_id=indicator.id,
            evidence_ref=observable.evidence_ref,
            finding_id=observable.finding_id,
            raised_finding=bool(observable.raised_finding and observable.finding_id),
            observable_type=observable.type,
            observable_value=value,
            match_kind=match_kind,
            confidence=confidence,
            observed_at=at,
            matched_at=now,
        )
        session.add(existing)
        session.flush()
    else:
        was_retracted = existing.retracted_at is not None
        existing.retracted_at = None
        existing.retracted_reason = None
        existing.confidence = confidence
        existing.matched_at = now
        if observable.finding_id is not None:
            existing.finding_id = observable.finding_id
            existing.raised_finding = existing.raised_finding or observable.raised_finding
        session.flush()
        if was_retracted and existing.raised_finding and existing.finding_id is not None:
            _reopen(session, existing.finding_id, indicator.id, now)
    return _view(existing, indicator, new)


def _view(match: IndicatorMatchRow, indicator: Indicator, new: bool) -> IndicatorMatch:
    return IndicatorMatch(
        match_id=match.id,
        indicator_id=indicator.id,
        source=indicator.source,
        source_ref=indicator.source_ref,
        indicator_type=indicator.type,
        indicator_value=indicator.value,
        observable_type=match.observable_type,
        observable_value=match.observable_value,
        match_kind=match.match_kind,
        confidence=match.confidence,
        attack_ids=tuple(indicator.attack_ids or ()),
        evidence_ref=match.evidence_ref,
        finding_id=match.finding_id,
        new=new,
        labels=tuple(indicator.labels or ()),
    )


def attach_finding(
    session: Session, match_id: int, finding_id: uuid.UUID, *, raised: bool = True
) -> None:
    match = session.execute(
        select(IndicatorMatchRow).where(IndicatorMatchRow.id == match_id).with_for_update()
    ).scalar_one()
    if match.retracted_at is not None:
        raise ValueError(f"indicator match {match_id} was retracted")
    match.finding_id = finding_id
    match.raised_finding = match.raised_finding or raised
    session.flush()
