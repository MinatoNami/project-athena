from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote, urlsplit

import httpx
from sqlalchemy import text
from sqlalchemy.orm import Session

from athena.intel.feeds import FeedError

SOURCE = "vulnerability-lookup"
MAX_ALIASES = 200
_CVE = re.compile(r"^CVE-(\d{4})-(\d{4,19})$")
_SPLIT = re.compile(r"[\s,;]+")


def _upper(value: str) -> str:
    return value.upper()


def _ghsa(value: str) -> str:
    return "GHSA-" + value[5:].lower()


NAMESPACES: tuple[tuple[str, re.Pattern[str], Callable[[str], str]], ...] = (
    ("euvd", re.compile(r"^EUVD-\d{4}-\d{1,10}$", re.I), _upper),
    ("gcve", re.compile(r"^GCVE-\d{1,6}-\d{4}-\d{1,19}$", re.I), _upper),
    ("ghsa", re.compile(r"^GHSA(-[23456789cfghjmpqrvwx]{4}){3}$", re.I), _ghsa),
    ("pysec", re.compile(r"^PYSEC-\d{4}-\d{1,10}$", re.I), _upper),
    ("go", re.compile(r"^GO-\d{4}-\d{1,10}$", re.I), _upper),
    ("rustsec", re.compile(r"^RUSTSEC-\d{4}-\d{1,10}$", re.I), _upper),
    ("gsd", re.compile(r"^GSD-\d{4}-\d{1,19}$", re.I), _upper),
    ("cnvd", re.compile(r"^CNVD-\d{4}-\d{1,10}$", re.I), _upper),
    ("cnnvd", re.compile(r"^CNNVD-\d{6}-\d{1,10}$", re.I), _upper),
    ("bdu", re.compile(r"^BDU:\d{4}-\d{1,10}$", re.I), _upper),
    ("jvndb", re.compile(r"^JVNDB-\d{4}-\d{1,10}$", re.I), _upper),
)


@dataclass(frozen=True)
class Alias:
    alias: str
    namespace: str


def classify(value: Any) -> Alias | None:
    if not isinstance(value, str):
        return None
    candidate = value.strip()
    if not candidate or len(candidate) > 64:
        return None
    for namespace, pattern, normalise in NAMESPACES:
        if pattern.match(candidate):
            return Alias(normalise(candidate), namespace)
    return None


def _strings(value: Any) -> Iterable[str]:
    if isinstance(value, str):
        yield from (part for part in _SPLIT.split(value) if part)
    elif isinstance(value, list):
        for item in value:
            if isinstance(item, str):
                yield from _strings(item)


def _record_ids(record: Any) -> Iterable[str]:
    if not isinstance(record, dict):
        return
    for key in ("id", "aliases", "upstream", "euvd_id", "euvdId", "gcve_id", "gcveId"):
        yield from _strings(record.get(key))


def gcve_for(cve: str) -> str | None:
    match = _CVE.match(cve)
    return f"GCVE-0-{match.group(1)}-{match.group(2)}" if match else None


def extract(cve: str, record: dict[str, Any] | None, euvd: dict[str, Any] | None) -> set[Alias]:
    found: set[Alias] = set()
    candidates: list[str] = []
    if isinstance(record, dict) and record:
        linked = record.get("vulnerability-lookup:linked") or {}
        if isinstance(linked, dict):
            for pairs in linked.values():
                for pair in pairs if isinstance(pairs, list) else []:
                    if isinstance(pair, list) and pair:
                        candidates.extend(_strings(pair[0]))
                        if len(pair) > 1:
                            candidates.extend(_record_ids(pair[1]))
        cna = (record.get("containers") or {}).get("cna") or {}
        if isinstance(cna, dict) and "x_gcve" in cna and (gcve := gcve_for(cve)):
            candidates.append(gcve)
    candidates.extend(_record_ids(euvd))
    for candidate in candidates:
        alias = classify(candidate)
        if alias is not None:
            found.add(alias)
        if len(found) >= MAX_ALIASES:
            break
    return found


class VulnerabilityLookup:
    def __init__(self, client: httpx.Client, base_url: str, *, api_key: str | None = None):
        parts = urlsplit(base_url)
        if parts.scheme not in ("http", "https") or not parts.netloc:
            raise FeedError(f"Vulnerability-Lookup: not an http(s) base URL: {base_url!r}")
        self.client = client
        self.base = base_url.rstrip("/")
        self.headers = {"X-API-KEY": api_key} if api_key else {}

    def _get(self, path: str, params: dict[str, str] | None = None) -> dict[str, Any] | None:
        try:
            response = self.client.get(self.base + path, params=params, headers=self.headers)
        except httpx.HTTPError as exc:
            raise FeedError(f"Vulnerability-Lookup {path}: {exc}") from exc
        if response.status_code == 404:
            return None
        if response.status_code != 200:
            raise FeedError(f"Vulnerability-Lookup {path}: HTTP {response.status_code}")
        try:
            body = response.json()
        except ValueError as exc:
            raise FeedError(f"Vulnerability-Lookup {path}: not JSON") from exc
        return body if isinstance(body, dict) else None

    def aliases(self, cve: str) -> set[Alias]:
        if not _CVE.match(cve):
            return set()
        quoted = quote(cve, safe="")
        record = self._get(f"/api/vulnerability/{quoted}", {"with_linked": "true"})
        euvd = self._get(f"/api/euvd/{quoted}")
        return extract(cve, record, euvd)


def store(
    session: Session, vulnerability_id: str, found: set[Alias], *, now: datetime | None = None
) -> tuple[int, int]:
    now = now or datetime.now(UTC)
    added = 0
    for alias in sorted(found, key=lambda a: a.alias):
        added += session.execute(
            text(
                """
                INSERT INTO vulnerability_alias
                    (vulnerability_id, alias, namespace, source, first_seen_at, last_seen_at)
                VALUES (:id, :alias, :namespace, :source, :now, :now)
                ON CONFLICT (vulnerability_id, alias, source) DO UPDATE SET
                    namespace = EXCLUDED.namespace, last_seen_at = EXCLUDED.last_seen_at
                RETURNING (xmax = 0)
                """
            ),
            {
                "id": vulnerability_id,
                "alias": alias.alias,
                "namespace": alias.namespace,
                "source": SOURCE,
                "now": now,
            },
        ).scalar_one()
    removed = session.execute(
        text(
            "DELETE FROM vulnerability_alias WHERE vulnerability_id = :id"
            " AND source = :source AND NOT (alias = ANY(:kept))"
        ),
        {"id": vulnerability_id, "source": SOURCE, "kept": [a.alias for a in found]},
    ).rowcount
    session.execute(
        text("UPDATE vulnerability SET aliases_checked_at = :now WHERE id = :id"),
        {"id": vulnerability_id, "now": now},
    )
    return added, removed or 0


def external_aliases(session: Session, vulnerability_id: str) -> list[dict[str, Any]]:
    rows = session.execute(
        text(
            "SELECT alias, namespace, source, last_seen_at FROM vulnerability_alias"
            " WHERE vulnerability_id = :id ORDER BY namespace, alias"
        ),
        {"id": vulnerability_id},
    ).all()
    return [
        {"alias": r.alias, "namespace": r.namespace, "source": r.source, "seen_at": r.last_seen_at}
        for r in rows
    ]
