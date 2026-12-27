from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from athena.intel import cvss
from athena.intel.authority import authority_for
from athena.intel.model import NormalisedAdvisory, NormalisedRange

SOURCE = "nvd"
CPE_ECOSYSTEM = "cpe"
RECORD_PREFIX = "NVD:"
MAX_WINDOW = timedelta(days=120)
MAX_PAGE = 2000

_CVE = re.compile(r"^CVE-\d{4}-\d{4,19}$")
_ANY = {"*", "-", ""}
_METRIC_ORDER = ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40")


@dataclass(frozen=True)
class Window:
    start: datetime
    end: datetime

    def params(self) -> dict[str, str]:
        return {"lastModStartDate": stamp(self.start), "lastModEndDate": stamp(self.end)}


def stamp(moment: datetime) -> str:
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.") + (
        f"{moment.astimezone(UTC).microsecond // 1000:03d}Z"
    )


def parse_cursor(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return moment if moment.tzinfo else moment.replace(tzinfo=UTC)


def windows(start: datetime, end: datetime, *, size: timedelta, limit: int) -> Iterator[Window]:
    step = min(size, MAX_WINDOW)
    cursor = start
    emitted = 0
    while cursor < end and emitted < limit:
        upper = min(cursor + step, end)
        yield Window(cursor, upper)
        cursor = upper
        emitted += 1


def split_cpe(criteria: str) -> list[str]:
    fields: list[str] = []
    current: list[str] = []
    escaped = False
    for char in criteria:
        if escaped:
            current.append(char)
            escaped = False
        elif char == "\\":
            current.append(char)
            escaped = True
        elif char == ":":
            fields.append("".join(current))
            current = []
        else:
            current.append(char)
    fields.append("".join(current))
    return fields


def cpe_product(criteria: str | None) -> tuple[str, str] | None:
    if not isinstance(criteria, str) or not criteria.startswith("cpe:2.3:"):
        return None
    fields = split_cpe(criteria)
    if len(fields) < 6:
        return None
    vendor, product, version = fields[3].lower(), fields[4].lower(), fields[5]
    if vendor in _ANY or product in _ANY:
        return None
    return f"{vendor}:{product}", version


def cpe_package(criteria: str | None) -> str | None:
    found = cpe_product(criteria)
    return found[0] if found else None


def _time(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return moment if moment.tzinfo else moment.replace(tzinfo=UTC)


def _ranges(cve: dict[str, Any]) -> list[NormalisedRange]:
    authority = authority_for(SOURCE)
    found: dict[tuple, NormalisedRange] = {}
    for configuration in cve.get("configurations") or []:
        for node in configuration.get("nodes") or []:
            if node.get("negate"):
                continue
            for match in node.get("cpeMatch") or []:
                if match.get("vulnerable") is not True:
                    continue
                product = cpe_product(match.get("criteria"))
                if product is None:
                    continue
                package, version = product
                if match.get("versionStartExcluding"):
                    continue
                start = match.get("versionStartIncluding")
                end_excluding = match.get("versionEndExcluding")
                end_including = match.get("versionEndIncluding")
                if start or end_excluding or end_including:
                    introduced, fixed, last = start or "0", end_excluding, end_including
                elif version in _ANY:
                    introduced, fixed, last = "0", None, None
                else:
                    introduced = last = version.replace("\\", "")
                    fixed = None
                entry = NormalisedRange(
                    ecosystem=CPE_ECOSYSTEM,
                    package=package,
                    introduced=introduced,
                    fixed=fixed,
                    last_affected=last,
                    source=SOURCE,
                    authority=authority,
                )
                found[(package, introduced, fixed, last)] = entry
    return list(found.values())


def _vectors(metrics: dict[str, Any]) -> tuple[str | None, float | None, str | None]:
    for key in _METRIC_ORDER:
        entries = [e for e in metrics.get(key) or [] if isinstance(e, dict)]
        entries.sort(key=lambda e: 0 if e.get("type") == "Primary" else 1)
        for entry in entries:
            data = entry.get("cvssData") or {}
            vector = data.get("vectorString")
            if not isinstance(vector, str):
                continue
            score = data.get("baseScore")
            severity = data.get("baseSeverity") or entry.get("baseSeverity")
            return (
                vector,
                float(score) if isinstance(score, int | float) else None,
                severity.lower() if isinstance(severity, str) else None,
            )
    return None, None, None


def _cwes(cve: dict[str, Any]) -> list[str]:
    out: list[str] = []
    for weakness in cve.get("weaknesses") or []:
        for description in weakness.get("description") or []:
            value = description.get("value")
            if isinstance(value, str) and value.startswith("CWE-") and value not in out:
                out.append(value)
    return out


def record_id(item: Any) -> str | None:
    cve = item.get("cve") if isinstance(item, dict) else None
    cve_id = cve.get("id") if isinstance(cve, dict) else None
    return cve_id if isinstance(cve_id, str) else None


def parse(item: dict[str, Any]) -> NormalisedAdvisory | None:
    cve = item.get("cve") if isinstance(item.get("cve"), dict) else item
    cve_id = cve.get("id")
    if not isinstance(cve_id, str) or not _CVE.match(cve_id):
        return None
    record = RECORD_PREFIX + cve_id
    modified = _time(cve.get("lastModified"))
    if (cve.get("vulnStatus") or "").lower() == "rejected":
        return NormalisedAdvisory(
            id=cve_id,
            source=SOURCE,
            source_record=record,
            modified_at=modified,
            source_withdrawn_at=modified or datetime.now(UTC),
        )

    vector, score, severity = _vectors(cve.get("metrics") or {})
    summary = next(
        (
            d.get("value")
            for d in cve.get("descriptions") or []
            if d.get("lang") == "en" and isinstance(d.get("value"), str)
        ),
        None,
    )
    return NormalisedAdvisory(
        id=cve_id,
        details=summary[:20000] if summary else None,
        cwe=_cwes(cve),
        cvss_vector=vector,
        cvss_score=score if vector and cvss.base_score(vector) is None else None,
        scoring_vector=cvss.choose([vector]) if vector else None,
        severity=severity,
        published_at=_time(cve.get("published")),
        modified_at=modified,
        references=[
            {"type": "WEB", "url": r.get("url")}
            for r in cve.get("references") or []
            if isinstance(r, dict) and isinstance(r.get("url"), str)
        ][:50],
        ranges=_ranges(cve),
        source=SOURCE,
        source_record=record,
    )


def parse_page(body: dict[str, Any]) -> tuple[list[NormalisedAdvisory], int]:
    advisories: list[NormalisedAdvisory] = []
    skipped = 0
    for item in body.get("vulnerabilities") or []:
        parsed = parse(item) if isinstance(item, dict) else None
        if parsed is None:
            skipped += 1
        else:
            advisories.append(parsed)
    return advisories, skipped
