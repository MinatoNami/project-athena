from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from typing import Any

from athena.intel import cvss
from athena.intel.feeds import CISA_ADP, parse_vulnrichment

_CWE = re.compile(r"^CWE-\d{1,6}$")
_CVSS_KEYS = ("cvssV3_1", "cvssV3_0", "cvssV4_0")


@dataclass
class CisaAdp:
    ssvc: dict[str, Any] | None = None
    kev_date_added: date | None = None
    kev_reference: str | None = None
    cwe: list[str] = field(default_factory=list)
    cvss_vectors: list[str] = field(default_factory=list)

    @property
    def kev(self) -> bool:
        return self.kev_date_added is not None or self.kev_reference is not None

    def empty(self) -> bool:
        return not (self.ssvc or self.kev or self.cwe or self.cvss_vectors)


def _containers(record: dict[str, Any]) -> list[dict[str, Any]]:
    adp = (record.get("containers") or {}).get("adp") or []
    return [
        c
        for c in adp
        if isinstance(c, dict) and (c.get("providerMetadata") or {}).get("shortName") == CISA_ADP
    ]


def _date(value: Any) -> date | None:
    if not isinstance(value, str):
        return None
    try:
        return date.fromisoformat(value.strip()[:10])
    except ValueError:
        return None


def parse(record: dict[str, Any] | None) -> CisaAdp | None:
    if not isinstance(record, dict):
        return None
    containers = _containers(record)
    if not containers:
        return None
    out = CisaAdp(ssvc=parse_vulnrichment(record))
    for container in containers:
        for metric in container.get("metrics") or []:
            if not isinstance(metric, dict):
                continue
            other = metric.get("other") or {}
            if (other.get("type") or "").lower() == "kev":
                content = other.get("content") or {}
                out.kev_date_added = _date(content.get("dateAdded")) or out.kev_date_added
                reference = content.get("reference")
                if isinstance(reference, str):
                    out.kev_reference = reference
            for key in _CVSS_KEYS:
                vector = (metric.get(key) or {}).get("vectorString")
                if isinstance(vector, str) and vector not in out.cvss_vectors:
                    out.cvss_vectors.append(vector)
        for problem in container.get("problemTypes") or []:
            for description in (problem or {}).get("descriptions") or []:
                cwe = (description or {}).get("cweId")
                if isinstance(cwe, str) and _CWE.match(cwe) and cwe not in out.cwe:
                    out.cwe.append(cwe)
    return None if out.empty() else out


def apply(vulnerability: Any, adp: CisaAdp | None, *, now: datetime | None = None) -> set[str]:
    now = now or datetime.now(UTC)
    changed: set[str] = set()
    assessment = adp.ssvc if adp else None
    if assessment is not None:
        exploited = assessment.get("exploitation") in ("poc", "active")
        if vulnerability.exploit_public != exploited:
            vulnerability.exploit_public = exploited
            changed.add("exploit_public")
    vulnerability.ssvc_cisa = assessment
    vulnerability.ssvc_checked_at = now
    if adp is None:
        return changed

    if adp.kev and not vulnerability.kev:
        vulnerability.kev = True
        vulnerability.kev_added_at = vulnerability.kev_added_at or now
        vulnerability.kev_date_added = vulnerability.kev_date_added or adp.kev_date_added
        changed.add("kev")

    if adp.cwe and not vulnerability.cwe:
        vulnerability.cwe = list(adp.cwe)
        changed.add("cwe")

    vector = cvss.choose(adp.cvss_vectors)
    if vector and vulnerability.cvss_vector is None and vulnerability.cvss_score is None:
        score = cvss.base_score(vector)
        vulnerability.cvss_vector = vector
        if score is not None:
            vulnerability.cvss_score = score
            vulnerability.cvss_scoring_vector = vector
            vulnerability.severity = vulnerability.severity or cvss.severity_of(score)
        changed.add("cvss")
    return changed
