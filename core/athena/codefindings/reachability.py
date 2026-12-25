from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from sqlalchemy import distinct, func, select
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Session

from athena.audit import record
from athena.db.models import VULNERABILITY, Asset, Component, Evidence, Finding, Vulnerability

EVIDENCE_KIND = "reachability"

REACHABLE = "reachable"
NOT_REACHABLE = "not_reachable"
UNKNOWN = "unknown"

STATUSES = (REACHABLE, NOT_REACHABLE, UNKNOWN)

OSV_SCANNER = "osv-scanner"

_REACHABLE_WORDS = {
    "reachable",
    "potentially_reachable",
    "potentially reachable",
    "potentially-reachable",
    "called",
    "vulnerable_function_called",
}

_NOT_REACHABLE_WORDS = {
    "not_reachable",
    "not reachable",
    "unreachable",
    "not_called",
    "uncalled",
}

OSV_ECOSYSTEMS = {
    "npm": "npm",
    "pypi": "pypi",
    "go": "golang",
    "golang": "golang",
    "maven": "maven",
    "rubygems": "gem",
    "gem": "gem",
    "crates.io": "cargo",
    "cargo": "cargo",
    "nuget": "nuget",
    "packagist": "composer",
    "composer": "composer",
    "hex": "hex",
    "pub": "pub",
    "cran": "cran",
    "conancenter": "conan",
    "conan": "conan",
    "swifturl": "swift",
    "swift": "swift",
}

MEANING = {
    REACHABLE: (
        "Call analysis found a path from this code to the vulnerable function, or could "
        "not rule one out (potentially reachable counts as reachable)."
    ),
    NOT_REACHABLE: (
        "Static call analysis found no call path to the vulnerable function. It can miss "
        "reflection, dynamic dispatch, plugins and other entry points, so on its own it "
        "never rules this finding out or lowers its band."
    ),
    UNKNOWN: ("No reachability analysis covers this finding. That is unknown, not unreachable."),
}


@dataclass(frozen=True)
class ReachabilityObservation:
    ecosystem: str
    package: str
    version: str
    ids: tuple[str, ...]
    status: str
    source: str
    analysed: tuple[str, ...] = ()
    source_path: str | None = None

    def as_value(self, *, tool_version: str | None = None) -> dict[str, Any]:
        return {
            "status": self.status,
            "source": self.source,
            "tool_version": tool_version,
            "ids": list(self.ids),
            "analysed": list(self.analysed),
            "source_path": self.source_path,
            "package": {
                "ecosystem": self.ecosystem,
                "name": self.package,
                "version": self.version,
            },
        }


def normalise_status(raw: Any) -> str:
    if raw is True:
        return REACHABLE
    if raw is False:
        return NOT_REACHABLE
    if isinstance(raw, str):
        word = raw.strip().lower()
        if word in _REACHABLE_WORDS:
            return REACHABLE
        if word in _NOT_REACHABLE_WORDS:
            return NOT_REACHABLE
    return UNKNOWN


def combine(statuses: Iterable[str]) -> str:
    seen = set(statuses)
    if REACHABLE in seen:
        return REACHABLE
    if seen and seen <= {NOT_REACHABLE}:
        return NOT_REACHABLE
    return UNKNOWN


def normalise_ecosystem(ecosystem: str | None) -> str:
    word = (ecosystem or "").strip().lower()
    return OSV_ECOSYSTEMS.get(word, word)


def _group_status(analysis: Any) -> tuple[str, tuple[str, ...]]:
    if not isinstance(analysis, dict) or not analysis:
        return UNKNOWN, ()
    statuses = []
    analysed = []
    for vuln_id, entry in analysis.items():
        called = entry.get("called") if isinstance(entry, dict) else None
        statuses.append(normalise_status(called) if isinstance(called, bool) else UNKNOWN)
        analysed.append(str(vuln_id))
    return combine(statuses), tuple(sorted(analysed))


def _strings(values: Any) -> list[str]:
    if not isinstance(values, list):
        return []
    return [str(v) for v in values if isinstance(v, str) and v]


def parse_osv_scanner(report: Any) -> list[ReachabilityObservation]:
    observations: list[ReachabilityObservation] = []
    if not isinstance(report, dict):
        return observations
    for result in report.get("results") or []:
        if not isinstance(result, dict):
            continue
        source = result.get("source") if isinstance(result.get("source"), dict) else {}
        for entry in result.get("packages") or []:
            if not isinstance(entry, dict):
                continue
            package = entry.get("package") if isinstance(entry.get("package"), dict) else {}
            name = package.get("name")
            version = package.get("version")
            if not isinstance(name, str) or not isinstance(version, str):
                continue
            for group in entry.get("groups") or []:
                if not isinstance(group, dict):
                    continue
                ids = tuple(
                    dict.fromkeys(_strings(group.get("ids")) + _strings(group.get("aliases")))
                )
                if not ids:
                    continue
                analysis = group.get("experimentalAnalysis", group.get("experimental_analysis"))
                status, analysed = _group_status(analysis)
                observations.append(
                    ReachabilityObservation(
                        ecosystem=normalise_ecosystem(package.get("ecosystem")),
                        package=name,
                        version=version,
                        ids=ids,
                        status=status,
                        source=OSV_SCANNER,
                        analysed=analysed,
                        source_path=source.get("path")
                        if isinstance(source.get("path"), str)
                        else None,
                    )
                )
    return observations


def _matches(
    observation: ReachabilityObservation, component: Component, vulnerability: Vulnerability
) -> bool:
    if component.name.strip().lower() != observation.package.strip().lower():
        return False
    if component.version != observation.version:
        return False
    ours = normalise_ecosystem(component.ecosystem)
    if observation.ecosystem and ours and ours != observation.ecosystem:
        return False
    names = {vulnerability.id, *(vulnerability.aliases or [])}
    return bool(names & set(observation.ids))


def _evidence(
    finding: Finding, observation: ReachabilityObservation, *, tool_version: str | None
) -> Evidence:
    value = observation.as_value(tool_version=tool_version)
    blob = json.dumps(value, sort_keys=True, default=str)
    return Evidence(
        finding_id=finding.id,
        kind=EVIDENCE_KIND,
        claim=f"{observation.source} call analysis: {observation.status}",
        value=value,
        source_ref=observation.source,
        content_hash=hashlib.sha256(blob.encode()).hexdigest(),
    )


def record_reachability(
    session: Session,
    *,
    asset: Asset,
    observations: list[ReachabilityObservation],
    tool_version: str | None = None,
    actor: str = "system:reachability",
) -> dict[str, int]:
    counts = {"matched": 0, "unmatched": 0, REACHABLE: 0, NOT_REACHABLE: 0, UNKNOWN: 0}
    rows = session.execute(
        select(Finding, Component, Vulnerability)
        .join(Component, Component.id == Finding.component_id)
        .join(Vulnerability, Vulnerability.id == Finding.vulnerability_id)
        .where(Finding.asset_id == asset.id, Finding.kind == VULNERABILITY)
    ).all()
    by_finding: dict[Any, tuple[Finding, list[ReachabilityObservation]]] = {}
    for observation in observations:
        targets = [f for f, c, v in rows if _matches(observation, c, v)]
        if not targets:
            counts["unmatched"] += 1
            continue
        for finding in targets:
            by_finding.setdefault(finding.id, (finding, []))[1].append(observation)
    for finding, matched in by_finding.values():
        for source in {o.source for o in matched}:
            session.query(Evidence).filter(
                Evidence.finding_id == finding.id,
                Evidence.kind == EVIDENCE_KIND,
                Evidence.source_ref == source,
            ).delete(synchronize_session=False)
        for observation in matched:
            session.add(_evidence(finding, observation, tool_version=tool_version))
            counts["matched"] += 1
            counts[observation.status] += 1
    session.flush()
    record(
        session,
        actor=actor,
        action="REACHABILITY_RECORDED",
        subject=f"asset:{asset.id}",
        detail={
            "sources": sorted({o.source for o in observations}),
            "tool_version": tool_version,
            **counts,
        },
    )
    return counts


MAX_ANALYSES_RETURNED = 50


def reachability_for(
    session: Session, *, asset_id: Any, component_id: Any, vulnerability_id: str
) -> dict[str, Any]:
    findings = (
        session.execute(
            select(Finding.id).where(
                Finding.asset_id == asset_id,
                Finding.component_id == component_id,
                Finding.vulnerability_id == vulnerability_id,
                Finding.kind == VULNERABILITY,
            )
        )
        .scalars()
        .all()
    )
    analyses: list[dict[str, Any]] = []
    statuses: list[str] = []
    if findings:
        matching = (Evidence.finding_id.in_(findings), Evidence.kind == EVIDENCE_KIND)
        every_status = (
            select(func.jsonb_agg(distinct(Evidence.value["status"]), type_=JSONB))
            .where(*matching)
            .scalar_subquery()
        )
        evidence = session.execute(
            select(
                Evidence.value,
                Evidence.source_ref,
                Evidence.observed_at,
                every_status.label("every_status"),
            )
            .where(*matching)
            .order_by(Evidence.observed_at.desc(), Evidence.id)
            .limit(MAX_ANALYSES_RETURNED)
        ).all()
        if evidence:
            statuses = [normalise_status(raw) for raw in evidence[0].every_status]
        for item in evidence:
            value = item.value or {}
            analyses.append(
                {
                    "source": value.get("source") or item.source_ref,
                    "status": normalise_status(value.get("status")),
                    "tool_version": value.get("tool_version"),
                    "analysed": list(value.get("analysed") or []),
                    "source_path": value.get("source_path"),
                    "observed_at": item.observed_at.isoformat() if item.observed_at else None,
                }
            )
    status = combine(statuses)
    return {"status": status, "meaning": MEANING[status], "analyses": analyses}


def reachable_in_code(status: str) -> str | None:
    if status == REACHABLE:
        return "likely"
    return None
