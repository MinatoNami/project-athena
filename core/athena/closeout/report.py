from __future__ import annotations

import hashlib
import json
import uuid
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from athena.closeout.actions import action_providers
from athena.closeout.catalogue import (
    Catalogue,
    load_catalogue,
    normalise_countermeasure,
    normalise_technique,
)
from athena.closeout.timeline import Window, event_dict, events, verify_range
from athena.db.models import Evidence, Finding, InvestigationRecord
from athena.findings.history import episodes, transitions
from athena.findings.kinds import CLOSED_STATES
from athena.telemetry.service import MAX_REFERENCED_EVENTS, EventRef, referenced_events

SCHEMA = "athena.closeout/1"
MAX_RELATED = 50
TECHNIQUE_KEYS = ("attack", "attack_techniques", "techniques", "tags")
COUNTERMEASURE_KEYS = ("d3fend", "countermeasures")
RELATED_KEY = "related_findings"
TELEMETRY_KEY = "telemetry_events"


@dataclass(frozen=True)
class Scope:
    basis: str
    primary: Finding
    findings: list[Finding]
    missing: list[str]
    note: str


def _uuids(values: Iterable[Any]) -> list[uuid.UUID]:
    out: list[uuid.UUID] = []
    for v in values:
        try:
            out.append(uuid.UUID(str(v)))
        except ValueError:
            continue
    return out


def resolve_scope(session: Session, primary: Finding, related: Iterable[str] = ()) -> Scope:
    linked = primary.detail.get(RELATED_KEY) if isinstance(primary.detail, dict) else None
    wanted = _uuids(list(linked) if isinstance(linked, list) else [])
    wanted += _uuids(related)
    wanted = sorted({w for w in wanted if w != primary.id}, key=str)[:MAX_RELATED]
    found = (
        list(session.execute(select(Finding).where(Finding.id.in_(wanted))).scalars())
        if wanted
        else []
    )
    seen = {f.id for f in found}
    missing = [str(w) for w in wanted if w not in seen]
    findings = sorted([primary, *found], key=lambda f: (f.first_seen, str(f.id)))
    if primary.kind == "incident":
        basis = "incident"
        note = (
            "An incident finding and the findings it links in its detail "
            f"({RELATED_KEY}) or that were named with it."
        )
    else:
        basis = "finding"
        note = (
            "This reports on a finding and any related findings named with it. Incidents "
            "are opened by deterministic detection and compromise rules and report on "
            f"the findings they link in {RELATED_KEY}."
        )
    return Scope(basis=basis, primary=primary, findings=findings, missing=missing, note=note)


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value else None


def _finding_dict(f: Finding, history: list[Any]) -> dict[str, Any]:
    spans = episodes(f.first_seen, f.id, history)
    latest = spans[-1] if spans else None

    def days(end: datetime | None) -> float | None:
        if latest is None or end is None:
            return None
        return round((end - latest.opened_at).total_seconds() / 86400, 2)

    return {
        "id": str(f.id),
        "kind": f.kind,
        "class_uid": f.class_uid,
        "title": f.title,
        "severity": f.severity,
        "state": f.state,
        "closed": f.state in CLOSED_STATES,
        "vulnerability_id": f.vulnerability_id,
        "asset_id": str(f.asset_id) if f.asset_id else None,
        "node_id": str(f.node_id) if f.node_id else None,
        "cloud_resource_ref": f.cloud_resource_ref,
        "identity_ref": f.identity_ref,
        "first_seen": _iso(f.first_seen),
        "state_changed_at": _iso(f.state_changed_at),
        "episodes": len(spans),
        "latest_opened_at": _iso(latest.opened_at) if latest else None,
        "time_to_mitigate_days": days(latest.mitigated_at) if latest else None,
        "time_to_remediate_days": days(latest.resolved_at) if latest else None,
    }


def _window(findings: list[Finding]) -> Window:
    start = min(f.first_seen for f in findings)
    if all(f.state in CLOSED_STATES for f in findings):
        return Window(start, max(f.state_changed_at for f in findings))
    return Window(start, None)


def _ids_from(container: Any, keys: tuple[str, ...], normalise: Any) -> set[str]:
    if not isinstance(container, dict):
        return set()
    out: set[str] = set()
    for key in keys:
        value = container.get(key)
        items = value if isinstance(value, list) else [value]
        for item in items:
            if isinstance(item, dict):
                item = item.get("id")
            ident = normalise(item)
            if ident:
                out.add(ident)
    return out


def _attack(
    catalogue: Catalogue, findings: list[Finding], evidence: list[Evidence]
) -> dict[str, Any]:
    sources: dict[str, set[str]] = {}
    declared: dict[str, set[str]] = {}
    containers = [(f"finding:{f.id}", f.detail) for f in findings]
    containers += [(f"evidence:{e.id}", e.value) for e in evidence]
    for ref, container in containers:
        for t in _ids_from(container, TECHNIQUE_KEYS, normalise_technique):
            sources.setdefault(t, set()).add(ref)
        for c in _ids_from(container, COUNTERMEASURE_KEYS, normalise_countermeasure):
            declared.setdefault(c, set()).add(ref)

    techniques = []
    suggested: dict[str, set[str]] = {}
    names: dict[str, str | None] = {}
    for tid in sorted(sources):
        known = catalogue.technique(tid)
        counters = catalogue.countermeasures(tid)
        for c in counters:
            suggested.setdefault(c.id, set()).add(tid)
            names[c.id] = names.get(c.id) or c.name
        techniques.append(
            {
                "id": tid,
                "name": known.name if known else None,
                "tactics": list(known.tactics) if known else [],
                "resolved": known is not None,
                "sources": sorted(sources[tid]),
                "countermeasures": [c.id for c in counters],
            }
        )
    countermeasures = []
    for cid in sorted(set(suggested) | set(declared)):
        if cid not in names:
            known_c = catalogue.countermeasure(cid)
            names[cid] = known_c.name if known_c else None
        countermeasures.append(
            {
                "id": cid,
                "name": names.get(cid),
                "for_techniques": sorted(suggested.get(cid, set())),
                "declared_by": sorted(declared.get(cid, set())),
            }
        )
    return {
        "catalogue": {
            "available": catalogue.available,
            "source": catalogue.source,
            "note": getattr(catalogue, "reason", ""),
        },
        "techniques": techniques,
        "countermeasures": countermeasures,
        "note": (
            "Techniques come from finding tags and evidence. None found means none were "
            "tagged, not that none were used."
            if not techniques
            else ""
        ),
    }


def _telemetry(
    session: Session, findings: list[Finding], evidence: list[Evidence]
) -> dict[str, Any]:
    referrers: dict[EventRef, set[str]] = {}
    invalid = 0
    containers = [(f"finding:{f.id}", f.detail) for f in findings]
    containers += [(f"evidence:{e.id}", e.value) for e in evidence]
    for ref, container in containers:
        raw = container.get(TELEMETRY_KEY) if isinstance(container, dict) else None
        if raw is None:
            continue
        for item in raw if isinstance(raw, list) else [raw]:
            parsed = EventRef.parse(item)
            if parsed is None:
                invalid += 1
                continue
            referrers.setdefault(parsed, set()).add(ref)
    if not referrers and not invalid:
        return {
            "referenced": 0,
            "events": [],
            "missing": [],
            "invalid_refs": 0,
            "truncated": False,
            "note": "No telemetry referenced.",
        }
    ordered = sorted(referrers, key=lambda r: (r.time, r.id))
    found, missing = referenced_events(session, ordered)
    by_key = {(e.id, e.time): e for e in found}
    events = []
    for ref in ordered[:MAX_REFERENCED_EVENTS]:
        event = by_key.get((ref.id, ref.time))
        if event is not None:
            events.append({**event.as_dict(), "referenced_by": sorted(referrers[ref])})
    notes = ["Screened events referenced by finding or evidence; their content is untrusted data."]
    if missing:
        notes.append(
            "Some referenced events were not found: they may be past retention or the "
            "reference may be wrong. Missing events are not evidence of absence."
        )
    if invalid:
        notes.append(f"{invalid} malformed telemetry reference(s) were ignored.")
    return {
        "referenced": len(ordered),
        "events": events,
        "missing": [{**r.as_dict(), "referenced_by": sorted(referrers[r])} for r in missing],
        "invalid_refs": invalid,
        "truncated": len(ordered) > MAX_REFERENCED_EVENTS,
        "note": " ".join(notes),
    }


def _evidence(session: Session, findings: list[Finding]) -> tuple[list[Evidence], list[Any]]:
    ids = [f.id for f in findings]
    rows = list(
        session.execute(
            select(Evidence)
            .where(Evidence.finding_id.in_(ids))
            .order_by(Evidence.observed_at, Evidence.id)
        ).scalars()
    )
    investigation_ids = sorted(
        {f.investigation_id for f in findings if f.investigation_id}, key=str
    )
    investigations = (
        list(
            session.execute(
                select(InvestigationRecord)
                .where(InvestigationRecord.id.in_(investigation_ids))
                .order_by(InvestigationRecord.created_at, InvestigationRecord.id)
            ).scalars()
        )
        if investigation_ids
        else []
    )
    return rows, investigations


def content_hash(report: dict[str, Any]) -> str:
    body = {k: v for k, v in report.items() if k not in ("generated_at", "content_hash")}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode()).hexdigest()


def build_report(
    session: Session,
    scope: Scope,
    *,
    catalogue: Catalogue | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    catalogue = catalogue or load_catalogue()
    findings = scope.findings
    history = transitions(session, [f.id for f in findings])
    window = _window(findings)
    rows, truncated = events(session, findings, window)
    timeline = [event_dict(e) for e in rows]
    chain = verify_range(
        session,
        rows[0].seq if rows else None,
        rows[-1].seq if rows else None,
    )
    evidence, investigations = _evidence(session, findings)
    report: dict[str, Any] = {
        "schema": SCHEMA,
        "generated_at": (now or datetime.now(UTC)).isoformat(),
        "scope": {
            "basis": scope.basis,
            "primary_finding_id": str(scope.primary.id),
            "finding_ids": [str(f.id) for f in findings],
            "missing_related": scope.missing,
            "window_start": _iso(window.start),
            "window_end": _iso(window.end),
            "note": scope.note,
        },
        "status": {
            "closed": all(f.state in CLOSED_STATES for f in findings),
            "open_findings": sorted(str(f.id) for f in findings if f.state not in CLOSED_STATES),
        },
        "findings": [_finding_dict(f, history.get(f.id, [])) for f in findings],
        "timeline": {"events": timeline, "truncated": truncated, "chain": chain},
        "actions": [p.collect(session, findings, timeline).as_dict() for p in action_providers()],
        "evidence": {
            "items": [
                {
                    "id": str(e.id),
                    "finding_id": str(e.finding_id),
                    "kind": e.kind,
                    "claim": e.claim,
                    "value": e.value,
                    "source_ref": e.source_ref,
                    "content_hash": e.content_hash,
                    "observed_at": _iso(e.observed_at),
                }
                for e in evidence
            ],
            "investigations": [
                {
                    "id": str(i.id),
                    "vulnerability_id": i.vulnerability_id,
                    "verdict": i.verdict,
                    "verdict_confidence": i.verdict_confidence,
                    "model": i.model,
                    "rationale": i.rationale,
                    "created_at": _iso(i.created_at),
                }
                for i in investigations
            ],
            "telemetry": _telemetry(session, findings, evidence),
        },
        "attack": _attack(catalogue, findings, evidence),
    }
    report["content_hash"] = content_hash(report)
    return report
