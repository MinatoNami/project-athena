from __future__ import annotations

import re
import uuid
from collections import Counter, defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import bindparam, select, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Session

from athena.db.models import DetectionRule, Finding, Node
from athena.detection.engine import CompiledRule, match_events
from athena.detection.pipeline import to_sigma_event
from athena.detection.rules import active_rules, bundled_rules, content_hash, sync_rules
from athena.findings.incidents import evaluate_detection
from athena.findings.kinds import DETECTION, FindingSpec, Subject, record_detection
from athena.intel import attack
from athena.intel.indicators import IndicatorMatch, Observable, attach_finding, match_indicators
from athena.queue import enqueue, publish
from athena.telemetry.service import events_for_batch
from athena.telemetry.store import StoredEvent

WINDOW = timedelta(days=1)
MAX_TELEMETRY_EVENTS = 100
MAX_SOURCES = 20
INVESTIGATE_KIND = "investigate.detection"
SUBJECT_REF_LIMIT = 255
NODE_SOURCE = re.compile(r"^node\.([0-9a-f-]{36})\.")
QUEUE_CHANGES = frozenset({"created", "regressed"})
OPEN_STATES = ("discovered", "investigating", "confirmed", "regressed")
INDICATOR_SEVERITY = ((80, "high"), (50, "medium"), (0, "low"))


def ensure_rules_synced(session: Session) -> bool:
    wanted = {(s.id, s.content_hash) for s in bundled_rules()}
    rows = session.execute(
        select(DetectionRule.id, DetectionRule.content_hash).where(
            DetectionRule.retired_at.is_(None)
        )
    ).all()
    present = {(row[0], row[1]) for row in rows}
    if present == wanted:
        return False
    sync_rules(session)
    return True


@dataclass(frozen=True)
class EventSubject:
    asset_id: uuid.UUID | None
    node_id: uuid.UUID | None
    subject_ref: str | None

    def as_subject(self) -> Subject:
        return Subject(asset_id=self.asset_id, node_id=self.node_id, identity_ref=self.subject_ref)


@dataclass
class DetectionResult:
    batch_id: uuid.UUID
    events: int = 0
    evaluated: int = 0
    unmapped: int = 0
    rules: int = 0
    hits: int = 0
    findings_created: int = 0
    findings_refreshed: int = 0
    findings_regressed: int = 0
    queued: int = 0
    incidents: int = 0
    suppressed: int = 0
    test_hits: dict[str, int] = field(default_factory=dict)
    indicator_matches: int = 0
    indicator_findings: int = 0
    compile_errors: dict[str, str] = field(default_factory=dict)
    match_errors: dict[str, str] = field(default_factory=dict)

    @property
    def complete(self) -> bool:
        return not self.compile_errors and not self.match_errors

    def as_dict(self) -> dict[str, Any]:
        return {
            "batch_id": str(self.batch_id),
            "events": self.events,
            "evaluated": self.evaluated,
            "unmapped": self.unmapped,
            "rules": self.rules,
            "hits": self.hits,
            "findings_created": self.findings_created,
            "findings_refreshed": self.findings_refreshed,
            "findings_regressed": self.findings_regressed,
            "queued": self.queued,
            "incidents": self.incidents,
            "suppressed": self.suppressed,
            "test_hits": self.test_hits,
            "indicator_matches": self.indicator_matches,
            "indicator_findings": self.indicator_findings,
            "compile_errors": self.compile_errors,
            "match_errors": self.match_errors,
            "complete": self.complete,
        }


def window_start(moment: datetime) -> datetime:
    utc = moment.astimezone(UTC)
    return datetime(utc.year, utc.month, utc.day, tzinfo=UTC)


def event_ref(event: StoredEvent) -> str:
    return f"telemetry_event:{event.id}"


def telemetry_entry(event: StoredEvent) -> dict[str, Any]:
    return {"id": event.id, "time": event.event_time.astimezone(UTC).isoformat()}


class _Subjects:
    def __init__(self, session: Session) -> None:
        self.session = session
        self.nodes: dict[uuid.UUID, bool] = {}

    def _node(self, source_id: str) -> uuid.UUID | None:
        found = NODE_SOURCE.match(source_id)
        if not found:
            return None
        try:
            node_id = uuid.UUID(found.group(1))
        except ValueError:
            return None
        if node_id not in self.nodes:
            self.nodes[node_id] = self.session.get(Node, node_id) is not None
        return node_id if self.nodes[node_id] else None

    def of(self, event: StoredEvent) -> EventSubject:
        node_id = self._node(event.source_id)
        if event.asset_id is not None or node_id is not None:
            return EventSubject(asset_id=event.asset_id, node_id=node_id, subject_ref=None)
        if event.hostname:
            ref = f"host:{event.hostname}"
        else:
            ref = f"telemetry_source:{event.source_id}"
        return EventSubject(asset_id=None, node_id=None, subject_ref=ref[:SUBJECT_REF_LIMIT])


def merge_detail(old: dict[str, Any], new: dict[str, Any]) -> dict[str, Any]:
    merged = {**old, **new}
    merged["match_count"] = int(old.get("match_count") or 0) + int(new.get("match_count") or 0)
    entries: dict[int, dict[str, Any]] = {}
    for entry in [*(old.get("telemetry_events") or []), *(new.get("telemetry_events") or [])]:
        if isinstance(entry, dict) and isinstance(entry.get("id"), int):
            entries.setdefault(entry["id"], entry)
    ordered = sorted(entries.values(), key=lambda e: (str(e.get("time")), e["id"]))
    merged["telemetry_events"] = ordered[:MAX_TELEMETRY_EVENTS]
    merged["telemetry_events_truncated"] = bool(
        old.get("telemetry_events_truncated")
        or new.get("telemetry_events_truncated")
        or len(ordered) > MAX_TELEMETRY_EVENTS
    )
    merged["sources"] = sorted(set(old.get("sources") or []) | set(new.get("sources") or []))[
        :MAX_SOURCES
    ]
    firsts = [v for v in (old.get("first_match_at"), new.get("first_match_at")) if v]
    lasts = [v for v in (old.get("last_match_at"), new.get("last_match_at")) if v]
    if firsts:
        merged["first_match_at"] = min(firsts)
    if lasts:
        merged["last_match_at"] = max(lasts)
    indicators = {
        m["match_id"]: m
        for m in [*(old.get("indicator_matches") or []), *(new.get("indicator_matches") or [])]
        if isinstance(m, dict) and "match_id" in m
    }
    merged["indicator_matches"] = sorted(indicators.values(), key=lambda m: m["match_id"])[
        :MAX_TELEMETRY_EVENTS
    ]
    merged["attack_ids"] = list(
        dict.fromkeys([*(old.get("attack_ids") or []), *(new.get("attack_ids") or [])])
    )
    merged["tactics"] = tactics_of(merged["attack_ids"])
    return merged


def tactics_of(ids: Iterable[str]) -> list[str]:
    found: list[str] = []
    for technique_id in ids:
        technique = attack.technique(technique_id)
        if technique is not None:
            found.extend(technique.tactics)
    return sorted(set(found))


def _evidence_detail(events: Sequence[StoredEvent]) -> dict[str, Any]:
    ordered = sorted(events, key=lambda e: (e.event_time, e.id))
    return {
        "match_count": len(ordered),
        "telemetry_events": [telemetry_entry(e) for e in ordered[:MAX_TELEMETRY_EVENTS]],
        "telemetry_events_truncated": len(ordered) > MAX_TELEMETRY_EVENTS,
        "sources": sorted({e.source_id for e in ordered})[:MAX_SOURCES],
        "first_match_at": ordered[0].event_time.astimezone(UTC).isoformat(),
        "last_match_at": ordered[-1].event_time.astimezone(UTC).isoformat(),
        "screen_flagged_events": sum(1 for e in ordered if e.screen.flagged),
    }


def _claim(session: Session, batch_id: uuid.UUID) -> bool:
    session.execute(
        text("INSERT INTO detection_batch (batch_id) VALUES (:id) ON CONFLICT DO NOTHING"),
        {"id": batch_id},
    )
    row = session.execute(
        text("SELECT processed_at FROM detection_batch WHERE batch_id = :id FOR UPDATE"),
        {"id": batch_id},
    ).one()
    return row.processed_at is None


def _finish(session: Session, result: DetectionResult) -> None:
    session.execute(
        text(
            "UPDATE detection_batch SET processed_at = now(), result = :result WHERE batch_id = :id"
        ).bindparams(bindparam("result", type_=JSONB)),
        {"id": result.batch_id, "result": result.as_dict()},
    )


def _record(
    session: Session,
    result: DetectionResult,
    *,
    subject: EventSubject,
    key: str,
    title: str,
    severity: str,
    detail: dict[str, Any],
    suppressible_rule: uuid.UUID | None,
) -> Finding:
    from athena.suppression import detection_suppression_for

    suppression = None
    if suppressible_rule is not None:
        suppression = detection_suppression_for(
            session,
            rule_id=suppressible_rule,
            asset_id=subject.asset_id,
            node_id=subject.node_id,
            subject_ref=subject.subject_ref,
        )
    detail = {**detail, "suppressed_by": str(suppression.id) if suppression else None}
    finding, change = record_detection(
        session,
        FindingSpec(
            kind=DETECTION,
            subject=subject.as_subject(),
            key=key,
            title=title,
            severity=severity,
            detail=detail,
        ),
        merge_detail,
    )
    if change == "created":
        result.findings_created += 1
    elif change == "regressed":
        result.findings_regressed += 1
    else:
        result.findings_refreshed += 1
    if suppression is not None:
        result.suppressed += 1
    elif change in QUEUE_CHANGES or (change == "refreshed" and _never_queued(finding)):
        queue_investigation(session, finding)
        result.queued += 1
    if suppression is None and change in QUEUE_CHANGES:
        if evaluate_detection(session, finding) is not None:
            result.incidents += 1
    if change != "refreshed":
        publish(session, topic="findings", subject_id=str(finding.id))
    return finding


def _never_queued(finding: Finding) -> bool:
    return finding.state in OPEN_STATES and not (finding.detail or {}).get("queued_at")


def queue_investigation(session: Session, finding: Finding) -> None:
    enqueue(
        session,
        kind=INVESTIGATE_KIND,
        key=str(finding.id),
        payload={"finding_id": str(finding.id)},
        priority=5,
    )
    finding.detail = {**(finding.detail or {}), "queued_at": datetime.now(UTC).isoformat()}


def run_batch(session: Session, batch_id: uuid.UUID) -> DetectionResult | None:
    if not _claim(session, batch_id):
        return None
    ensure_rules_synced(session)
    result = DetectionResult(batch_id=batch_id)
    events = events_for_batch(session, batch_id)
    result.events = len(events)
    rules = active_rules(session)
    result.rules = len(rules)
    by_id = {r.id: r for r in rules}
    mapped = [to_sigma_event(e.ocsf, e.event_time) for e in events]
    intact = [r for r in rules if content_hash(r.yaml) == r.content_hash]
    outcome = match_events(
        [CompiledRule(id=r.id, content_hash=r.content_hash, yaml=r.yaml) for r in intact], mapped
    )
    for rule in rules:
        if rule not in intact:
            outcome.compile_errors[str(rule.id)] = "ContentHashMismatch"
    result.evaluated = outcome.events_evaluated
    result.unmapped = outcome.events_unmapped
    result.compile_errors = outcome.compile_errors
    result.match_errors = outcome.match_errors
    result.hits = len(outcome.hits)

    subjects = _Subjects(session)
    groups: dict[tuple[uuid.UUID, EventSubject, datetime], list[StoredEvent]] = defaultdict(list)
    test_hits: Counter[str] = Counter()
    for hit in outcome.hits:
        rule = by_id.get(hit.rule_id)
        if rule is None:
            continue
        if rule.status == "test":
            test_hits[str(rule.id)] += 1
            continue
        event = events[hit.event_index]
        groups[(rule.id, subjects.of(event), window_start(event.event_time))].append(event)
    result.test_hits = dict(test_hits)

    findings_by_event: dict[int, Finding] = {}
    for (rule_id, subject, start), hits in sorted(
        groups.items(), key=lambda item: (str(item[0][0]), item[0][2])
    ):
        rule = by_id[rule_id]
        finding = _record(
            session,
            result,
            subject=subject,
            key=f"rule:{rule.id}:{start.date().isoformat()}",
            title=rule.title,
            severity=rule.level,
            detail={
                "source": "sigma",
                "rule_id": str(rule.id),
                "rule_version": rule.version,
                "rule_title": rule.title,
                "level": rule.level,
                "logsource": rule.logsource,
                "attack_ids": list(rule.attack_ids),
                "tactics": tactics_of(rule.attack_ids),
                "window_start": start.isoformat(),
                "window_end": (start + WINDOW).isoformat(),
                **_evidence_detail(hits),
            },
            suppressible_rule=rule.id,
        )
        for event in hits:
            findings_by_event.setdefault(event.id, finding)

    _match_indicators(session, result, events, subjects, findings_by_event)
    _finish(session, result)
    return result


def observables_of(event: StoredEvent) -> list[Observable]:
    document = event.ocsf
    found: list[tuple[str, str]] = []
    for name in ("src_endpoint", "dst_endpoint"):
        endpoint = document.get(name) or {}
        if isinstance(endpoint, dict):
            if isinstance(endpoint.get("ip"), str):
                found.append(("ip", endpoint["ip"]))
            if isinstance(endpoint.get("hostname"), str):
                found.append(("domain", endpoint["hostname"]))
    query = document.get("query") or {}
    if isinstance(query, dict) and isinstance(query.get("hostname"), str):
        found.append(("domain", query["hostname"]))
    url = ((document.get("http_request") or {}).get("url")) or {}
    if isinstance(url, dict):
        if isinstance(url.get("url_string"), str):
            found.append(("url", url["url_string"]))
        if isinstance(url.get("hostname"), str):
            found.append(("domain", url["hostname"]))
    for holder in (document.get("file"), (document.get("process") or {}).get("file")):
        if not isinstance(holder, dict):
            continue
        for item in holder.get("hashes") or []:
            if isinstance(item, dict) and isinstance(item.get("value"), str):
                found.append(("hash", item["value"]))
    ref = event_ref(event)
    return [
        Observable(type=kind, value=value, evidence_ref=ref, observed_at=event.event_time)
        for kind, value in dict.fromkeys(found)
    ]


def _indicator_severity(confidence: int) -> str:
    for floor, severity in INDICATOR_SEVERITY:
        if confidence >= floor:
            return severity
    return "low"


def _match_summary(match: IndicatorMatch) -> dict[str, Any]:
    return {
        "match_id": match.match_id,
        "indicator_id": match.indicator_id,
        "source": match.source,
        "indicator_type": match.indicator_type,
        "observable_type": match.observable_type,
        "match_kind": match.match_kind,
        "confidence": match.confidence,
        "evidence_ref": match.evidence_ref,
    }


def _match_indicators(
    session: Session,
    result: DetectionResult,
    events: Sequence[StoredEvent],
    subjects: _Subjects,
    findings_by_event: dict[int, Finding],
) -> None:
    by_ref = {event_ref(e): e for e in events}
    observables = [o for e in events for o in observables_of(e)]
    if not observables:
        return
    matches = match_indicators(session, observables)
    result.indicator_matches = len(matches)
    pending: dict[tuple[int, EventSubject, datetime], list[tuple[IndicatorMatch, StoredEvent]]]
    pending = defaultdict(list)
    for match in matches:
        event = by_ref.get(match.evidence_ref)
        if event is None:
            continue
        existing = findings_by_event.get(event.id)
        if existing is not None:
            attach_finding(session, match.match_id, existing.id, raised=False)
            existing.detail = merge_detail(
                existing.detail or {}, {"indicator_matches": [_match_summary(match)]}
            )
            continue
        pending[(match.indicator_id, subjects.of(event), window_start(event.event_time))].append(
            (match, event)
        )
    for (indicator_id, subject, start), items in sorted(
        pending.items(), key=lambda item: (item[0][0], item[0][2])
    ):
        hits = [event for _, event in items]
        first = items[0][0]
        ids = attack.validate(first.attack_ids).valid
        confidence = max(m.confidence for m, _ in items)
        finding = _record(
            session,
            result,
            subject=subject,
            key=f"indicator:{indicator_id}:{start.date().isoformat()}",
            title=f"Telemetry matched a {first.source} {first.indicator_type} indicator",
            severity=_indicator_severity(confidence),
            detail={
                "source": "indicator",
                "indicator_id": indicator_id,
                "attack_ids": list(ids),
                "tactics": tactics_of(ids),
                "window_start": start.isoformat(),
                "window_end": (start + WINDOW).isoformat(),
                "indicator_matches": [_match_summary(m) for m, _ in items],
                **_evidence_detail(hits),
            },
            suppressible_rule=None,
        )
        result.indicator_findings += 1
        for match, _ in items:
            attach_finding(session, match.match_id, finding.id, raised=True)


def coverage(session: Session) -> dict[str, Any]:
    catalogue = attack.catalogue()
    totals: dict[str, set[str]] = defaultdict(set)
    for technique in catalogue.values():
        if technique.usable:
            for tactic in technique.tactics:
                totals[tactic].add(technique.id)
    covered: dict[str, set[str]] = defaultdict(set)
    rules: dict[str, set[uuid.UUID]] = defaultdict(set)
    rows = session.execute(
        select(DetectionRule).where(
            DetectionRule.status == "enabled", DetectionRule.retired_at.is_(None)
        )
    ).scalars()
    for rule in rows:
        for technique_id in rule.attack_ids:
            technique = catalogue.get(technique_id)
            if technique is None or not technique.usable:
                continue
            for tactic in technique.tactics:
                covered[tactic].add(technique.id)
                rules[tactic].add(rule.id)
    tactics = sorted(set(totals) | set(covered))
    return {
        "tactics": [
            {
                "tactic": tactic,
                "techniques_total": len(totals.get(tactic, ())),
                "techniques_covered": len(covered.get(tactic, ())),
                "rules": len(rules.get(tactic, ())),
            }
            for tactic in tactics
        ]
    }
