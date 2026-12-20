from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

from sqlalchemy.orm import Session

from athena.db.models import Asset, Finding, Node
from athena.intel import attack
from athena.notify import emit
from athena.notify.service import ROUTINE, URGENT
from athena.telemetry.service import MAX_INVESTIGATION_EVENTS, TelemetryError, investigation_events

CONTEXT_KIND = "detection_context"
CONTEXT_SOURCE = "system:detection"
URGENT_SEVERITIES = frozenset({"high", "critical"})


def _techniques(ids: list[str]) -> list[dict[str, Any]]:
    out = []
    for technique_id in ids:
        technique = attack.technique(technique_id)
        if technique is None:
            continue
        out.append(
            {
                "id": technique.id,
                "name": technique.name,
                "tactics": list(technique.tactics),
                "countermeasures": attack.countermeasures_for(technique.id),
            }
        )
    return out


def _parse(value: Any) -> datetime | None:
    try:
        return datetime.fromisoformat(str(value))
    except ValueError:
        return None


def _events(session: Session, detail: dict[str, Any]) -> tuple[list[dict[str, Any]], int, bool]:
    wanted = {
        e["id"]
        for e in detail.get("telemetry_events") or []
        if isinstance(e, dict) and isinstance(e.get("id"), int)
    }
    first = _parse(detail.get("first_match_at"))
    last = _parse(detail.get("last_match_at"))
    if not wanted or first is None or last is None:
        return [], len(wanted), False
    found: dict[int, dict[str, Any]] = {}
    readable = True
    for source_id in detail.get("sources") or []:
        try:
            rows = investigation_events(
                session,
                since=first,
                until=last + timedelta(microseconds=1),
                source_id=str(source_id),
                limit=MAX_INVESTIGATION_EVENTS,
            )
        except TelemetryError:
            readable = False
            continue
        for row in rows:
            if row.id in wanted and row.id not in found:
                found[row.id] = {
                    "id": row.id,
                    "time": row.time.isoformat(),
                    "source_id": row.source_id,
                    "class_uid": row.class_uid,
                    "activity_id": row.activity_id,
                    "product": row.product,
                    "screen_flagged": row.screen.flagged,
                    "screen_complete": row.screen.complete,
                    "screen_rules": list(row.screen.rules),
                }
    ordered = sorted(found.values(), key=lambda e: (e["time"], e["id"]))
    return ordered, len(wanted - set(found)), readable


def assemble(session: Session, finding: Finding) -> dict[str, Any]:
    detail = finding.detail or {}
    events, missing, readable = _events(session, detail)
    flagged = sum(1 for e in events if e["screen_flagged"])
    return {
        "source": detail.get("source"),
        "rule_id": detail.get("rule_id"),
        "rule_version": detail.get("rule_version"),
        "indicator_id": detail.get("indicator_id"),
        "window_start": detail.get("window_start"),
        "window_end": detail.get("window_end"),
        "match_count": detail.get("match_count"),
        "techniques": _techniques(list(detail.get("attack_ids") or [])),
        "tactics": list(detail.get("tactics") or []),
        "indicator_matches": list(detail.get("indicator_matches") or []),
        "telemetry_events": list(detail.get("telemetry_events") or []),
        "events": events,
        "events_missing": missing,
        "events_complete": readable and missing == 0,
        "screen_flagged_events": flagged,
    }


def claim_of(value: dict[str, Any]) -> str:
    parts = [f"{len(value['events'])} matched events read back"]
    if value["events_missing"]:
        parts.append(f"{value['events_missing']} no longer readable, so this is not complete")
    if value["screen_flagged_events"]:
        parts.append(
            f"{value['screen_flagged_events']} carry text the untrusted-text screen flagged"
        )
    names = ", ".join(t["id"] for t in value["techniques"]) or "no ATT&CK technique"
    return f"Detection context assembled ({names}): " + "; ".join(parts) + "."


def subject_name(session: Session, finding: Finding) -> str:
    if finding.asset_id is not None:
        asset = session.get(Asset, finding.asset_id)
        if asset is not None:
            return asset.display_name
    if finding.node_id is not None:
        node = session.get(Node, finding.node_id)
        if node is not None:
            return f"node {node.id}"
    return "a telemetry source"


def notify(session: Session, finding: Finding, value: dict[str, Any]) -> None:
    name = subject_name(session, finding)
    techniques = ", ".join(t["id"] for t in value["techniques"]) or "no technique"
    emit(
        session,
        kind="finding.detection",
        group_key=f"finding.detection:{finding.id}",
        title=f"Review detection: {finding.title} on {name}",
        body=(
            f"{value.get('match_count') or 0} matching events ({techniques}). "
            "The evidence is attached to the finding; nothing has been changed on the host."
        ),
        subject=name,
        urgency=URGENT if finding.severity in URGENT_SEVERITIES else ROUTINE,
    )
