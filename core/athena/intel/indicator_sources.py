from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from athena.intel import attack
from athena.intel.indicators import (
    IndicatorValueError,
    NormalisedIndicator,
    classify_ip,
    normalise,
)
from athena.intel.stix import StixPatternError, parse_pattern, parse_timestamp

MISP = "misp"
OPENCTI = "opencti"

MISP_TYPES: dict[str, tuple[str | None, ...]] = {
    "ip-src": ("ip",),
    "ip-dst": ("ip",),
    "ip-src|port": ("ip", None),
    "ip-dst|port": ("ip", None),
    "domain": ("domain",),
    "hostname": ("domain",),
    "domain|ip": ("domain", "ip"),
    "hostname|port": ("domain", None),
    "url": ("url",),
    "md5": ("md5",),
    "sha1": ("sha1",),
    "sha256": ("sha256",),
    "filename|md5": (None, "md5"),
    "filename|sha1": (None, "sha1"),
    "filename|sha256": (None, "sha256"),
    "email": ("email",),
    "email-src": ("email",),
    "email-dst": ("email",),
}

MISP_CONFIDENCE_TAGS = {
    'estimative-language:confidence-in-analytic-judgment="high"': 90,
    'estimative-language:confidence-in-analytic-judgment="moderate"': 60,
    'estimative-language:confidence-in-analytic-judgment="low"': 30,
    'admiralty-scale:information-credibility="1"': 95,
    'admiralty-scale:information-credibility="2"': 80,
    'admiralty-scale:information-credibility="3"': 60,
    'admiralty-scale:information-credibility="4"': 40,
    'admiralty-scale:information-credibility="5"': 20,
}

MAX_LABELS = 20


@dataclass
class IndicatorRecord:
    source: str
    source_ref: str
    indicators: list[NormalisedIndicator] = field(default_factory=list)
    withdrawn_reason: str | None = None
    rejected: str | None = None
    unknown_attack_ids: tuple[str, ...] = ()
    asserted_at: datetime | None = None


@dataclass
class ParseSummary:
    rejected: Counter[str] = field(default_factory=Counter)
    unknown_attack_ids: Counter[str] = field(default_factory=Counter)

    def add(self, record: IndicatorRecord) -> None:
        if record.rejected:
            self.rejected[record.rejected] += 1
        for technique in record.unknown_attack_ids:
            self.unknown_attack_ids[technique] += 1


def _epoch(value: Any) -> datetime | None:
    try:
        return datetime.fromtimestamp(int(value), tz=UTC)
    except (TypeError, ValueError, OverflowError, OSError):
        return None


def _truthy(value: Any) -> bool:
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes")
    return bool(value)


def _attack(values: list[str]) -> tuple[tuple[str, ...], tuple[str, ...]]:
    checked = attack.validate(attack.ids_in(values))
    return checked.valid, (*checked.unknown, *checked.retired)


def _misp_values(kind: str, value: str) -> list[tuple[str, str]]:
    roles = MISP_TYPES[kind]
    parts = value.split("|") if len(roles) > 1 else [value]
    if len(parts) != len(roles):
        raise IndicatorValueError("composite value does not split into its parts")
    out: list[tuple[str, str]] = []
    for role, part in zip(roles, parts, strict=True):
        if role is None:
            continue
        if role == "ip":
            out.append(classify_ip(part))
        else:
            out.append((role, normalise(role, part)))
    return out


def _misp_tags(attribute: dict[str, Any]) -> list[str]:
    tags = attribute.get("Tag") or []
    return [str(t.get("name")) for t in tags if isinstance(t, dict) and t.get("name")]


def _misp_confidence(tags: list[str]) -> int | None:
    found = [MISP_CONFIDENCE_TAGS[t] for t in tags if t in MISP_CONFIDENCE_TAGS]
    return min(found) if found else None


def _misp_withdrawal(attribute: dict[str, Any]) -> str | None:
    if _truthy(attribute.get("deleted")):
        return "deleted in MISP"
    if "to_ids" in attribute and not _truthy(attribute.get("to_ids")):
        return "IDS flag cleared in MISP"
    warnings = attribute.get("warnings") or []
    if warnings:
        names = sorted(
            {
                str(w.get("warninglist_name") or w.get("name") or "unnamed")[:120]
                for w in warnings
                if isinstance(w, dict)
            }
            or {"unnamed"}
        )
        return "on a MISP warninglist: " + ", ".join(names[:3])
    return None


def parse_misp_attribute(attribute: dict[str, Any]) -> IndicatorRecord:
    ref = str(attribute.get("uuid") or "")
    record = IndicatorRecord(source=MISP, source_ref=ref)
    if not ref:
        record.rejected = "no_uuid"
        return record
    kind = str(attribute.get("type") or "")
    if kind not in MISP_TYPES:
        record.rejected = "unsupported_type"
        return record
    asserted = _epoch(attribute.get("timestamp"))
    record.asserted_at = asserted
    valid_from = parse_timestamp(attribute.get("first_seen")) or asserted
    if valid_from is None:
        record.rejected = "no_timestamp"
        return record
    try:
        values = _misp_values(kind, str(attribute.get("value") or ""))
    except IndicatorValueError:
        record.rejected = "value"
        return record
    tags = _misp_tags(attribute)
    attack_ids, unknown = _attack([t for t in tags if "mitre-attack" in t.lower()])
    record.unknown_attack_ids = unknown
    record.withdrawn_reason = _misp_withdrawal(attribute)
    labels = tuple(t[:64] for t in tags if "mitre-attack" not in t.lower())[:MAX_LABELS]
    record.indicators = [
        NormalisedIndicator(
            source=MISP,
            source_ref=ref,
            type=value_kind,
            value=value,
            valid_from=valid_from,
            confidence=_misp_confidence(tags),
            asserted_at=asserted or valid_from,
            attack_ids=attack_ids,
            labels=labels,
        )
        for value_kind, value in values
    ]
    return record


def parse_opencti_node(node: dict[str, Any]) -> IndicatorRecord:
    ref = str(node.get("standard_id") or node.get("id") or "")
    record = IndicatorRecord(source=OPENCTI, source_ref=ref)
    if not ref:
        record.rejected = "no_id"
        return record
    record.asserted_at = parse_timestamp(node.get("updated_at"))
    if _truthy(node.get("revoked")):
        record.withdrawn_reason = "revoked in OpenCTI"
        return record
    if str(node.get("pattern_type") or "").lower() != "stix":
        record.rejected = "pattern_type"
        return record
    try:
        pairs = parse_pattern(node.get("pattern") or "")
    except StixPatternError as exc:
        record.rejected = exc.reason
        return record
    valid_from = parse_timestamp(node.get("valid_from")) or record.asserted_at
    if valid_from is None:
        record.rejected = "valid_from"
        return record
    labels = [
        str(label.get("value"))
        for label in node.get("objectLabel") or []
        if isinstance(label, dict) and label.get("value")
    ]
    attack_ids, unknown = _attack(labels)
    record.unknown_attack_ids = unknown
    confidence = node.get("confidence")
    record.indicators = [
        NormalisedIndicator(
            source=OPENCTI,
            source_ref=ref,
            type=kind,
            value=value,
            valid_from=valid_from,
            valid_until=parse_timestamp(node.get("valid_until")),
            confidence=confidence if isinstance(confidence, int) else None,
            asserted_at=record.asserted_at or valid_from,
            attack_ids=attack_ids,
            labels=tuple(label[:64] for label in labels)[:MAX_LABELS],
        )
        for kind, value in pairs
    ]
    return record
