from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from athena.intel import attack
from athena.intel.indicators import IndicatorValueError, NormalisedIndicator, normalise

MAX_PATTERN_LENGTH = 4096
MAX_COMPARISONS = 64

PATHS = {
    "ipv4-addr:value": "ipv4",
    "ipv6-addr:value": "ipv6",
    "domain-name:value": "domain",
    "url:value": "url",
    "email-addr:value": "email",
    "file:hashes.md5": "md5",
    "file:hashes.sha-1": "sha1",
    "file:hashes.sha1": "sha1",
    "file:hashes.sha-256": "sha256",
    "file:hashes.sha256": "sha256",
    "process:command_line": "process",
}

QUALIFIERS = {"WITHIN", "REPEATS", "START", "STOP", "FOLLOWEDBY", "TIMES", "SECONDS"}
OPERATORS = {"LIKE", "MATCHES", "IN", "ISSUBSET", "ISSUPERSET", "NOT", "EXISTS"}

_TOKEN = re.compile(
    r"""
    (?P<ws>\s+)
  | (?P<string>'(?:[^'\\]|\\.)*')
  | (?P<path>[a-z][a-z0-9-]*:(?:[A-Za-z0-9_]+|'[^']*')
      (?:\.(?:[A-Za-z0-9_-]+|'[^']*')|\[(?:\d+|\*)\])*)
  | (?P<op>!=|<=|>=|=|<|>)
  | (?P<open>\[)
  | (?P<close>\])
  | (?P<paren>[()])
  | (?P<comma>,)
  | (?P<word>[A-Za-z_][A-Za-z0-9_]*)
  | (?P<number>\d+)
    """,
    re.VERBOSE,
)


class StixPatternError(ValueError):
    def __init__(self, reason: str, message: str = "") -> None:
        super().__init__(message or reason)
        self.reason = reason


def _tokens(pattern: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    position = 0
    while position < len(pattern):
        found = _TOKEN.match(pattern, position)
        if found is None:
            raise StixPatternError("syntax", f"unexpected character at {position}")
        kind = found.lastgroup or ""
        if kind != "ws":
            out.append((kind, found.group()))
        position = found.end()
    return out


def _unquote(literal: str) -> str:
    body = literal[1:-1]
    out: list[str] = []
    index = 0
    while index < len(body):
        char = body[index]
        if char == "\\":
            nxt = body[index + 1] if index + 1 < len(body) else ""
            if nxt not in ("'", "\\"):
                raise StixPatternError("syntax", "unsupported escape in a string")
            out.append(nxt)
            index += 2
            continue
        out.append(char)
        index += 1
    return "".join(out)


def _path_key(path: str) -> str:
    return path.replace("'", "").lower()


def _value(kind: str, raw: str) -> str:
    if kind in ("ipv4", "ipv6") and "/" in raw:
        address, _, prefix = raw.partition("/")
        if (kind, prefix) not in (("ipv4", "32"), ("ipv6", "128")):
            raise StixPatternError("cidr", "network ranges are not matched")
        raw = address
    try:
        return normalise(kind, raw)
    except IndicatorValueError as exc:
        raise StixPatternError("value", str(exc)) from exc


def parse_pattern(pattern: str) -> list[tuple[str, str]]:
    if not isinstance(pattern, str) or not pattern.strip():
        raise StixPatternError("empty")
    if len(pattern) > MAX_PATTERN_LENGTH:
        raise StixPatternError("too_long")
    tokens = _tokens(pattern)
    for kind, text in tokens:
        upper = text.upper()
        if kind == "word" and upper == "AND":
            raise StixPatternError("and", "AND needs every comparison to hold together")
        if kind == "word" and upper in QUALIFIERS:
            raise StixPatternError("qualifier", f"{upper} is not supported")
        if kind == "word" and upper in OPERATORS:
            raise StixPatternError("operator", f"{upper} is not supported")
        if kind == "op" and text != "=":
            raise StixPatternError("operator", f"{text} is not supported")
        if kind == "paren":
            raise StixPatternError("grouping", "parenthesised groups are not supported")

    out: list[tuple[str, str]] = []
    index = 0

    def expect(kind: str) -> str:
        nonlocal index
        if index >= len(tokens) or tokens[index][0] != kind:
            raise StixPatternError("syntax", f"expected {kind}")
        text = tokens[index][1]
        index += 1
        return text

    def is_or() -> bool:
        return (
            index < len(tokens) and tokens[index][0] == "word" and tokens[index][1].upper() == "OR"
        )

    while True:
        expect("open")
        while True:
            path = expect("path")
            expect("op")
            literal = expect("string")
            kind = PATHS.get(_path_key(path))
            if kind is None:
                raise StixPatternError("path", f"{path} is not a supported object path")
            out.append((kind, _value(kind, _unquote(literal))))
            if len(out) > MAX_COMPARISONS:
                raise StixPatternError("too_long")
            if not is_or():
                break
            index += 1
        expect("close")
        if index == len(tokens):
            break
        if not is_or():
            raise StixPatternError("syntax", "expected OR between observations")
        index += 1
    return list(dict.fromkeys(out))


def parse_timestamp(value: Any) -> datetime | None:
    if not value or not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def attack_ids_from_references(references: Any) -> list[str]:
    ids: list[str] = []
    for reference in references or []:
        if not isinstance(reference, dict):
            continue
        if str(reference.get("source_name") or "").lower() != "mitre-attack":
            continue
        found = attack.normalise_id(str(reference.get("external_id") or ""))
        if found:
            ids.append(found)
    return ids


@dataclass
class BundleResult:
    records: dict[str, list[NormalisedIndicator]] = field(default_factory=dict)
    withdrawn: dict[str, str] = field(default_factory=dict)
    rejected: Counter[str] = field(default_factory=Counter)
    unknown_attack_ids: Counter[str] = field(default_factory=Counter)


def _latest(objects: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    latest: dict[str, dict[str, Any]] = {}
    for obj in objects:
        key = obj.get("id")
        if not isinstance(key, str):
            continue
        current = latest.get(key)
        if current is None or str(obj.get("modified") or "") >= str(current.get("modified") or ""):
            latest[key] = obj
    return latest


def parse_bundle(bundle: dict[str, Any], *, source: str = "cisa_stix") -> BundleResult:
    if not isinstance(bundle, dict) or bundle.get("type") != "bundle":
        raise StixPatternError("syntax", "not a STIX bundle")
    objects = [o for o in bundle.get("objects") or [] if isinstance(o, dict)]
    latest = _latest(objects)

    technique_of: dict[str, list[str]] = {}
    for obj in latest.values():
        if obj.get("type") == "attack-pattern" and not obj.get("revoked"):
            technique_of[obj["id"]] = attack_ids_from_references(obj.get("external_references"))
    indicates: dict[str, list[str]] = {}
    for obj in latest.values():
        if obj.get("type") != "relationship" or obj.get("relationship_type") != "indicates":
            continue
        if obj.get("revoked"):
            continue
        target = technique_of.get(str(obj.get("target_ref")))
        if target:
            indicates.setdefault(str(obj.get("source_ref")), []).extend(target)

    result = BundleResult()
    for obj in latest.values():
        if obj.get("type") != "indicator":
            continue
        ref = obj["id"]
        if obj.get("revoked"):
            result.withdrawn[ref] = "revoked by the publisher"
            result.records[ref] = []
            continue
        if (obj.get("pattern_type") or "stix") != "stix":
            result.rejected["pattern_type"] += 1
            continue
        try:
            pairs = parse_pattern(obj.get("pattern") or "")
        except StixPatternError as exc:
            result.rejected[exc.reason] += 1
            continue
        valid_from = parse_timestamp(obj.get("valid_from")) or parse_timestamp(obj.get("created"))
        if valid_from is None:
            result.rejected["valid_from"] += 1
            continue
        named = attack_ids_from_references(obj.get("external_references"))
        named += indicates.get(ref, [])
        named += attack.ids_in(obj.get("labels") or [])
        checked = attack.validate(named)
        for unknown in (*checked.unknown, *checked.retired):
            result.unknown_attack_ids[unknown] += 1
        confidence = obj.get("confidence")
        result.records[ref] = [
            NormalisedIndicator(
                source=source,
                source_ref=ref,
                type=kind,
                value=value,
                valid_from=valid_from,
                valid_until=parse_timestamp(obj.get("valid_until")),
                confidence=confidence if isinstance(confidence, int) else None,
                asserted_at=parse_timestamp(obj.get("modified")) or valid_from,
                attack_ids=checked.valid,
                labels=tuple(str(x)[:64] for x in (obj.get("labels") or [])[:20]),
            )
            for kind, value in pairs
        ]
    return result
