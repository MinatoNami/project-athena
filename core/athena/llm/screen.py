from __future__ import annotations

import hashlib
import re
import re._constants as sre_constants
import re._parser as sre_parser
import tomllib
import unicodedata
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field
from functools import cache
from pathlib import Path
from typing import Any

RULES_PATH = Path(__file__).parent / "rules" / "athena-screen.toml"
ATR_RULES_PATH = Path(__file__).parent / "rules" / "atr-subset.toml"
RULESET_PATHS = (RULES_PATH, ATR_RULES_PATH)

MAX_STRING_CHARS = 20_000
MAX_TOTAL_CHARS = 120_000
MAX_DEPTH = 12
MAX_MATCHES = 25
MAX_GAP = 80
MAX_WIDE_REPEATS = 2
EXCERPT_CHARS = 120

_REPEATS = {
    sre_constants.MAX_REPEAT,
    sre_constants.MIN_REPEAT,
    sre_constants.POSSESSIVE_REPEAT,
}
_FORBIDDEN = {sre_constants.GROUPREF, sre_constants.GROUPREF_EXISTS}


class RuleSetError(ValueError):
    pass


@dataclass(frozen=True)
class Rule:
    id: str
    version: int
    category: str
    description: str
    pattern: re.Pattern[str]
    upstream_id: str = ""


@dataclass(frozen=True)
class RuleSet:
    name: str
    version: str
    sha256: str
    rules: tuple[Rule, ...]
    upstream: dict[str, str] = field(default_factory=dict)

    def record(self) -> dict[str, str]:
        return {"name": self.name, "version": self.version, "sha256": self.sha256}


@dataclass(frozen=True)
class Match:
    ruleset: str
    rule_id: str
    rule_version: int
    category: str
    source: str
    location: str
    excerpt: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "ruleset": self.ruleset,
            "rule": self.rule_id,
            "rule_version": self.rule_version,
            "category": self.category,
            "source": self.source,
            "location": self.location,
            "excerpt": self.excerpt,
        }


@dataclass
class Screening:
    source: str
    ruleset: str
    ruleset_version: str
    ruleset_sha256: str
    rulesets: list[dict[str, str]] = field(default_factory=list)
    matches: list[Match] = field(default_factory=list)
    complete: bool = True

    @property
    def flagged(self) -> bool:
        return bool(self.matches)

    def rule_ids(self) -> list[str]:
        return sorted({m.rule_id for m in self.matches})


def _check_linear(node: Any, *, inside_wide_repeat: bool, wide: list[int]) -> None:
    for op, av in node:
        if op in _FORBIDDEN:
            raise RuleSetError("backreferences are not allowed")
        if op in _REPEATS:
            low, high, inner = av
            if high == sre_constants.MAXREPEAT or high > MAX_GAP:
                raise RuleSetError(f"repeats must be bounded at {MAX_GAP} or fewer")
            is_wide = high > 1
            if is_wide and inside_wide_repeat:
                raise RuleSetError("nested repeats are not allowed")
            if is_wide:
                wide.append(high)
            _check_linear(inner, inside_wide_repeat=inside_wide_repeat or is_wide, wide=wide)
        elif op is sre_constants.SUBPATTERN:
            _check_linear(av[3], inside_wide_repeat=inside_wide_repeat, wide=wide)
        elif op is sre_constants.BRANCH:
            for branch in av[1]:
                _check_linear(branch, inside_wide_repeat=inside_wide_repeat, wide=wide)
        elif op in (sre_constants.ASSERT, sre_constants.ASSERT_NOT):
            _check_linear(av[1], inside_wide_repeat=inside_wide_repeat, wide=wide)
        elif op is sre_constants.ATOMIC_GROUP:
            _check_linear(av, inside_wide_repeat=inside_wide_repeat, wide=wide)


def compile_rule_pattern(source: str) -> re.Pattern[str]:
    try:
        parsed = sre_parser.parse(source)
    except re.error as exc:
        raise RuleSetError(f"pattern does not compile: {exc}") from exc
    wide: list[int] = []
    _check_linear(parsed, inside_wide_repeat=False, wide=wide)
    if len(wide) > MAX_WIDE_REPEATS:
        raise RuleSetError(f"at most {MAX_WIDE_REPEATS} bounded gaps per rule")
    return re.compile(source)


def parse_rules(raw: bytes) -> RuleSet:
    try:
        data = tomllib.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise RuleSetError(f"rule file is not valid TOML: {exc}") from exc
    name, version = data.get("ruleset"), data.get("version")
    if not isinstance(name, str) or not isinstance(version, str):
        raise RuleSetError("rule file needs a ruleset name and version")
    rules: list[Rule] = []
    seen: set[str] = set()
    for entry in data.get("rule") or []:
        rule_id = entry.get("id")
        if not isinstance(rule_id, str) or not rule_id:
            raise RuleSetError("every rule needs an id")
        if rule_id in seen:
            raise RuleSetError(f"duplicate rule id {rule_id}")
        seen.add(rule_id)
        rule_version, pattern = entry.get("version"), entry.get("pattern")
        if not isinstance(rule_version, int) or not isinstance(pattern, str) or not pattern:
            raise RuleSetError(f"{rule_id}: needs an integer version and a pattern")
        try:
            compiled = compile_rule_pattern(pattern)
        except RuleSetError as exc:
            raise RuleSetError(f"{rule_id}: {exc}") from exc
        rules.append(
            Rule(
                id=rule_id,
                version=rule_version,
                category=str(entry.get("category") or "unclassified"),
                description=str(entry.get("description") or ""),
                pattern=compiled,
                upstream_id=str(entry.get("upstream_id") or ""),
            )
        )
    if not rules:
        raise RuleSetError("rule file holds no rules")
    upstream = data.get("upstream") or {}
    if not isinstance(upstream, dict):
        raise RuleSetError("upstream must be a table")
    return RuleSet(
        name=name,
        version=version,
        sha256=hashlib.sha256(raw).hexdigest(),
        rules=tuple(rules),
        upstream={str(k): str(v) for k, v in upstream.items()},
    )


@cache
def default_rules() -> RuleSet:
    return parse_rules(RULES_PATH.read_bytes())


@cache
def atr_rules() -> RuleSet:
    return parse_rules(ATR_RULES_PATH.read_bytes())


def default_rulesets() -> tuple[RuleSet, ...]:
    return (default_rules(), atr_rules())


def normalise(text: str) -> str:
    folded = unicodedata.normalize("NFKC", text)
    visible = "".join(ch for ch in folded if unicodedata.category(ch) != "Cf")
    return " ".join(visible.casefold().split())


def _strings(value: Any, location: str, depth: int) -> Iterator[tuple[str, str | None]]:
    if depth > MAX_DEPTH:
        yield location, None
        return
    if isinstance(value, str):
        yield location, value
    elif isinstance(value, dict):
        for key, inner in value.items():
            child = f"{location}.{key}" if location else str(key)
            if isinstance(key, str):
                yield f"{child}#key", key
            yield from _strings(inner, child, depth + 1)
    elif isinstance(value, list | tuple):
        for index, inner in enumerate(value):
            yield from _strings(inner, f"{location}[{index}]", depth + 1)


def _excerpt(text: str, start: int, end: int) -> str:
    margin = max(0, (EXCERPT_CHARS - (end - start)) // 2)
    return text[max(0, start - margin) : end + margin][:EXCERPT_CHARS]


def screen(
    value: Any, *, source: str, rules: RuleSet | Sequence[RuleSet] | None = None
) -> Screening:
    if rules is None:
        rulesets = default_rulesets()
    elif isinstance(rules, RuleSet):
        rulesets = (rules,)
    else:
        rulesets = tuple(rules)
    if not rulesets:
        raise RuleSetError("screening needs at least one rule set")
    primary = rulesets[0]
    result = Screening(
        source=source,
        ruleset=primary.name,
        ruleset_version=primary.version,
        ruleset_sha256=primary.sha256,
        rulesets=[ruleset.record() for ruleset in rulesets],
    )
    budget = MAX_TOTAL_CHARS
    for location, raw in _strings(value, "", 0):
        if budget <= 0:
            result.complete = False
            break
        if raw is None:
            result.complete = False
            continue
        if len(raw) > MAX_STRING_CHARS:
            result.complete = False
        window = raw[: min(MAX_STRING_CHARS, budget)]
        budget -= len(window)
        text = normalise(window)
        for ruleset, rule in ((rs, r) for rs in rulesets for r in rs.rules):
            found = rule.pattern.search(text)
            if found is None:
                continue
            if len(result.matches) >= MAX_MATCHES:
                result.complete = False
                return result
            result.matches.append(
                Match(
                    ruleset=ruleset.name,
                    rule_id=rule.id,
                    rule_version=rule.version,
                    category=rule.category,
                    source=source,
                    location=location or source,
                    excerpt=_excerpt(text, found.start(), found.end()),
                )
            )
    return result
