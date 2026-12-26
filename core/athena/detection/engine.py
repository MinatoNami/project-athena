from __future__ import annotations

import hashlib
import threading
import uuid
from collections.abc import Sequence
from dataclasses import dataclass, field

from sigma.collection import SigmaCollection
from sigma.matching import SigmaMatcher
from sigma.policy.profiles import SafePolicy
from sigma.rule import SigmaRule

from athena.detection.pipeline import MappedEvent, ocsf_pipeline

CACHE_SIZE = 4


@dataclass(frozen=True)
class CompiledRule:
    id: uuid.UUID
    content_hash: str
    yaml: str


@dataclass(frozen=True)
class Hit:
    rule_id: uuid.UUID
    event_index: int


@dataclass
class MatchOutcome:
    hits: list[Hit] = field(default_factory=list)
    compile_errors: dict[str, str] = field(default_factory=dict)
    match_errors: dict[str, str] = field(default_factory=dict)
    events_evaluated: int = 0
    events_unmapped: int = 0

    @property
    def complete(self) -> bool:
        return not self.compile_errors and not self.match_errors


class _Compiled:
    def __init__(self, rules: Sequence[CompiledRule]) -> None:
        parsed = []
        self.compile_errors: dict[str, str] = {}
        for rule in rules:
            try:
                found = SigmaCollection.from_yaml(rule.yaml)
                if found.errors:
                    raise found.errors[0]
                parsed.extend(found.rules)
            except Exception as exc:  # noqa: BLE001
                self.compile_errors[str(rule.id)] = type(exc).__name__
        self.matcher = SigmaMatcher(
            SigmaCollection(parsed),
            pipeline=ocsf_pipeline(),
            policy=SafePolicy,
            collect_errors=True,
        )
        for error in self.matcher.errors:
            self.compile_errors[str(error.rule.id)] = type(error.error).__name__
        self.lock = threading.Lock()


_cache: dict[tuple[tuple[str, str], ...], _Compiled] = {}
_cache_lock = threading.Lock()


def _compiled(rules: Sequence[CompiledRule]) -> _Compiled:
    key = tuple(sorted((str(r.id), hashlib.sha256(r.yaml.encode()).hexdigest()) for r in rules))
    with _cache_lock:
        found = _cache.get(key)
        if found is None:
            found = _Compiled(rules)
            if len(_cache) >= CACHE_SIZE:
                _cache.pop(next(iter(_cache)))
            _cache[key] = found
        return found


def match_events(
    rules: Sequence[CompiledRule], events: Sequence[MappedEvent | None]
) -> MatchOutcome:
    outcome = MatchOutcome()
    if not rules:
        outcome.events_unmapped = sum(1 for e in events if e is None)
        return outcome
    compiled = _compiled(rules)
    outcome.compile_errors = dict(compiled.compile_errors)
    with compiled.lock:
        before = len(compiled.matcher.errors)
        for index, mapped in enumerate(events):
            if mapped is None:
                outcome.events_unmapped += 1
                continue
            outcome.events_evaluated += 1
            for match in compiled.matcher.match(mapped.event):
                if isinstance(match.rule, SigmaRule) and match.rule.id is not None:
                    outcome.hits.append(Hit(rule_id=match.rule.id, event_index=index))
        for error in compiled.matcher.errors[before:]:
            outcome.match_errors[str(error.rule.id)] = type(error.error).__name__
        del compiled.matcher.errors[before:]
        compiled.matcher._failed_rules.clear()
    return outcome
