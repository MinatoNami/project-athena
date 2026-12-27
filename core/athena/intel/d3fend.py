from __future__ import annotations

from dataclasses import dataclass
from functools import cache

from athena.intel import attack
from athena.intel.pinned import PinnedFile, load_pinned

PIN = PinnedFile(
    name="d3fend-1.6.0-attack-mapping.json",
    version="1.6.0",
    source_url="https://d3fend.mitre.org/api/ontology/inference/d3fend-full-mappings.json",
    sha256="4dfa38513cebbd9cd60cb8b53456f8298e7a44933c7b7752e7d1f7be0229768e",
)


@dataclass(frozen=True)
class Countermeasure:
    id: str
    name: str
    tactic: str
    counters: tuple[str, ...]


@cache
def mapping() -> tuple[Countermeasure, ...]:
    body = load_pinned(PIN)
    return tuple(
        Countermeasure(
            id=str(row["id"]),
            name=str(row["name"]),
            tactic=str(row["tactic"]),
            counters=tuple(row.get("counters") or ()),
        )
        for row in body.get("countermeasures") or []
    )


@cache
def _by_technique() -> dict[str, tuple[Countermeasure, ...]]:
    index: dict[str, list[Countermeasure]] = {}
    for countermeasure in mapping():
        for technique_id in countermeasure.counters:
            index.setdefault(technique_id, []).append(countermeasure)
    return {key: tuple(value) for key, value in index.items()}


def version() -> str:
    return PIN.version


def countermeasures(technique_id: str) -> list[Countermeasure]:
    found = attack.technique(technique_id)
    if found is None:
        return []
    keys = [found.id] + ([found.parent] if found.parent else [])
    seen: dict[str, Countermeasure] = {}
    for key in keys:
        for countermeasure in _by_technique().get(key, ()):
            seen.setdefault(countermeasure.id, countermeasure)
    return sorted(seen.values(), key=lambda c: c.id)
