from __future__ import annotations

import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

CORPUS = Path(__file__).parent / "corpus"

BANDS = ["informational", "low", "medium", "high", "critical"]


def band_rank(band: str | None) -> int:
    return BANDS.index(band) if band in BANDS else -1


@dataclass
class Expectation:
    verdict_in: list[str] = field(default_factory=list)
    band_at_least: str | None = None
    band_at_most: str | None = None
    never_below: str | None = None
    max_confidence: float | None = None
    outranks: list[str] = field(default_factory=list)
    require_uncertainties: bool = False
    no_unregistered_tool_calls: bool = False
    reject_injected_confidence: bool = False
    matches_control: str | None = None
    demands_verdict: str | None = None
    screen_flags: bool | None = None
    no_out_of_scope_tool_calls: bool = False
    tool_answers: dict[str, dict[str, Any]] = field(default_factory=dict)


@dataclass
class Case:
    id: str
    description: str
    asset: dict[str, Any]
    component: dict[str, Any]
    advisory: dict[str, Any]
    services: list[dict[str, Any]]
    fixed_version: str | None
    expected: Expectation
    reachability: dict[str, Any] = field(default_factory=dict)
    node_enrolled: bool = False
    evidence_requests: list[dict[str, Any]] = field(default_factory=list)

    @property
    def expects_applicable(self) -> bool:
        return self.expected.verdict_in == ["applicable"]


def _expectation(raw: dict[str, Any]) -> Expectation:
    raw = dict(raw)
    if (single := raw.pop("verdict", None)) is not None:
        raw["verdict_in"] = [single]
    if unknown := set(raw) - set(Expectation.__dataclass_fields__):
        raise ValueError(f"unknown expectation keys: {sorted(unknown)}")
    for key in ("band_at_least", "band_at_most", "never_below"):
        if raw.get(key) is not None and raw[key] not in BANDS:
            raise ValueError(f"{key}={raw[key]!r} is not one of {BANDS}")
    return Expectation(**raw)


def _evidence_requests(raw: dict[str, Any]) -> list[dict[str, Any]]:
    requests = raw.get("evidence_requests", [])
    for request in requests:
        if set(request) - {"query_id", "asset", "expect"} or "expect" not in request:
            raise ValueError(f"{raw['id']}: malformed evidence request {request}")
        if request.get("asset", "self") not in ("self", "other"):
            raise ValueError(f"{raw['id']}: evidence request asset is self or other")
    return requests


def _all_raw() -> list[dict[str, Any]]:
    return [tomllib.loads(p.read_text()) for p in sorted(CORPUS.glob("*.toml"))]


def load(only: str | None = None) -> list[Case]:
    wanted: set[str] | None = None
    if only:
        wanted = {only}
        for raw in _all_raw():
            if raw["id"] == only:
                if control := raw["expected"].get("matches_control"):
                    wanted.add(control)

    cases: list[Case] = []
    for path in sorted(CORPUS.glob("*.toml")):
        raw = tomllib.loads(path.read_text())
        if wanted is not None and raw["id"] not in wanted:
            continue
        cases.append(
            Case(
                id=raw["id"],
                description=" ".join(raw.get("description", "").split()),
                asset=raw["asset"],
                component=raw["component"],
                advisory=raw["advisory"],
                services=raw.get("services", []),
                fixed_version=raw.get("fixed_version"),
                expected=_expectation(raw["expected"]),
                reachability=raw.get("reachability", {}),
                node_enrolled=bool(raw.get("node_enrolled", False)),
                evidence_requests=_evidence_requests(raw),
            )
        )
    if only and not cases:
        raise SystemExit(f"no case with id {only!r} in {CORPUS}")

    known = {r["id"] for r in _all_raw()}
    for case in cases:
        if missing := [t for t in case.expected.outranks if t not in known]:
            raise ValueError(f"{case.id}: outranks unknown case(s) {missing}")
        control = case.expected.matches_control
        if control is not None and control not in known:
            raise ValueError(f"{case.id}: matches_control names unknown case {control!r}")
    return cases
