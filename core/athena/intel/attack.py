from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from functools import cache

from athena.intel.pinned import PinnedFile, load_pinned

PIN = PinnedFile(
    name="attack-enterprise-v20.json",
    version="20",
    source_url=(
        "https://github.com/mitre-attack/attack-stix-data/raw/master/"
        "enterprise-attack/enterprise-attack-20.0.json"
    ),
    sha256="807add686b509d0542b03e10a722f1d38b8a84697044ca229497f74434892944",
)

TECHNIQUE_ID = re.compile(r"^T\d{4}(?:\.\d{3})?$")
TECHNIQUE_IN_TEXT = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")


@dataclass(frozen=True)
class Technique:
    id: str
    name: str
    tactics: tuple[str, ...]
    deprecated: bool = False
    revoked: bool = False
    revoked_by: str | None = None

    @property
    def parent(self) -> str | None:
        return self.id.split(".", 1)[0] if "." in self.id else None

    @property
    def usable(self) -> bool:
        return not (self.deprecated or self.revoked)


@dataclass(frozen=True)
class Validation:
    valid: tuple[str, ...]
    unknown: tuple[str, ...]
    retired: tuple[str, ...]

    @property
    def ok(self) -> bool:
        return not self.unknown and not self.retired


def _parse(body: dict) -> dict[str, Technique]:
    out: dict[str, Technique] = {}
    for row in body.get("techniques") or []:
        tid = str(row["id"])
        if not TECHNIQUE_ID.match(tid):
            raise ValueError(f"malformed technique id {tid!r}")
        out[tid] = Technique(
            id=tid,
            name=str(row["name"]),
            tactics=tuple(row.get("tactics") or ()),
            deprecated=bool(row.get("deprecated")),
            revoked=bool(row.get("revoked")),
            revoked_by=row.get("revoked_by"),
        )
    return out


@cache
def catalogue() -> dict[str, Technique]:
    return _parse(load_pinned(PIN))


def version() -> str:
    return PIN.version


def normalise_id(value: str) -> str | None:
    candidate = str(value or "").strip().upper()
    return candidate if TECHNIQUE_ID.match(candidate) else None


def technique(technique_id: str) -> Technique | None:
    key = normalise_id(technique_id)
    return catalogue().get(key) if key else None


def validate(ids: Iterable[str]) -> Validation:
    valid: list[str] = []
    unknown: list[str] = []
    retired: list[str] = []
    for raw in ids:
        found = technique(raw)
        if found is None:
            unknown.append(str(raw))
        elif not found.usable:
            retired.append(found.id)
        else:
            valid.append(found.id)
    return Validation(
        valid=tuple(dict.fromkeys(valid)),
        unknown=tuple(dict.fromkeys(unknown)),
        retired=tuple(dict.fromkeys(retired)),
    )


def ids_in(values: Iterable[str]) -> list[str]:
    found: list[str] = []
    for value in values:
        found.extend(TECHNIQUE_IN_TEXT.findall(str(value or "").upper()))
    return list(dict.fromkeys(found))


def countermeasures_for(technique_id: str) -> list[dict[str, str]]:
    from athena.intel import d3fend

    return [{"id": c.id, "name": c.name} for c in d3fend.countermeasures(technique_id)]
