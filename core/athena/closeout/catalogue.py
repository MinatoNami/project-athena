from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Protocol

from athena.intel import attack, d3fend
from athena.intel.pinned import PinnedDataError

TECHNIQUE_ID = re.compile(r"^T\d{4}(?:\.\d{3})?$")
D3FEND_ID = re.compile(r"^D3-[A-Z0-9]{1,24}$")


@dataclass(frozen=True)
class Technique:
    id: str
    name: str | None = None
    tactics: tuple[str, ...] = ()


@dataclass(frozen=True)
class Countermeasure:
    id: str
    name: str | None = None


class Catalogue(Protocol):
    available: bool
    source: str | None

    def technique(self, technique_id: str) -> Technique | None: ...

    def countermeasures(self, technique_id: str) -> list[Countermeasure]: ...

    def countermeasure(self, countermeasure_id: str) -> Countermeasure | None: ...


@dataclass
class BareCatalogue:
    available: bool = False
    source: str | None = None
    reason: str = "The ATT&CK and D3FEND catalogue is not loaded; ids are shown bare."

    def technique(self, technique_id: str) -> Technique | None:
        return None

    def countermeasures(self, technique_id: str) -> list[Countermeasure]:
        return []

    def countermeasure(self, countermeasure_id: str) -> Countermeasure | None:
        return None


@dataclass
class IntelCatalogue:
    available: bool = True
    source: str | None = None
    reason: str = ""

    def technique(self, technique_id: str) -> Technique | None:
        found = attack.technique(technique_id)
        if found is None:
            return None
        return Technique(id=found.id, name=found.name, tactics=tuple(sorted(found.tactics)))

    def countermeasures(self, technique_id: str) -> list[Countermeasure]:
        out = {
            item["id"]: Countermeasure(id=item["id"], name=item["name"])
            for item in attack.countermeasures_for(technique_id)
            if D3FEND_ID.match(item["id"])
        }
        return [out[k] for k in sorted(out)]

    def countermeasure(self, countermeasure_id: str) -> Countermeasure | None:
        for item in d3fend.mapping():
            if item.id == countermeasure_id:
                return Countermeasure(id=item.id, name=item.name)
        return None


def load_catalogue() -> Catalogue:
    try:
        attack.catalogue()
        d3fend.mapping()
    except PinnedDataError as exc:
        return BareCatalogue(
            reason=f"The pinned ATT&CK or D3FEND data did not load ({exc}); ids are shown bare."
        )
    return IntelCatalogue(
        source=f"MITRE ATT&CK {attack.version()} and D3FEND {d3fend.version()} (pinned)"
    )


def normalise_technique(raw: Any) -> str | None:
    if not isinstance(raw, str):
        return None
    candidate = raw.strip()
    if candidate.lower().startswith("attack."):
        candidate = candidate[len("attack.") :]
    candidate = candidate.upper()
    return candidate if TECHNIQUE_ID.match(candidate) else None


def normalise_countermeasure(raw: Any) -> str | None:
    if not isinstance(raw, str):
        return None
    candidate = raw.strip()
    if candidate.lower().startswith("d3fend."):
        candidate = candidate[len("d3fend.") :]
    if candidate[:3].upper() == "D3-":
        candidate = "D3-" + candidate[3:]
    return candidate if D3FEND_ID.match(candidate) else None
