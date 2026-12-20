from __future__ import annotations

import importlib
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from types import ModuleType
from typing import Any, Protocol

CATALOGUE_MODULE = "athena.intel.attack"
TECHNIQUE_ID = re.compile(r"^T\d{4}(?:\.\d{3})?$")
D3FEND_ID = re.compile(r"^D3-[A-Z0-9]{1,24}$")
TECHNIQUE_FUNCTIONS = ("technique", "get_technique", "lookup_technique")
COUNTERMEASURE_FUNCTIONS = ("countermeasures_for", "d3fend_for", "countermeasures")
D3FEND_FUNCTIONS = ("d3fend_technique", "countermeasure", "get_countermeasure")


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
    reason: str = "The ATT&CK and D3FEND catalogue is not installed; ids are shown bare."

    def technique(self, technique_id: str) -> Technique | None:
        return None

    def countermeasures(self, technique_id: str) -> list[Countermeasure]:
        return []

    def countermeasure(self, countermeasure_id: str) -> Countermeasure | None:
        return None


def _field(item: Any, name: str) -> Any:
    if isinstance(item, Mapping):
        return item.get(name)
    return getattr(item, name, None)


def _text(value: Any) -> str | None:
    return value if isinstance(value, str) and value else None


def _tactics(value: Any) -> tuple[str, ...]:
    if isinstance(value, str):
        return (value,)
    if isinstance(value, Iterable):
        return tuple(sorted({v for v in value if isinstance(v, str) and v}))
    return ()


@dataclass
class ModuleCatalogue:
    module: ModuleType
    available: bool = True
    source: str | None = CATALOGUE_MODULE
    reason: str = ""
    _cache: dict[str, Any] = field(default_factory=dict)

    def _call(self, names: tuple[str, ...], arg: str) -> Any:
        for name in names:
            fn = getattr(self.module, name, None)
            if callable(fn):
                try:
                    return fn(arg)
                except (KeyError, LookupError, ValueError, TypeError):
                    return None
        return None

    def technique(self, technique_id: str) -> Technique | None:
        found = self._call(TECHNIQUE_FUNCTIONS, technique_id)
        if found is None:
            return None
        return Technique(
            id=technique_id,
            name=_text(_field(found, "name")),
            tactics=_tactics(_field(found, "tactics")),
        )

    def countermeasures(self, technique_id: str) -> list[Countermeasure]:
        found = self._call(COUNTERMEASURE_FUNCTIONS, technique_id)
        if not isinstance(found, Iterable) or isinstance(found, (str, bytes, Mapping)):
            return []
        out: dict[str, Countermeasure] = {}
        for item in found:
            ident = item if isinstance(item, str) else _text(_field(item, "id"))
            if not ident or not D3FEND_ID.match(ident):
                continue
            name = None if isinstance(item, str) else _text(_field(item, "name"))
            out[ident] = Countermeasure(id=ident, name=name)
        return [out[k] for k in sorted(out)]

    def countermeasure(self, countermeasure_id: str) -> Countermeasure | None:
        found = self._call(D3FEND_FUNCTIONS, countermeasure_id)
        if found is None:
            return None
        return Countermeasure(id=countermeasure_id, name=_text(_field(found, "name")))


def load_catalogue(module_name: str = CATALOGUE_MODULE) -> Catalogue:
    try:
        module = importlib.import_module(module_name)
    except ImportError:
        return BareCatalogue()
    if not any(callable(getattr(module, n, None)) for n in TECHNIQUE_FUNCTIONS):
        return BareCatalogue(
            reason=f"{module_name} has no technique lookup this report knows; ids are bare."
        )
    return ModuleCatalogue(module=module, source=module_name)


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
