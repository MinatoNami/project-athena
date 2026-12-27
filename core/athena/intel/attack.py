from __future__ import annotations

import re
import tomllib
from collections.abc import Iterable
from dataclasses import dataclass
from functools import cache, lru_cache
from pathlib import Path
from typing import Any, Protocol

from athena.intel.pinned import PinnedFile, load_pinned

PIN = PinnedFile(
    name="attack-enterprise-v20.json",
    version="20",
    source_url=(
        "https://github.com/mitre-attack/attack-stix-data/raw/master/"
        "enterprise-attack/enterprise-attack-20.0.json"
    ),
    sha256="6651f84c5141ea0c1f031b5c27e28093b31b1408e044790fa12b98a602a84350",
)

TECHNIQUE_ID = re.compile(r"^T\d{4}(?:\.\d{3})?$")
TECHNIQUE_IN_TEXT = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")

DATA = Path(__file__).parent / "data"
MAPPING_PATH = DATA / "cwe_techniques.toml"
NOTICE_PATH = DATA / "NOTICE-attack.md"
COPYRIGHT = (
    "© 2026 The MITRE Corporation. This work is reproduced and distributed with the "
    "permission of The MITRE Corporation."
)
LICENSE = "https://attack.mitre.org/resources/legal-and-branding/terms-of-use/"

_CWE = re.compile(r"^CWE-(\d{1,6})$")

NO_MAPPING = "no mapping"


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

    def as_dict(self) -> dict[str, Any]:
        return {"id": self.id, "name": self.name, "tactics": list(self.tactics)}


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


class AttackCatalogue(Protocol):
    def describe(self) -> dict[str, Any]: ...

    def techniques_for(
        self, *, cwes: list[str], known_exploited: bool, malicious: bool
    ) -> dict[str, Any]: ...


def normalise_cwe(raw: Any) -> str | None:
    if not isinstance(raw, str):
        return None
    word = raw.strip().upper()
    if word.isdigit():
        word = f"CWE-{word}"
    match = _CWE.match(word)
    return f"CWE-{int(match.group(1))}" if match else None


class VendoredAttackCatalogue:
    def __init__(self, *, mapping_path: Path = MAPPING_PATH) -> None:
        mapping = tomllib.loads(mapping_path.read_text(encoding="utf-8"))
        self.version = version()
        self.copyright = COPYRIGHT
        self.license = LICENSE
        self.mapping_name = str(mapping["mapping"])
        self.mapping_version = int(mapping["version"])
        self.mapping_method = str(mapping["method"])
        self.techniques: dict[str, Technique] = {
            tid: t for tid, t in catalogue().items() if t.usable
        }
        self.by_cwe: dict[str, tuple[str, ...]] = {}
        for row in mapping["weakness"]:
            cwe = normalise_cwe(row["cwe"])
            if cwe is None:
                raise ValueError(f"mapping row has a malformed CWE {row['cwe']!r}")
            missing = [t for t in row["techniques"] if t not in self.techniques]
            if missing:
                raise ValueError(f"{cwe} names techniques not in the catalogue: {missing}")
            self.by_cwe[cwe] = tuple(row["techniques"])

    def describe(self) -> dict[str, Any]:
        return {
            "catalogue": f"MITRE ATT&CK Enterprise v{self.version} (pinned curated subset)",
            "mapping": f"{self.mapping_name} v{self.mapping_version}",
            "mapping_method": self.mapping_method,
            "attribution": self.copyright,
            "license": self.license,
        }

    def techniques_for(
        self, *, cwes: list[str], known_exploited: bool, malicious: bool
    ) -> dict[str, Any]:
        mapped: dict[str, list[str]] = {}
        unmapped: list[str] = []
        for raw in cwes:
            cwe = normalise_cwe(raw)
            if cwe is None:
                unmapped.append(str(raw)[:40])
                continue
            if cwe in self.by_cwe:
                mapped[cwe] = list(self.by_cwe[cwe])
            else:
                unmapped.append(cwe)
        if malicious:
            mapped.setdefault("malicious package", ["T1195.002"])
        ordered: list[str] = []
        for ids in mapped.values():
            ordered.extend(t for t in ids if t not in ordered)
        return {
            "mapping": "mapped" if ordered else NO_MAPPING,
            "techniques": [self.techniques[t].as_dict() for t in ordered],
            "basis": mapped,
            "unmapped_weaknesses": unmapped,
            "known_exploited": known_exploited,
        }


@lru_cache(maxsize=1)
def _vendored() -> VendoredAttackCatalogue:
    return VendoredAttackCatalogue()


_override: list[AttackCatalogue] = []


def attack_catalogue() -> AttackCatalogue:
    return _override[-1] if _override else _vendored()


def use_attack_catalogue(replacement: AttackCatalogue | None) -> None:
    _override.clear()
    if replacement is not None:
        _override.append(replacement)
